"""NetScout 4.0 - Performance Observatory: scheduled, bounded measurements of the network's health.

Monitor kinds
  ping     ICMP echo to a host: latency (avg/min/max), jitter, loss
  gateway  the same, to the current default gateway ("auto") or a given router
  dns      one DNS query to a resolver: answer time and result code
  tcp      a TCP connect to host:port: connect time (a service's port answering)
  http     an HTTP(S) request: response time and status (certificates verified unless the operator said not to)
  port     a switch port's traffic over SNMP (read-only GET of its counters): in/out bit rate and utilisation

Rules this module keeps
  * Every monitor is something the operator added (audited), runs at its own interval with its own timeout,
    and can be paused/resumed. Nothing is probed that was not configured.
  * Bounded: at most MAX_TARGETS monitors, a fixed worker pool, one run per monitor at a time, no in-memory
    history (results go straight to the database), raw samples rolled up hourly after RAW_KEEP_HOURS and
    rollups kept ROLLUP_KEEP_DAYS.
  * Honest states: ok / degraded / down describe a measurement that was made; UNAVAILABLE means it could not
    be made (no gateway, no SNMP login...); STALE means there is no recent data (monitor stopped or paused) -
    missing data is never shown as an outage.
  * Correlations are HYPOTHESES with their evidence, never stated as causes.
"""
from __future__ import annotations

import concurrent.futures
import datetime
import ipaddress
import math
import sqlite3
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional

import netscout as ns

from netscout_intel import store as st

KINDS = ("ping", "gateway", "dns", "tcp", "http", "port")
PRIMARY = {"ping": "rtt", "gateway": "rtt", "dns": "dns_ms", "tcp": "connect_ms", "http": "http_ms", "port": "util"}
UNITS = {"rtt": "ms", "jitter": "ms", "loss": "%", "dns_ms": "ms", "connect_ms": "ms", "http_ms": "ms",
         "in_bps": "bit/s", "out_bps": "bit/s", "util": "%", "status_code": ""}
WARN_DEFAULT = {"ping": 150.0, "gateway": 20.0, "dns": 250.0, "tcp": 300.0, "http": 1500.0, "port": 80.0}
LOSS_WARN = 5.0
MAX_TARGETS = 200
MIN_INTERVAL, MAX_INTERVAL = 10, 86400
MAX_TIMEOUT_MS = 10000
MAX_COUNT = 20
WORKERS = 4
RAW_KEEP_HOURS = 48
ROLLUP_KEEP_DAYS = 180
STALE_FACTOR = 3                  # no result for 3 intervals = stale


class MonitorError(ValueError):
    pass


# ---------------------------------------------------------------- configuration
def _clamp(v: Any, lo: int, hi: int, default: int) -> int:
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError):
        return default


def _check_host(host: str, authz: Any) -> str:
    host = (host or "").strip()
    if not host or len(host) > 253 or not re.fullmatch(r"[A-Za-z0-9.\-:]+", host):
        raise MonitorError(f"'{host}' is not a host name or IPv4 address")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host                                     # a name: resolved at run time
    if ip.version != 4 or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        raise MonitorError(f"{host} can't be monitored (IPv4 unicast only)")
    scopes = list(authz.scopes()) if authz is not None and hasattr(authz, "scopes") else []
    if scopes and ip.is_private and not any(ip in ipaddress.ip_network(s, strict=False) for s in scopes):
        raise MonitorError(f"{host} is outside the authorized scope (SECURITY SETTINGS > SCOPE)")
    return host


def add_target(kind: str, target: str, port: Optional[int] = None, label: str = "", interval_s: int = 60,
               timeout_ms: int = 1000, count: int = 5, options: Optional[Dict[str, Any]] = None,
               authz: Any = None, path: Optional[str] = None) -> Dict[str, Any]:
    kind = (kind or "").strip().lower()
    if kind not in KINDS:
        raise MonitorError(f"unknown monitor kind '{kind}' - use {', '.join(KINDS)}")
    opts = dict(options or {})
    target = (target or "").strip()
    if kind in ("ping", "tcp"):
        target = _check_host(target, authz)
    elif kind == "gateway":
        target = "auto" if target.lower() in ("", "auto") else _check_host(target, authz)
    elif kind == "dns":
        target = "auto" if target.lower() in ("", "auto") else _check_host(target, authz)
        opts["name"] = (opts.get("name") or "example.com").strip()[:200]
        opts["rtype"] = (opts.get("rtype") or "A").strip().upper()[:6]
    elif kind == "http":
        if not re.match(r"(?i)^https?://[^\s/]+", target):
            raise MonitorError("an http monitor needs a URL starting with http:// or https://")
        _check_host(re.sub(r"(?i)^https?://([^/:]+).*$", r"\1", target), authz)
        opts["insecure_tls"] = bool(opts.get("insecure_tls"))
    elif kind == "port":
        m = re.fullmatch(r"(\d+):(\d+)", target)
        if not m:
            raise MonitorError("a port monitor is '<switch #>:<ifIndex>' (see SWITCHES & PORTS)")
        with st.Store(path) as conn:
            if not st.one(conn, "SELECT 1 FROM infra_ports WHERE device_id = ? AND ifindex = ?", (int(m[1]), int(m[2]))):
                raise MonitorError("that switch port is not known - poll the switch first (SWITCHES & PORTS)")
    if kind == "tcp":
        port = _clamp(port, 1, 65535, 0)
        if not port:
            raise MonitorError("a tcp monitor needs a port (1-65535)")
    else:
        port = None
    opts["warn"] = float(opts.get("warn") or WARN_DEFAULT[kind])
    ts = st.now_iso()
    with st.Store(path) as conn:
        if conn.execute("SELECT count(*) FROM perf_targets").fetchone()[0] >= MAX_TARGETS:
            raise MonitorError(f"at most {MAX_TARGETS} monitors")
        if st.one(conn, "SELECT id FROM perf_targets WHERE kind = ? AND target = ? AND port IS ?", (kind, target, port)):
            raise MonitorError("that monitor already exists")
        cur = conn.execute("INSERT INTO perf_targets (kind, target, port, label, interval_s, timeout_ms, count, enabled, "
                           "paused, options, state, created, updated) VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, ?, '{}', ?, ?)",
                           (kind, target, port, (label or "").strip()[:60], _clamp(interval_s, MIN_INTERVAL, MAX_INTERVAL, 60),
                            _clamp(timeout_ms, 100, MAX_TIMEOUT_MS, 1000), _clamp(count, 1, MAX_COUNT, 5),
                            st.jdump(opts), ts, ts))
        t = get_target(int(cur.lastrowid), conn=conn)
    ns.audit_log("monitor added", target=_desc(t), method=kind,
                 command=f"every {t['interval_s']} s, timeout {t['timeout_ms']} ms", ok=True)
    return t


def _desc(t: Dict[str, Any]) -> str:
    if t["kind"] == "tcp":
        return f"{t['target']}:{t['port']}"
    if t["kind"] == "dns":
        return f"{t['target']} ({t['options'].get('name')})"
    return t["target"]


def get_target(tid: int, conn: Optional[Any] = None, path: Optional[str] = None) -> Dict[str, Any]:
    def load(c):
        r = st.one(c, "SELECT * FROM perf_targets WHERE id = ?", (int(tid),))
        if r:
            r["options"] = st.jload(r["options"], {})
            r["state"] = st.jload(r["state"], {})
        return r or {}
    if conn is not None:
        return load(conn)
    with st.Store(path) as c:
        return load(c)


def list_targets(path: Optional[str] = None) -> List[Dict[str, Any]]:
    with st.Store(path) as conn:
        ids = [r["id"] for r in st.rows(conn, "SELECT id FROM perf_targets ORDER BY id")]
        return [get_target(i, conn=conn) for i in ids]


def update_target(tid: int, path: Optional[str] = None, **fields: Any) -> Dict[str, Any]:
    t = get_target(tid, path=path)
    if not t:
        raise MonitorError(f"monitor #{tid} does not exist")
    sets: Dict[str, Any] = {}
    if "interval_s" in fields:
        sets["interval_s"] = _clamp(fields["interval_s"], MIN_INTERVAL, MAX_INTERVAL, t["interval_s"])
    if "timeout_ms" in fields:
        sets["timeout_ms"] = _clamp(fields["timeout_ms"], 100, MAX_TIMEOUT_MS, t["timeout_ms"])
    if "count" in fields:
        sets["count"] = _clamp(fields["count"], 1, MAX_COUNT, t["count"])
    if "label" in fields:
        sets["label"] = str(fields["label"] or "").strip()[:60]
    if "warn" in fields:
        o = dict(t["options"])
        try:
            o["warn"] = float(fields["warn"])
        except (TypeError, ValueError):
            raise MonitorError("the warning threshold must be a number")
        sets["options"] = st.jdump(o)
    if not sets:
        return t
    sets["updated"] = st.now_iso()
    with st.Store(path) as conn:
        conn.execute(f"UPDATE perf_targets SET {', '.join(k + ' = ?' for k in sets)} WHERE id = ?",
                     tuple(sets.values()) + (int(tid),))
    ns.audit_log("monitor changed", target=_desc(t), method=t["kind"],
                 command=", ".join(f"{k}={v}" for k, v in sets.items() if k != "updated"), ok=True)
    return get_target(tid, path=path)


def set_paused(tid: int, paused: bool, path: Optional[str] = None) -> bool:
    with st.Store(path) as conn:
        n = conn.execute("UPDATE perf_targets SET paused = ?, updated = ? WHERE id = ?",
                         (1 if paused else 0, st.now_iso(), int(tid))).rowcount
    return bool(n)


def remove_target(tid: int, keep_data: bool = True, path: Optional[str] = None) -> bool:
    t = get_target(tid, path=path)
    if not t:
        return False
    with st.Store(path) as conn:
        conn.execute("DELETE FROM perf_targets WHERE id = ?", (int(tid),))
        if not keep_data:
            conn.execute("DELETE FROM samples WHERE series LIKE ?", (f"perf:{int(tid)}:%",))
            conn.execute("DELETE FROM perf_rollups WHERE series LIKE ?", (f"perf:{int(tid)}:%",))
    ns.audit_log("monitor removed", target=_desc(t), method=t["kind"],
                 command="history kept" if keep_data else "history deleted", ok=True)
    return True


# ---------------------------------------------------------------- probes (each bounded by its own timeout)
def _gateway() -> str:
    try:
        return str(ns.net_info().get("gateway") or "")
    except Exception:
        return ""


def probe(t: Dict[str, Any], path: Optional[str] = None) -> Dict[str, Any]:
    """Run one measurement. {"ok": True/False/None (None = could not be measured), "status", "metrics", "error",
    "state"}. Never raises."""
    kind, to = t["kind"], t["timeout_ms"] / 1000.0
    out: Dict[str, Any] = {"ok": None, "status": "unavailable", "metrics": {}, "error": "", "state": t.get("state") or {}}
    try:
        if kind in ("ping", "gateway"):
            host = t["target"]
            if kind == "gateway" and host == "auto":
                host = _gateway()
                if not host:
                    out["error"] = "no default gateway on this computer right now"
                    return out
            r = ns.ping_series(host, count=t["count"], interval=0.2, timeout=to)
            out["metrics"] = {"loss": r.get("loss"), "rtt": r.get("avg"), "jitter": r.get("jitter"),
                              "min": r.get("min"), "max": r.get("max")}
            out["ok"] = bool(r.get("received"))
            out["target_ip"] = r.get("target")
        elif kind == "dns":
            server = None if t["target"] == "auto" else t["target"]
            _recs, meta = ns.dns_query(t["options"].get("name") or "example.com", t["options"].get("rtype") or "A",
                                       server=server, timeout=to)
            if meta.get("error"):
                out.update(ok=False, error=str(meta["error"])[:200])
            else:
                out["metrics"] = {"dns_ms": meta.get("ms")}
                out["ok"] = meta.get("rcode", 0) == 0
                if not out["ok"]:
                    out["error"] = f"DNS answered {meta.get('rcode_name') or meta.get('rcode')}"
        elif kind == "tcp":
            t0 = time.perf_counter()
            try:
                with socket.create_connection((t["target"], int(t["port"])), timeout=to):
                    out["metrics"] = {"connect_ms": round((time.perf_counter() - t0) * 1000, 2)}
                    out["ok"] = True
            except ConnectionRefusedError:
                out.update(ok=False, error="connection refused (nothing listening, or a firewall rejects it)")
            except socket.timeout:
                out.update(ok=False, error=f"no answer within {t['timeout_ms']} ms")
            except OSError as e:
                out.update(ok=False, error=str(e)[:200])
        elif kind == "http":
            ctx = None
            if t["target"].lower().startswith("https://") and t["options"].get("insecure_tls"):
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            req = urllib.request.Request(t["target"], method="GET", headers={"User-Agent": f"NetScout/{ns.VERSION} monitor"})
            t0 = time.perf_counter()
            try:
                with urllib.request.urlopen(req, timeout=to, context=ctx) as r:
                    r.read(4096)
                    code = r.status
            except urllib.error.HTTPError as e:
                code = e.code
            except (urllib.error.URLError, socket.timeout, OSError, ssl.SSLError) as e:
                reason = getattr(e, "reason", e)
                out.update(ok=False, error=str(reason)[:200])
                code = None
            if code is not None:
                out["metrics"] = {"http_ms": round((time.perf_counter() - t0) * 1000, 2), "status_code": code}
                out["ok"] = code < 500
                if code >= 400:
                    out["error"] = f"HTTP {code}"
        elif kind == "port":
            out.update(_probe_port(t, path))
    except Exception as e:                                # a probe never takes the scheduler down
        out.update(ok=False, error=f"{type(e).__name__}: {e}"[:200])
    out["status"] = classify(t, out)
    return out


def _probe_port(t: Dict[str, Any], path: Optional[str]) -> Dict[str, Any]:
    from netscout_intel import infra
    did, ifi = (int(x) for x in t["target"].split(":"))
    with st.Store(path) as conn:
        dev = st.one(conn, "SELECT * FROM infra_devices WHERE id = ?", (did,))
        port = st.one(conn, "SELECT speed_mbps, counter_bits FROM infra_ports WHERE device_id = ? AND ifindex = ?", (did, ifi))
    if not dev or not port:
        return {"ok": None, "error": "the switch or port is no longer registered"}
    try:
        w = infra.walker_for(dev, transport=t.get("_transport"), timeout=t["timeout_ms"] / 1000.0)
    except infra.InfraError as e:
        return {"ok": None, "error": str(e)}
    oids = [infra.SYS["uptime"], f"{infra.IFX}.6.{ifi}", f"{infra.IFX}.10.{ifi}", f"{infra.IF}.10.{ifi}",
            f"{infra.IF}.16.{ifi}", f"{infra.IFX}.15.{ifi}"]
    got = w.get(oids)
    if not got:
        return {"ok": False, "error": w.last_error or "no answer"}
    up = infra._u(got.get(oids[0]))
    hc = got.get(oids[1]) is not None
    cin = infra._u(got.get(oids[1] if hc else oids[3]))
    cout = infra._u(got.get(oids[2] if hc else oids[4]))
    spd = infra._u(got.get(oids[5])) or port["speed_mbps"]
    now = time.time()
    prev = dict(t.get("state") or {})
    state = {"t": now, "up": up, "in": cin, "out": cout, "bits": 64 if hc else 32}
    res: Dict[str, Any] = {"ok": True, "state": state, "metrics": {}}
    if prev.get("t") and prev.get("bits") == state["bits"] and up is not None and prev.get("up") is not None \
            and up >= prev["up"] and now - prev["t"] >= 1:
        el = now - prev["t"]
        cap = spd * 1e6 / 8 * el * 1.1 if spd else None
        di = infra.counter_delta(cin, prev.get("in"), state["bits"], cap)
        do = infra.counter_delta(cout, prev.get("out"), state["bits"], cap)
        if di is not None and do is not None:
            ib, ob = di * 8 / el, do * 8 / el
            res["metrics"] = {"in_bps": round(ib, 1), "out_bps": round(ob, 1)}
            if spd:
                res["metrics"]["util"] = round(max(ib, ob) / (spd * 1e6) * 100, 2)
        else:
            res["error"] = "a counter reset - no rate this time"
    else:
        res["error"] = "first reading (or the switch restarted) - rates need two readings"
    return res


def classify(t: Dict[str, Any], r: Dict[str, Any]) -> str:
    if r["ok"] is None:
        return "unavailable"
    if r["ok"] is False:
        return "down"
    m = r.get("metrics") or {}
    warn = float((t.get("options") or {}).get("warn") or WARN_DEFAULT[t["kind"]])
    v = m.get(PRIMARY[t["kind"]])
    if (m.get("loss") or 0) >= LOSS_WARN or (isinstance(v, (int, float)) and v > warn) or r.get("error", "").startswith("HTTP 4"):
        return "degraded"
    return "ok"


# ---------------------------------------------------------------- recording
def record(t: Dict[str, Any], r: Dict[str, Any], ts: Optional[str] = None, path: Optional[str] = None) -> None:
    ts = ts or st.now_iso()
    tid = t["id"]
    with st.Store(path) as conn:
        prev = st.one(conn, "SELECT last_status FROM perf_targets WHERE id = ?", (tid,)) or {}
        if r["ok"] is not None:
            for k, v in (r.get("metrics") or {}).items():
                if isinstance(v, (int, float)) and not (isinstance(v, float) and math.isnan(v)):
                    conn.execute("INSERT INTO samples (series, ts, value, ok, note) VALUES (?, ?, ?, ?, ?)",
                                  (f"perf:{tid}:{k}", ts, float(v), 1 if r["ok"] else 0, r["status"]))
            if not r["ok"]:                                # an outage is recorded explicitly (a failed sample)
                conn.execute("INSERT INTO samples (series, ts, value, ok, note) VALUES (?, ?, NULL, 0, ?)",
                             (f"perf:{tid}:{PRIMARY[t['kind']]}", ts, (r.get("error") or "down")[:120]))
        conn.execute("UPDATE perf_targets SET last_run = ?, last_status = ?, last_error = ?, state = ?, "
                     "last_ok = CASE WHEN ? THEN ? ELSE last_ok END WHERE id = ?",
                     (ts, r["status"], (r.get("error") or "")[:200], st.jdump(r.get("state") or {}),
                      1 if r["ok"] else 0, ts, tid))
        old = prev.get("last_status") or ""
        if old and old != r["status"] and ({old, r["status"]} & {"down", "unavailable"}):
            conn.execute("INSERT INTO perf_events (target_id, ts, old, new, detail) VALUES (?, ?, ?, ?, ?)",
                         (tid, ts, prev["last_status"], r["status"], (r.get("error") or "")[:200]))


# ---------------------------------------------------------------- status + statistics
def status_of(t: Dict[str, Any], now: Optional[datetime.datetime] = None) -> str:
    now = now or datetime.datetime.now()
    if t.get("paused"):
        return "paused"
    if not t.get("last_run"):
        return "never run"
    last = st.parse_ts(t["last_run"])
    if last and (now - last).total_seconds() > STALE_FACTOR * t["interval_s"]:
        return "stale"
    return t.get("last_status") or "unknown"


def _pct(vals: List[float], p: float) -> Optional[float]:
    if not vals:
        return None
    s = sorted(vals)
    return round(s[min(len(s) - 1, int(math.ceil(p * len(s))) - 1)], 2)


def _r2(v: Optional[float]) -> Optional[float]:
    return None if v is None else round(float(v), 2)


def stats(tid: int, metric: Optional[str] = None, hours: float = 24, now: Optional[datetime.datetime] = None,
          path: Optional[str] = None) -> Dict[str, Any]:
    """Statistics over a window: from raw samples where they still exist, else from hourly rollups."""
    now = now or datetime.datetime.now()
    t = get_target(tid, path=path)
    if not t:
        return {}
    metric = metric or PRIMARY[t["kind"]]
    since = (now - datetime.timedelta(hours=hours)).isoformat(timespec="seconds")
    series = f"perf:{tid}:{metric}"
    with st.Store(path) as conn:
        raw = st.rows(conn, "SELECT value, ok FROM samples WHERE series = ? AND ts >= ? AND ts <= ?",
                      (series, since, now.isoformat(timespec="seconds")))
        rolled = st.rows(conn, "SELECT n, ok, min, max, sum FROM perf_rollups WHERE series = ? AND bucket >= ?",
                         (series, since))
    vals = [float(r["value"]) for r in raw if r["ok"] and r["value"] is not None]
    n = len(raw) + sum(r["n"] for r in rolled)
    ok = sum(1 for r in raw if r["ok"]) + sum(r["ok"] for r in rolled)
    tot = sum(vals) + sum(r["sum"] or 0 for r in rolled)
    good = len(vals) + sum(r["ok"] for r in rolled)
    return {"metric": metric, "unit": UNITS.get(metric, ""), "samples": n, "ok_samples": ok,
            "availability": round(100.0 * ok / n, 2) if n else None,
            "avg": round(tot / good, 2) if good else None,
            "min": _r2(min([v for v in vals] + [r["min"] for r in rolled if r["min"] is not None], default=None)),
            "max": _r2(max([v for v in vals] + [r["max"] for r in rolled if r["max"] is not None], default=None)),
            "p95": _pct(vals, 0.95), "p95_from": "raw samples" if vals else ""}


def recent(tid: int, metric: Optional[str] = None, limit: int = 60, path: Optional[str] = None) -> List[Dict[str, Any]]:
    t = get_target(tid, path=path)
    metric = metric or PRIMARY[t["kind"]]
    with st.Store(path) as conn:
        rs = st.rows(conn, "SELECT ts, value, ok, note FROM samples WHERE series = ? ORDER BY ts DESC LIMIT ?",
                     (f"perf:{tid}:{metric}", int(limit)))
    return list(reversed(rs))


def events(tid: Optional[int] = None, limit: int = 50, path: Optional[str] = None) -> List[Dict[str, Any]]:
    with st.Store(path) as conn:
        if tid is None:
            return st.rows(conn, "SELECT * FROM perf_events ORDER BY ts DESC LIMIT ?", (int(limit),))
        return st.rows(conn, "SELECT * FROM perf_events WHERE target_id = ? ORDER BY ts DESC LIMIT ?", (int(tid), int(limit)))


# ---------------------------------------------------------------- retention (bounded storage)
def retention(now: Optional[datetime.datetime] = None, path: Optional[str] = None,
              raw_hours: float = RAW_KEEP_HOURS, rollup_days: float = ROLLUP_KEEP_DAYS) -> Dict[str, int]:
    """Raw samples older than raw_hours become hourly rollups (count, ok count, min, max, sum, sum of squares);
    rollups older than rollup_days are dropped. Applies to every sampled series (monitors, device latency,
    switch ports). Idempotent; one transaction."""
    now = now or datetime.datetime.now()
    cut = (now - datetime.timedelta(hours=raw_hours)).isoformat(timespec="seconds")
    rcut = (now - datetime.timedelta(days=rollup_days)).isoformat(timespec="seconds")
    with st.Store(path) as conn:
        agg = st.rows(conn, "SELECT series, substr(ts, 1, 13) || ':00:00' AS bucket, count(*) AS n, sum(ok) AS ok, "
                            "min(CASE WHEN ok = 1 THEN value END) AS mn, max(CASE WHEN ok = 1 THEN value END) AS mx, "
                            "sum(CASE WHEN ok = 1 THEN value END) AS sm, sum(CASE WHEN ok = 1 THEN value * value END) AS sq "
                            "FROM samples WHERE ts < ? GROUP BY series, bucket", (cut,))
        for a in agg:
            conn.execute("INSERT INTO perf_rollups (series, bucket, n, ok, min, max, sum, sumsq) VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                         "ON CONFLICT(series, bucket) DO UPDATE SET n = n + excluded.n, ok = ok + excluded.ok, "
                         "min = CASE WHEN min IS NULL OR excluded.min < min THEN excluded.min ELSE min END, "
                         "max = CASE WHEN max IS NULL OR excluded.max > max THEN excluded.max ELSE max END, "
                         "sum = COALESCE(sum, 0) + COALESCE(excluded.sum, 0), "
                         "sumsq = COALESCE(sumsq, 0) + COALESCE(excluded.sumsq, 0)",
                         (a["series"], a["bucket"], a["n"], a["ok"] or 0, a["mn"], a["mx"], a["sm"], a["sq"]))
        moved = conn.execute("DELETE FROM samples WHERE ts < ?", (cut,)).rowcount
        dropped = conn.execute("DELETE FROM perf_rollups WHERE bucket < ?", (rcut,)).rowcount
        conn.execute("DELETE FROM perf_events WHERE ts < ?", (rcut,))
        try:                                            # per-scan sightings: kept as long as the rollups
            conn.execute("DELETE FROM sightings WHERE ts < ?", (rcut,))
        except sqlite3.OperationalError:                # a store from before sightings existed: nothing to prune
            pass
    return {"rolled_up": moved, "buckets": len(agg), "rollups_dropped": dropped}


# ---------------------------------------------------------------- the scheduler
class Observatory:
    """Runs due monitors on a small, fixed worker pool. One instance per program; start()/stop() are idempotent.
    Memory stays flat: nothing is kept per sample - only which monitors are in flight."""

    def __init__(self, path: Optional[str] = None, workers: int = WORKERS, tick_s: float = 1.0,
                 prober: Callable[..., Dict[str, Any]] = probe, clock: Callable[[], float] = time.time,
                 on_event: Optional[Callable[[str, Dict[str, Any], Dict[str, Any]], None]] = None):
        self.path, self.workers, self.tick_s = path, max(1, min(16, int(workers))), tick_s
        self.prober, self.clock, self.on_event = prober, clock, on_event
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._pool: Optional[concurrent.futures.ThreadPoolExecutor] = None
        self._inflight: Dict[int, concurrent.futures.Future] = {}
        self._lock = threading.Lock()
        self._last_retention = 0.0
        self._last_detect = 0.0
        self.detect_every = 300.0                     # baselines + anomaly detection while monitors run
        self.runs = 0
        self.errors = 0

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def start(self) -> bool:
        if self.running:
            return False
        self._stop.clear()
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=self.workers, thread_name_prefix="ns-monitor")
        self._thread = threading.Thread(target=self._loop, name="ns-observatory", daemon=True)
        self._thread.start()
        ns.audit_log("monitors started", target="performance observatory", method="schedule", command="", ok=True)
        return True

    def stop(self, timeout: float = 10.0) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout)
        if self._pool:
            try:
                self._pool.shutdown(wait=True, cancel_futures=True)
            except TypeError:                              # Python 3.8: no cancel_futures
                self._pool.shutdown(wait=True)
        self._thread, self._pool = None, None
        with self._lock:
            self._inflight.clear()

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.tick()
                if self.clock() - self._last_retention > 3600:
                    self._last_retention = self.clock()
                    retention(path=self.path)
                if self.clock() - self._last_detect > self.detect_every:
                    self._last_detect = self.clock()
                    self.analyze()
            except Exception:
                self.errors += 1
            self._stop.wait(self.tick_s)

    def analyze(self) -> Dict[str, Any]:
        """Run the Guardian baselines over everything recorded so far; credible findings go to on_event."""
        from netscout_intel import baselines
        res = baselines.detect(path=self.path)
        if self.on_event:
            for f in res.get("credible", []):
                self.on_event("anomaly", {}, f)
        return res

    def due(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        now = self.clock() if now is None else now
        out = []
        for t in list_targets(self.path):
            if not t["enabled"] or t["paused"] or t["id"] in self._inflight:
                continue
            last = st.parse_ts(t.get("last_run"))
            if last is None or now - last.timestamp() >= t["interval_s"]:
                out.append(t)
        return out

    def tick(self, now: Optional[float] = None, wait: bool = False) -> int:
        """Start every due monitor (never more than the pool can take). Returns how many were started."""
        started = 0
        with self._lock:
            done = [k for k, f in self._inflight.items() if f.done()]
            for k in done:
                self._inflight.pop(k, None)
        now = self.clock() if now is None else now
        room = self.workers * 2 - len(self._inflight)
        for t in self.due(now)[:max(0, room)]:
            if self._pool is None:
                self._run_one(t, now)
            else:
                with self._lock:
                    self._inflight[t["id"]] = self._pool.submit(self._run_one, t, now)
            started += 1
        if wait:
            for f in list(self._inflight.values()):
                f.result()
        return started

    def _run_one(self, t: Dict[str, Any], now: Optional[float] = None) -> None:
        try:
            before = t.get("last_status")
            r = self.prober(t, path=self.path) if self.prober is probe else self.prober(t)
            ts = datetime.datetime.fromtimestamp(self.clock() if now is None else now).isoformat(timespec="seconds")
            record(t, r, ts=ts, path=self.path)
            self.runs += 1
            if self.on_event and before and before != r["status"] and r["status"] in ("down", "ok"):
                self.on_event("down" if r["status"] == "down" else "recovered", t, r)
        except Exception:
            self.errors += 1


# ---------------------------------------------------------------- correlation hypotheses
def hypotheses(window_min: int = 15, now: Optional[datetime.datetime] = None,
               path: Optional[str] = None) -> List[Dict[str, Any]]:
    """What might explain what the monitors show right now - each a HYPOTHESIS with its evidence. Compares the
    last `window_min` minutes with the previous 24 h of the same monitor (median), so 'slow' means slow for
    THAT path. Monitors with no recent data are left out (missing data is not evidence of anything)."""
    now = now or datetime.datetime.now()
    w0 = (now - datetime.timedelta(minutes=window_min)).isoformat(timespec="seconds")
    b0 = (now - datetime.timedelta(hours=24)).isoformat(timespec="seconds")
    rows = []
    with st.Store(path) as conn:
        for t in [get_target(r["id"], conn=conn) for r in st.rows(conn, "SELECT id FROM perf_targets")]:
            series = f"perf:{t['id']}:{PRIMARY[t['kind']]}"
            recent_rows = st.rows(conn, "SELECT value, ok FROM samples WHERE series = ? AND ts >= ?", (series, w0))
            if not recent_rows:
                continue
            base = [r["value"] for r in st.rows(conn, "SELECT value FROM samples WHERE series = ? AND ts >= ? AND ts < ? "
                                                      "AND ok = 1 AND value IS NOT NULL", (series, b0, w0))]
            cur_vals = [r["value"] for r in recent_rows if r["ok"] and r["value"] is not None]
            fails = sum(1 for r in recent_rows if not r["ok"])
            med = sorted(base)[len(base) // 2] if base else None
            cur = sorted(cur_vals)[len(cur_vals) // 2] if cur_vals else None
            slow = bool(cur is not None and med is not None and len(base) >= 5 and cur > 2 * med and cur - med > 10)
            if t["kind"] == "port":
                slow = bool(cur is not None and cur >= float(t["options"].get("warn") or 80))
            bad = slow or fails > 0
            rows.append({"t": t, "bad": bad, "slow": slow, "fails": fails, "n": len(recent_rows), "cur": cur, "med": med,
                         "public": _is_public(t)})
    out: List[Dict[str, Any]] = []
    bad = [r for r in rows if r["bad"]]
    if not bad:
        return out

    def ev(r):
        t = r["t"]
        unit = UNITS.get(PRIMARY[t["kind"]], "")
        if r["fails"]:
            return f"{t['label'] or _desc(t)}: {r['fails']} of {r['n']} recent checks failed"
        if t["kind"] == "port":
            return f"{t['label'] or _desc(t)}: {r['cur']:.0f}% utilised"
        return f"{t['label'] or _desc(t)}: {r['cur']:.1f} {unit} now vs {r['med']:.1f} {unit} usual (24 h median)"

    gw = [r for r in rows if r["t"]["kind"] == "gateway"]
    gw_bad = [r for r in gw if r["bad"]]
    ext_bad = [r for r in bad if r["public"] and r["t"]["kind"] in ("ping", "dns", "tcp", "http")]
    ports_hot = [r for r in bad if r["t"]["kind"] == "port"]
    lat_bad = [r for r in bad if r["t"]["kind"] != "port"]
    if gw_bad and len(lat_bad) >= 2:
        out.append({"kind": "local", "text": "Hypothesis: a problem on the local network or at the gateway - several "
                    "monitors degraded together, including the gateway itself.",
                    "evidence": [ev(r) for r in lat_bad[:6]], "confidence": "medium"})
    elif gw and not gw_bad and len(ext_bad) >= 2:
        out.append({"kind": "upstream", "text": "Hypothesis: an upstream / internet (WAN) problem - outside targets are "
                    "degraded while the gateway answers normally.",
                    "evidence": [ev(r) for r in ext_bad[:6]] + [ev(r) if r["bad"] else
                                 f"{r['t']['label'] or _desc(r['t'])}: normal" for r in gw], "confidence": "medium"})
    dns_bad = [r for r in bad if r["t"]["kind"] == "dns"]
    pings_ok = [r for r in rows if r["t"]["kind"] in ("ping", "gateway") and not r["bad"]]
    if dns_bad and pings_ok:
        out.append({"kind": "dns", "text": "Hypothesis: name resolution (DNS) is the slow part - latency monitors are "
                    "normal while DNS answers are slow or failing.",
                    "evidence": [ev(r) for r in dns_bad] + [f"{r['t']['label'] or _desc(r['t'])}: normal" for r in pings_ok[:3]],
                    "confidence": "medium"})
    if ports_hot and lat_bad:
        out.append({"kind": "congestion", "text": "Hypothesis: congestion - a monitored switch port is heavily used in the "
                    "same window as the latency rise. It may be the cause, or both may share another cause.",
                    "evidence": [ev(r) for r in ports_hot] + [ev(r) for r in lat_bad[:4]], "confidence": "low"})
    if len(bad) == 1 and len(rows) >= 2:
        r = bad[0]
        out.append({"kind": "isolated", "text": f"Isolated: only {r['t']['label'] or _desc(r['t'])} is affected - the "
                    "other monitors are normal, so the problem is most likely with that target or its path.",
                    "evidence": [ev(r)], "confidence": "medium"})
    for h in out:
        h["label"] = "HYPOTHESIS - a correlation, not a proven cause"
    return out


def _is_public(t: Dict[str, Any]) -> bool:
    host = t["target"]
    if t["kind"] == "http":
        host = re.sub(r"(?i)^https?://([^/:]+).*$", r"\1", host)
    try:
        return not ipaddress.ip_address(host).is_private
    except ValueError:
        return t["kind"] != "gateway" and host not in ("auto",) and "." in host and not host.endswith(".local")
