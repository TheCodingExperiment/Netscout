"""NetScout 4.0 - Guardian baselines and anomaly detection (explainable statistics, no black box).

Metric baselines
  For each measured series (performance monitors, switch-port traffic and errors) NetScout learns what is
  normal from its own history: hourly means from the last BASELINE_DAYS days, preferably for the SAME HOUR OF
  THE WEEK (Monday 09:00 is compared with earlier Mondays 09:00), else across all hours. Normal = the median;
  the typical spread = 1.4826 x the median absolute deviation (robust to outliers), with a floor so a very
  steady series does not turn every millisecond into an alarm. The last WINDOW_MIN minutes are compared with
  that: score = (now - normal) / spread. Every anomaly carries the numbers, the sample size and the period.
  A series with too little history is LEARNING and raises nothing.

Inventory and security events
  A burst of new devices (against the usual hourly rate), a device that is normally always present no longer
  answering complete scans, a device whose type changed, and the default gateway's MAC address changing.

Lifecycle
  open -> investigating / acknowledged -> resolved, or suppressed until a time (with a reason). A condition that
  keeps happening updates its one record (count, last seen) instead of raising new alerts; a resolved one that
  comes back within COOLDOWN_MIN reopens the same record. Anomalies that start within the same window share a
  group. A record that returns to normal says so; after AUTO_RESOLVE_HOURS of normal it is closed as
  "returned to normal" (recorded, audited).

Failures (4.1)
  A monitor that keeps failing: half or more of its checks in the window, or STREAK_MIN in a row (an outage is
  a measured fact, so it is reported even while the statistics are still learning). An unusual FAILURE RATE
  (e.g. DNS lookups failing 1 in 4 times when they normally never fail) against the monitor's own hourly
  history. INTERMITTENT failures: failures in many separate hours of the last day, when that is not normal for
  this monitor.

Drift (4.1)
  Configuration snapshots (see drift.py): this PC's DNS servers behind the same router, a switch's firmware,
  name, location, VLANs and access-port VLANs. A change is reported with exactly what changed. A risky service
  (Telnet, RDP, SMB, VNC, databases...) seen open on a device for the first time is reported too.

Trends and comparisons (4.1)
  A slow, steady change (least-squares slope over daily medians, with its R squared) is reported only when it is
  consistent and large; "this week vs last week" figures and "same hour last week" are given as context.

False positives (4.1)
  An operator can mark an anomaly as a false positive (with a reason). The same condition then comes back with
  its confidence lowered one step for FP_DAYS days - it is still recorded, just not treated as credible.

What it never does: treat missing data as an outage (no readings = no verdict), or claim a root cause. The
wording says what was measured and how unusual it is; "possible explanations" are labelled as such.
"""
from __future__ import annotations

import datetime
import math
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

import netscout as ns

from netscout_intel import store as st

BASELINE_DAYS = 28
WINDOW_MIN = 15
MIN_POINTS = 24              # hourly means needed before any verdict
MIN_SLOT_POINTS = 3          # same-hour-of-week means needed to use the weekly profile
MIN_WINDOW_SAMPLES = 3
Z = {"low": 3.0, "medium": 4.5, "high": 7.0}
COOLDOWN_MIN = 60
AUTO_RESOLVE_HOURS = 24
STREAK_MIN = 5               # failed checks in a row that count as "failing now"
RATE_MIN = 0.20              # a failure rate this high - and RATE_FACTOR x the usual one - is unusual
RATE_FACTOR = 5.0
RATE_MIN_CHECKS = 6
INTERMITTENT_HOURS = 6       # hours with failures in the last day
TREND_DAYS = 14
TREND_MIN_DAYS = 5
TREND_R2 = 0.6
FP_DAYS = 30
# risky services that should not appear unnoticed (the engine's RISKY_PORTS explains each)
DRIFT_PORTS_HIGH = {23, 2323, 2375, 445, 512, 513, 514, 3389, 5900, 6379, 9200, 11211, 27017}
STATUSES = ("open", "investigating", "acknowledged", "suppressed", "resolved")
# metric -> (direction, floor of the spread, friendly name, unit)
METRICS = {"rtt": ("up", 1.0, "latency", "ms"), "jitter": ("up", 1.0, "jitter", "ms"),
           "loss": ("up", 1.0, "packet loss", "%"), "dns_ms": ("up", 5.0, "DNS answer time", "ms"),
           "connect_ms": ("up", 5.0, "connect time", "ms"), "http_ms": ("up", 25.0, "response time", "ms"),
           "util": ("up", 2.0, "utilisation", "%"), "in_bps": ("both", 10_000.0, "inbound traffic", "bit/s"),
           "out_bps": ("both", 10_000.0, "outbound traffic", "bit/s"), "err_delta": ("up", 1.0, "interface errors", "")}


def _iso(dt: datetime.datetime) -> str:
    return dt.isoformat(timespec="seconds")


def median(v: List[float]) -> float:
    s = sorted(v)
    n = len(s)
    return s[n // 2] if n % 2 else (s[n // 2 - 1] + s[n // 2]) / 2.0


def robust(values: List[float], floor: float) -> Tuple[float, float]:
    """(median, spread): spread = 1.4826 x MAD, never below max(floor, 10% of the median)."""
    m = median(values)
    mad = median([abs(x - m) for x in values])
    return m, max(1.4826 * mad, floor, abs(m) * 0.10)


# ---------------------------------------------------------------- series and their history
def _subject(conn, series: str) -> str:
    parts = series.split(":")
    try:
        if parts[0] == "perf":
            t = st.one(conn, "SELECT kind, target, port, label FROM perf_targets WHERE id = ?", (int(parts[1]),))
            if t:
                tgt = f"{t['target']}:{t['port']}" if t["kind"] == "tcp" else t["target"]
                return f"{t['label'] or tgt} ({t['kind']})"
        if parts[0] == "port":
            d = st.one(conn, "SELECT ip, sysname FROM infra_devices WHERE id = ?", (int(parts[1]),))
            p = st.one(conn, "SELECT name FROM infra_ports WHERE device_id = ? AND ifindex = ?", (int(parts[1]), int(parts[2])))
            if d:
                return f"{d['sysname'] or d['ip']} {(p or {}).get('name') or 'if' + parts[2]}"
    except (ValueError, IndexError):
        pass
    return series


def _candidates(conn) -> List[str]:
    out = []
    for r in st.rows(conn, "SELECT DISTINCT series FROM samples WHERE series LIKE 'perf:%' OR series LIKE 'port:%'"):
        metric = r["series"].split(":")[-1]
        if metric in METRICS:
            out.append(r["series"])
    return sorted(out)


def hourly(conn, series: str, since: datetime.datetime, until: datetime.datetime) -> List[Tuple[datetime.datetime, float]]:
    """Hourly means (successful readings only) from rollups and raw samples, oldest first."""
    pts: Dict[str, Tuple[float, int]] = {}
    for r in st.rows(conn, "SELECT bucket, ok, sum FROM perf_rollups WHERE series = ? AND bucket >= ? AND bucket < ?",
                     (series, _iso(since), _iso(until))):
        if r["ok"] and r["sum"] is not None:
            pts[r["bucket"]] = (float(r["sum"]), int(r["ok"]))
    for r in st.rows(conn, "SELECT substr(ts, 1, 13) || ':00:00' AS b, sum(value) AS s, count(*) AS n FROM samples "
                           "WHERE series = ? AND ts >= ? AND ts < ? AND ok = 1 AND value IS NOT NULL GROUP BY b",
                     (series, _iso(since), _iso(until))):
        s0, n0 = pts.get(r["b"], (0.0, 0))
        pts[r["b"]] = (s0 + float(r["s"]), n0 + int(r["n"]))
    out = []
    for b, (s, n) in sorted(pts.items()):
        t = st.parse_ts(b)
        if t and n:
            out.append((t, s / n))
    return out


def baseline(conn, series: str, now: datetime.datetime, window_min: int = WINDOW_MIN) -> Dict[str, Any]:
    metric = series.split(":")[-1]
    direction, floor, name, unit = METRICS[metric]
    start_window = now - datetime.timedelta(minutes=window_min)
    hist = hourly(conn, series, now - datetime.timedelta(days=BASELINE_DAYS),
                  start_window.replace(minute=0, second=0, microsecond=0))
    out: Dict[str, Any] = {"series": series, "metric": metric, "name": name, "unit": unit, "direction": direction,
                           "points": len(hist), "learning": len(hist) < MIN_POINTS}
    if out["learning"]:
        return out
    slot = [v for t, v in hist if t.weekday() == now.weekday() and t.hour == now.hour]
    use = slot if len(slot) >= MIN_SLOT_POINTS else [v for _t, v in hist]
    m, spread = robust(use, floor)
    days = max(1, (hist[-1][0] - hist[0][0]).days + 1)
    out.update(median=m, spread=spread, used=len(use), profile="same hour of the week" if use is slot else "all hours",
               days=days)
    return out


def current(conn, series: str, now: datetime.datetime, window_min: int = WINDOW_MIN) -> Dict[str, Any]:
    rows = st.rows(conn, "SELECT value, ok FROM samples WHERE series = ? AND ts >= ? AND ts <= ?",
                   (series, _iso(now - datetime.timedelta(minutes=window_min)), _iso(now)))
    vals = [float(r["value"]) for r in rows if r["ok"] and r["value"] is not None]
    return {"n": len(rows), "ok": len(vals), "failed": len(rows) - len(vals),
            "value": median(vals) if vals else None}


# ---------------------------------------------------------------- detection
def _severity(z: float) -> Optional[str]:
    a = abs(z)
    return "high" if a >= Z["high"] else "medium" if a >= Z["medium"] else "low" if a >= Z["low"] else None


def _fmt(v: Optional[float], unit: str) -> str:
    if v is None:
        return "-"
    if unit == "bit/s":
        return f"{v / 1e6:.2f} Mbit/s" if v >= 1e6 else f"{v / 1e3:.0f} kbit/s"
    return f"{v:.1f}{(' ' + unit) if unit else ''}"


def metric_findings(conn, now: datetime.datetime, window_min: int = WINDOW_MIN,
                    failing: Optional[set] = None) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    found, learning = [], []
    failing = failing or set()
    for series in _candidates(conn):
        b = baseline(conn, series, now, window_min)
        cur = current(conn, series, now, window_min)
        if cur["n"] == 0:
            continue                                     # no readings now: no verdict (not an outage)
        subj = _subject(conn, series)
        if b["learning"]:
            learning.append({"series": series, "subject": subj, "points": b["points"], "need": MIN_POINTS})
            continue
        if series in failing:
            continue                                     # reported as failing (failure_findings)
        if cur["ok"] < MIN_WINDOW_SAMPLES:
            continue
        z = (cur["value"] - b["median"]) / b["spread"]
        if b["direction"] == "up" and z < 0:
            continue
        sev = _severity(z)
        if not sev:
            continue
        if b["unit"] == "bit/s" and max(cur["value"], b["median"]) < 100_000:
            continue                                     # trickles of traffic are not worth an alert
        word = "higher" if z > 0 else "lower"
        conf = "high" if b["days"] >= 14 and b["profile"] == "same hour of the week" else "medium" if b["days"] >= 7 else "low"
        last_week = same_hour_last_week(conn, series, now)
        found.append({
            "key": f"metric:{series}:{word}", "kind": "metric", "category": "performance", "series": series,
            "subject": subj, "severity": sev, "confidence": conf, "value": cur["value"], "baseline": b["median"],
            "spread": b["spread"], "score": round(z, 1), "samples": b["used"],
            "explanation": (f"{subj}: {b['name']} is {_fmt(cur['value'], b['unit'])} (median of {cur['ok']} readings in "
                            f"the last {window_min} min) - usually {_fmt(b['median'], b['unit'])} "
                            f"({b['profile']}, {b['used']} hourly values over {b['days']} day(s), typical spread "
                            f"±{_fmt(b['spread'], b['unit'])}). That is {abs(z):.1f} spreads {word} than normal."),
            "evidence": [f"now: {_fmt(cur['value'], b['unit'])} ({cur['ok']} readings)",
                         f"normal: {_fmt(b['median'], b['unit'])} ± {_fmt(b['spread'], b['unit'])}",
                         f"baseline: {b['used']} hourly values, {b['profile']}, {b['days']} day(s)"]
                        + ([f"same hour last week: {_fmt(last_week, b['unit'])}"] if last_week is not None else [])})
    return found, learning


def event_findings(conn, now: datetime.datetime, since: datetime.datetime, gateway: str = "") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    # ---- the gateway's MAC changed (router replaced - or ARP spoofing; NetScout does not guess which)
    if gateway:
        # identity is MAC-based: another MAC answering on the gateway's address is recorded as the address being
        # re-assigned (on the old record) - or, for a record that had no MAC yet, as a MAC change
        for e in st.rows(conn, "SELECT e.asset_id, e.ts, e.detail FROM identity_events e JOIN assets a ON a.id = e.asset_id "
                               "WHERE e.event IN ('mac_changed', 'ip_reassigned') AND a.last_ip = ? AND e.ts >= ?",
                         (gateway, _iso(since))):
            out.append({"key": f"event:gateway-mac:{gateway}", "kind": "event", "category": "security",
                        "series": "", "subject": f"default gateway {gateway}", "severity": "high", "confidence": "medium",
                        "value": None, "baseline": None, "spread": None, "score": None, "samples": 1,
                        "explanation": (f"The default gateway {gateway} answered from a different MAC address ({e['detail']}). "
                                        "This is expected when the router is replaced or fails over; it is also what ARP "
                                        "spoofing looks like. Possible explanations only - verify on the router."),
                        "evidence": [f"{e['ts']}: {e['detail']}"]})
    # ---- devices whose type changed
    for e in st.rows(conn, "SELECT asset_id, ts, detail FROM identity_events WHERE event = 'type_changed' AND ts >= ?",
                     (_iso(since),)):
        a = st.one(conn, "SELECT last_ip, last_mac, name FROM assets WHERE id = ?", (e["asset_id"],)) or {}
        out.append({"key": f"event:type:{e['asset_id']}", "kind": "event", "category": "inventory", "series": "",
                    "subject": f"{a.get('name') or a.get('last_ip')} ({a.get('last_mac') or 'no MAC'})", "severity": "low",
                    "confidence": "medium", "value": None, "baseline": None, "spread": None, "score": None, "samples": 1,
                    "explanation": f"The same device now looks like a different kind of device: {e['detail']}. "
                                   "See DEVICE IDENTITY > EXPLAIN for the evidence.",
                    "evidence": [f"{e['ts']}: {e['detail']}"]})
    # ---- a burst of new devices against the usual hourly rate (the store's first day is the initial discovery)
    first = st.one(conn, "SELECT MIN(ts) AS t FROM identity_events WHERE event = 'discovered'")
    t0 = st.parse_ts((first or {}).get("t"))
    if t0 and (now - t0) >= datetime.timedelta(days=3):
        learn_from = max(t0 + datetime.timedelta(days=1), now - datetime.timedelta(days=BASELINE_DAYS))
        hours = max(1, int((now - datetime.timedelta(hours=1) - learn_from).total_seconds() // 3600))
        counts = {r["b"]: r["n"] for r in st.rows(conn, "SELECT substr(ts, 1, 13) AS b, count(*) AS n FROM identity_events "
                                                        "WHERE event = 'discovered' AND ts >= ? AND ts < ? GROUP BY b",
                                                  (_iso(learn_from), _iso(now - datetime.timedelta(hours=1))))}
        series = [counts.get(_iso(learn_from + datetime.timedelta(hours=i))[:13], 0) for i in range(hours)]
        recent = conn.execute("SELECT count(*) FROM identity_events WHERE event = 'discovered' AND ts >= ?",
                              (_iso(now - datetime.timedelta(hours=1)),)).fetchone()[0]
        if len(series) >= MIN_POINTS and recent >= 5:
            m, spread = robust([float(x) for x in series], 1.0)
            z = (recent - m) / spread
            sev = _severity(z)
            if sev:
                out.append({"key": "event:new-devices", "kind": "event", "category": "inventory", "series": "",
                            "subject": "new devices", "severity": sev, "confidence": "medium", "value": float(recent),
                            "baseline": m, "spread": spread, "score": round(z, 1), "samples": len(series),
                            "explanation": f"{recent} devices were seen for the first time in the last hour - usually "
                                           f"{m:.1f} per hour (over {len(series)} hours). See DEVICE IDENTITY for them.",
                            "evidence": [f"{recent} first sightings since {_iso(now - datetime.timedelta(hours=1))}"]})
    # ---- usually-present devices that stopped answering COMPLETE scans
    try:
        rows = st.rows(conn, "SELECT id, last_ip, last_mac, name, last_range, last_success FROM assets WHERE "
                             "state = 'offline_likely' AND merged_into IS NULL")
    except Exception:
        rows = []
    for a in rows:
        jobs = [j for j in st.rows(conn, "SELECT id, started, stats FROM jobs WHERE status IN ('completed', 'partial') AND "
                                         "started >= ?", (_iso(now - datetime.timedelta(days=14)),))
                if st.jload(j["stats"], {}).get("ranges", {}).get(a["last_range"], {}).get("status") == "completed"]
        before = [j for j in jobs if (j["started"] or "") <= (a["last_success"] or "")]
        ids = [j["id"] for j in before] or [-1]
        seen = conn.execute(f"SELECT count(DISTINCT job_id) FROM sightings WHERE asset_id = ? AND job_id IN "
                            f"({','.join('?' * len(ids))})", (a["id"], *ids)).fetchone()[0]
        if len(before) >= 5 and seen >= 0.9 * len(before):
            ident = st.one(conn, "SELECT value FROM inferences WHERE asset_id = ? AND attr = 'type' AND current = 1", (a["id"],))
            kind = (ident or {}).get("value") or "device"
            sev = "medium" if kind in ("Router", "Network", "Server", "NAS", "Camera", "Printer") else "low"
            out.append({"key": f"event:gone:{a['id']}", "kind": "event", "category": "inventory", "series": "",
                        "subject": f"{a['name'] or a['last_ip']} ({kind})", "severity": sev, "confidence": "medium",
                        "value": None, "baseline": None, "spread": None, "score": None, "samples": len(before),
                        "explanation": (f"{a['name'] or a['last_ip']} answered {seen} of the last {len(before)} complete scans "
                                        f"of {a['last_range']}, but not since {a['last_success'][:16].replace('T', ' ')}. "
                                        "It may be switched off, moved or failed - NetScout only knows it no longer answers."),
                        "evidence": [f"present in {seen}/{len(before)} complete scans (14 days)",
                                     f"last answer {a['last_success']}"]})
    return out


# ---------------------------------------------------------------- 4.1: failures
def _perf_primary(conn) -> List[Dict[str, Any]]:
    from netscout_intel import observatory as ob
    out = []
    for t in st.rows(conn, "SELECT id, kind, target, port, label, interval_s FROM perf_targets WHERE enabled = 1 AND "
                           "paused = 0"):
        metric = ob.PRIMARY.get(t["kind"])
        if metric:
            out.append(dict(t, series=f"perf:{t['id']}:{metric}"))
    return out


def hourly_checks(conn, series: str, since: datetime.datetime, until: datetime.datetime) -> Dict[str, Tuple[int, int]]:
    """{hour bucket: (checks, failed)} from rollups and raw samples (one check = one timestamp)."""
    out: Dict[str, Tuple[int, int]] = {}
    for r in st.rows(conn, "SELECT bucket, n, ok FROM perf_rollups WHERE series = ? AND bucket >= ? AND bucket < ?",
                     (series, _iso(since), _iso(until))):
        out[r["bucket"]] = (int(r["n"]), int(r["n"]) - int(r["ok"]))
    for r in st.rows(conn, "SELECT substr(ts, 1, 13) || ':00:00' AS b, COUNT(DISTINCT ts) AS n, "
                           "COUNT(DISTINCT CASE WHEN ok = 0 THEN ts END) AS f FROM samples WHERE series = ? AND ts >= ? "
                           "AND ts < ? GROUP BY b", (series, _iso(since), _iso(until))):
        n0, f0 = out.get(r["b"], (0, 0))
        out[r["b"]] = (n0 + int(r["n"]), f0 + int(r["f"]))
    return out


def _streak(conn, series: str, now: datetime.datetime) -> Tuple[int, str, str]:
    """(failed checks in a row up to now, when the run started, the last error)."""
    n, start, err = 0, "", ""
    for r in st.rows(conn, "SELECT ts, MIN(ok) AS ok, MAX(note) AS note FROM samples WHERE series = ? AND ts <= ? "
                           "GROUP BY ts ORDER BY ts DESC LIMIT 60", (series, _iso(now))):
        if r["ok"]:
            break
        n += 1
        start = r["ts"]
        err = err or (r["note"] or "")
    return n, start, err


def failure_findings(conn, now: datetime.datetime, window_min: int = WINDOW_MIN) -> List[Dict[str, Any]]:
    out = []
    for t in _perf_primary(conn):
        series = t["series"]
        cur = current(conn, series, now, window_min)
        if cur["n"] == 0:
            continue                                     # no readings: no verdict
        subj = _subject(conn, series)
        what = "DNS lookups" if t["kind"] == "dns" else "checks"
        b = baseline(conn, series, now, window_min) if series.split(":")[-1] in METRICS else {"learning": True}
        normal = (f" - normally it answers ({b['name']} usually {_fmt(b['median'], b['unit'])})." if not b["learning"]
                  else " - it is new, so there is no history to compare with.")
        streak, since, err = _streak(conn, series, now)
        window_fail = cur["n"] >= MIN_WINDOW_SAMPLES and cur["failed"] * 2 >= cur["n"]
        if window_fail or streak >= STREAK_MIN:
            text = (f"{subj}: {cur['failed']} of {cur['n']} {what} in the last {window_min} min failed" if window_fail
                    else f"{subj}: the last {streak} {what} failed in a row")
            if streak >= STREAK_MIN:
                text += f" (failing since {since[11:16]})" if window_fail else f" (since {since[11:16]})"
            out.append({"key": f"metric:{series}:failing", "kind": "metric", "category": "performance",
                        "series": series, "subject": subj, "severity": "high" if cur["ok"] == 0 else "medium",
                        "confidence": "high", "value": None, "baseline": b.get("median"), "spread": b.get("spread"),
                        "score": None, "samples": cur["n"], "explanation": text + normal,
                        "evidence": [f"{cur['failed']} failed / {cur['n']} {what} since "
                                     f"{_iso(now - datetime.timedelta(minutes=window_min))}"]
                                    + ([f"{streak} in a row, the first at {since}"] if streak >= STREAK_MIN else [])
                                    + ([f"last error: {err[:120]}"] if err else [])})
            continue
        # ---- an unusual failure RATE (below "failing", above what is normal for this monitor)
        hist_h = hourly_checks(conn, series, now - datetime.timedelta(days=BASELINE_DAYS),
                               (now - datetime.timedelta(minutes=window_min)).replace(minute=0, second=0, microsecond=0))
        checks = sum(n for n, _f in hist_h.values())
        fails = sum(f for _n, f in hist_h.values())
        rate = cur["failed"] / cur["n"] if cur["n"] else 0.0
        if len(hist_h) >= MIN_POINTS and cur["n"] >= RATE_MIN_CHECKS and checks:
            base = fails / checks
            if rate >= RATE_MIN and rate >= RATE_FACTOR * max(base, 0.005):
                out.append({"key": f"metric:{series}:failure-rate", "kind": "metric", "category": "performance",
                            "series": series, "subject": subj, "severity": "medium" if rate >= 0.35 else "low",
                            "confidence": "high" if len(hist_h) >= 24 * 7 else "medium", "value": round(100 * rate, 1),
                            "baseline": round(100 * base, 2), "spread": None, "score": None, "samples": checks,
                            "explanation": (f"{subj}: {cur['failed']} of {cur['n']} {what} failed in the last {window_min} "
                                            f"min ({100 * rate:.0f}%) - usually {100 * base:.1f}% fail ({fails} of "
                                            f"{checks} over {len(hist_h)} hours)."),
                            "evidence": [f"now: {cur['failed']}/{cur['n']} failed",
                                         f"normal: {fails}/{checks} failed ({100 * base:.2f}%) in {len(hist_h)} hours"]})
                continue
        # ---- intermittent: failures scattered over many hours of the last day, unusual for this monitor
        day = hourly_checks(conn, series, now - datetime.timedelta(hours=24), now)
        bad_hours = sorted(h for h, (_n, f) in day.items() if f > 0)
        if len(bad_hours) >= INTERMITTENT_HOURS:
            prev = hourly_checks(conn, series, now - datetime.timedelta(days=8), now - datetime.timedelta(hours=24))
            per_day: Dict[str, int] = {}
            days_seen = {h[:10] for h in prev}
            for h, (_n, f) in prev.items():
                if f > 0:
                    per_day[h[:10]] = per_day.get(h[:10], 0) + 1
            if len(days_seen) >= 3:
                usual = median([float(per_day.get(d_, 0)) for d_ in sorted(days_seen)])
                if len(bad_hours) >= 3 * max(usual, 1.0):
                    tot = sum(f for _n, f in day.values())
                    out.append({"key": f"metric:{series}:intermittent", "kind": "metric", "category": "performance",
                                "series": series, "subject": subj, "severity": "low", "confidence": "medium",
                                "value": float(len(bad_hours)), "baseline": usual, "spread": None, "score": None,
                                "samples": len(days_seen),
                                "explanation": (f"{subj}: {what} failed now and then in {len(bad_hours)} different hours "
                                                f"of the last day ({tot} failures) - usually in {usual:g} hour(s) a day "
                                                f"(over {len(days_seen)} days). It recovers each time, so it is easy to "
                                                "miss."),
                                "evidence": ["hours with failures: " + ", ".join(h[11:13] + "h" for h in bad_hours[:12]),
                                             f"usual: {usual:g} such hour(s) a day over {len(days_seen)} days"]})
    return out


# ---------------------------------------------------------------- 4.1: trends and comparisons
def same_hour_last_week(conn, series: str, now: datetime.datetime) -> Optional[float]:
    h = (now - datetime.timedelta(days=7)).replace(minute=0, second=0, microsecond=0)
    pts = hourly(conn, series, h, h + datetime.timedelta(hours=1))
    return round(pts[0][1], 2) if pts else None


def compare_weeks(conn, series: str, now: datetime.datetime) -> Dict[str, Any]:
    """This week (the last 7 days) against the 7 days before, from hourly means: median, p95 and - for a
    monitor's main series - availability. Needs a day of data in each week."""
    def week(a, b):
        vals = [v for _t, v in hourly(conn, series, a, b)]
        ch = hourly_checks(conn, series, a, b)
        n = sum(x for x, _f in ch.values())
        f = sum(y for _x, y in ch.values())
        s_ = sorted(vals)
        return {"hours": len(vals), "median": round(median(vals), 2) if vals else None,
                "p95": round(s_[min(len(s_) - 1, int(math.ceil(0.95 * len(s_))) - 1)], 2) if s_ else None,
                "availability": round(100.0 * (n - f) / n, 2) if n else None}
    this = week(now - datetime.timedelta(days=7), now)
    last = week(now - datetime.timedelta(days=14), now - datetime.timedelta(days=7))
    out: Dict[str, Any] = {"series": series, "this": this, "last": last,
                           "enough": this["hours"] >= 24 and last["hours"] >= 24}
    if out["enough"] and last["median"]:
        out["change_pct"] = round(100.0 * (this["median"] - last["median"]) / abs(last["median"]), 1)
    return out


def trend(conn, series: str, now: datetime.datetime, days: int = TREND_DAYS) -> Dict[str, Any]:
    """Least-squares line through the daily medians of the last `days` days (days with 6+ hourly values).
    'steady' unless the fit is good (R squared >= TREND_R2) and the change is more than noise."""
    metric = series.split(":")[-1]
    _dir, floor, name, unit = METRICS.get(metric, ("up", 1.0, metric, ""))
    by_day: Dict[str, List[float]] = {}
    for t, v in hourly(conn, series, now - datetime.timedelta(days=days), now):
        by_day.setdefault(t.date().isoformat(), []).append(v)
    daily = [(d_, median(v)) for d_, v in sorted(by_day.items()) if len(v) >= 6]
    out: Dict[str, Any] = {"series": series, "name": name, "unit": unit, "days": len(daily),
                           "enough": len(daily) >= TREND_MIN_DAYS, "direction": "steady"}
    if not out["enough"]:
        return out
    d0 = datetime.date.fromisoformat(daily[0][0])
    xs = [float((datetime.date.fromisoformat(d_) - d0).days) for d_, _v in daily]
    ys = [v for _d, v in daily]
    mx, my = sum(xs) / len(xs), sum(ys) / len(ys)
    sxx = sum((x - mx) ** 2 for x in xs)
    if sxx == 0:
        return out
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sxx
    icpt = my - slope * mx
    ss_tot = sum((y - my) ** 2 for y in ys)
    ss_res = sum((y - (icpt + slope * x)) ** 2 for x, y in zip(xs, ys))
    r2 = 1.0 - ss_res / ss_tot if ss_tot > 0 else 0.0
    start, end = icpt + slope * xs[0], icpt + slope * xs[-1]
    change = end - start
    big = abs(change) >= max(floor * 3, abs(start) * 0.5)
    out.update(slope_per_day=round(slope, 3), r2=round(r2, 2), start=round(start, 2), end=round(end, 2),
               change=round(change, 2), first_day=daily[0][0], last_day=daily[-1][0],
               direction=("rising" if change > 0 else "falling") if r2 >= TREND_R2 and big else "steady")
    return out


def series_report(series: str, now: Optional[datetime.datetime] = None, path: Optional[str] = None) -> Dict[str, Any]:
    """The long view of one series for display: its trend and this week against last week."""
    now = now or datetime.datetime.now()
    with st.Store(path) as conn:
        return {"trend": trend(conn, series, now), "weeks": compare_weeks(conn, series, now)}


def trend_findings(conn, now: datetime.datetime) -> List[Dict[str, Any]]:
    """Slowly getting worse: a consistent rise of an 'up is bad' metric, at least half again its starting value."""
    out = []
    for series in _candidates(conn):
        metric = series.split(":")[-1]
        if METRICS[metric][0] != "up":
            continue
        tr = trend(conn, series, now)
        if tr["direction"] != "rising":
            continue
        subj = _subject(conn, series)
        out.append({"key": f"metric:{series}:trend-up", "kind": "metric", "category": "performance", "series": series,
                    "subject": subj, "severity": "low", "confidence": "high" if tr["r2"] >= 0.8 and tr["days"] >= 10
                    else "medium", "value": tr["end"], "baseline": tr["start"], "spread": None, "score": None,
                    "samples": tr["days"],
                    "explanation": (f"{subj}: {tr['name']} has been rising steadily - from about "
                                    f"{_fmt(tr['start'], tr['unit'])} to {_fmt(tr['end'], tr['unit'])} over {tr['days']} "
                                    f"days (+{_fmt(tr['slope_per_day'], tr['unit'])} a day, fit R² {tr['r2']}). Nothing "
                                    "is broken yet - it is getting worse slowly."),
                    "evidence": [f"daily medians {tr['first_day']} .. {tr['last_day']} ({tr['days']} days)",
                                 f"slope {tr['slope_per_day']} {tr['unit']}/day, R² {tr['r2']}"]})
    return out


# ---------------------------------------------------------------- 4.1: configuration drift
def host_network_snapshot(conn, ts: str, host_net: Dict[str, Any]) -> None:
    """This PC's DNS servers, per router: keyed by the gateway's MAC when known, so moving between networks is
    not a change - only a change behind the SAME router is."""
    gw, mac = str(host_net.get("gateway") or ""), str(host_net.get("gateway_mac") or "")
    if not gw:
        return
    from netscout_intel import drift
    subject = f"this PC behind router {gw} ({mac})" if mac else f"this PC on {host_net.get('network') or '?'} via {gw}"
    drift.take(conn, "host-network", subject, {"dns_servers": list(host_net.get("dns_servers") or []),
                                               "network": str(host_net.get("network") or "")}, ts)


def drift_findings(conn, now: datetime.datetime, since: datetime.datetime) -> List[Dict[str, Any]]:
    from netscout_intel import drift
    out = []
    for ch in drift.changes_since(conn, _iso(since)):
        lines = ch["changes"]
        if not lines:
            continue
        if ch["kind"] == "host-network":
            dns = any(l_.startswith("dns_servers") for l_ in lines)
            sure = "(" in ch["subject"] and "()" not in ch["subject"]       # keyed by the router's MAC
            out.append({"key": f"drift:{ch['kind']}:{ch['subject']}:{ch['id']}", "fp_key": f"drift:{ch['kind']}:{ch['subject']}",
                        "kind": "event", "category": "security" if dns else "configuration", "series": "",
                        "subject": ch["subject"], "severity": "medium" if dns else "low",
                        "confidence": "medium" if sure else "low", "value": None, "baseline": None, "spread": None,
                        "score": None, "samples": 1,
                        "explanation": ("This PC's DNS servers changed while it stayed behind the same router: "
                                        + "; ".join(lines) + ". Expected after a router or provider change, or a "
                                        "VPN; also what DNS hijacking looks like. Possible explanations only - check "
                                        "the router's DHCP settings." if dns else
                                        "This PC's network settings changed: " + "; ".join(lines) + "."),
                        "evidence": [f"{ch['since'][:16].replace('T', ' ')} -> {ch['ts'][:16].replace('T', ' ')}"] + lines})
        else:
            fw = any(l_.startswith("firmware") for l_ in lines)
            out.append({"key": f"drift:{ch['kind']}:{ch['subject']}:{ch['id']}", "fp_key": f"drift:{ch['kind']}:{ch['subject']}",
                        "kind": "event", "category": "configuration", "series": "", "subject": ch["subject"],
                        "severity": "low", "confidence": "high", "value": None, "baseline": None, "spread": None,
                        "score": None, "samples": 1,
                        "explanation": (f"{ch['subject']}: its configuration changed since "
                                        f"{ch['since'][:16].replace('T', ' ')} - " + "; ".join(lines[:6])
                                        + (f" (+{len(lines) - 6} more)" if len(lines) > 6 else "") + ". "
                                        + ("A firmware change is expected after an upgrade. " if fw else "")
                                        + "Read over SNMP - if nobody planned this, find out who made it."),
                        "evidence": [f"{ch['since'][:16].replace('T', ' ')} -> {ch['ts'][:16].replace('T', ' ')}"] + lines})
    # a risky service seen open on a device for the FIRST time (and the device had been port-scanned before)
    for o in st.rows(conn, "SELECT o.asset_id, o.value, o.first_seen, a.last_ip, a.name FROM observations o JOIN "
                           "assets a ON a.id = o.asset_id WHERE o.attr = 'open_port' AND o.first_seen >= ? AND "
                           "a.merged_into IS NULL", (_iso(since),)):
        try:
            port = int(str(o["value"]).split("/")[0])
        except ValueError:
            continue
        risky = getattr(ns, "RISKY_PORTS", {})
        if port not in DRIFT_PORTS_HIGH and port not in risky:
            continue
        before = conn.execute("SELECT MAX(times) FROM observations WHERE asset_id = ? AND attr = 'open_port' AND "
                              "first_seen < ?", (o["asset_id"], o["first_seen"])).fetchone()[0] or 0
        if before < 3:
            continue                                     # a new device, or one never port-scanned: not a change
        who = f"{o['name'] or o['last_ip']}"
        why = str(risky.get(port, "")).split(" - ")[0]
        out.append({"key": f"drift:service:{o['asset_id']}:{port}", "kind": "event", "category": "security",
                    "series": "", "subject": f"{who} port {port}",
                    "severity": "medium" if port in DRIFT_PORTS_HIGH else "low", "confidence": "medium", "value": None,
                    "baseline": None, "spread": None, "score": None, "samples": int(before),
                    "explanation": (f"Port {port} answered on {who} for the first time ({why or 'a risky service'}). Earlier "
                                    f"scans found other ports open on it ({before} times) but never this one: a service "
                                    "was started or exposed - or the earlier scans did not check this port. Verify on "
                                    "the device."),
                    "evidence": [f"first seen open {o['first_seen'][:16].replace('T', ' ')}",
                                 f"its other open ports were seen up to {before} times before"]})
    return out


# ---------------------------------------------------------------- 4.1: false positives
def _fp_record(conn, key: str) -> Dict[str, Any]:
    r = st.one(conn, "SELECT value FROM meta WHERE key = ?", (f"anomaly_fp:{key}",))
    return st.jload((r or {}).get("value"), {}) or {}


def _apply_fp(conn, f: Dict[str, Any], now: datetime.datetime) -> None:
    rec = _fp_record(conn, f.get("fp_key") or f["key"])
    last = st.parse_ts(rec.get("last"))
    if not rec or not last or last < now - datetime.timedelta(days=FP_DAYS):
        return
    f["confidence"] = {"high": "medium", "medium": "low"}.get(f["confidence"], "low")
    f["evidence"] = list(f["evidence"]) + [f"marked as a false positive {rec.get('count', 1)}x (last "
                                           f"{rec['last'][:10]}: {str(rec.get('reason', ''))[:80]})"]
    f["explanation"] += " (An operator marked this condition as a false positive before - confidence lowered.)"


def mark_false_positive(aid: int, reason: str, actor: str = "", path: Optional[str] = None,
                        now: Optional[datetime.datetime] = None) -> Dict[str, Any]:
    """Resolve as a false positive (reason required). The same condition is recorded again if it recurs, with
    its confidence lowered one step for FP_DAYS days - never silently dropped."""
    rec = get(aid, path)
    if not rec:
        raise AnomalyError(f"anomaly #{aid} does not exist")
    if len((reason or "").strip()) < 3:
        raise AnomalyError("say why it is a false positive (kept with the record)")
    actor = actor or ns._audit_actor()
    key = rec["key"]
    if key.startswith("drift:") and key.count(":") >= 3 and not key.startswith("drift:service:"):
        key = key.rsplit(":", 1)[0]                      # a drift record: the subject, not this one change
    ts = _iso(now) if now else st.now_iso()
    with st.Store(path) as conn:
        fp = _fp_record(conn, key)
        fp = {"count": int(fp.get("count", 0)) + 1, "last": ts, "reason": reason.strip()[:200]}
        conn.execute("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                     (f"anomaly_fp:{key}", st.jdump(fp)))
        conn.execute("UPDATE anomalies SET status = 'resolved', resolved = ?, resolution = ?, updated = ? WHERE id = ?",
                     (ts, ("false positive: " + reason.strip())[:300], ts, int(aid)))
        _note(conn, int(aid), actor, f"false positive: {reason.strip()}")
    ns.audit_log("anomaly false positive", target=f"anomaly #{aid}", method="guardian", command=rec["subject"][:120],
                 ok=True, detail=reason.strip()[:200])
    return get(aid, path)


def detect(now: Optional[datetime.datetime] = None, gateway: Optional[str] = None, window_min: int = WINDOW_MIN,
           path: Optional[str] = None, host_net: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """One evaluation: find anomalies, fold them into their records (dedup, cooldown, suppression, groups),
    mark records whose condition cleared, auto-resolve long-cleared ones. Returns what changed."""
    now = now or datetime.datetime.now()
    if gateway is None:
        try:
            info = ns.net_info()
            gateway = str(info.get("gateway") or "")
            if host_net is None and gateway:            # 4.1: this PC's DNS servers, per router (drift)
                host_net = {"gateway": gateway, "network": info.get("network") or "",
                            "dns_servers": ns.dns_servers(info), "gateway_mac": ns.arp_table().get(gateway, "")}
        except Exception:
            gateway = ""
    res: Dict[str, Any] = {"new": [], "updated": [], "reopened": [], "cleared": [], "auto_resolved": [], "learning": [],
                           "errors": []}            # 5.0: a check that could not run says so instead of vanishing
    with st.Store(path) as conn:
        last = st.one(conn, "SELECT value FROM meta WHERE key = 'anomaly_last_run'")
        since = st.parse_ts((last or {}).get("value")) or (now - datetime.timedelta(hours=1))
        if host_net:
            try:
                host_network_snapshot(conn, _iso(now), host_net)
            except (sqlite3.Error, ValueError, TypeError, KeyError) as e:
                res["errors"].append(f"host network snapshot not stored ({type(e).__name__}: {e}) - DNS and "
                                     "gateway drift could not be checked this round")
        failures = failure_findings(conn, now, window_min)
        metrics, res["learning"] = metric_findings(conn, now, window_min,
                                                   {f["series"] for f in failures if f["key"].endswith(":failing")})
        found = failures + metrics + trend_findings(conn, now) + event_findings(conn, now, since, gateway) \
            + drift_findings(conn, now, since)
        for f in found:
            _apply_fp(conn, f, now)
        group = _iso(now.replace(second=0, microsecond=0) - datetime.timedelta(minutes=now.minute % WINDOW_MIN))
        active_keys = set()
        for f in found:
            active_keys.add(f["key"])
            rec = st.one(conn, "SELECT * FROM anomalies WHERE key = ? ORDER BY id DESC LIMIT 1", (f["key"],))
            ts = _iso(now)
            if rec and rec["status"] != "resolved":
                status = rec["status"]
                if status == "suppressed" and (rec["suppressed_until"] or "") <= ts:
                    status = "open"
                conn.execute("UPDATE anomalies SET last_seen = ?, count = count + 1, active = 1, value = ?, baseline = ?, "
                             "spread = ?, score = ?, samples = ?, explanation = ?, evidence = ?, status = ?, updated = ?, "
                             "confidence = ?, severity = CASE WHEN ? THEN ? ELSE severity END WHERE id = ?",
                             (ts, f["value"], f["baseline"], f["spread"], f["score"], f["samples"], f["explanation"],
                              st.jdump(f["evidence"]), status, ts, f["confidence"],
                              _rank(f["severity"]) > _rank(rec["severity"]), f["severity"], rec["id"]))
                res["updated"].append(dict(f, id=rec["id"], status=status))
            elif rec and rec["status"] == "resolved" and (st.parse_ts(rec["resolved"]) or now) > now - datetime.timedelta(minutes=COOLDOWN_MIN):
                conn.execute("UPDATE anomalies SET status = 'open', active = 1, last_seen = ?, count = count + 1, value = ?, "
                             "explanation = ?, evidence = ?, confidence = ?, resolved = NULL, updated = ? WHERE id = ?",
                             (ts, f["value"], f["explanation"], st.jdump(f["evidence"]), f["confidence"], ts, rec["id"]))
                _note(conn, rec["id"], "NetScout", "came back within the cooldown - reopened")
                res["reopened"].append(dict(f, id=rec["id"], status="open"))
            else:
                status = "suppressed" if _suppressed(conn, f["key"], ts) else "open"
                cur = conn.execute(
                    "INSERT INTO anomalies (key, kind, category, series, subject, severity, confidence, status, active, "
                    "first_seen, last_seen, count, value, baseline, spread, score, samples, explanation, evidence, group_key, "
                    "notes, updated) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, 1, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?)",
                    (f["key"], f["kind"], f["category"], f["series"], f["subject"], f["severity"], f["confidence"], status,
                     ts, ts, f["value"], f["baseline"], f["spread"], f["score"], f["samples"], f["explanation"],
                     st.jdump(f["evidence"]), group, ts))
                res["new"].append(dict(f, id=int(cur.lastrowid), status=status))
        for rec in st.rows(conn, "SELECT * FROM anomalies WHERE active = 1 AND status != 'resolved'"):
            if rec["key"] in active_keys:
                continue
            if rec["key"].startswith("drift:"):
                continue                                 # a change stays until a person has looked at it (4.1)
            if rec["kind"] == "metric":
                cur = current(conn, rec["series"], now, window_min)
                if cur["n"] == 0:
                    continue                             # no readings: unknown, leave it as it was
            conn.execute("UPDATE anomalies SET active = 0, cleared = ?, updated = ? WHERE id = ?", (_iso(now), _iso(now), rec["id"]))
            _note(conn, rec["id"], "NetScout", "back to normal")
            res["cleared"].append(rec["id"])
        cut = _iso(now - datetime.timedelta(hours=AUTO_RESOLVE_HOURS))
        for rec in st.rows(conn, "SELECT id FROM anomalies WHERE active = 0 AND status IN ('open', 'acknowledged', "
                                 "'suppressed') AND cleared IS NOT NULL AND cleared <= ?", (cut,)):
            conn.execute("UPDATE anomalies SET status = 'resolved', resolved = ?, resolution = ?, updated = ? WHERE id = ?",
                         (_iso(now), f"returned to normal (no recurrence for {AUTO_RESOLVE_HOURS} h)", _iso(now), rec["id"]))
            res["auto_resolved"].append(rec["id"])
        conn.execute("INSERT INTO meta (key, value) VALUES ('anomaly_last_run', ?) ON CONFLICT(key) DO UPDATE SET "
                     "value = excluded.value", (_iso(now),))
    for i in res["auto_resolved"]:
        ns.audit_log("anomaly auto-resolved", target=f"anomaly #{i}", method="guardian",
                     command=f"returned to normal for {AUTO_RESOLVE_HOURS} h", ok=True)
    res["credible"] = [f for f in res["new"] + res["reopened"]
                       if f["status"] == "open" and f["severity"] == "high" and f["confidence"] in ("medium", "high")
                       and f["category"] == "security"]
    return res


def _rank(sev: str) -> int:
    return {"low": 1, "medium": 2, "high": 3}.get(sev or "", 0)


def _suppressed(conn, key: str, ts: str) -> bool:
    for s in st.rows(conn, "SELECT key_pattern FROM anomaly_suppressions WHERE until > ?", (ts,)):
        p = s["key_pattern"]
        if key == p or (p.endswith("*") and key.startswith(p[:-1])):
            return True
    return False


def _note(conn, aid: int, actor: str, text: str) -> None:
    rec = st.one(conn, "SELECT notes FROM anomalies WHERE id = ?", (aid,))
    notes = st.jload((rec or {}).get("notes"), []) or []
    notes.append({"ts": st.now_iso(), "actor": actor, "text": str(text)[:300]})
    conn.execute("UPDATE anomalies SET notes = ? WHERE id = ?", (st.jdump(notes[-50:]), aid))


# ---------------------------------------------------------------- operator actions
class AnomalyError(ValueError):
    pass


def get(aid: int, path: Optional[str] = None) -> Dict[str, Any]:
    with st.Store(path) as conn:
        r = st.one(conn, "SELECT * FROM anomalies WHERE id = ?", (int(aid),))
    if r:
        r["evidence"] = st.jload(r["evidence"], [])
        r["notes"] = st.jload(r["notes"], [])
    return r or {}


def list_anomalies(status: str = "", path: Optional[str] = None, limit: int = 500) -> List[Dict[str, Any]]:
    with st.Store(path) as conn:
        if status == "active":
            rs = st.rows(conn, "SELECT * FROM anomalies WHERE status != 'resolved' ORDER BY active DESC, "
                               "CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END, last_seen DESC LIMIT ?",
                         (int(limit),))
        elif status:
            rs = st.rows(conn, "SELECT * FROM anomalies WHERE status = ? ORDER BY last_seen DESC LIMIT ?", (status, int(limit)))
        else:
            rs = st.rows(conn, "SELECT * FROM anomalies ORDER BY last_seen DESC LIMIT ?", (int(limit),))
    for r in rs:
        r["evidence"] = st.jload(r["evidence"], [])
        r["notes"] = st.jload(r["notes"], [])
    return rs


def groups(rows: List[Dict[str, Any]]) -> List[Tuple[str, List[Dict[str, Any]]]]:
    g: Dict[str, List[Dict[str, Any]]] = {}
    for r in rows:
        g.setdefault(r.get("group_key") or "", []).append(r)
    return sorted(g.items(), key=lambda kv: kv[0], reverse=True)


def set_status(aid: int, status: str, note: str = "", actor: str = "", path: Optional[str] = None,
               now: Optional[datetime.datetime] = None) -> Dict[str, Any]:
    if status not in ("open", "investigating", "acknowledged", "resolved"):
        raise AnomalyError("status must be open, investigating, acknowledged or resolved")
    actor = actor or ns._audit_actor()
    rec = get(aid, path)
    if not rec:
        raise AnomalyError(f"anomaly #{aid} does not exist")
    if status == "resolved" and len((note or "").strip()) < 3:
        raise AnomalyError("say how it was resolved (kept with the record)")
    ts = _iso(now) if now else st.now_iso()
    with st.Store(path) as conn:
        conn.execute("UPDATE anomalies SET status = ?, updated = ?, resolved = CASE WHEN ? = 'resolved' THEN ? ELSE resolved END, "
                     "resolution = CASE WHEN ? = 'resolved' THEN ? ELSE resolution END WHERE id = ?",
                     (status, ts, status, ts, status, (note or "")[:300], int(aid)))
        _note(conn, int(aid), actor, f"{status}" + (f": {note}" if note else ""))
    ns.audit_log(f"anomaly {status}", target=f"anomaly #{aid}", method="guardian", command=rec["subject"][:120],
                 ok=True, detail=(note or "")[:200])
    return get(aid, path)


def suppress(aid: int, hours: float, reason: str, scope: str = "this", actor: str = "",
             path: Optional[str] = None) -> Dict[str, Any]:
    """Silence an anomaly for `hours` (1-720) with a reason. scope 'this' = this condition only; 'series' = every
    anomaly of the same monitor/port. It is still recorded while suppressed - just not raised."""
    rec = get(aid, path)
    if not rec:
        raise AnomalyError(f"anomaly #{aid} does not exist")
    if len((reason or "").strip()) < 3:
        raise AnomalyError("a reason is required to suppress")
    hours = max(1.0, min(720.0, float(hours)))
    actor = actor or ns._audit_actor()
    until = _iso(datetime.datetime.now() + datetime.timedelta(hours=hours))
    pattern = rec["key"] if scope != "series" or not rec["series"] else f"metric:{rec['series']}:*"
    with st.Store(path) as conn:
        conn.execute("INSERT INTO anomaly_suppressions (key_pattern, until, reason, actor, created) VALUES (?, ?, ?, ?, ?)",
                     (pattern, until, reason.strip()[:300], actor, st.now_iso()))
        conn.execute("UPDATE anomalies SET status = 'suppressed', suppressed_until = ?, updated = ? WHERE id = ?",
                     (until, st.now_iso(), int(aid)))
        _note(conn, int(aid), actor, f"suppressed until {until[:16].replace('T', ' ')}: {reason.strip()}")
    ns.audit_log("anomaly suppressed", target=f"anomaly #{aid}", method="guardian",
                 command=f"{pattern} for {hours:g} h", ok=True, detail=reason.strip()[:200])
    return get(aid, path)


def note(aid: int, text: str, actor: str = "", path: Optional[str] = None) -> Dict[str, Any]:
    with st.Store(path) as conn:
        _note(conn, int(aid), actor or ns._audit_actor(), text)
    return get(aid, path)


def to_incident(aid: int, irm: Any, path: Optional[str] = None) -> Tuple[Optional[Dict[str, Any]], str]:
    """INVESTIGATE: open an incident with the anomaly's explanation and evidence, and mark it investigating."""
    rec = get(aid, path)
    if not rec:
        return None, f"anomaly #{aid} does not exist"
    inc = irm.create(f"Anomaly: {rec['subject']}"[:160], severity=rec["severity"], source="guardian-anomaly")
    irm.add_evidence(inc["id"], "anomaly", {k: rec[k] for k in ("id", "key", "subject", "severity", "confidence",
                                                                 "first_seen", "last_seen", "count", "value", "baseline",
                                                                 "spread", "score", "samples", "explanation", "evidence")},
                     summary=rec["explanation"][:200])
    set_status(aid, "investigating", note=f"incident {inc['id']} opened", path=path)
    return inc, f"Opened {inc['id']}."
