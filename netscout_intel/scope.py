"""Phase 1 - the network ranges NetScout is allowed to scan, and scan jobs over them.

* A RANGE is an IPv4 CIDR the operator configured (normalised: 192.168.1.7/24 -> 192.168.1.0/24), with a
  label, an on/off switch, an optional interface, a time limit and an optional polite (low-rate) mode.
* SCOPE ENFORCEMENT: a range must be inside the authorized scope set in SECURITY SETTINGS (SCOPE); when no
  scope is set, inside the private address space (10/8, 172.16/12, 192.168/16). A job scans only the enabled
  ranges the operator picked, and the scope is shown - addresses, interface, limits - before it starts.
* A JOB records when it started and ended, exactly what it covered, how each range went (completed /
  timed out / cancelled / failed / skipped) and what it found. A range that failed or was stopped is never
  read as "every device on it is offline".
* INTERFACES: picking an interface binds the scan's broadcast and multicast discovery (ARP sweep, mDNS,
  SSDP, NetBIOS) to that interface's address, so it covers that interface's own network. Unicast probes
  (ping, TCP) follow the operating system's routing table - which, for the interface's own subnet, is that
  interface. Forcing unicast probes out of one specific interface for overlapping subnets is not done.
"""
from __future__ import annotations

import ipaddress
import json
import re
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

import netscout as ns
from netscout_intel import assets as am
from netscout_intel import store as st

MAX_RANGE_ADDRESSES = 65536          # a /16 - larger ranges must be split
MAX_JOB_ADDRESSES = 16384            # the same ceiling the 3.x SITES field had
POLITE_INFLIGHT = 32                 # polite mode: parallel TCP probes (default 480 on Windows, 1024+ elsewhere)
RANGE_STATES = ("completed", "timed_out", "cancelled", "failed", "skipped")


class ScopeError(ValueError):
    """A range or job that may not be scanned - the message says why, in plain words."""


# ---------------------------------------------------------------- validation + scope
def normalise_cidr(text: str) -> str:
    t = (text or "").strip()
    if not t:
        raise ScopeError("Enter a network such as 192.168.1.0/24.")
    if "/" not in t:
        t += "/32"
    try:
        net = ipaddress.ip_network(t, strict=False)
    except ValueError:
        raise ScopeError(f"'{text.strip()}' is not a valid IPv4 network - write it like 10.0.2.0/24.")
    if net.version != 4:
        raise ScopeError("Only IPv4 ranges can be swept (an IPv6 subnet has far too many addresses to scan).")
    if net.is_loopback or net.is_multicast or net.is_unspecified or net.is_reserved:
        raise ScopeError(f"{net} is not a network devices live on - loopback, multicast or reserved space.")
    if net.num_addresses > MAX_RANGE_ADDRESSES:
        raise ScopeError(f"{net} has {net.num_addresses:,} addresses - split it into /16 or smaller ranges.")
    return str(net)


def _authz_scopes(authz: Any = None) -> List[str]:
    try:
        a = authz if authz is not None else ns.AuthorizationManager()
        return list(a.scopes())
    except Exception:
        return []


def authorization(cidr: str, authz: Any = None) -> Tuple[bool, str]:
    """(allowed, why) for one normalised range."""
    net = ipaddress.ip_network(cidr)
    scopes = _authz_scopes(authz)
    if scopes:
        for s in scopes:
            try:
                if net.subnet_of(ipaddress.ip_network(s, strict=False)):
                    return True, f"inside the authorized scope {s}"
            except (ValueError, TypeError):
                continue
        return False, (f"{cidr} is outside the authorized scope ({', '.join(scopes)}). Add it in SECURITY "
                       "SETTINGS > SCOPE first - only networks you are allowed to assess can be scanned.")
    if any(net.subnet_of(n) for n in ns.RFC1918):
        return True, "private address space"
    return False, (f"{cidr} is not a private network. Public addresses can only be scanned when they are inside "
                   "an authorized scope you set in SECURITY SETTINGS > SCOPE.")


# ---------------------------------------------------------------- interfaces (every OS)
def parse_ip_addr(text: str) -> List[Dict[str, Any]]:
    """Linux `ip -o -4 addr show`."""
    out = []
    for line in text.splitlines():
        m = re.match(r"^\d+:\s+(\S+?)(?:@\S+)?\s+inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", line.strip())
        if m:
            out.append(_iface(m.group(1), m.group(2), int(m.group(3))))
    return out


def parse_ifconfig(text: str) -> List[Dict[str, Any]]:
    """macOS (and BSD) `ifconfig`: 'inet 192.168.1.10 netmask 0xffffff00' lines under 'en0: flags=' headers."""
    out, cur = [], None
    for line in text.splitlines():
        m = re.match(r"^(\S+?):\s+flags=", line)
        if m:
            cur = m.group(1)
            continue
        m = re.match(r"^\s+inet\s+(\d+\.\d+\.\d+\.\d+)\s+netmask\s+(0x[0-9a-fA-F]{8}|\d+\.\d+\.\d+\.\d+)", line)
        if m and cur:
            mask = m.group(2)
            bits = bin(int(mask, 16)).count("1") if mask.lower().startswith("0x") else \
                ipaddress.ip_network(f"0.0.0.0/{mask}").prefixlen
            out.append(_iface(cur, m.group(1), bits))
    return out


def parse_netipaddress_json(text: str) -> List[Dict[str, Any]]:
    """Windows PowerShell `Get-NetIPAddress -AddressFamily IPv4 | Select InterfaceAlias,IPAddress,PrefixLength
    | ConvertTo-Json` - language-independent, unlike ipconfig."""
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    out = []
    for r in data or []:
        try:
            out.append(_iface(str(r["InterfaceAlias"]), str(r["IPAddress"]), int(r["PrefixLength"])))
        except (KeyError, TypeError, ValueError):
            continue
    return out


def parse_ipconfig(text: str) -> List[Dict[str, Any]]:
    """Windows `ipconfig` fallback (English / German labels)."""
    out, cur, ip = [], None, None
    for line in text.splitlines():
        if line and not line.startswith(" ") and line.rstrip().endswith(":"):
            cur, ip = line.rstrip(":").split(" adapter ")[-1].split("-Adapter ")[-1].strip(), None
            continue
        m = re.search(r"IPv4.*?:\s*(\d+\.\d+\.\d+\.\d+)", line)
        if m:
            ip = m.group(1)
            continue
        m = re.search(r"(?:Subnet Mask|Subnetzmaske).*?:\s*(\d+\.\d+\.\d+\.\d+)", line)
        if m and ip and cur:
            out.append(_iface(cur, ip, ipaddress.ip_network(f"0.0.0.0/{m.group(1)}").prefixlen))
            ip = None
    return out


def _iface(name: str, ip: str, prefix: int) -> Dict[str, Any]:
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    return {"name": name, "ip": ip, "prefix": prefix, "network": str(net), "mask": str(net.netmask)}


def interface_networks(os_name: Optional[str] = None, runner: Callable[..., str] = None) -> List[Dict[str, Any]]:
    """Every IPv4 address on this machine with its network: [{name, ip, prefix, network, mask}].
    Loopback and link-local (169.254/16) addresses are left out - nothing can be scanned through them."""
    os_name = os_name or ns.OS
    run = runner or ns.run
    if os_name == "Windows":
        got = parse_netipaddress_json(run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                                           "Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias,"
                                           "IPAddress,PrefixLength | ConvertTo-Json -Compress"], timeout=12))
        if not got:
            got = parse_ipconfig(run(["ipconfig"]))
    elif os_name == "Darwin":
        got = parse_ifconfig(run(["ifconfig"]))
    else:
        got = parse_ip_addr(run(["ip", "-o", "-4", "addr", "show"]))
    return [g for g in got if not ipaddress.ip_address(g["ip"]).is_loopback
            and not ipaddress.ip_address(g["ip"]).is_link_local]


def interface_for(cidr: str, ifaces: List[Dict[str, Any]], name: str = "") -> Optional[Dict[str, Any]]:
    """The interface entry to scan `cidr` through: the named one if given (else None), otherwise the one
    whose own network contains or overlaps the range."""
    net = ipaddress.ip_network(cidr)
    cands = [f for f in ifaces if (not name or f["name"] == name)]
    for f in cands:
        if ipaddress.ip_address(f["ip"]) in net or net.overlaps(ipaddress.ip_network(f["network"])):
            return f
    return cands[0] if (name and cands) else None


# ---------------------------------------------------------------- ranges
def add_range(cidr: str, label: str = "", iface: str = "", polite: bool = False, max_minutes: int = 30,
              notes: str = "", authz: Any = None, path: Optional[str] = None) -> Dict[str, Any]:
    c = normalise_cidr(cidr)
    ok, why = authorization(c, authz)
    if not ok:
        raise ScopeError(why)
    mm = max(1, min(int(max_minutes or 30), 240))
    with st.Store(path) as conn:
        if st.one(conn, "SELECT id FROM ranges WHERE cidr = ?", (c,)):
            raise ScopeError(f"{c} is already configured.")
        ts = st.now_iso()
        cur = conn.execute("INSERT INTO ranges (cidr, label, enabled, iface, polite, max_minutes, notes, created, "
                           "updated) VALUES (?, ?, 1, ?, ?, ?, ?, ?, ?)",
                           (c, label.strip()[:60], iface.strip()[:60], 1 if polite else 0, mm, notes.strip()[:300],
                            ts, ts))
        rid = int(cur.lastrowid or 0)
    ns.audit_log("range added", target=c, method="netscout 4.0 scope", ok=True, detail=label.strip()[:60])
    return get_range(rid, path) or {}


def get_range(rid: int, path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    with st.Store(path) as conn:
        return st.one(conn, "SELECT * FROM ranges WHERE id = ?", (int(rid),))


def update_range(rid: int, authz: Any = None, path: Optional[str] = None, **fields: Any) -> Dict[str, Any]:
    allowed = {"cidr", "label", "iface", "polite", "max_minutes", "notes", "enabled"}
    bad = set(fields) - allowed
    if bad:
        raise ScopeError(f"unknown field(s): {', '.join(sorted(bad))}")
    cur = get_range(rid, path)
    if not cur:
        raise ScopeError(f"There is no range #{rid}.")
    upd = dict(fields)
    if "cidr" in upd:
        upd["cidr"] = normalise_cidr(upd["cidr"])
        ok, why = authorization(upd["cidr"], authz)
        if not ok:
            raise ScopeError(why)
    if "max_minutes" in upd:
        upd["max_minutes"] = max(1, min(int(upd["max_minutes"] or 30), 240))
    for k in ("polite", "enabled"):
        if k in upd:
            upd[k] = 1 if upd[k] else 0
    if not upd:
        return cur
    with st.Store(path) as conn:
        if "cidr" in upd and st.one(conn, "SELECT id FROM ranges WHERE cidr = ? AND id != ?", (upd["cidr"], rid)):
            raise ScopeError(f"{upd['cidr']} is already configured.")
        sets = ", ".join(f"{k} = ?" for k in upd) + ", updated = ?"
        conn.execute(f"UPDATE ranges SET {sets} WHERE id = ?", tuple(upd.values()) + (st.now_iso(), int(rid)))
    ns.audit_log("range changed", target=cur["cidr"], method="netscout 4.0 scope", ok=True,
                 detail=", ".join(f"{k}={v}" for k, v in upd.items())[:200])
    return get_range(rid, path) or {}


def set_enabled(rid: int, on: bool, path: Optional[str] = None) -> Dict[str, Any]:
    return update_range(rid, path=path, enabled=bool(on))


def remove_range(rid: int, path: Optional[str] = None) -> bool:
    cur = get_range(rid, path)
    if not cur:
        return False
    with st.Store(path) as conn:
        conn.execute("DELETE FROM ranges WHERE id = ?", (int(rid),))
    ns.audit_log("range removed", target=cur["cidr"], method="netscout 4.0 scope", ok=True,
                 detail="assets and job history are kept")
    return True


def list_ranges(path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Every configured range, with its device counts and how its last scan went."""
    with st.Store(path) as conn:
        rs = st.rows(conn, "SELECT * FROM ranges ORDER BY id")
        counts = am.range_counts(conn, [r["cidr"] for r in rs])
        jobs = st.rows(conn, "SELECT id, status, started, ended, stats FROM jobs WHERE kind = 'scan' "
                             "ORDER BY id DESC LIMIT 200")
    for r in rs:
        r["counts"] = counts.get(r["cidr"], {"total": 0, "online": 0, "unconfirmed": 0, "offline_likely": 0,
                                             "unknown": 0, "new_24h": 0})
        r["last_job"] = None
        for j in jobs:
            per = (st.jload(j["stats"], {}) or {}).get("ranges", {})
            if r["cidr"] in per:
                r["last_job"] = {"id": j["id"], "ended": j["ended"], "status": per[r["cidr"]].get("status", ""),
                                 "found": per[r["cidr"]].get("found", 0), "error": per[r["cidr"]].get("error", "")}
                break
        r["overlaps"] = [o["cidr"] for o in rs if o["id"] != r["id"] and
                         ipaddress.ip_network(o["cidr"]).overlaps(ipaddress.ip_network(r["cidr"]))]
    return rs


# ---------------------------------------------------------------- jobs
def plan_job(range_ids: List[int], iface: str = "", authz: Any = None, ifaces: Optional[List[Dict[str, Any]]] = None,
             path: Optional[str] = None) -> Dict[str, Any]:
    """What a scan of these ranges WOULD do - shown to the operator before anything is sent. Disabled,
    unauthorized or unknown ranges are listed under 'refused' with the reason and are never scanned."""
    ifs = interface_networks() if ifaces is None else ifaces
    plan: Dict[str, Any] = {"ranges": [], "refused": [], "warnings": [], "total_addresses": 0, "iface": iface}
    seen = set()
    for rid in range_ids:
        r = get_range(int(rid), path)
        if not r:
            plan["refused"].append({"id": rid, "cidr": "?", "why": f"there is no range #{rid}"})
            continue
        if r["id"] in seen:
            continue
        seen.add(r["id"])
        if not r["enabled"]:
            plan["refused"].append({"id": r["id"], "cidr": r["cidr"], "why": "disabled - enable it first"})
            continue
        ok, why = authorization(r["cidr"], authz)
        if not ok:
            plan["refused"].append({"id": r["id"], "cidr": r["cidr"], "why": why})
            continue
        net = ipaddress.ip_network(r["cidr"])
        n = max(1, net.num_addresses - (2 if net.prefixlen < 31 else 0))
        want = iface or r["iface"]
        f = interface_for(r["cidr"], ifs, want)
        if want and not f:
            plan["refused"].append({"id": r["id"], "cidr": r["cidr"],
                                    "why": f"interface '{want}' is not on this machine (or has no IPv4 address)"})
            continue
        direct = bool(f) and ipaddress.ip_address(f["ip"]) in net
        note = (f"through {f['name']} ({f['ip']}/{f['prefix']}) - its own network" if direct else
                f"through {f['name']}: not on its network, probes follow the OS routing table" if f else
                "routed - probes follow the OS routing table (no MAC addresses beyond the router)")
        plan["ranges"].append({"id": r["id"], "cidr": r["cidr"], "label": r["label"], "addresses": n,
                               "iface": f["name"] if f else "", "iface_ip": f["ip"] if f else "", "direct": direct,
                               "polite": bool(r["polite"]), "max_minutes": int(r["max_minutes"]), "note": note})
        plan["total_addresses"] += n
    for a in plan["ranges"]:
        for b in plan["ranges"]:
            if a["id"] < b["id"] and ipaddress.ip_network(a["cidr"]).overlaps(ipaddress.ip_network(b["cidr"])):
                plan["warnings"].append(f"{a['cidr']} and {b['cidr']} overlap - shared devices are counted once")
    if plan["total_addresses"] > MAX_JOB_ADDRESSES:
        plan["refused"] += [{"id": a["id"], "cidr": a["cidr"], "why": "the job would exceed "
                             f"{MAX_JOB_ADDRESSES:,} addresses - scan fewer ranges at a time"} for a in plan["ranges"]]
        plan["ranges"], plan["total_addresses"] = [], 0
    # rough: a /24 takes 10-40 s with ports; polite ranges are slower
    plan["est_seconds"] = int(sum(max(8, a["addresses"] / 254 * (60 if a["polite"] else 25)) for a in plan["ranges"]))
    return plan


def create_job(plan: Dict[str, Any], options: Optional[Dict[str, Any]] = None, actor: str = "",
               path: Optional[str] = None) -> int:
    if not plan.get("ranges"):
        raise ScopeError("Nothing to scan - every selected range was refused (see the reasons).")
    opts = {"ports": True, "deep": True}
    opts.update(options or {})
    with st.Store(path) as conn:
        cur = conn.execute("INSERT INTO jobs (kind, created, status, scope, options, actor) VALUES "
                           "('scan', ?, 'planned', ?, ?, ?)",
                           (st.now_iso(), st.jdump(plan["ranges"]), st.jdump(opts), actor or ns._audit_actor()))
        return int(cur.lastrowid or 0)


def get_job(job_id: int, path: Optional[str] = None) -> Optional[Dict[str, Any]]:
    with st.Store(path) as conn:
        j = st.one(conn, "SELECT * FROM jobs WHERE id = ?", (int(job_id),))
    if j:
        j["scope"] = st.jload(j["scope"], [])
        j["options"] = st.jload(j["options"], {})
        j["stats"] = st.jload(j["stats"], {})
    return j


def list_jobs(limit: int = 30, path: Optional[str] = None) -> List[Dict[str, Any]]:
    with st.Store(path) as conn:
        js = st.rows(conn, "SELECT * FROM jobs ORDER BY id DESC LIMIT ?", (int(limit),))
    for j in js:
        j["scope"] = st.jload(j["scope"], [])
        j["stats"] = st.jload(j["stats"], {})
    return js


def _set_job(job_id: int, path: Optional[str], **kw: Any) -> None:
    with st.Store(path) as conn:
        sets = ", ".join(f"{k} = ?" for k in kw)
        conn.execute(f"UPDATE jobs SET {sets} WHERE id = ?", tuple(kw.values()) + (int(job_id),))


class RangeFlag:
    """The cancel flag one range's scan sees: set when the job is cancelled OR the range's time limit passes.
    Duck-types threading.Event (is_set / wait / set) for netscout.scan()."""

    def __init__(self, parent: Any, seconds: float, clock: Callable[[], float] = time.monotonic) -> None:
        self.parent, self.clock = parent, clock
        self.until = clock() + max(1.0, seconds)
        self.timed_out = False
        self._stop = False

    def is_set(self) -> bool:
        if self._stop or (self.parent is not None and self.parent.is_set()):
            return True
        if self.clock() >= self.until:
            self.timed_out = True
            return True
        return False

    def set(self) -> None:
        self._stop = True

    def clear(self) -> None:
        self._stop = False

    def wait(self, timeout: Optional[float] = None) -> bool:
        end = None if timeout is None else self.clock() + timeout
        while not self.is_set():
            if end is not None and self.clock() >= end:
                return False
            time.sleep(0.05)
        return True


def _range_info(base: Dict[str, Any], item: Dict[str, Any], ifs: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The `info` the engine scans one range with: the chosen interface's own address and mask when the range
    is that interface's network (so ARP / mDNS / SSDP / NetBIOS discovery binds to it), else the machine's."""
    if not item.get("iface"):
        return dict(base)
    f = next((x for x in ifs if x["name"] == item["iface"]), None)
    if not f or not item.get("direct"):
        return dict(base)
    info = dict(base)
    gw = base.get("gateway") or ""
    same_gw = bool(gw) and ipaddress.ip_address(gw) in ipaddress.ip_network(f["network"])
    info.update(ip=f["ip"], mask=f["mask"], iface=f["name"], network=f["network"],
                gateway=gw if same_gw else "", broadcast=str(ipaddress.ip_network(f["network"]).broadcast_address))
    return info


def run_job(job_id: int, scan_fn: Optional[Callable[..., List[Dict[str, Any]]]] = None,
            info_fn: Optional[Callable[[], Dict[str, Any]]] = None, cancel: Any = None,
            log: Callable[[str], None] = print, on_range: Optional[Callable[[Dict[str, Any], List[Dict[str, Any]]], None]] = None,
            ifaces: Optional[List[Dict[str, Any]]] = None, path: Optional[str] = None) -> Dict[str, Any]:
    """Run a planned job: its ranges one after another (bounded - one range in flight), each under its own
    time limit and the job's cancel flag. A range that raises is recorded as failed and the job goes on with
    the next; nothing a failed or stopped range did NOT see is counted against a device. Every observation
    is folded into the asset store. Returns the job (with per-range stats) plus 'devices' (all found)."""
    job = get_job(job_id, path)
    if not job:
        raise ScopeError(f"There is no job #{job_id}.")
    if job["status"] != "planned":
        raise ScopeError(f"Job #{job_id} has already run ({job['status']}).")
    opts = job["options"]
    ifs = interface_networks() if ifaces is None else ifaces
    base = (info_fn or ns.net_info)()
    started = st.now_iso()
    _set_job(job_id, path, status="running", started=started)
    ns.audit_log("scan job started", target=", ".join(r["cidr"] for r in job["scope"]), method="netscout 4.0 scope",
                 ok=True, detail=f"job #{job_id}, {sum(r['addresses'] for r in job['scope'])} addresses")
    stats: Dict[str, Any] = {"ranges": {}, "found": 0, "new": 0, "ip_changes": 0}
    devices: List[Dict[str, Any]] = []
    seen_keys = set()
    for i, item in enumerate(job["scope"]):
        cidr = item["cidr"]
        if cancel is not None and cancel.is_set():
            stats["ranges"][cidr] = {"status": "skipped", "found": 0, "error": "job cancelled before this range"}
            continue
        log(f"--- Range {i + 1}/{len(job['scope'])}: {cidr} {('(' + item['label'] + ')') if item.get('label') else ''}"
            f" - {item['note']}")
        flag = RangeFlag(cancel, item["max_minutes"] * 60.0)
        info = _range_info(base, item, ifs)
        t0 = time.monotonic()
        rec: Dict[str, Any] = {"status": "completed", "found": 0, "new": 0, "error": "", "started": st.now_iso()}
        old_cap = getattr(ns, "SCAN_INFLIGHT_CAP", None)
        try:
            if item.get("polite"):
                ns.SCAN_INFLIGHT_CAP = POLITE_INFLIGHT
            net = ipaddress.ip_network(cidr)
            if scan_fn is not None:
                devs = scan_fn(net, info, flag, log)
            else:
                devs = ns.scan(info, ports=bool(opts.get("ports", True)), vendors=True,
                               deep=bool(opts.get("deep", True)) and bool(opts.get("ports", True)),
                               log=log, cancel=flag, net=net)
            devs = [d for d in (devs or []) if _in_net(d.get("ip"), net)]      # scope: nothing outside the range
            if flag.timed_out:
                rec["status"] = "timed_out"
                rec["error"] = f"stopped at the {item['max_minutes']}-minute limit"
            elif cancel is not None and cancel.is_set():
                rec["status"] = "cancelled"
            with st.Store(path) as conn:
                res = am.ingest(conn, job_id, cidr, devs, complete=(rec["status"] == "completed"))
            rec.update(found=res["found"], new=res["new"], ip_changes=res["ip_changes"])
            stats["new"] += res["new"]
            stats["ip_changes"] += res["ip_changes"]
            for d in devs:
                k = (d.get("ip"), (d.get("mac") or "").lower())
                if k not in seen_keys:
                    seen_keys.add(k)
                    d.setdefault("site", cidr)
                    devices.append(d)
            if on_range:
                on_range(item, devs)
        except Exception as e:                   # one bad range must not sink the job
            rec["status"], rec["error"] = "failed", f"{type(e).__name__}: {e}"[:300]
            log(f"Range {cidr} failed: {rec['error']}")
        finally:
            ns.SCAN_INFLIGHT_CAP = old_cap
        rec["seconds"] = round(time.monotonic() - t0, 1)
        rec["ended"] = st.now_iso()
        stats["ranges"][cidr] = rec
    stats["found"] = len(devices)
    states = [r["status"] for r in stats["ranges"].values()]
    if cancel is not None and cancel.is_set():
        status = "cancelled"
    elif all(s == "completed" for s in states):
        status = "completed"
    elif any(s == "completed" for s in states) or any(s == "timed_out" for s in states):
        status = "partial"
    else:
        status = "failed"
    err = "; ".join(f"{c}: {r['error']}" for c, r in stats["ranges"].items() if r.get("error"))[:500]
    _set_job(job_id, path, status=status, ended=st.now_iso(), stats=st.jdump(stats), error=err)
    ns.audit_log("scan job finished", target=", ".join(r["cidr"] for r in job["scope"]), method="netscout 4.0 scope",
                 ok=status in ("completed", "partial"), detail=f"job #{job_id}: {status}, {len(devices)} device(s)")
    out = get_job(job_id, path) or {}
    out["devices"] = devices
    return out


def _in_net(ip: Any, net: Any) -> bool:
    try:
        return ipaddress.ip_address(str(ip)) in net
    except ValueError:
        return False


def record_ad_hoc_scan(devs: List[Dict[str, Any]], info: Dict[str, Any], nets: Optional[List[Any]] = None,
                       label: str = "device scan", path: Optional[str] = None) -> Optional[int]:
    """A classic DEVICE SCAN (or SITES scan) that already finished, recorded as a completed job so its devices
    join the same asset store. Best-effort: returns the job id, or None if the store is unavailable."""
    try:
        if not nets:
            if not info.get("network"):
                return None
            nets = [ipaddress.ip_network(info["network"])]
        scope = [{"id": None, "cidr": str(n), "label": label, "addresses": n.num_addresses, "iface": "",
                  "direct": True, "polite": False, "max_minutes": 0, "note": "classic scan"} for n in nets]
        now = st.now_iso()
        stats: Dict[str, Any] = {"ranges": {}, "found": 0, "new": 0, "ip_changes": 0}
        with st.Store(path) as conn:
            cur = conn.execute("INSERT INTO jobs (kind, created, started, ended, status, scope, options, actor) VALUES "
                               "('scan', ?, ?, ?, 'completed', ?, '{}', ?)",
                               (now, now, now, st.jdump(scope), ns._audit_actor()))
            jid = int(cur.lastrowid or 0)
            for n in nets:
                part = [d for d in devs if _in_net(d.get("ip"), n)]
                res = am.ingest(conn, jid, str(n), part, complete=True)
                stats["ranges"][str(n)] = {"status": "completed", "found": res["found"], "new": res["new"],
                                           "error": "", "ip_changes": res["ip_changes"]}
                stats["new"] += res["new"]
                stats["ip_changes"] += res["ip_changes"]
            stats["found"] = len(devs)
            conn.execute("UPDATE jobs SET stats = ? WHERE id = ?", (st.jdump(stats), jid))
        return jid
    except Exception:
        return None
