"""Phase 1 - assets: one record per real device, however its IP address, interface or name changes.

IDENTITY. Identifiers are graded:
  strong  a globally unique MAC address (the manufacturer's, not a randomised one)
  weak    a randomised (locally administered) MAC, a host name, or - for routed subnets where no MAC is
          visible - the IP address itself
A device is matched on a strong identifier first, then on a weak one within the same range. Every change
(new IP, new name, a MAC learned for an IP-only asset) is written to identity_events, so history survives.

OBSERVATIONS vs INFERENCES. The observation ledger holds only what was SEEN, each value with its source
(method), first/last time seen and how often - e.g. ("open_port", "22/tcp", "tcp-connect"). What NetScout
CONCLUDES (device type, model, risk) is not an observation and is kept apart (see fingerprint.py).

ONLINE / OFFLINE. 'online' = answered in this scan. A device a COMPLETE scan of its range did not see is
'unconfirmed' (one miss) and only becomes 'offline_likely' after two or more misses AND 30 minutes without a
reply. A scan that failed, timed out or was cancelled changes nobody's state: not hearing back from a probe
that never finished proves nothing.
"""
from __future__ import annotations

import datetime
import ipaddress
import re
import sqlite3
from typing import Any, Dict, Iterable, List, Optional, Tuple

import netscout as ns
from netscout_intel import fingerprint as fp
from netscout_intel import store as st

OFFLINE_AFTER_MISSES = 2
OFFLINE_AFTER_MINUTES = 30
STATES = ("online", "unconfirmed", "offline_likely", "unknown")


def norm_mac(mac: Any) -> str:
    raw = re.sub(r"[^0-9a-f]", "", str(mac or "").lower())
    if len(raw) != 12 or raw in ("000000000000", "ffffffffffff"):
        return ""
    return ":".join(raw[i:i + 2] for i in range(0, 12, 2))


def mac_is_random(mac: str) -> bool:
    """Locally administered (bit 1 of the first octet) = randomised by the OS (private Wi-Fi address)."""
    return bool(mac) and bool(int(mac[:2], 16) & 0x02)


def identifiers_of(d: Dict[str, Any], cidr: str) -> List[Tuple[str, str, str]]:
    """(kind, value, strength) for one scanned device."""
    out: List[Tuple[str, str, str]] = []
    mac = norm_mac(d.get("mac"))
    if mac:
        out.append(("mac", mac, "weak" if (mac_is_random(mac) or d.get("random_mac")) else "strong"))
    for k in ("netbios", "mdns", "hostname"):
        v = str(d.get(k) or "").strip().lower().rstrip(".")
        if v and v not in ("localhost",):
            out.append(("name", f"{cidr}|{v}", "weak"))
    ip = str(d.get("ip") or "")
    if ip:
        out.append(("ip", f"{cidr}|{ip}", "weak"))
    return out


def observed_attributes(d: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    """(attr, value, source) - only things that were actually observed, each with how."""
    obs: List[Tuple[str, str, str]] = []

    def add(attr: str, value: Any, source: str) -> None:
        v = str(value).strip() if value is not None else ""
        if v:
            obs.append((attr, v[:300], source))
    add("ip", d.get("ip"), "icmp" if d.get("ttl") else ("arp" if d.get("mac") else "tcp-connect"))
    add("mac", norm_mac(d.get("mac")), "arp-table")
    add("ttl", d.get("ttl"), "icmp")
    add("hostname", d.get("hostname"), "reverse-dns")
    add("netbios_name", d.get("netbios"), "netbios")
    add("mdns_name", d.get("mdns"), "mdns")
    for s in d.get("mdns_svc") or []:
        add("mdns_service", s, "mdns")
    add("mdns_model", d.get("mdns_model"), "mdns")
    for p in sorted(set(int(x) for x in (d.get("ports") or []) if str(x).isdigit())):
        add("open_port", f"{p}/tcp", "tcp-connect")
    up = d.get("upnp") or {}
    if isinstance(up, dict):
        add("upnp_name", up.get("name"), "ssdp/upnp")
        add("upnp_model", " ".join(x for x in (up.get("brand", ""), up.get("model", "")) if x), "ssdp/upnp")
    web = d.get("http") or {}
    if isinstance(web, dict):
        add("http_server", web.get("server"), "http")
        add("http_title", web.get("title"), "http")
    snmp = d.get("snmp") or {}
    if isinstance(snmp, dict):
        add("snmp_sysdescr", (snmp.get("sysdescr") or "").splitlines()[0] if snmp.get("sysdescr") else "", "snmp")
        add("snmp_sysname", snmp.get("sysname"), "snmp")
        add("snmp_objectid", snmp.get("sysobjectid"), "snmp")
    smb = d.get("smb") or {}
    if isinstance(smb, dict):
        add("smb_os", smb.get("os"), "smb")
    prt = d.get("printer") or {}
    if isinstance(prt, dict):
        add("printer_model", prt.get("model"), "ipp")
    add("wsd_model", d.get("wsd_model"), "ws-discovery")
    add("wsd_name", d.get("wsd_name"), "ws-discovery")
    tls = d.get("tls") or {}
    if isinstance(tls, dict):
        add("tls_subject", tls.get("subject"), "tls")
        add("tls_issuer", tls.get("issuer"), "tls")
    if isinstance(d.get("ssh"), str) and d["ssh"].startswith("SSH-"):
        add("ssh_banner", d["ssh"][:160], "ssh")
    for a in d.get("ipv6") or []:
        add("ipv6", a, "ndp")
    # the vendor is LOOKED UP from the MAC's prefix - a database fact about the address, recorded as such
    add("mac_vendor", d.get("vendor"), "oui-database")
    return obs


def _event(conn: sqlite3.Connection, aid: int, ts: str, event: str, detail: str, job_id: Optional[int]) -> None:
    conn.execute("INSERT INTO identity_events (asset_id, ts, event, detail, job_id) VALUES (?, ?, ?, ?, ?)",
                 (aid, ts, event, detail[:300], job_id))


def _find(conn: sqlite3.Connection, ids: List[Tuple[str, str, str]]) -> Tuple[Optional[int], str]:
    """The asset these identifiers belong to: strong first, then weak MAC, name, IP (newest asset wins)."""
    order = [("strong", "mac"), ("weak", "mac"), ("weak", "name"), ("weak", "ip")]
    for strength, kind in order:
        for k, v, s in ids:
            if k == kind and s == strength:
                r = conn.execute("SELECT i.asset_id FROM identifiers i JOIN assets a ON a.id = i.asset_id "
                                 "WHERE i.kind = ? AND i.value = ? AND a.merged_into IS NULL "
                                 "ORDER BY i.last_seen DESC LIMIT 1", (k, v)).fetchone()
                if r:
                    return int(r[0]), f"{kind} ({strength})"
    return None, ""


def _strong_mac_of(conn: sqlite3.Connection, aid: int) -> str:
    r = conn.execute("SELECT value FROM identifiers WHERE asset_id = ? AND kind = 'mac' AND strength = 'strong' "
                     "ORDER BY last_seen DESC LIMIT 1", (aid,)).fetchone()
    return str(r[0]) if r else ""


def ingest(conn: sqlite3.Connection, job_id: Optional[int], cidr: str, devs: Iterable[Dict[str, Any]],
           complete: bool = True, ts: Optional[str] = None) -> Dict[str, int]:
    """Fold one range's scan results into the asset store (inside the caller's transaction)."""
    ts = ts or st.now_iso()
    found = new = ip_changes = 0
    seen: set = set()
    for d in devs or []:
        ip = str(d.get("ip") or "")
        if not ip:
            continue
        ids = identifiers_of(d, cidr)
        mac = norm_mac(d.get("mac"))
        strong = any(s == "strong" for _k, _v, s in ids)
        aid, how = _find(conn, ids)
        if aid is not None and strong:
            # an IP/name match onto an asset that already has a DIFFERENT strong MAC is another device
            have = _strong_mac_of(conn, aid)
            if have and have != mac:
                _event(conn, aid, ts, "ip_reassigned", f"{ip} is now used by {mac} (a different device)", job_id)
                aid = None
        if aid is not None and not strong and how.startswith("ip"):
            # IP-only match: keep it, but say how weak the link is
            pass
        alive = bool(d.get("alive", True))
        if aid is None:
            cur = conn.execute("INSERT INTO assets (inv_key, first_seen, last_seen, last_success, state, misses, last_ip, "
                               "last_mac, last_range, name) VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?, ?)",
                               (ns.inv_key(d), ts, ts, ts if alive else "", "online" if alive else "unconfirmed", ip,
                                mac, cidr, _name_of(d)))
            aid = int(cur.lastrowid or 0)
            new += 1
            _event(conn, aid, ts, "discovered", f"{ip}" + (f" / {mac}" if mac else " (no MAC visible - routed)"), job_id)
        else:
            a = st.one(conn, "SELECT * FROM assets WHERE id = ?", (aid,)) or {}
            if a.get("last_ip") and a["last_ip"] != ip:
                ip_changes += 1
                _event(conn, aid, ts, "ip_changed", f"{a['last_ip']} -> {ip} (matched on {how})", job_id)
            if mac and a.get("last_mac") and a["last_mac"] != mac:
                _event(conn, aid, ts, "mac_changed", f"{a['last_mac']} -> {mac} (matched on {how})", job_id)
            elif mac and not a.get("last_mac"):
                _event(conn, aid, ts, "mac_learned", f"{mac} learned for {ip} (matched on {how})", job_id)
            nm = _name_of(d)
            if nm and a.get("name") and nm != a["name"]:
                _event(conn, aid, ts, "name_changed", f"'{a['name']}' -> '{nm}'", job_id)
            conn.execute("UPDATE assets SET last_seen = ?, last_success = CASE WHEN ? THEN ? ELSE last_success END, "
                         "state = ?, misses = CASE WHEN ? THEN 0 ELSE misses END, last_ip = ?, "
                         "last_mac = CASE WHEN ? != '' THEN ? ELSE last_mac END, last_range = ?, "
                         "name = CASE WHEN ? != '' THEN ? ELSE name END, "
                         "inv_key = CASE WHEN inv_key LIKE 'ip:%' OR inv_key = '' THEN ? ELSE inv_key END WHERE id = ?",
                         (ts, 1 if alive else 0, ts, "online" if alive else "unconfirmed", 1 if alive else 0, ip,
                          mac, mac, cidr, nm, nm, ns.inv_key(d), aid))
        seen.add(aid)
        found += 1
        try:                                           # one row per asset per scan: 'usually present' needs it
            conn.execute("INSERT INTO sightings (asset_id, job_id, ts) VALUES (?, ?, ?)", (aid, job_id, ts))
        except sqlite3.OperationalError:               # a store older than v5 (only inside migration tests)
            pass
        for k, v, s in ids:
            conn.execute("INSERT INTO identifiers (asset_id, kind, value, strength, first_seen, last_seen) VALUES "
                         "(?, ?, ?, ?, ?, ?) ON CONFLICT(kind, value, asset_id) DO UPDATE SET last_seen = excluded.last_seen",
                         (aid, k, v, s, ts, ts))
        for attr, val, src in observed_attributes(d):
            conn.execute("INSERT INTO observations (asset_id, attr, value, source, first_seen, last_seen, times, "
                         "first_job, last_job) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?) "
                         "ON CONFLICT(asset_id, attr, value, source) DO UPDATE SET last_seen = excluded.last_seen, "
                         "times = times + 1, last_job = excluded.last_job", (aid, attr, val, src, ts, ts, job_id, job_id))
        fp.record_inferences(conn, aid, d, job_id, ts)        # what it IS, with evidence - kept apart from the above
        rtt = d.get("rtt")
        if isinstance(rtt, (int, float)) and rtt >= 0:
            conn.execute("INSERT INTO samples (series, ts, value, ok, note) VALUES (?, ?, ?, 1, ?)",
                         (f"asset:{aid}:rtt", ts, float(rtt), f"scan job {job_id}"))
    if complete:
        _account_misses(conn, cidr, seen, ts)
    return {"found": found, "new": new, "ip_changes": ip_changes}


def _name_of(d: Dict[str, Any]) -> str:
    up = d.get("upnp") or {}
    for v in (up.get("name") if isinstance(up, dict) else "", d.get("mdns"), d.get("netbios"), d.get("hostname")):
        if v:
            return str(v).strip().rstrip(".")[:80]
    return ""


def _account_misses(conn: sqlite3.Connection, cidr: str, seen: set, ts: str) -> None:
    """After a COMPLETE scan of a range: everyone on it who was not seen gets one more miss."""
    net = ipaddress.ip_network(cidr)
    now = st.parse_ts(ts) or datetime.datetime.now()
    for a in st.rows(conn, "SELECT id, last_ip, misses, last_success, state FROM assets WHERE merged_into IS NULL"):
        if a["id"] in seen or not _in(a["last_ip"], net):
            continue
        misses = int(a["misses"]) + 1
        last_ok = st.parse_ts(a["last_success"])
        gone_long = last_ok is None or (now - last_ok) >= datetime.timedelta(minutes=OFFLINE_AFTER_MINUTES)
        state = "offline_likely" if (misses >= OFFLINE_AFTER_MISSES and gone_long) else "unconfirmed"
        conn.execute("UPDATE assets SET misses = ?, state = ? WHERE id = ?", (misses, state, a["id"]))


def _in(ip: Any, net: Any) -> bool:
    try:
        return ipaddress.ip_address(str(ip)) in net
    except ValueError:
        return False


# ---------------------------------------------------------------- queries
def range_counts(conn: sqlite3.Connection, cidrs: List[str], now: Optional[datetime.datetime] = None) -> Dict[str, Dict[str, int]]:
    now = now or datetime.datetime.now()
    nets = [(c, ipaddress.ip_network(c)) for c in cidrs]
    out = {c: {"total": 0, "online": 0, "unconfirmed": 0, "offline_likely": 0, "unknown": 0, "new_24h": 0} for c in cidrs}
    for a in st.rows(conn, "SELECT last_ip, state, first_seen FROM assets WHERE merged_into IS NULL"):
        for c, n in nets:
            if _in(a["last_ip"], n):
                o = out[c]
                o["total"] += 1
                o[a["state"] if a["state"] in o else "unknown"] += 1
                fs = st.parse_ts(a["first_seen"])
                if fs and now - fs <= datetime.timedelta(hours=24):
                    o["new_24h"] += 1
    return out


def list_assets(conn: sqlite3.Connection, cidr: str = "", state: str = "", search: str = "",
                limit: int = 5000) -> List[Dict[str, Any]]:
    rs = st.rows(conn, "SELECT * FROM assets WHERE merged_into IS NULL ORDER BY last_seen DESC LIMIT ?", (int(limit),))
    if cidr:
        n = ipaddress.ip_network(cidr)
        rs = [r for r in rs if _in(r["last_ip"], n)]
    if state:
        rs = [r for r in rs if r["state"] == state]
    if search:
        q = search.lower()
        rs = [r for r in rs if q in " ".join(str(r[k]) for k in ("last_ip", "last_mac", "name", "inv_key")).lower()]
    return rs


def asset_detail(conn: sqlite3.Connection, aid: int, samples: int = 30) -> Optional[Dict[str, Any]]:
    a = st.one(conn, "SELECT * FROM assets WHERE id = ?", (int(aid),))
    if not a:
        return None
    a["identifiers"] = st.rows(conn, "SELECT kind, value, strength, first_seen, last_seen FROM identifiers "
                                     "WHERE asset_id = ? ORDER BY strength, kind", (aid,))
    a["observations"] = st.rows(conn, "SELECT attr, value, source, first_seen, last_seen, times FROM observations "
                                      "WHERE asset_id = ? ORDER BY attr, last_seen DESC", (aid,))
    a["events"] = st.rows(conn, "SELECT ts, event, detail, job_id FROM identity_events WHERE asset_id = ? "
                                "ORDER BY ts DESC, id DESC LIMIT 50", (aid,))
    a["rtt"] = st.rows(conn, "SELECT ts, value FROM samples WHERE series = ? ORDER BY ts DESC LIMIT ?",
                       (f"asset:{aid}:rtt", int(samples)))
    return a


def find_asset(conn: sqlite3.Connection, ip: str = "", mac: str = "") -> Optional[Dict[str, Any]]:
    m = norm_mac(mac)
    if m:
        r = conn.execute("SELECT a.* FROM identifiers i JOIN assets a ON a.id = i.asset_id WHERE i.kind = 'mac' "
                         "AND i.value = ? AND a.merged_into IS NULL ORDER BY a.last_seen DESC LIMIT 1", (m,)).fetchone()
        if r:
            return dict(r)
    if ip:
        r = conn.execute("SELECT * FROM assets WHERE last_ip = ? AND merged_into IS NULL ORDER BY last_seen DESC LIMIT 1",
                         (ip,)).fetchone()
        if r:
            return dict(r)
    return None


def merge_assets(conn: sqlite3.Connection, keep: int, drop: int, reason: str) -> bool:
    """Fold asset `drop` into `keep` (e.g. an IP-only record that turned out to be a known device): its
    identifiers, observations, samples and events move over; `drop` remains as a pointer (merged_into)."""
    if keep == drop:
        return False
    if not st.one(conn, "SELECT id FROM assets WHERE id = ?", (keep,)) or not st.one(conn, "SELECT id FROM assets WHERE id = ?", (drop,)):
        return False
    ts = st.now_iso()
    conn.execute("UPDATE OR IGNORE identifiers SET asset_id = ? WHERE asset_id = ?", (keep, drop))
    conn.execute("DELETE FROM identifiers WHERE asset_id = ?", (drop,))
    for o in st.rows(conn, "SELECT * FROM observations WHERE asset_id = ?", (drop,)):
        conn.execute("INSERT INTO observations (asset_id, attr, value, source, first_seen, last_seen, times, first_job, "
                     "last_job) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(asset_id, attr, value, source) DO UPDATE "
                     "SET first_seen = MIN(first_seen, excluded.first_seen), last_seen = MAX(last_seen, excluded.last_seen), "
                     "times = times + excluded.times", (keep, o["attr"], o["value"], o["source"], o["first_seen"],
                                                        o["last_seen"], o["times"], o["first_job"], o["last_job"]))
    conn.execute("DELETE FROM observations WHERE asset_id = ?", (drop,))
    conn.execute("UPDATE samples SET series = ? WHERE series = ?", (f"asset:{keep}:rtt", f"asset:{drop}:rtt"))
    # inferences and corrections travel too: the kept asset's own current verdicts stay current
    for attr in fp.ATTRS:
        if st.one(conn, "SELECT id FROM inferences WHERE asset_id = ? AND attr = ? AND current = 1", (keep, attr)):
            conn.execute("UPDATE inferences SET current = 0 WHERE asset_id = ? AND attr = ?", (drop, attr))
        if st.one(conn, "SELECT id FROM corrections WHERE asset_id = ? AND attr = ? AND active = 1", (keep, attr)):
            conn.execute("UPDATE corrections SET active = 0, removed = ?, removed_by = 'merge' WHERE asset_id = ? "
                         "AND attr = ? AND active = 1", (ts, drop, attr))
    conn.execute("UPDATE inferences SET asset_id = ? WHERE asset_id = ?", (keep, drop))
    conn.execute("UPDATE corrections SET asset_id = ? WHERE asset_id = ?", (keep, drop))
    conn.execute("UPDATE identity_events SET asset_id = ? WHERE asset_id = ?", (keep, drop))
    conn.execute("UPDATE assets SET merged_into = ? WHERE id = ?", (keep, drop))
    _event(conn, keep, ts, "merged", f"asset #{drop} folded in: {reason}", None)
    return True
