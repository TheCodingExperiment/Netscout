"""NetScout 4.0 - Vulnerability Intelligence 2.0.

From the software each asset is observed to run, NetScout matches CVEs against the NVD's affected VERSION
RANGES (locally, offline-capable), marks what CISA lists as actively exploited (KEV), adds end-of-life status
ONLY from lifecycle data the operator imported, and keeps one record per asset + CVE + product with a
history.

How sure each record is - never more than the evidence allows:
  confirmed   the version came from an authenticated or authoritative source (an SNMPv3 read of the device's
              own description, or an operator who entered/verified it) and lies inside the affected range
  possible    the version came from something the device ANNOUNCES to anyone - a service banner, an HTTP
              Server header, an SNMPv2c description. Banners can be changed, and distributions back-port
              fixes without changing the number: a banner alone is never proof
  unverified  the product is known but its exact version or patch level is not (e.g. Windows over SMB)

Remediation is verified, not assumed: a record marked REMEDIATED stays 'remediation pending' until a later
assessment observes the product at a version outside the affected range (VERIFIED FIXED) - or still inside it
(STILL VULNERABLE). Priority combines CVSS, KEV, exposure, asset importance and confidence, with its reasons.
NetScout stores no exploit code and fetches none; KEV entries are referenced by their CVE id and CISA's own
required action.
"""
from __future__ import annotations

import csv
import datetime
import json
import os
import re
import sqlite3
from typing import Any, Callable, Dict, List, Optional, Tuple

import netscout as ns

from netscout_intel import store as st

STATUSES = ("open", "remediation_pending", "verified_fixed", "still_vulnerable", "accepted_risk", "false_positive",
            "not_applicable")
CLOSED = ("verified_fixed", "accepted_risk", "false_positive", "not_applicable")
CONF_WEIGHT = {"confirmed": 1.0, "possible": 0.8, "unverified": 0.5}
AUTHORITATIVE = ("authenticated", "operator")

# device descriptions (SNMP sysDescr) -> software, only where the NVD product name is certain
SYSDESCR_PATTERNS = [
    (r"Cisco IOS[ -]XE Software.*?Version ([0-9][0-9A-Za-z.()]*)", "cisco", "ios_xe", "Cisco IOS XE", "o"),
    (r"Cisco IOS Software.*?Version ([0-9][0-9A-Za-z.()]*)", "cisco", "ios", "Cisco IOS", "o"),
    (r"RouterOS (\d+\.\d+(?:\.\d+)?)", "mikrotik", "routeros", "MikroTik RouterOS", "o"),
    (r"JUNOS (\d+\.\d+R\d+(?:-S\d+(?:\.\d+)?)?)", "juniper", "junos", "Juniper Junos", "o"),
    (r"FortiOS v?(\d+\.\d+\.\d+)", "fortinet", "fortios", "Fortinet FortiOS", "o"),
]
EOL_ALIASES = {"nginx": "nginx", "apache": "http_server", "apache-http-server": "http_server", "httpd": "http_server",
               "http_server": "http_server", "openssh": "openssh", "openssl": "openssl", "lighttpd": "lighttpd",
               "vsftpd": "vsftpd", "proftpd": "proftpd", "exim": "exim", "routeros": "routeros", "mikrotik": "routeros",
               "fortios": "fortios", "junos": "junos", "cisco-ios": "ios", "ios": "ios", "ios_xe": "ios_xe",
               "windows": "windows", "iis": "internet_information_services", "dropbear": "dropbear_ssh"}
BACKPORT_HINT = re.compile(r"(?i)ubuntu|debian|el\d|centos|red ?hat|rhel|suse|fedora|deb\d+u\d+")


class VulnError(ValueError):
    pass


def _now(now: Optional[datetime.datetime]) -> str:
    return (now or datetime.datetime.now()).isoformat(timespec="seconds")


# ---------------------------------------------------------------- what software each asset runs
def software_for_asset(conn, asset: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Every versioned software item observed on one asset, each with where it was seen and how
    trustworthy that source is (source_kind: authenticated / operator / device-stated / banner)."""
    out: Dict[Tuple[str, str, str], Dict[str, Any]] = {}

    def add(sw, kind, source, evidence, seen):
        key = (sw["vendor"], sw["product"], sw["version"])
        rank = {"operator": 3, "authenticated": 2, "device-stated": 1, "banner": 0}
        cur = out.get(key)
        if cur is None or rank[kind] > rank[cur["source_kind"]]:
            out[key] = dict(sw, source_kind=kind, source=source, evidence=evidence[:200], seen=seen)

    for o in st.rows(conn, "SELECT attr, value, source, last_seen FROM observations WHERE asset_id = ? AND attr IN "
                           "('http_server', 'banner', 'ssh_banner', 'snmp_sysdescr', 'smb_os')", (asset["id"],)):
        text = o["value"]
        if o["attr"] in ("http_server", "banner", "ssh_banner"):     # 4.1: scans now keep the SSH greeting
            for sw in ns.software_from_banner(text):
                add(dict(sw, part="a"), "banner", o["source"], f"{o['attr'].replace('_', ' ')}: {text}", o["last_seen"])
        elif o["attr"] == "snmp_sysdescr":
            for sw in _from_sysdescr(text):
                add(sw, "device-stated", "snmp (v1/v2c or unauthenticated)", f"SNMP sysDescr: {text}", o["last_seen"])
        elif o["attr"] == "smb_os":
            m = re.search(r"Windows[^(]*\(build (\d+)\)", text)
            if m:
                add({"vendor": "microsoft", "product": "windows", "name": text.split("(")[0].strip(), "version": m[1],
                     "part": "o", "no_match": "the Windows patch level (UBR) can't be read over the network"},
                    "device-stated", "smb", f"Windows reported over SMB: {text}", o["last_seen"])
    try:
        for d in st.rows(conn, "SELECT snmp_version, sysdescr, last_ok FROM infra_devices WHERE ip = ? AND sysdescr != ''",
                         (asset.get("last_ip") or "",)):
            kind = "authenticated" if d["snmp_version"] == "3" else "device-stated"
            for sw in _from_sysdescr(d["sysdescr"]):
                add(sw, kind, f"snmpv{d['snmp_version']} poll", f"SNMP sysDescr: {d['sysdescr'][:120]}", d["last_ok"])
    except sqlite3.Error:            # no managed-switch table in this store: nothing polled, nothing to add
        pass
    for r in st.rows(conn, "SELECT * FROM software WHERE asset_id = ? AND source_kind = 'operator'", (asset["id"],)):
        add({"vendor": r["vendor"], "product": r["product"], "name": r["name"], "version": r["version"], "part": r["part"]},
            "operator", "entered by an operator", r["evidence"], r["last_seen"])
    return list(out.values())


def _from_sysdescr(text: str) -> List[Dict[str, Any]]:
    out = []
    for rx, vendor, product, name, part in SYSDESCR_PATTERNS:
        m = re.search(rx, text or "", re.I | re.S)
        if m:
            out.append({"vendor": vendor, "product": product, "name": name, "version": m.group(1).lower(), "part": part})
            break
    return out


def set_software(asset_id: int, vendor: str, product: str, version: str, name: str = "", note: str = "",
                 part: str = "a", path: Optional[str] = None) -> Dict[str, Any]:
    """An operator states what runs on an asset (e.g. read from its admin page) - authoritative for matching."""
    vendor, product, version = (x.strip().lower() for x in (vendor, product, version))
    if not (re.fullmatch(r"[a-z0-9_.\-]+", vendor or "") and re.fullmatch(r"[a-z0-9_.\-]+", product or "") and version):
        raise VulnError("vendor and product are NVD/CPE names (e.g. f5 / nginx), and a version is required")
    ts = st.now_iso()
    with st.Store(path) as conn:
        if not st.one(conn, "SELECT id FROM assets WHERE id = ?", (int(asset_id),)):
            raise VulnError(f"asset #{asset_id} does not exist")
        conn.execute("DELETE FROM software WHERE asset_id = ? AND vendor = ? AND product = ? AND source_kind = 'operator'",
                     (int(asset_id), vendor, product))
        conn.execute("INSERT INTO software (asset_id, vendor, product, part, name, version, source_kind, source, evidence, "
                     "first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, 'operator', ?, ?, ?, ?)",
                     (int(asset_id), vendor, product, part if part in ("a", "o", "h") else "a", name or product, version,
                      ns._audit_actor(), (note or "entered by an operator")[:200], ts, ts))
    ns.audit_log("software version recorded", target=f"asset #{asset_id}", method="manual",
                 command=f"{vendor}:{product} {version}", ok=True, detail=(note or "")[:200])
    return {"vendor": vendor, "product": product, "version": version}


# ---------------------------------------------------------------- end of life (imported data only)
def eol_import(path_or_data: Any, source: str = "", path: Optional[str] = None) -> Tuple[bool, str]:
    """Import lifecycle data. Accepts {"product": "nginx", "cycles": [...]}, {"nginx": [...], ...} or a list of
    such objects; cycles are endoflife.date-style {"cycle": "1.18", "eol": "2021-04-20" | true | false}."""
    try:
        if isinstance(path_or_data, (str, os.PathLike)) and os.path.isfile(path_or_data):
            with open(path_or_data, "rb") as f:
                data = json.loads(f.read(8 * 1024 * 1024).decode("utf-8"))
            source = source or os.path.basename(str(path_or_data))
        else:
            data = path_or_data
    except (OSError, ValueError) as e:
        return False, f"could not read that file: {e}"
    groups: List[Tuple[str, Any]] = []
    items = data if isinstance(data, list) else [data]
    for it in items:
        if isinstance(it, dict) and "product" in it and isinstance(it.get("cycles"), list):
            groups.append((str(it["product"]), it["cycles"]))
        elif isinstance(it, dict):
            groups += [(k, v) for k, v in it.items() if isinstance(v, list)]
    rows = []
    for prod, cycles in groups:
        key = EOL_ALIASES.get(prod.strip().lower(), prod.strip().lower())
        for c in cycles:
            if not isinstance(c, dict) or "cycle" not in c or "eol" not in c:
                continue
            eol = c["eol"]
            if isinstance(eol, bool):
                val = "true" if eol else "false"
            elif isinstance(eol, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", eol.strip()):
                val = eol.strip()
            else:
                continue
            rows.append((key, str(c["cycle"]).strip().lower(), val))
    if not rows:
        return False, "no lifecycle entries found (expected endoflife.date-style cycles with an 'eol' field)"
    ts = st.now_iso()
    with st.Store(path) as conn:
        for key, cyc, val in rows:
            conn.execute("INSERT INTO eol_data (product, cycle, eol, source, imported) VALUES (?, ?, ?, ?, ?) "
                         "ON CONFLICT(product, cycle) DO UPDATE SET eol = excluded.eol, source = excluded.source, "
                         "imported = excluded.imported", (key, cyc, val, (source or "imported file")[:120], ts))
    ns.audit_log("lifecycle data imported", target=source or "file", method="eol", command=f"{len(rows)} cycles", ok=True)
    return True, f"Imported {len(rows)} lifecycle entr{'y' if len(rows) == 1 else 'ies'} for {len({r[0] for r in rows})} product(s)."


# 4.1: lifecycle data fetched from endoflife.date (optional - the same online + offline-cache rule as the CVE feeds).
# Only products whose endoflife.date name is known are fetched; anything else still works by importing a file.
ENDOFLIFE_URL = "https://endoflife.date/api/{}.json"
ENDOFLIFE_SLUGS = {"nginx": "nginx", "http_server": "apache-http-server", "openssl": "openssl",
                   "ios_xe": "cisco-ios-xe", "windows": "windows", "internet_information_services": "iis"}


def eol_fetch(products: Optional[List[str]] = None, refresh: bool = False,
              fetch: Optional[Callable[[str, str], Tuple[Any, str]]] = None, path: Optional[str] = None) -> Dict[str, Any]:
    """Lifecycle data for the products NetScout has seen (or the ones named), from endoflife.date, stored like an
    import (source "endoflife.date (online|cache|stale-cache)"). Returns {imported: [...], missing: {product: why}}."""
    if products is None:
        with st.Store(path) as conn:
            products = sorted({r["product"] for r in st.rows(conn, "SELECT DISTINCT product FROM software")})
    out: Dict[str, Any] = {"imported": [], "missing": {}, "entries": 0}
    for prod in products:
        key = EOL_ALIASES.get(str(prod).strip().lower(), str(prod).strip().lower())
        slug = ENDOFLIFE_SLUGS.get(key)
        if not slug:
            out["missing"][key] = "endoflife.date has no known entry for it - import a lifecycle file instead"
            continue
        url = ENDOFLIFE_URL.format(slug)
        data, src = (fetch or (lambda u, n: ns.vuln_fetch(u, n, 24 * 7, refresh)))(url, f"eol_{slug}")
        if not isinstance(data, list) or not data:
            out["missing"][key] = ("no answer from endoflife.date (offline?) and nothing cached" if src == "none"
                                   else "endoflife.date returned no lifecycle cycles")
            continue
        ok, msg = eol_import({"product": key, "cycles": data}, source=f"endoflife.date ({src})", path=path)
        if ok:
            out["imported"].append(key)
            out["entries"] += sum(1 for c in data if isinstance(c, dict) and "cycle" in c and "eol" in c)
        else:
            out["missing"][key] = msg
    return out


def eol_status(conn, product: str, version: str, today: Optional[datetime.date] = None) -> Dict[str, Any]:
    today = today or datetime.date.today()
    best = None
    for r in st.rows(conn, "SELECT cycle, eol, source, imported FROM eol_data WHERE product = ?", (product,)):
        c = r["cycle"]
        v = (version or "").lower()
        if v == c or v.startswith(c + ".") or v.startswith(c + "p") or v.startswith(c + "("):
            if best is None or len(c) > len(best["cycle"]):
                best = r
    if not best:
        return {"status": "unknown", "text": "end-of-life status unknown (no lifecycle data imported for it)"}
    if best["eol"] == "false":
        return {"status": "supported", "text": f"supported ({best['cycle']} has no end-of-life date) - source: {best['source']}",
                "source": best["source"]}
    if best["eol"] == "true":
        return {"status": "eol", "text": f"END OF LIFE ({best['cycle']}) - source: {best['source']}", "source": best["source"]}
    d = datetime.date.fromisoformat(best["eol"])
    if d <= today:
        return {"status": "eol", "date": best["eol"], "source": best["source"],
                "text": f"END OF LIFE since {best['eol']} ({best['cycle']}) - source: {best['source']}"}
    return {"status": "supported", "date": best["eol"], "source": best["source"],
            "text": f"supported until {best['eol']} ({best['cycle']}) - source: {best['source']}"}


# ---------------------------------------------------------------- assessment
def priority(cvss: Optional[float], kev: bool, exposed: bool, importance: int, confidence: str,
             eol: bool) -> Tuple[float, List[str]]:
    reasons = []
    if cvss is None:
        base = 20.0
        reasons.append("no CVSS score published - counted as medium")
    else:
        base = cvss * 4.0
        reasons.append(f"CVSS {cvss:g}")
    if kev:
        base += 30
        reasons.append("actively exploited (CISA KEV)")
    if exposed:
        base += 10
        reasons.append("the affected service answers on the network")
    imp = max(1, min(5, int(importance or 3)))
    base += (imp - 1) * 2.5
    if imp != 3:
        reasons.append(f"asset importance {imp}/5")
    if eol:
        base += 5
        reasons.append("the product is end-of-life (no more fixes)")
    w = CONF_WEIGHT.get(confidence, 0.5)
    if w < 1:
        reasons.append(f"{confidence} - weighted x{w:g}")
    return round(min(100.0, base * w), 1), reasons


def _range_text(r: Dict[str, Any]) -> str:
    return r.get("exact") or " ".join(x for x in (
        f">={r['start_incl']}" if r.get("start_incl") else "", f">{r['start_excl']}" if r.get("start_excl") else "",
        f"<={r['end_incl']}" if r.get("end_incl") else "", f"<{r['end_excl']}" if r.get("end_excl") else "") if x)


def _in_affected(version: str, r: Dict[str, Any]) -> bool:
    if r.get("exact"):
        return ns.version_cmp(version, r["exact"]) == 0
    return ns.version_in_range(version, r.get("start_incl"), r.get("start_excl"), r.get("end_incl"), r.get("end_excl"))


def _hist(rec_hist: str, now: str, text: str) -> str:
    h = st.jload(rec_hist, []) or []
    h.append({"ts": now, "text": text[:300]})
    return st.jdump(h[-100:])


def collect_banners(conn, assets: List[Dict[str, Any]], cancel: Any = None,
                    grab: Callable[..., Dict[str, Dict[int, str]]] = None) -> int:
    """Read the greeting of each service port the scans saw open (one short read each - what any client sees)
    and keep it as an observation. Only assets in the store, only ports already observed open."""
    grab = grab or ns.collect_banners
    devs = []
    for a in assets:
        ports = [int(o["value"].split("/")[0]) for o in st.rows(conn, "SELECT value FROM observations WHERE asset_id = ? "
                                                                       "AND attr = 'open_port'", (a["id"],))
                 if o["value"].split("/")[0].isdigit()]
        if a.get("last_ip") and ports:
            devs.append({"ip": a["last_ip"], "ports": ports, "_id": a["id"]})
    got = grab(devs, cancel=cancel) if devs else {}
    n, ts = 0, st.now_iso()
    by_ip = {d["ip"]: d["_id"] for d in devs}
    for ip, ports in (got or {}).items():
        for port, text in ports.items():
            if not text or ip not in by_ip:
                continue
            conn.execute("INSERT INTO observations (asset_id, attr, value, source, first_seen, last_seen, times) VALUES "
                         "(?, 'banner', ?, 'service-banner', ?, ?, 1) ON CONFLICT(asset_id, attr, value, source) DO UPDATE "
                         "SET last_seen = excluded.last_seen, times = times + 1",
                         (by_ip[ip], f"{port}/tcp: {text.strip()[:200]}", ts, ts))
            n += 1
    return n


def assess(banners: bool = False, cve_source: Optional[Callable[[str, str, str], Tuple[List[Dict[str, Any]], str]]] = None,
           kev: Optional[Dict[str, Any]] = None, grab: Optional[Callable[..., Any]] = None, now: Optional[datetime.datetime] = None,
           cancel: Any = None, log: Callable[[str], None] = print, path: Optional[str] = None) -> Dict[str, Any]:
    """Assess every asset: software -> CVEs (version ranges) -> KEV -> EOL -> records, verification, priority."""
    ts = _now(now)
    today = (now or datetime.datetime.now()).date()
    sources: Dict[str, str] = {}
    if kev is None:
        kev, sources["kev"] = ns.kev_catalog()
    memo: Dict[Tuple[str, str, str], Tuple[List[Dict[str, Any]], str]] = {}

    def cves_for(vendor, product, part):
        k = (vendor, product, part)
        if k not in memo:
            memo[k] = cve_source(vendor, product, part) if cve_source else ns.nvd_product_cves(vendor, product, part=part)
            sources[f"{vendor}:{product}"] = memo[k][1]
        return memo[k][0]

    res = {"assets": 0, "software": 0, "matches": 0, "new": 0, "fixed": 0, "still_vulnerable": 0, "unverified": 0,
           "banners": 0, "sources": sources}
    with st.Store(path) as conn:
        assets = st.rows(conn, "SELECT * FROM assets WHERE merged_into IS NULL")
        if banners:
            res["banners"] = collect_banners(conn, assets, cancel, grab)
            log(f"{res['banners']} service banner(s) read")
        for a in assets:
            if cancel is not None and cancel.is_set():
                break
            res["assets"] += 1
            sw_list = software_for_asset(conn, a)
            res["software"] += len(sw_list)
            open_ports = {o["value"] for o in st.rows(conn, "SELECT value FROM observations WHERE asset_id = ? AND "
                                                            "attr = 'open_port'", (a["id"],))}
            seen_products = {}
            for sw in sw_list:
                conn.execute("INSERT INTO software (asset_id, vendor, product, part, name, version, source_kind, source, "
                             "evidence, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(asset_id, "
                             "vendor, product, version, source) DO UPDATE SET last_seen = excluded.last_seen, "
                             "evidence = excluded.evidence, source_kind = excluded.source_kind",
                             (a["id"], sw["vendor"], sw["product"], sw.get("part", "a"), sw.get("name", sw["product"]),
                              sw["version"], sw["source_kind"], sw["source"], sw["evidence"], ts, ts))
                seen_products.setdefault((sw["vendor"], sw["product"]), []).append(sw)
                eol = eol_status(conn, sw["product"], sw["version"], today)
                if sw.get("no_match"):
                    res["unverified"] += 1
                    _upsert(conn, a, sw, {"id": f"VERSION-UNVERIFIED:{sw['product']}", "score": None, "summary": sw["no_match"]},
                            {}, "unverified", None, eol, ts, res, open_ports)
                    continue
                cves = cves_for(sw["vendor"], sw["product"], sw.get("part", "a"))
                for c, rng in ns.cve_matches(cves, sw["vendor"], sw["product"], sw["version"]):
                    conf = "confirmed" if sw["source_kind"] in AUTHORITATIVE else "possible"
                    _upsert(conn, a, sw, c, rng, conf, kev.get(c["id"]), eol, ts, res, open_ports)
            _verify(conn, a, seen_products, ts, res)
        conn.execute("INSERT INTO vuln_runs (started, ended, assets, software, matches, new, fixed, still_vulnerable, "
                     "sources) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                     (ts, st.now_iso(), res["assets"], res["software"], res["matches"], res["new"], res["fixed"],
                      res["still_vulnerable"], st.jdump(sources)))
    res["offline"] = all(s in ("cache", "stale-cache", "none", "given") for s in sources.values()) and \
        any(s in ("stale-cache", "none") for s in sources.values())
    ns.audit_log("vulnerability assessment", target=f"{res['assets']} assets", method="vuln-intel-2",
                 command=f"{res['matches']} matches, {res['new']} new, {res['fixed']} verified fixed", ok=True)
    return res


def _upsert(conn, a, sw, c, rng, conf, kev_entry, eol, ts, res, open_ports) -> None:
    exposed = bool(re.match(r"(?i)(?:banner|http|ssh banner)", sw["evidence"])) and bool(open_ports)
    prio, reasons = priority(c.get("score"), bool(kev_entry), exposed, a.get("importance") or 3, conf, eol["status"] == "eol")
    sev = ns._cvss_band(c.get("score")) if c.get("score") is not None else ("info" if conf == "unverified" else "medium")
    if kev_entry and ns._sev_rank(sev) < ns._sev_rank("high"):
        sev = "high"
    caveat = ""
    if sw["source_kind"] == "banner":
        caveat = "Version taken from a banner - banners can be changed and do not show back-ported fixes."
        if BACKPORT_HINT.search(sw["evidence"]):
            caveat += " This one names a Linux distribution, which usually back-ports fixes: check the package version."
    rec = st.one(conn, "SELECT * FROM vulns WHERE asset_id = ? AND cve = ? AND product = ?", (a["id"], c["id"], sw["product"]))
    affected = {"range": _range_text(rng), **{k: rng.get(k) for k in ("exact", "start_incl", "start_excl", "end_incl", "end_excl")}} if rng else {}
    fields = dict(vendor=sw["vendor"], name=sw.get("name", sw["product"]), version=sw["version"], confidence=conf,
                  version_source=f"{sw['source_kind']}: {sw['evidence']}"[:300], severity=sev, cvss=c.get("score"),
                  vector=c.get("vector", ""), kev=1 if kev_entry else 0,
                  kev_added=(kev_entry or {}).get("dateAdded", ""),
                  kev_action=str((kev_entry or {}).get("requiredAction", ""))[:300],
                  kev_ransomware=1 if str((kev_entry or {}).get("knownRansomwareCampaignUse", "")).lower() == "known" else 0,
                  summary=str(c.get("summary") or "")[:400], affected=st.jdump(affected), eol=eol["text"],
                  priority=prio, reasons=st.jdump(reasons), caveat=caveat, last_seen=ts)
    if rec is None:
        conn.execute(f"INSERT INTO vulns (asset_id, cve, product, status, first_seen, history, {', '.join(fields)}) VALUES "
                     f"(?, ?, ?, 'open', ?, ?, {', '.join('?' * len(fields))})",
                     (a["id"], c["id"], sw["product"], ts,
                      st.jdump([{"ts": ts, "text": f"detected ({conf}): {sw.get('name')} {sw['version']}"
                                 + (f" in {affected.get('range')}" if affected.get("range") else "")}]),
                      *fields.values()))
        res["new"] += 1
    else:
        hist = rec["history"]
        if rec["confidence"] != conf:
            hist = _hist(hist, ts, f"confidence {rec['confidence']} -> {conf} ({sw['source_kind']} source)")
        if rec["version"] != sw["version"]:
            hist = _hist(hist, ts, f"version {rec['version']} -> {sw['version']} (still inside the affected range)")
        status = rec["status"]
        if status in ("verified_fixed",):
            status = "open"
            hist = _hist(hist, ts, f"seen again at an affected version ({sw['version']}) - reopened")
        elif status == "remediation_pending":
            status = "still_vulnerable"
            hist = _hist(hist, ts, f"remediation NOT effective: still {sw['version']} (inside {affected.get('range', '?')})")
            res["still_vulnerable"] += 1
        conn.execute(f"UPDATE vulns SET status = ?, history = ?, {', '.join(k + ' = ?' for k in fields)} WHERE id = ?",
                     (status, hist, *fields.values(), rec["id"]))
    for ref in c.get("refs") or []:
        conn.execute("INSERT INTO cve_refs (cve, url, source, tags, fetched) VALUES (?, ?, ?, ?, ?) ON CONFLICT(cve, url) "
                     "DO UPDATE SET tags = excluded.tags, source = excluded.source, fetched = excluded.fetched",
                     (c["id"], ref["url"], ref.get("source", ""), st.jdump(ref.get("tags") or []), ts))
    if conf != "unverified":
        res["matches"] += 1


def _verify(conn, a, seen_products, ts, res) -> None:
    """Records of this asset whose product was observed this time at a version OUTSIDE the affected range are
    fixed - verified by observation, not by assumption. Unobserved products change nothing."""
    for rec in st.rows(conn, "SELECT * FROM vulns WHERE asset_id = ? AND status IN ('open', 'remediation_pending', "
                             "'still_vulnerable') AND confidence != 'unverified'", (a["id"],)):
        obs = seen_products.get((rec["vendor"], rec["product"]))
        if not obs:
            if rec["status"] == "remediation_pending" and rec["last_seen"] != ts:
                continue                                # not re-checked yet: stays pending, nothing claimed
            continue
        aff = st.jload(rec["affected"], {})
        if any(_in_affected(o["version"], aff) for o in obs):
            continue
        vers = ", ".join(sorted({o["version"] for o in obs}))
        conn.execute("UPDATE vulns SET status = 'verified_fixed', verified_at = ?, history = ? WHERE id = ?",
                     (ts, _hist(rec["history"], ts, f"VERIFIED FIXED: now {vers} - outside {aff.get('range', 'the affected range')}"
                                + (" (after the remediation)" if rec["status"] == "remediation_pending" else
                                   " (the version changed)")), rec["id"]))
        res["fixed"] += 1


# ---------------------------------------------------------------- operator actions + views
def mark_remediated(vid: int, note: str, path: Optional[str] = None) -> Dict[str, Any]:
    if len((note or "").strip()) < 3:
        raise VulnError("say what was done (e.g. 'updated nginx to 1.24.0') - kept with the record")
    ts = st.now_iso()
    with st.Store(path) as conn:
        rec = st.one(conn, "SELECT * FROM vulns WHERE id = ?", (int(vid),))
        if not rec:
            raise VulnError(f"record #{vid} does not exist")
        conn.execute("UPDATE vulns SET status = 'remediation_pending', remediated_at = ?, note = ?, history = ? WHERE id = ?",
                     (ts, note.strip()[:300], _hist(rec["history"], ts, f"marked remediated by {ns._audit_actor()}: "
                                                                          f"{note.strip()} - awaiting verification by a later "
                                                                          "assessment"), int(vid)))
    ns.audit_log("vulnerability marked remediated", target=f"{rec['cve']} on asset #{rec['asset_id']}", method="vuln-intel-2",
                 command="awaiting verification", ok=True, detail=note.strip()[:200])
    return get(vid, path)


def set_status(vid: int, status: str, note: str = "", path: Optional[str] = None) -> Dict[str, Any]:
    if status not in ("open", "accepted_risk", "false_positive", "not_applicable"):
        raise VulnError("status must be open, accepted_risk, false_positive or not_applicable "
                        "(fixed is only set by a verifying assessment)")
    if status != "open" and len((note or "").strip()) < 3:
        raise VulnError("a reason is required")
    ts = st.now_iso()
    with st.Store(path) as conn:
        rec = st.one(conn, "SELECT * FROM vulns WHERE id = ?", (int(vid),))
        if not rec:
            raise VulnError(f"record #{vid} does not exist")
        conn.execute("UPDATE vulns SET status = ?, note = ?, history = ? WHERE id = ?",
                     (status, (note or "").strip()[:300],
                      _hist(rec["history"], ts, f"{status.replace('_', ' ')} by {ns._audit_actor()}" +
                            (f": {note.strip()}" if note else "")), int(vid)))
    ns.audit_log(f"vulnerability {status.replace('_', ' ')}", target=f"{rec['cve']} on asset #{rec['asset_id']}",
                 method="vuln-intel-2", command=status, ok=True, detail=(note or "")[:200])
    return get(vid, path)


def references(conn, cve: str) -> List[Dict[str, Any]]:
    """Where the fix for a CVE is written down - the NVD's references tagged Vendor Advisory / Patch / ...,
    most useful first. Empty when the CVE came from a feed without references."""
    rs = st.rows(conn, "SELECT url, source, tags FROM cve_refs WHERE cve = ?", (cve,))
    for r in rs:
        r["tags"] = st.jload(r["tags"], [])
    order = getattr(ns, "NVD_REF_TAGS", ["Vendor Advisory", "Patch"])
    rs.sort(key=lambda r: min([order.index(t) for t in r["tags"] if t in order] or [99]))
    return rs


def recommendation(r: Dict[str, Any], refs: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, str]]:
    """What to do about one record, each step with the source that says so. Nothing is invented: a step appears
    only when CISA, the NVD's affected range, a vendor reference, lifecycle data or the evidence itself backs it."""
    steps: List[Dict[str, str]] = []
    aff = r.get("affected") if isinstance(r.get("affected"), dict) else st.jload(r.get("affected") or "{}", {})
    name = r.get("name") or r.get("product") or "the software"
    if r.get("confidence") == "unverified":
        steps.append({"step": f"Confirm which version of {name} this device really runs (ADD VERSION) - the match is "
                              "unverified, so nothing below may apply", "source": "NetScout evidence"})
    if r.get("kev_action"):
        steps.append({"step": str(r["kev_action"]), "source": "CISA KEV required action"
                      + (f" (listed {r['kev_added']})" if r.get("kev_added") else "")})
    if aff.get("end_excl"):
        steps.append({"step": f"Update {name} to {aff['end_excl']} or later - the first version outside the affected range",
                      "source": "NVD affected range"})
    elif aff.get("end_incl"):
        steps.append({"step": f"Update {name} to a version after {aff['end_incl']} (the last affected version)",
                      "source": "NVD affected range"})
    elif aff.get("exact"):
        steps.append({"step": f"{name} {aff['exact']} itself is listed - update to a newer release from the vendor",
                      "source": "NVD affected range"})
    for ref in (refs or [])[:3]:
        tags = [t for t in ref.get("tags") or [] if t in ("Vendor Advisory", "Patch", "Mitigation")]
        if tags:
            steps.append({"step": f"Read the {tags[0].lower()}: {ref['url']}", "source": "NVD reference"
                          + (f" ({ref['source']})" if ref.get("source") else "")})
    if str(r.get("eol") or "").startswith("END OF LIFE"):
        steps.append({"step": f"Plan the move to a supported release line - {r['eol'].split(' - source')[0].lower()}: "
                              "it receives no security fixes", "source": "lifecycle data"})
    if r.get("caveat"):
        steps.append({"step": "Check the installed package version on the device itself - " + r["caveat"],
                      "source": "NetScout evidence"})
    if r.get("status") == "remediation_pending":
        steps.append({"step": "Run ASSESS again after the update - the fix counts only when a fixed version is seen",
                      "source": "NetScout verification"})
    return steps


def get(vid: int, path: Optional[str] = None) -> Dict[str, Any]:
    with st.Store(path) as conn:
        r = st.one(conn, "SELECT v.*, a.last_ip, a.last_mac, a.name AS asset_name FROM vulns v LEFT JOIN assets a ON "
                         "a.id = v.asset_id WHERE v.id = ?", (int(vid),))
        refs = references(conn, r["cve"]) if r else []
    if r:
        for k, d in (("history", []), ("reasons", []), ("affected", {})):
            r[k] = st.jload(r[k], d)
        r["refs"] = refs
        r["recommendation"] = recommendation(r, refs)
    return r or {}


def worklist(include_closed: bool = False, status: str = "", path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Records by priority (highest first), each with its reasons."""
    q = "SELECT v.*, a.last_ip, a.last_mac, a.name AS asset_name FROM vulns v LEFT JOIN assets a ON a.id = v.asset_id"
    args: Tuple[Any, ...] = ()
    if status:
        q += " WHERE v.status = ?"
        args = (status,)
    elif not include_closed:
        q += f" WHERE v.status NOT IN ({', '.join('?' * len(CLOSED))})"
        args = CLOSED
    with st.Store(path) as conn:
        rs = st.rows(conn, q + " ORDER BY v.priority DESC, v.kev DESC, v.cvss DESC", args)
    for r in rs:
        r["reasons"] = st.jload(r["reasons"], [])
        r["history"] = st.jload(r["history"], [])
    return rs


def summary(path: Optional[str] = None) -> Dict[str, Any]:
    with st.Store(path) as conn:
        by = {r["status"]: r["n"] for r in st.rows(conn, "SELECT status, count(*) AS n FROM vulns GROUP BY status")}
        conf = {r["confidence"]: r["n"] for r in st.rows(conn, "SELECT confidence, count(*) AS n FROM vulns WHERE status "
                                                                "NOT IN ('verified_fixed', 'false_positive', 'not_applicable') "
                                                                "GROUP BY confidence")}
        kev = conn.execute("SELECT count(*) FROM vulns WHERE kev = 1 AND status NOT IN ('verified_fixed', 'false_positive', "
                           "'not_applicable')").fetchone()[0]
        last = st.one(conn, "SELECT * FROM vuln_runs ORDER BY id DESC LIMIT 1")
        eol_n = conn.execute("SELECT count(*) FROM eol_data").fetchone()[0]
    return {"by_status": by, "by_confidence": conf, "kev_open": kev, "last_run": last, "eol_entries": eol_n}


EXPORT_FIELDS = ("id", "priority", "status", "confidence", "severity", "cvss", "kev", "cve", "name", "version", "asset_id",
                 "last_ip", "last_mac", "asset_name", "eol", "first_seen", "last_seen", "remediated_at", "verified_at",
                 "version_source", "caveat", "note")


def export(dest: str, fmt: str = "csv", include_closed: bool = True, path: Optional[str] = None) -> Dict[str, Any]:
    """Write the records to CSV or JSON (with generation time, scope and limitations). No secrets exist in them."""
    rows = worklist(include_closed=include_closed, path=path)
    meta = {"generated": st.now_iso(), "tool": f"NetScout {ns.VERSION}", "records": len(rows),
            "scope": "every asset in the NetScout 4.0 asset store", "limitations": [
                "Versions from banners are 'possible' at most; distributions back-port fixes without changing them.",
                "End-of-life status only where lifecycle data was imported.",
                "CVE data from the NVD/CISA cache at the time of the last assessment."]}
    if fmt == "json":
        ns.durable_write_json(dest, {"meta": meta, "records": [dict({k: r.get(k) for k in EXPORT_FIELDS},
                                                                    reasons=r["reasons"], history=r["history"])
                                                               for r in rows]}, private=True)
    else:
        tmp = dest + ".tmp"
        with open(tmp, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow([f"# NetScout {ns.VERSION} vulnerability export - generated {meta['generated']} - {len(rows)} records"])
            w.writerow(EXPORT_FIELDS + ("reasons",))
            for r in rows:
                w.writerow([_csv_safe(r.get(k)) for k in EXPORT_FIELDS] + [_csv_safe("; ".join(r["reasons"]))])
        os.replace(tmp, dest)
        try:
            os.chmod(dest, 0o600)
        except OSError:
            pass
    ns.audit_log("vulnerabilities exported", target=os.path.basename(dest), method=fmt, command=f"{len(rows)} records", ok=True)
    return meta


def _csv_safe(v: Any) -> Any:
    """Spreadsheet formula injection guard: a cell starting with = + - @ is prefixed with a quote."""
    if isinstance(v, str) and v[:1] in ("=", "+", "-", "@"):
        return "'" + v
    return v
