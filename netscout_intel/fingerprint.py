"""NetScout 4.0 - device fingerprinting with an evidence ledger.

What a device IS (type, vendor, model, operating system, name) is an INFERENCE, kept apart from what was
OBSERVED (the observations table). Every inference carries:
  * a confidence (0..1) and a level - high (>= 0.8), medium (>= 0.5) or low,
  * the evidence behind it - each item with its source (mdns, smb, ttl, oui-database...), what it said and
    how much it weighs - including evidence that points the OTHER way, so conflicts are visible,
  * when it was first and last supported, and by which scan job.
Unknown stays unknown: with no evidence there is no inference, never a guess dressed up as one.

Manual corrections (an operator saying "this is the reception printer, model X") take precedence for display,
are attributed and dated, require a reason, and never delete or alter the evidence underneath - the latest
scan's verdict stays visible next to the correction, and a strong disagreement is flagged.

Nothing here sends a packet: fingerprints are built only from what scans already observed. The deeper,
still read-only identification (devices identifying themselves over their own APIs) happens only in a
DEEP scan the operator chose.
"""
from __future__ import annotations

import datetime
import re
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

import netscout as ns

from netscout_intel import store as st

ATTRS = ("type", "vendor", "model", "os", "name")
ATTR_LABEL = {"type": "Type", "vendor": "Vendor", "model": "Model", "os": "Operating system", "name": "Name"}
HIGH, MEDIUM = 0.8, 0.5

# how much one source is worth when it states an attribute
W_STATED = 0.9          # the device said so itself (UPnP, SMB, IPP, SNMP, its own API)
W_ANNOUNCED = 0.85      # announced over a discovery protocol (mDNS/Bonjour, WS-Discovery)
W_DNS = 0.7             # a DNS record about it (may be stale)
W_OUI = 0.6             # the MAC prefix's registered owner
W_OUI_CHIP = 0.35       # ...when that owner makes network chips, not devices
W_PAGE = 0.5            # a web page title
W_KEYWORD = 0.45        # a word in its name
W_TTL = 0.3             # the TTL of its replies (changed by routers and configurable)


def level(conf: float) -> str:
    if conf <= 0:
        return "unknown"
    return "high" if conf >= HIGH else "medium" if conf >= MEDIUM else "low"


def combine(weights: List[float]) -> float:
    """Independent agreeing signals: 1 - product of their misses (capped at 0.99)."""
    miss = 1.0
    for w in weights:
        miss *= (1.0 - max(0.0, min(1.0, float(w))))
    return round(min(0.99, 1.0 - miss), 2)


def _same(a: Any, b: Any) -> bool:
    a, b = str(a or "").strip().lower(), str(b or "").strip().lower()
    return bool(a) and bool(b) and (a == b or a in b or b in a)


_REASON_SOURCES = (("gateway", "routing"), ("identified itself via", "device-api"), ("open port", "tcp-connect"),
                   ("made by", "oui-database"), ("smb", "smb"),
                   ("windows", "smb"), ("bonjour", "mdns"), ("mdns", "mdns"), ("ws-discovery", "wsd"),
                   ("upnp", "upnp"), ("snmp", "snmp"), ("ipp", "ipp"), ("port", "tcp-connect"),
                   ("hostname", "name"), ("name", "name"), ("maker", "oui-database"), ("mac", "oui-database"),
                   ("ttl", "ttl"), ("web", "http"), ("http", "http"), ("title", "http"))


def _source_of_reason(reason: str) -> str:
    r = (reason or "").lower()
    for word, src in _REASON_SOURCES:
        if word in r:
            return src
    return "engine"


def _top_ident(d: Dict[str, Any]) -> Dict[str, Any]:
    ids = [i for i in (d.get("idents") or []) if isinstance(i, dict)]
    return max(ids, key=lambda i: float(i.get("strength") or 0)) if ids else {}


# ---------------------------------------------------------------- inference from one scan's device record
# ---------------------------------------------------------------- 4.1: service evidence
# What a device's own services say about it: its SSH banner, its web server's header and page title, the
# names in its TLS certificate, its DHCP request. Each is a hint, never proof - banners can be changed,
# certificates re-issued, DHCP clients swapped - so each carries a modest weight, and service evidence never
# lifts a verdict to "high" unless a strong signal of another kind already backs it (SERVICE_CAP).
# Types use the engine's own kinds (Router, Network, Server, Camera, Printer, IoT, ...).
SERVICE_CAP = 0.74
SERVICE_SOURCES = ("ssh", "http", "tls", "dhcp")
DHCP_EVIDENCE_DAYS = 30                  # a DHCP request older than this no longer speaks for the device
SSH_HINTS = [
    (r"OpenSSH_[\w.]+[ -]Ubuntu", "os", "Ubuntu Linux", 0.6), (r"Raspbian", "os", "Raspberry Pi OS", 0.6),
    (r"OpenSSH_[\w.]+[ -]Debian", "os", "Debian Linux", 0.6), (r"FreeBSD", "os", "FreeBSD", 0.6),
    (r"OpenSSH_for_Windows", "os", "Windows", 0.6), (r"ROSSSH", "os", "MikroTik RouterOS", 0.65),
    (r"ROSSSH", "vendor", "MikroTik", 0.55), (r"^SSH-[\d.]+-Cisco", "vendor", "Cisco", 0.55),
    (r"^SSH-[\d.]+-Cisco", "type", "Network", 0.45), (r"(?i)dropbear", "os", "Embedded Linux", 0.4),
    (r"(?i)HUAWEI", "vendor", "Huawei", 0.5), (r"(?i)Comware", "vendor", "HPE", 0.5),
]
HTTP_SERVER_HINTS = [
    (r"Microsoft-IIS", "os", "Windows", 0.55), (r"\(Ubuntu\)", "os", "Ubuntu Linux", 0.5),
    (r"\(Debian\)", "os", "Debian Linux", 0.5), (r"\(Win(?:64|32)\)", "os", "Windows", 0.5),
    (r"\((?:CentOS|Red Hat|Rocky|AlmaLinux)", "os", "Linux (Red Hat family)", 0.5),
    (r"(?i)GoAhead|^Boa/|mini_httpd|uc-httpd|thttpd|Hikvision-Webs|DNVRS-Webs", "type", "IoT", 0.35),
    (r"(?i)RouterOS|MikroTik", "vendor", "MikroTik", 0.55),
]
TITLE_HINTS = [
    (r"(?i)RouterOS", "vendor", "MikroTik", 0.5), (r"(?i)RouterOS", "type", "Router", 0.45),
    (r"(?i)Synology|DiskStation", "vendor", "Synology", 0.55), (r"(?i)Synology|DiskStation", "type", "Server", 0.5),
    (r"(?i)QNAP|Turbo NAS", "vendor", "QNAP", 0.55), (r"(?i)QNAP|Turbo NAS", "type", "Server", 0.5),
    (r"(?i)UniFi", "vendor", "Ubiquiti", 0.5), (r"(?i)FRITZ!Box", "vendor", "AVM", 0.55),
    (r"(?i)FRITZ!Box", "type", "Router", 0.5), (r"(?i)pfSense|OPNsense|FortiGate|Sophos", "type", "Network", 0.5),
    (r"(?i)FortiGate", "vendor", "Fortinet", 0.5), (r"(?i)Proxmox Virtual Environment", "type", "Server", 0.55),
    (r"(?i)VMware ESXi", "type", "Server", 0.55), (r"(?i)VMware ESXi", "vendor", "VMware", 0.55),
    (r"(?i)LaserJet|OfficeJet|EPSON|Brother|Kyocera|Xerox|Canon .*Printer", "type", "Printer", 0.45),
    (r"(?i)Hikvision|DAHUA|Network Camera|\bNVR\b|\bDVR\b", "type", "Camera", 0.45),
    (r"(?i)iDRAC", "vendor", "Dell", 0.55), (r"(?i)iDRAC|\biLO\b|IPMI|Supermicro", "type", "Server", 0.5),
]
CERT_HINTS = [
    (r"(?i)synology", "vendor", "Synology", 0.45), (r"(?i)qnap", "vendor", "QNAP", 0.45),
    (r"(?i)ubiquiti|unifi", "vendor", "Ubiquiti", 0.45), (r"(?i)fortinet|fortigate", "vendor", "Fortinet", 0.45),
    (r"(?i)sophos", "vendor", "Sophos", 0.45), (r"(?i)mikrotik", "vendor", "MikroTik", 0.45),
    (r"(?i)idrac|dell inc", "vendor", "Dell", 0.4), (r"(?i)hewlett|\bhpe\b|\bilo\b", "vendor", "HPE", 0.4),
    (r"(?i)vmware", "vendor", "VMware", 0.45), (r"(?i)hikvision", "vendor", "Hikvision", 0.45),
    (r"(?i)axis communications", "vendor", "Axis", 0.4), (r"(?i)proxmox", "type", "Server", 0.45),
]
DHCP_VENDOR_HINTS = [
    (r"^MSFT 5\.0", "os", "Windows", 0.6), (r"^android-dhcp", "os", "Android", 0.65),
    (r"^dhcpcd", "os", "Linux", 0.4), (r"^udhcp", "os", "Embedded Linux", 0.4),
]
DHCP_PARAM_HINTS = {                     # option 55 (parameter request list) patterns, family level only
    "1,3,6,15,31,33,43,44,46,47,119,121,249,252": ("os", "Windows", 0.5),
    "1,121,3,6,15,108,114,119,252,95,44,46": ("os", "macOS", 0.5),
    "1,121,3,6,15,108,114,119,252": ("os", "iOS / iPadOS", 0.45),
}
_VENDOR_ALIAS = {"hpe": "hewlett packard", "hp": "hewlett packard", "hewlett packard enterprise": "hewlett packard",
                 "hewlett-packard": "hewlett packard", "routerboard": "mikrotik", "routerboard.com": "mikrotik"}
_EMBEDDED_KINDS = {"Camera", "Printer", "TV/Media", "Network", "Router", "IoT"}
_UNIX_LIKE = {"linux", "macos", "ios", "android", "bsd"}
_OS_GENERIC = {"unix-like", "windows", "network gear", "linux"}      # family-level verdicts a hint may refine


def _os_family(v: Any) -> str:
    t = str(v or "").strip().lower()
    if t in ("unix-like", "network gear"):
        return t
    if "windows" in t:
        return "windows"
    if re.search(r"routeros|junos|fortios|ios[ -]?xe|cisco ios|nx-os|comware|\bvrp\b", t):
        return "netos"
    if re.search(r"mac ?os|os x|darwin", t):
        return "macos"
    if re.search(r"\bios\b|ipados", t):
        return "ios"
    if "android" in t:
        return "android"
    if "bsd" in t:
        return "bsd"
    if re.search(r"linux|ubuntu|debian|raspbian|raspberry pi os|red hat|centos|fedora|suse|alma|rocky", t):
        return "linux"
    return t


def _agrees(attr: str, hint: str, cur: Any) -> bool:
    if attr == "os":
        fh, fc = _os_family(hint), _os_family(cur)
        return (fh == fc or (fc == "unix-like" and fh in _UNIX_LIKE) or (fc == "network gear" and fh == "netos")
                or _same(hint, cur))
    if attr == "vendor":
        k = lambda v: _VENDOR_ALIAS.get(str(v or "").strip().lower().rstrip("."), str(v or "").strip().lower())
        return _same(k(hint), k(cur)) or _same(hint, cur)
    if attr == "type":
        fam = getattr(ns, "_family", lambda x: x)
        return fam(hint) == fam(cur) or (hint == "IoT" and cur in _EMBEDDED_KINDS) or _same(hint, cur)
    return _same(hint, cur)


def _ssh_banner(d: Dict[str, Any]) -> str:
    b = d.get("ssh")
    return b[:160] if isinstance(b, str) and b.startswith("SSH-") else ""


def service_hints(d: Dict[str, Any]) -> List[Tuple[str, str, str, str, float]]:
    """(attr, value, source, detail, weight) from the device's own services - the 4.1 evidence sources."""
    out: List[Tuple[str, str, str, str, float]] = []
    ssh = _ssh_banner(d)
    for rx, attr, val, w in SSH_HINTS if ssh else []:
        if re.search(rx, ssh):
            out.append((attr, val, "ssh", f"its SSH banner says '{ssh[:80]}'", w))
    web = d.get("http") if isinstance(d.get("http"), dict) else {}
    srv, title = str(web.get("server") or ""), str(web.get("title") or "")
    for rx, attr, val, w in HTTP_SERVER_HINTS if srv else []:
        if re.search(rx, srv):
            out.append((attr, val, "http", f"its web server calls itself '{srv[:60]}'", w))
    for rx, attr, val, w in TITLE_HINTS if title else []:
        if re.search(rx, title):
            out.append((attr, val, "http", f"its web page title is '{title[:60]}'", w))
    tls = d.get("tls") if isinstance(d.get("tls"), dict) else {}
    names = " / ".join(x for x in (str(tls.get("subject") or ""), str(tls.get("issuer") or "")) if x)
    for rx, attr, val, w in CERT_HINTS if names else []:
        if re.search(rx, names):
            out.append((attr, val, "tls", f"its TLS certificate names '{names[:80]}'"
                        + (" (self-signed)" if tls.get("self_signed") else ""), w))
    dh = d.get("dhcp") if isinstance(d.get("dhcp"), dict) else {}
    vc, params = str(dh.get("vendor_class") or ""), str(dh.get("params") or "")
    for rx, attr, val, w in DHCP_VENDOR_HINTS if vc else []:
        if re.search(rx, vc):
            out.append((attr, val, "dhcp", f"its DHCP request names its client '{vc[:50]}'", w))
    if params in DHCP_PARAM_HINTS:
        attr, val, w = DHCP_PARAM_HINTS[params]
        out.append((attr, val, "dhcp", f"its DHCP request asks for options {params[:60]} (the {val} pattern)", w))
    return out


def _score(ev: List[Dict[str, Any]]) -> float:
    conf = combine([e["weight"] for e in ev if not e["against"]])
    conf = max(0.0, conf - 0.5 * max([0.0] + [e["weight"] - 0.5 for e in ev if e["against"]]))
    strong_other = any(not e["against"] and e["weight"] >= 0.5 and e.get("source") not in SERVICE_SOURCES for e in ev)
    return round(conf if strong_other else min(conf, SERVICE_CAP), 2)


def _merge_hints(out: Dict[str, Dict[str, Any]], hints: List[Tuple[str, str, str, str, float]],
                 refine: bool = True) -> None:
    """Service evidence supports or contradicts a verdict; where nothing else knows the attribute it may propose
    one, and a family-level OS verdict ("Unix-like" from the TTL) may be refined to the specific OS it names.
    Never "high" on service evidence alone."""
    by_attr: Dict[str, List[Tuple[str, str, str, str, float]]] = {}
    for h in hints:
        by_attr.setdefault(h[0], []).append(h)
    for attr, hs in by_attr.items():
        cur = out.get(attr)
        if cur:
            fresh = []
            for _a, val, src, detail, w in hs:
                agree = _agrees(attr, val, cur["value"])
                fresh.append({"source": src, "detail": detail + ("" if agree else f" (suggests {val})"),
                              "weight": w, "against": not agree})
            cur["evidence"].extend(fresh)
            agreeing = {h[1] for h, e in zip(hs, fresh) if not e["against"]}
            if (refine and attr == "os" and str(cur["value"]).strip().lower() in _OS_GENERIC and len(agreeing) == 1
                    and not any(e["against"] for e in fresh)):
                specific = next(iter(agreeing))
                if _os_family(specific) != str(cur["value"]).strip().lower():
                    cur["value"] = specific                # "Unix-like" (TTL) -> "Ubuntu Linux" (its SSH banner)
                    cur["method"] = str(cur.get("method") or "os sources") + " + service evidence"
            cur["confidence"] = _score(cur["evidence"])
            continue
        votes: Dict[str, List[float]] = {}
        for _a, val, _s, _d, w in hs:
            votes.setdefault(val, []).append(w)
        best = max(votes, key=lambda v: combine(votes[v]))
        ev = [{"source": src, "detail": detail + ("" if _agrees(attr, val, best) else f" (suggests {val})"),
               "weight": w, "against": not _agrees(attr, val, best)} for _a, val, src, detail, w in hs]
        conf = _score(ev)
        if conf > 0:
            out[attr] = {"value": best, "confidence": conf,
                         "method": "service evidence (SSH / HTTP / TLS / DHCP - hints, not proof)", "evidence": ev}


def record_service_evidence(conn: sqlite3.Connection, aid: int, d: Dict[str, Any], ts: Optional[str] = None) -> List[str]:
    """Evidence heard on its own (a DHCP request between scans): it may SUPPORT or CONTRADICT the current
    verdict, or fill an attribute nobody knows yet - it never replaces a verdict (weak evidence must not
    overwrite stronger). Returns the attributes it touched."""
    ts = ts or st.now_iso()
    touched = []
    hints = service_hints(d)
    by_attr: Dict[str, List[Tuple[str, str, str, str, float]]] = {}
    for h in hints:
        by_attr.setdefault(h[0], []).append(h)
    for attr, hs in by_attr.items():
        cur = st.one(conn, "SELECT * FROM inferences WHERE asset_id = ? AND attr = ? AND current = 1", (aid, attr))
        if cur:
            inf = {"value": cur["value"], "confidence": cur["confidence"], "evidence": st.jload(cur["evidence"], [])}
            known = {(e.get("source"), e.get("detail")) for e in inf["evidence"]}
            _merge_hints({attr: inf}, [h for h in hs if (h[2], h[3]) not in known
                                       and (h[2], h[3] + f" (suggests {h[1]})") not in known], refine=False)
            conn.execute("UPDATE inferences SET confidence = ?, evidence = ?, last_seen = ? WHERE id = ?",
                         (inf["confidence"], st.jdump(inf["evidence"]), ts, cur["id"]))
        else:
            new: Dict[str, Dict[str, Any]] = {}
            _merge_hints(new, hs)
            if attr not in new:
                continue
            inf = new[attr]
            conn.execute("INSERT INTO inferences (asset_id, attr, value, confidence, method, evidence, first_seen, "
                         "last_seen, times, current, first_job, last_job) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 1, NULL, NULL)",
                         (aid, attr, inf["value"], inf["confidence"], inf["method"], st.jdump(inf["evidence"]), ts, ts))
        touched.append(attr)
    return touched


def infer(d: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """{attr: {"value", "confidence", "method", "evidence": [{source, detail, weight, against}]}} from one
    identified device record. Attributes without evidence are simply absent."""
    out: Dict[str, Dict[str, Any]] = {}
    up = d.get("upnp") if isinstance(d.get("upnp"), dict) else {}
    web = d.get("http") if isinstance(d.get("http"), dict) else {}
    smb = d.get("smb") if isinstance(d.get("smb"), dict) else {}
    prt = d.get("printer") if isinstance(d.get("printer"), dict) else {}
    snmp = d.get("snmp") if isinstance(d.get("snmp"), dict) else {}
    top = _top_ident(d)

    # ---- type: the engine's verdict and its independent signals, for AND against
    kind = str(d.get("type") or "")
    if kind and kind != "Unknown":
        raw = d.get("type_evidence") or []
        ev = []
        fam = ns._family(kind) if hasattr(ns, "_family") else kind
        for e in raw:
            k, w, r = (e.get("kind"), e.get("weight"), e.get("reason")) if isinstance(e, dict) else (e[0], e[1], e[2])
            against = (ns._family(k) if hasattr(ns, "_family") else k) != fam
            ev.append({"source": _source_of_reason(r), "detail": f"{r}" + (f" (suggests {k})" if against else ""),
                       "weight": round(float(w), 2), "against": against})
        if not ev:                                         # an older record: only the engine's summary survives
            ev = [{"source": _source_of_reason(r), "detail": r, "weight": 0.0, "against": r.startswith("but:")}
                  for r in (d.get("evidence") or [])]
        conf = max(0.0, min(0.99, float(d.get("confidence") or 0) / 100.0))
        if conf > 0:
            out["type"] = {"value": kind, "confidence": round(conf, 2), "method": "type signals (engine)",
                           "evidence": ev}

    # ---- vendor
    brand = str(d.get("brand") or "").strip()
    oui = str(d.get("vendor") or "").strip()
    value = brand or oui
    if value and value.lower() not in ("unknown", "-"):
        ev = []
        for src, said, w, what in (("device-api", top.get("vendor"), W_STATED, f"identified itself via {top.get('source', '')}"),
                                   ("upnp", up.get("brand"), W_STATED, "UPnP description names its maker"),
                                   ("ipp", prt.get("maker"), W_STATED, "the printer reports its maker over IPP"),
                                   ("mdns", d.get("mdns_model"), W_ANNOUNCED, "Bonjour/mDNS model record")):
            if said and _same(said, value):
                ev.append({"source": src, "detail": f"{what}: {said}", "weight": w, "against": False})
        try:
            ent_brand, _ent_os = ns.snmp_enterprise(snmp.get("sysobjectid"))
        except Exception:
            ent_brand = ""
        if ent_brand and _same(ent_brand, value):
            ev.append({"source": "snmp", "detail": f"SNMP enterprise number belongs to {ent_brand}",
                       "weight": W_STATED, "against": False})
        if oui:
            chip = bool(ns.CHIP_VENDOR_RX.search(oui))
            if _same(oui, value):
                ev.append({"source": "oui-database", "detail": f"MAC prefix registered to {oui}"
                           + (" (a network-chip maker - not necessarily the device's maker)" if chip else ""),
                           "weight": W_OUI_CHIP if chip else W_OUI, "against": False})
            elif chip:
                ev.append({"source": "oui-database", "detail": f"MAC prefix registered to {oui} - the network chip "
                           "inside it, not the device's maker", "weight": 0.0, "against": False})
            else:
                ev.append({"source": "oui-database", "detail": f"MAC prefix registered to {oui} (suggests {oui})",
                           "weight": W_OUI, "against": True})
        if not any(not e["against"] and e["weight"] > 0 for e in ev):
            ev.append({"source": "name", "detail": f"'{value}' recognised in its names / announcements",
                       "weight": W_KEYWORD, "against": False})
        conf = combine([e["weight"] for e in ev if not e["against"]])
        conf = max(0.0, conf - 0.5 * max([0.0] + [e["weight"] - 0.5 for e in ev if e["against"]]))
        out["vendor"] = {"value": value, "confidence": round(conf, 2), "method": "vendor sources", "evidence": ev}

    # ---- model
    model = str(d.get("model") or "").strip()
    if not model and top.get("model") and float(top.get("strength") or 0) >= 0.88:
        model = str(top["model"])
    if not model and prt.get("model"):
        model = str(prt["model"])
    if model:
        ev = []
        for src, said, w, what in (("device-api", top.get("model") or top.get("label"), W_STATED,
                                    f"identified itself via {top.get('source', '')}"),
                                   ("upnp", up.get("model"), W_STATED, "UPnP description"),
                                   ("ipp", prt.get("model"), W_STATED, "printer's own make-and-model (IPP)"),
                                   ("mdns", d.get("mdns_model"), W_ANNOUNCED, "Bonjour/mDNS model record"),
                                   ("wsd", d.get("wsd_model"), W_ANNOUNCED, "WS-Discovery model"),
                                   ("http", web.get("title"), W_PAGE, "its web page title")):
            if said and _same(said, model):
                ev.append({"source": src, "detail": f"{what}: {said}", "weight": w, "against": False})
        descr = str(snmp.get("sysdescr") or d.get("snmp_descr") or "")
        if descr and model.lower() in descr.lower():
            ev.append({"source": "snmp", "detail": "named in its SNMP sysDescr", "weight": W_STATED, "against": False})
        if not ev:
            ev.append({"source": "engine", "detail": "taken from the device's own description", "weight": W_PAGE,
                       "against": False})
        out["model"] = {"value": model, "confidence": combine([e["weight"] for e in ev]), "method": "model sources",
                        "evidence": ev}

    # ---- operating system
    osv = str(d.get("os") or "").strip()
    v5 = d.get("os_verdict") if isinstance(d.get("os_verdict"), dict) and d["os_verdict"].get("evidence") else None
    if v5:
        # 5.0: netscout_intel.osprobe already correlated every OS clue (TTL, TCP stack, SMB, services, the device's
        # own announcements), each source counted once - recorded as it is, contrary clues included. A conflict
        # is recorded as such, never as the stronger side.
        st5 = v5.get("status")
        conf = float(v5.get("confidence") or 0.0)
        out["os"] = {"value": str(v5.get("display") or osv)[:80],
                     "confidence": round(min(conf, 0.3) if st5 in ("conflicting", "unknown") else conf, 2),
                     "method": f"OS correlation ({st5}; " + ", ".join(v5.get("classes") or []) + ")",
                     "evidence": [{"source": str(e.get("class") or e.get("source") or "os"),
                                   "detail": str(e.get("detail") or "")[:200], "weight": float(e.get("confidence") or 0),
                                   "against": bool(e.get("against"))} for e in v5["evidence"]]}
    elif osv:
        ev = []
        if smb.get("os") and _same(smb["os"], osv):
            ev.append({"source": "smb", "detail": f"Windows reported its version over SMB: {smb['os']}",
                       "weight": W_STATED, "against": False})
        if top.get("os") and _same(top["os"], osv):
            ev.append({"source": "device-api", "detail": f"identified itself via {top.get('source', '')}: {top['os']}",
                       "weight": 0.8, "against": False})
        try:
            _b, ent_os = ns.snmp_enterprise(snmp.get("sysobjectid"))
        except Exception:
            ent_os = ""
        if ent_os and _same(ent_os, osv):
            ev.append({"source": "snmp", "detail": f"SNMP agent type indicates {ent_os}", "weight": 0.7, "against": False})
        ttl = d.get("ttl")
        if ttl:
            fam = "Unix-like" if ttl <= 64 else "Windows" if ttl <= 128 else "Network gear"
            agrees = _same(fam, osv) or (fam == "Windows" and "windows" in osv.lower()) or \
                (fam == "Unix-like" and re.search(r"(?i)linux|mac|ios|unix|android|bsd", osv))
            ev.append({"source": "ttl", "detail": f"reply TTL {ttl} suggests the {fam} family (TTLs can be changed "
                       "and routers lower them)" + ("" if agrees else f" (suggests {fam})"),
                       "weight": W_TTL, "against": not agrees})
        if ev:
            conf = combine([e["weight"] for e in ev if not e["against"]])
            conf = max(0.0, conf - 0.5 * max([0.0] + [e["weight"] - 0.5 for e in ev if e["against"]]))
            if conf > 0:
                out["os"] = {"value": osv, "confidence": round(conf, 2), "method": "os sources", "evidence": ev}

    # ---- name
    ev, names = [], []
    for src, said, w, what in (("upnp", up.get("name"), W_STATED, "UPnP friendly name"),
                               ("mdns", d.get("mdns"), W_ANNOUNCED, "Bonjour/mDNS name"),
                               ("netbios", d.get("netbios"), W_ANNOUNCED, "NetBIOS name"),
                               ("wsd", d.get("wsd_name"), W_ANNOUNCED, "WS-Discovery name"),
                               ("snmp", snmp.get("sysname") or d.get("snmp_name"), W_STATED, "SNMP sysName"),
                               ("reverse-dns", d.get("hostname"), W_DNS, "reverse DNS")):
        if said:
            names.append(str(said).strip().rstrip("."))
            ev.append({"source": src, "detail": f"{what}: {said}", "weight": w, "against": False})
    if names:
        value = names[0][:80]
        short = value.split(".")[0]
        agree = []
        for e, n in zip(ev, names):
            if _same(n.split(".")[0], short):
                agree.append(e["weight"])
            else:                                  # several names is normal (DNS vs Bonjour) - an alias, not a contradiction
                e["detail"] += " (another name for it)"
        out["name"] = {"value": value, "confidence": combine(agree), "method": "name sources", "evidence": ev}
    hints = service_hints(d)                               # 4.1: SSH / HTTP / TLS / DHCP evidence
    if v5:
        hints = [h for h in hints if h[0] != "os"]          # already inside the 5.0 OS verdict - not twice
    _merge_hints(out, hints)
    return out


# ---------------------------------------------------------------- the ledger
def record_inferences(conn: sqlite3.Connection, aid: int, d: Dict[str, Any], job_id: Optional[int],
                      ts: Optional[str] = None) -> List[str]:
    """Fold one scan's inferences for asset `aid` into the ledger. An unchanged verdict is refreshed; a
    changed one becomes the new current inference and the old one stays in the history (with an identity
    event). Missing evidence in one scan changes nothing - absence of data is not a new verdict."""
    ts = ts or st.now_iso()
    changes = []
    if not isinstance(d.get("dhcp"), dict):            # 4.1: a DHCP request heard earlier (dhcpwatch) still counts
        cutoff = (datetime.datetime.now() - datetime.timedelta(days=DHCP_EVIDENCE_DAYS)).isoformat(timespec="seconds")
        row = conn.execute("SELECT value FROM observations WHERE asset_id = ? AND attr = 'dhcp_fingerprint' AND "
                           "source = 'dhcp' AND last_seen >= ? ORDER BY last_seen DESC LIMIT 1", (aid, cutoff)).fetchone()
        if row:
            d = dict(d, dhcp=st.jload(row[0], {}))
    for attr, inf in infer(d).items():
        cur = st.one(conn, "SELECT * FROM inferences WHERE asset_id = ? AND attr = ? AND current = 1", (aid, attr))
        if cur and cur["value"] == inf["value"]:
            conn.execute("UPDATE inferences SET last_seen = ?, times = times + 1, confidence = ?, evidence = ?, "
                         "method = ?, last_job = ? WHERE id = ?",
                         (ts, inf["confidence"], st.jdump(inf["evidence"]), inf["method"], job_id, cur["id"]))
            continue
        if cur:
            conn.execute("UPDATE inferences SET current = 0 WHERE id = ?", (cur["id"],))
            conn.execute("INSERT INTO identity_events (asset_id, ts, event, detail, job_id) VALUES (?, ?, ?, ?, ?)",
                         (aid, ts, f"{attr}_changed", f"{cur['value']} -> {inf['value']} "
                          f"({level(inf['confidence'])} confidence)", job_id))
            changes.append(attr)
        conn.execute("INSERT INTO inferences (asset_id, attr, value, confidence, method, evidence, first_seen, "
                     "last_seen, times, current, first_job, last_job) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, 1, ?, ?)",
                     (aid, attr, inf["value"], inf["confidence"], inf["method"], st.jdump(inf["evidence"]), ts, ts,
                      job_id, job_id))
    return changes


def identity(conn: sqlite3.Connection, aid: int) -> Dict[str, Dict[str, Any]]:
    """The effective identity of one asset, attribute by attribute: an active correction wins for display,
    else the current inference, else unknown - each with where it comes from."""
    out = {}
    for attr in ATTRS:
        inf = st.one(conn, "SELECT * FROM inferences WHERE asset_id = ? AND attr = ? AND current = 1", (aid, attr))
        cor = st.one(conn, "SELECT * FROM corrections WHERE asset_id = ? AND attr = ? AND active = 1 "
                           "ORDER BY id DESC LIMIT 1", (aid, attr))
        item: Dict[str, Any] = {"attr": attr, "value": "Unknown", "confidence": 0.0, "level": "unknown",
                                "origin": "unknown", "evidence": [], "first_seen": "", "last_seen": "",
                                "correction": None, "inferred": None, "conflict": ""}
        if inf:
            item.update(value=inf["value"], confidence=float(inf["confidence"]), level=level(float(inf["confidence"])),
                        origin="inferred", evidence=st.jload(inf["evidence"], []), first_seen=inf["first_seen"],
                        last_seen=inf["last_seen"])
            item["inferred"] = {"value": inf["value"], "confidence": float(inf["confidence"]),
                                "level": level(float(inf["confidence"]))}
        if cor:
            item["correction"] = {"value": cor["value"], "reason": cor["reason"], "actor": cor["actor"],
                                  "created": cor["created"]}
            if attr != "name" and inf and not _same(inf["value"], cor["value"]) and float(inf["confidence"]) >= HIGH:
                # (a name is the operator's choice - renaming a device is not a conflict with its evidence)
                item["conflict"] = (f"the latest scan evidence says {inf['value']} with high confidence "
                                    f"({int(float(inf['confidence']) * 100)}%) - check the correction")
            item.update(value=cor["value"], origin="corrected", level="operator", confidence=1.0)
        out[attr] = item
    return out


def explain(conn: sqlite3.Connection, aid: int, attr: Optional[str] = None) -> List[str]:
    """Plain-language lines: what NetScout thinks this device is, and exactly why."""
    lines = []
    for a, it in identity(conn, aid).items():
        if attr and a != attr:
            continue
        head = f"{ATTR_LABEL[a]}: {it['value']}"
        if it["origin"] == "unknown":
            lines.append(head + " - no evidence yet (nothing is guessed)")
            continue
        if it["origin"] == "corrected":
            c = it["correction"]
            lines.append(head + f" - set by {c['actor'] or 'an operator'} on {c['created'][:16].replace('T', ' ')}: "
                                f"{c['reason']}")
            if it["inferred"]:
                lines.append(f"    the scans' own verdict, kept underneath: {it['inferred']['value']} "
                             f"({it['inferred']['level']}, {int(it['inferred']['confidence'] * 100)}%)")
            if it["conflict"]:
                lines.append(f"    ! {it['conflict']}")
        else:
            lines.append(head + f" - {it['level']} confidence ({int(it['confidence'] * 100)}%), first "
                                f"{it['first_seen'][:16].replace('T', ' ')}, last {it['last_seen'][:16].replace('T', ' ')}")
        for e in sorted(it["evidence"], key=lambda e: (e.get("against", False), -float(e.get("weight") or 0)))[:8]:
            mark = "against" if e.get("against") else "for"
            lines.append(f"    [{mark:<7}] {e.get('detail', '')}  ({e.get('source', '')}, weight "
                         f"{float(e.get('weight') or 0):.2f})")
    return lines


# ---------------------------------------------------------------- operator corrections
class CorrectionError(ValueError):
    pass


def correct(conn: sqlite3.Connection, aid: int, attr: str, value: str, reason: str, actor: str = "") -> Dict[str, Any]:
    """Record an operator's correction. The evidence and inference history are untouched."""
    attr = (attr or "").strip().lower()
    value = re.sub(r"\s+", " ", str(value or "")).strip()
    reason = re.sub(r"\s+", " ", str(reason or "")).strip()
    if attr not in ATTRS:
        raise CorrectionError(f"'{attr}' can't be corrected - use one of: {', '.join(ATTRS)}")
    if not value or len(value) > 80:
        raise CorrectionError("the value must be 1-80 characters")
    if len(reason) < 3:
        raise CorrectionError("say briefly why (it is kept with the correction)")
    if not st.one(conn, "SELECT id FROM assets WHERE id = ? AND merged_into IS NULL", (int(aid),)):
        raise CorrectionError(f"asset #{aid} does not exist")
    ts = st.now_iso()
    actor = actor or ns._audit_actor()
    prev = st.one(conn, "SELECT * FROM corrections WHERE asset_id = ? AND attr = ? AND active = 1", (aid, attr))
    if prev:
        conn.execute("UPDATE corrections SET active = 0, removed = ?, removed_by = ? WHERE id = ?", (ts, actor, prev["id"]))
    conn.execute("INSERT INTO corrections (asset_id, attr, value, reason, actor, created, active) VALUES (?, ?, ?, ?, ?, ?, 1)",
                 (aid, attr, value[:80], reason[:300], actor, ts))
    conn.execute("INSERT INTO identity_events (asset_id, ts, event, detail, job_id) VALUES (?, ?, 'corrected', ?, NULL)",
                 (aid, ts, f"{attr} set to '{value}' by {actor}: {reason}"))
    ns.audit_log("identity corrected", target=f"asset #{aid}", method="manual", command=f"{attr} = {value}",
                 ok=True, detail=reason[:200])
    return identity(conn, aid)[attr]


def uncorrect(conn: sqlite3.Connection, aid: int, attr: str, actor: str = "") -> bool:
    """Withdraw the active correction (kept in the history); the inferred identity shows again."""
    ts = st.now_iso()
    actor = actor or ns._audit_actor()
    cur = conn.execute("UPDATE corrections SET active = 0, removed = ?, removed_by = ? WHERE asset_id = ? AND attr = ? "
                       "AND active = 1", (ts, actor, int(aid), attr))
    if cur.rowcount:
        conn.execute("INSERT INTO identity_events (asset_id, ts, event, detail, job_id) VALUES (?, ?, 'correction_removed', "
                     "?, NULL)", (aid, ts, f"{attr} correction withdrawn by {actor}"))
        ns.audit_log("identity correction withdrawn", target=f"asset #{aid}", method="manual", command=attr, ok=True)
    return bool(cur.rowcount)


def history(conn: sqlite3.Connection, aid: int) -> List[Dict[str, Any]]:
    """Every inference and correction for an asset, oldest first."""
    rows = [dict(r, kind="inference") for r in st.rows(conn, "SELECT attr, value, confidence, method, first_seen AS ts, "
                                                              "last_seen, current FROM inferences WHERE asset_id = ?", (aid,))]
    rows += [dict(r, kind="correction") for r in st.rows(conn, "SELECT attr, value, reason, actor, created AS ts, active, "
                                                               "removed, removed_by FROM corrections WHERE asset_id = ?", (aid,))]
    return sorted(rows, key=lambda r: (r["ts"] or "", r["kind"]))


def summary(conn: sqlite3.Connection) -> Dict[str, int]:
    """How well the estate is identified: assets by type-confidence level, plus corrections in force."""
    out = {"assets": 0, "high": 0, "medium": 0, "low": 0, "unknown": 0, "corrected": 0}
    for a in st.rows(conn, "SELECT id FROM assets WHERE merged_into IS NULL"):
        out["assets"] += 1
        t = identity(conn, a["id"])["type"]
        if t["origin"] == "corrected":
            out["corrected"] += 1
        else:
            out[t["level"] if t["level"] in out else "unknown"] += 1
    return out
