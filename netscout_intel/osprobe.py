"""NetScout 5.0 OS detection: TCP/IP stack observations + correlation of every OS clue a device gives.

Observations (all safe - one connection or one SYN per probe, nothing else):
  raw SYN        Linux with root: our own SYN to an open port, the SYN-ACK read off a raw socket - TTL, DF bit,
                 IP ID, window, MSS, window scale and the ORDER of the TCP options. The kernel resets the half-open
                 connection itself. (Windows forbids raw TCP; macOS/BSD do not hand TCP to raw sockets.)
  TCP_INFO       Linux / macOS without privileges: after a normal connect, which options the peer agreed to
                 (timestamps, SACK, window scaling) and its window scale.
  TTL            from ping replies (any platform).

Correlation: every clue belongs to an evidence CLASS ("ttl", "tcp-stack", "smb", "service:ssh", "snmp-engine",
"device-api"; DHCP fingerprints feed the 4.1 identity engine, not this verdict). Inside a class only the strongest clue counts - the same fact seen twice (the TTL of a ping and of
a SYN-ACK, one SSH banner on two ports) is never counted twice. Classes are combined as independent signals;
clues for an incompatible family count AGAINST a family and lower its confidence. Family, distribution,
version, kernel and network-device OS are kept apart, and a version is only ever reported when a clue states
it. Too little or contradictory evidence gives an explicit Unknown with the candidates.

Stack signatures: the Linux signature was measured on a real Linux 6.18 stack in the NetScout lab; the others
are the stacks' published default behaviour and are marked unverified (low weights) until measured.
"""
from __future__ import annotations

import os
import random
import re
import socket
import struct
import sys
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

FAMILIES = ("Windows", "Linux", "macOS", "BSD", "Unix", "Network OS", "Hypervisor")
UMBRELLA = {"Unix-like": {"Linux", "macOS", "BSD", "Unix", "Network OS", "Hypervisor"}}
# families that cannot both be true of one device (Network OS runs on many kernels, so it only excludes
# Windows and macOS)
CONFLICT = {("Windows", f) for f in FAMILIES if f != "Windows"} | {("Linux", "macOS"), ("Linux", "BSD"),
                                                                  ("macOS", "Network OS"), ("Linux", "Unix")}
CONFLICT |= {(b, a) for a, b in CONFLICT}


def _norm_family(f: str) -> str:
    f = (f or "").strip()
    return {"Unix-like": "Unix-like", "Darwin": "macOS", "Mac": "macOS", "FreeBSD": "BSD", "OpenBSD": "BSD",
            "Network gear": "Network OS"}.get(f, f)


def supports(evidence_family: str, family: str) -> bool:
    e = _norm_family(evidence_family)
    return e == family or family in UMBRELLA.get(e, ())


def conflicts(evidence_family: str, family: str) -> bool:
    e = _norm_family(evidence_family)
    if e in UMBRELLA:
        return family not in UMBRELLA[e]
    return (e, family) in CONFLICT


# ------------------------------------------------------------------------------------- capabilities
_CAPS: Dict[str, Any] = {}


def capabilities() -> Dict[str, Any]:
    """What this machine can observe - unsupported methods are named with the reason, never silently skipped.
    Worked out once per process."""
    if not _CAPS:
        _CAPS.update(_capabilities())
    return dict(_CAPS)


def _capabilities() -> Dict[str, Any]:
    plat = sys.platform
    root = hasattr(os, "geteuid") and os.geteuid() == 0
    raw_ok, raw_why = False, ""
    if plat.startswith("linux"):
        if root:
            try:
                socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP).close()
                raw_ok = True
            except OSError as e:
                raw_why = f"raw sockets refused ({e})"
        else:
            raw_why = "needs root (raw sockets) - run NetScout with sudo for TCP stack fingerprints"
    elif plat == "win32":
        raw_why = "Windows does not allow raw TCP sockets - TTL and service evidence are used instead"
    else:
        raw_why = "macOS/BSD do not deliver TCP to raw sockets (needs packet capture) - TCP_INFO is used instead"
    info_ok = plat.startswith("linux") or plat == "darwin"
    return {"raw_syn": raw_ok, "raw_syn_why": raw_why, "tcp_info": info_ok,
            "tcp_info_why": "" if info_ok else "no TCP_INFO equivalent available without native code on this OS",
            "platform": plat}


# -------------------------------------------------------------------------------------- observations
def _csum(b: bytes) -> int:
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


SYN_OPTIONS = (struct.pack("!BBH", 2, 4, 1460) + bytes([4, 2]) + struct.pack("!BBII", 8, 10, 1, 0)
               + bytes([1, 3, 3, 7]))                      # MSS 1460, SACK permitted, timestamps, NOP, WS 7


def build_syn(src: str, dst: str, sport: int, dport: int, seq: int) -> bytes:
    off = (20 + len(SYN_OPTIONS)) // 4
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, off << 4, 0x02, 64240, 0, 0) + SYN_OPTIONS
    pseudo = socket.inet_aton(src) + socket.inet_aton(dst) + struct.pack("!BBH", 0, 6, len(hdr))
    return hdr[:16] + struct.pack("!H", _csum(pseudo + hdr)) + hdr[18:]


def parse_options(o: bytes) -> Tuple[str, Dict[str, int]]:
    """TCP options -> ("M,S,T,N,W", {"mss": 1460, "wscale": 7, "sack": 1, "ts": 1})."""
    order, vals, i = [], {}, 0
    while i < len(o):
        kind = o[i]
        if kind == 0:
            order.append("E")
            break
        if kind == 1:
            order.append("N")
            i += 1
            continue
        if i + 1 >= len(o) or o[i + 1] < 2:
            break
        ln = o[i + 1]
        val = o[i + 2:i + ln]
        if kind == 2 and len(val) == 2:
            order.append("M")
            vals["mss"] = struct.unpack("!H", val)[0]
        elif kind == 3 and len(val) == 1:
            order.append("W")
            vals["wscale"] = val[0]
        elif kind == 4:
            order.append("S")
            vals["sack"] = 1
        elif kind == 8:
            order.append("T")
            vals["ts"] = 1
        else:
            order.append(f"?{kind}")
        i += ln
    return ",".join(order), vals


def parse_synack(pkt: bytes, sport: int, dport: int) -> Optional[Dict[str, Any]]:
    if len(pkt) < 40 or pkt[0] >> 4 != 4:
        return None
    ihl = (pkt[0] & 0xF) * 4
    t = pkt[ihl:]
    if len(t) < 20:
        return None
    sp, dp = struct.unpack("!HH", t[:4])
    if sp != dport or dp != sport or t[13] & 0x12 != 0x12:
        return None
    order, vals = parse_options(t[20:(t[12] >> 4) * 4])
    return dict(vals, ttl=pkt[8], df=bool(struct.unpack("!H", pkt[6:8])[0] & 0x4000),
                ipid=struct.unpack("!H", pkt[4:6])[0], window=struct.unpack("!H", t[14:16])[0], options=order,
                ecn=bool(t[13] & 0x40))


def _local_ip_for(dst: str) -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((dst, 9))
        return s.getsockname()[0]


_RAW_SLOTS = threading.BoundedSemaphore(8)      # every raw socket sees every TCP packet - keep few at a time


def observe_syn(ip: str, port: int, probes: int = 3, timeout: float = 1.0, cancel: Any = None) -> Dict[str, Any]:
    """Linux + root, IPv4: our SYN, its SYN-ACK. Several probes show the IP ID behaviour. {} when unavailable."""
    if not capabilities()["raw_syn"] or ":" in ip:
        return {}
    with _RAW_SLOTS:
        return _observe_syn(ip, port, probes, timeout, cancel)


def _observe_syn(ip: str, port: int, probes: int, timeout: float, cancel: Any) -> Dict[str, Any]:
    src = _local_ip_for(ip)
    seen: List[Dict[str, Any]] = []
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP) as rs:
        for _ in range(max(1, probes)):
            if cancel is not None and cancel.is_set():
                break
            sport = random.randint(40000, 60999)
            rs.sendto(build_syn(src, ip, sport, port, random.randint(0, 2 ** 31)), (ip, 0))
            end = time.monotonic() + timeout
            while time.monotonic() < end:
                rs.settimeout(max(0.05, end - time.monotonic()))
                try:
                    pkt = rs.recvfrom(65535)[0]
                except socket.timeout:
                    break
                r = parse_synack(pkt, sport, port)
                if r:
                    seen.append(r)
                    break
            time.sleep(0.05)
    if not seen:
        return {}
    out = dict(seen[0], method="raw-syn", samples=len(seen))
    ids = [s["ipid"] for s in seen]
    out["ipid_pattern"] = ("zero" if all(i == 0 for i in ids) else "incremental" if len(ids) > 1 and all(
        0 < (b - a) % 65536 < 1024 for a, b in zip(ids, ids[1:])) else "random" if len(ids) > 1 else "single")
    return out


def observe_tcp_info(ip: str, port: int, timeout: float = 1.5) -> Dict[str, Any]:
    """Without privileges: connect normally and read what the stack negotiated. Linux TCP_INFO, macOS
    TCP_CONNECTION_INFO. {} where neither exists."""
    plat = sys.platform
    if not (plat.startswith("linux") or plat == "darwin"):
        return {}
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            if plat.startswith("linux"):
                raw = s.getsockopt(socket.IPPROTO_TCP, getattr(socket, "TCP_INFO", 11), 104)
                opts, ws = raw[5], raw[6]
                ts, sack, wsc = bool(opts & 1), bool(opts & 2), bool(opts & 4)
                return {"method": "tcp-info", "ts": int(ts), "sack": int(sack),
                        "wscale": (ws & 0x0F) if wsc else None, "window_scaling": wsc,
                        "mss": struct.unpack("I", raw[16:20])[0]}
            raw = s.getsockopt(socket.IPPROTO_TCP, 0x106, 64)           # TCP_CONNECTION_INFO (darwin)
            opts = struct.unpack("I", raw[4:8])[0]
            return {"method": "tcp-connection-info", "ts": int(bool(opts & 1)), "sack": int(bool(opts & 2)),
                    "wscale": raw[1] if opts & 4 else None, "window_scaling": bool(opts & 4)}
    except (OSError, struct.error, IndexError):
        return {}


def observe(ip: str, port: Optional[int], ttl: Optional[int] = None, cancel: Any = None) -> Dict[str, Any]:
    """The best stack observation this machine can make of `ip` (raw SYN, else TCP_INFO) plus a known TTL."""
    out: Dict[str, Any] = {}
    if port:
        out = observe_syn(ip, port, cancel=cancel) or observe_tcp_info(ip, port)
    if ttl and "ttl" not in out:
        out["ping_ttl"] = int(ttl)
    return out


# ------------------------------------------------------------------------------- stack -> OS evidence
def initial_ttl(ttl: int) -> int:
    return 64 if ttl <= 64 else 128 if ttl <= 128 else 255


def ttl_evidence(ttl: Optional[int], source: str = "ping") -> Optional[Dict[str, Any]]:
    if not ttl:
        return None
    init = initial_ttl(int(ttl))
    fam, conf = {64: ("Unix-like", 0.3), 128: ("Windows", 0.45), 255: ("Network OS", 0.35)}[init]
    return {"class": "ttl", "family": fam, "confidence": conf, "source": source,
            "detail": f"{source} TTL {ttl} (starts at {init}, {init - int(ttl)} hop(s) away) - the {fam} family's "
                      "default; TTLs can be changed and routers lower them"}


# Option orders a stack answers with when offered everything (MSS, SACK, timestamps, window scale).
STACK_SIGNATURES = [
    {"family": "Linux", "orders": ("M,S,T,N,W", "M,N,N,S,N,W", "M,S,T", "M,N,N,T,N,W", "M,N,N,S", "M,N,N,T"),
     "ipid": "zero", "verified": True, "weight": 0.6,
     "note": "Linux answers MSS, SACK, timestamps, NOP, window scale - measured on Linux 6.18"},
    {"family": "Windows", "orders": ("M,N,W,N,N,S", "M,N,W,S,T", "M,N,W,N,N,S,N,N,T", "M,N,N,S"),
     "ipid": "incremental", "verified": False, "weight": 0.45, "ts_default": False,
     "note": "Windows answers MSS, NOP, window scale, NOP, NOP, SACK and leaves timestamps off by default "
             "(published default; not measured in the lab)"},
    {"family": "macOS", "orders": ("M,N,W,N,N,T,S,E", "M,N,W,N,N,T,S", "M,N,W,N,N,T,S,E,E"),
     "ipid": "random", "verified": False, "weight": 0.4,
     "note": "macOS answers MSS, NOP, window scale, NOP, NOP, timestamps, SACK, EOL (published; not measured)"},
    {"family": "BSD", "orders": ("M,N,W,S,T", "M,N,N,S,N,W,N,N,T"),
     "ipid": "random", "verified": False, "weight": 0.35,
     "note": "FreeBSD (MSS, NOP, WS, SACK, TS) / OpenBSD (MSS, NOP, NOP, SACK, NOP, WS, NOP, NOP, TS) - "
             "published; not measured"},
    {"family": "Network OS", "orders": ("M",), "ttl": 255, "verified": False, "weight": 0.35,
     "note": "classic router stacks answer with MSS only and TTL 255 (published; not measured)"},
]


def stack_evidence(obs: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Evidence items from one stack observation: the TTL (class "ttl") and the option set / order (class
    "tcp-stack", at most one family per observation - the stack only speaks once)."""
    out: List[Dict[str, Any]] = []
    t = ttl_evidence(obs.get("ttl") or obs.get("ping_ttl"), "SYN-ACK" if obs.get("ttl") else "ping")
    if t:
        out.append(t)
    order = obs.get("options")
    if order:
        best = None
        for sig in STACK_SIGNATURES:
            if order in sig["orders"] and (not sig.get("ttl") or initial_ttl(obs.get("ttl") or 64) == sig["ttl"]):
                w = sig["weight"] + (0.1 if sig.get("ipid") and obs.get("ipid_pattern") == sig["ipid"] else 0.0)
                if best is None or w > best[1]:
                    best = (sig, w)
        if best:
            sig, w = best
            out.append({"class": "tcp-stack", "family": sig["family"], "confidence": round(min(w, 0.75), 2),
                        "source": "raw-syn" if obs.get("method") == "raw-syn" else "tcp-stack",
                        "detail": f"SYN-ACK options {order}, window {obs.get('window')}, IP ID "
                                  f"{obs.get('ipid_pattern', '?')}: {sig['note']}"
                                  + ("" if sig["verified"] else " [signature unverified]")})
        else:
            out.append({"class": "tcp-stack", "family": "", "confidence": 0.0, "source": "raw-syn",
                        "detail": f"SYN-ACK options {order} match no known stack - left unknown"})
    elif obs.get("method") in ("tcp-info", "tcp-connection-info"):
        if obs.get("ts"):                    # timestamps answered: not a default Windows stack
            out.append({"class": "tcp-stack", "family": "Unix-like", "confidence": 0.2, "source": obs["method"],
                        "detail": "the peer agreed to TCP timestamps (Unix-like stacks do by default; Windows "
                                  "does not)"})
        else:
            out.append({"class": "tcp-stack", "family": "Windows", "confidence": 0.15, "source": obs["method"],
                        "detail": "the peer refused TCP timestamps (the Windows default; a tuned Unix-like stack "
                                  "can do the same)"})
    return out


# ------------------------------------------------------------------------------------------ correlation
def correlate(evidence: List[Dict[str, Any]]) -> Dict[str, Any]:
    """One OS verdict from many clues. See the module docstring for the rules."""
    ev = [dict(e, family=_norm_family(e.get("family", ""))) for e in evidence if e and e.get("confidence", 0) > 0
          and (e.get("family") or e.get("netdev"))]
    for e in ev:
        if not e["family"] and e.get("netdev"):
            e["family"] = "Network OS"
    classes: Dict[str, List[Dict[str, Any]]] = {}
    for e in ev:
        classes.setdefault(e.get("class") or e.get("source") or "?", []).append(e)

    def noisy_or(vals: List[float]) -> float:
        miss = 1.0
        for v in vals:
            miss *= 1.0 - max(0.0, min(0.95, v))
        return 1.0 - miss
    specific = {e["family"] for e in ev if e["family"] in FAMILIES}
    scores = {}
    for fam in (specific or {"Unix-like"} if ev else set()):
        sup, opp = [], []
        for cl in classes.values():
            s = [e["confidence"] for e in cl if (supports(e["family"], fam) if fam in FAMILIES else e["family"] == fam)]
            o = [e["confidence"] for e in cl if fam in FAMILIES and conflicts(e["family"], fam)]
            if s:
                sup.append(max(s))
            if o:
                opp.append(max(o))
        scores[fam] = (noisy_or(sup), noisy_or(opp))
    ranked = sorted(((f, round(s * (1 - 0.6 * o), 2)) for f, (s, o) in scores.items()), key=lambda x: -x[1])
    verdict: Dict[str, Any] = {"family": "", "distribution": "", "version": "", "kernel": "", "netdev": "",
                               "firmware": "", "confidence": 0.0, "status": "unknown",
                               "candidates": [{"family": f, "confidence": c} for f, c in ranked[:4]],
                               "evidence": [], "classes": sorted(classes)}
    if not ranked:
        verdict["display"] = "Unknown - no OS evidence"
        return verdict
    fam, conf = ranked[0]
    rival = next(((f, c) for f, c in ranked[1:] if f in FAMILIES and fam in FAMILIES and conflicts(f, fam)), None)
    if rival and rival[1] >= 0.35 and conf - rival[1] < 0.25:
        verdict.update(status="conflicting", confidence=conf)
    elif conf >= 0.7:
        verdict.update(status="identified", family=fam, confidence=conf)
    elif conf >= 0.35:
        verdict.update(status="probable", family=fam, confidence=conf)
    else:
        verdict.update(status="unknown", confidence=conf)
    chosen = verdict["family"]
    for e in ev:
        row = {"class": e.get("class") or e.get("source"), "source": e.get("source", ""), "family": e["family"],
               "confidence": e["confidence"], "detail": e.get("detail", "")}
        if chosen:
            row["against"] = conflicts(e["family"], chosen) if chosen in FAMILIES else e["family"] != chosen
        verdict["evidence"].append(row)
    verdict["evidence"].sort(key=lambda r: -r["confidence"])          # strongest clue first
    verdict["stated"] = ""
    if chosen:
        fits = [e for e in ev if supports(e["family"], chosen) or e["family"] == chosen]
        said = sorted(((e.get("stated"), e["confidence"]) for e in fits if e.get("stated")), key=lambda x: -x[1])
        if said:
            verdict["stated"] = said[0][0]          # the OS exactly as the device named it ("Roku OS 12.5.0")
        for field in ("distribution", "netdev", "kernel", "firmware"):
            vals = sorted(((e.get(field), e["confidence"]) for e in fits if e.get(field)), key=lambda x: -x[1])
            if vals and not (len(vals) > 1 and vals[1][0] != vals[0][0] and vals[1][1] >= vals[0][1]):
                verdict[field] = vals[0][0]
        # a version only from a clue that also named the distribution we chose (or Windows' own build)
        vers = sorted(((e.get("version"), e["confidence"]) for e in fits if e.get("version")
                       and (chosen == "Windows" or e.get("distribution") == verdict["distribution"]
                            or e.get("netdev") == verdict["netdev"])), key=lambda x: -x[1])
        if vers and not (len(vers) > 1 and vers[1][0] != vers[0][0] and vers[1][1] >= vers[0][1]):
            verdict["version"] = vers[0][0]
    verdict["display"] = display(verdict)
    return verdict


def display(v: Dict[str, Any]) -> str:
    if v["status"] == "conflicting":
        c = v["candidates"]
        return "Unknown (conflicting: " + " / ".join(
            f"{x['family']} {int(round(x['confidence'] * 100))}%" for x in c[:2]) + ")"
    if v["status"] == "unknown":
        top = v["candidates"][0] if v["candidates"] else None
        return "Unknown" + (f" ({top['family']}?)" if top else "")
    fam = v["family"]
    if v.get("stated"):
        return v["stated"]
    if fam == "Network OS" and v.get("netdev"):
        return v["netdev"] + (f" {v['version']}" if v.get("version") else "")
    if fam == "Windows":
        return v["version"] if v.get("version", "").startswith("Windows") else "Windows" + (
            f" ({v['version']})" if v.get("version") else "")
    name = " ".join(x for x in (v.get("distribution"), v.get("version")) if x)
    return f"{fam} - {name}" if name else fam


# ---------------------------------------------------------------- everything a scanned device gives
def device_evidence(d: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Evidence items from one DEVICE SCAN record: TTL, TCP stack, SMB, the 5.0 service results (SSH, HTTP,
    Redis, SNMPv3 ...), the device's own announcements and DHCP."""
    out: List[Dict[str, Any]] = []
    st = d.get("stack") if isinstance(d.get("stack"), dict) else {}
    if st:
        out += stack_evidence(st)
    if not any(e["class"] == "ttl" for e in out):
        t = ttl_evidence(d.get("ttl"))
        if t:
            out.append(t)
    smb = d.get("smb") if isinstance(d.get("smb"), dict) else {}
    if smb.get("os"):
        win = not str(smb["os"]).startswith("Samba")
        out.append({"class": "smb", "source": "smb", "family": "Windows" if win else "Unix-like",
                    "version": re.sub(r" \(build \d+\)$", "", smb["os"]) if win else "",
                    "stated": str(smb["os"]) if win else "", "confidence": 0.9 if win else 0.6,
                    "detail": f"its SMB server's NTLM challenge names {smb['os']}"})
    for r in d.get("services") or []:
        for h in r.get("os_hints") or []:
            if h.get("source") == "smb-ntlm" and smb.get("os"):
                continue                                  # the same NTLM challenge, already counted above
            out.append(dict(h, **{"class": "snmp-engine" if h.get("source") == "snmp-engine" else
                                  f"service:{r.get('service', '?')}",
                                  "detail": f"{r.get('service', '?')} on {r.get('port')}: {h.get('evidence', '')}"}))
    top = d.get("top") if isinstance(d.get("top"), dict) else {}
    if top.get("os"):
        fam = _family_of(str(top["os"]))
        if fam:
            out.append({"class": "device-api", "source": top.get("source", "device-api"), "family": fam,
                        "version": "", "stated": str(top["os"])[:60], "confidence": 0.8,
                        "detail": f"the device identified itself via {top.get('source', 'its API')}: {top['os']}"})
    return out


def _family_of(text: str) -> str:
    t = text.lower()
    for rx, fam in ((r"windows|xbox", "Windows"), (r"mac ?os|os x|darwin", "macOS"),
                    (r"\bios\b|ipados|tvos|watchos|audioos", "Unix-like"),
                    (r"android|linux|ubuntu|debian|fedora|chrome ?os|webos|tizen|roku|fire ?os|cast|vidaa",
                     "Linux"),                                    # TV / streamer OSes are Linux-based
                    (r"freebsd|openbsd|netbsd|playstation|orbis", "BSD"),
                    (r"routeros|ios xe|junos|fortios|\beos\b|vrp|comware", "Network OS")):
        if re.search(rx, t):
            return fam
    return ""


def verdict_for_device(d: Dict[str, Any]) -> Dict[str, Any]:
    return correlate(device_evidence(d))
