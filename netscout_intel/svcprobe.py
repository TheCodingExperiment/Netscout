"""NetScout 5.0 service detection - safe, read-only, protocol-aware probes.

Per open port the engine
  1. runs probes in a sensible order - the ones that fit the port's usual service first, then the generic
     ones (wait for a greeting, an HTTP request, a TLS handshake) - each on its own connection,
  2. parses each answer as the protocol it claims to be (SSH identification line, HTTP status line, SMB2
     NEGOTIATE response, RDP X.224 Connection Confirm, MySQL handshake, a DNS answer carrying our transaction
     id, an SNMPv3 report carrying our message id ...),
  3. matches what it parsed against the fingerprint database (svcdb) - whatever the port number,
  4. reports service, product, version, method, evidence, confidence and an identification status:
       confirmed  the protocol answered and was parsed; product/version are what the service reports
       probable   an answer that fits, but is not conclusive on its own
       assumed    nothing usable came back - the name is only the port's registered service
       unknown    the service answered, nothing in the database matches - it stays unknown

Never sends credentials, logs in, guesses passwords or community strings, writes anything or exploits
anything. The SMB probe stops at the server's NTLM challenge (no credentials exist in it and the session is
abandoned); the SNMP probe is RFC 3414 engine discovery (no community string, no user).
"""
from __future__ import annotations

import concurrent.futures as cf
import datetime
import hashlib
import random
import re
import socket
import ssl
import struct
import threading
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from netscout_intel import svcdb

USER_AGENT = "NetScout/5.0 (service identification)"
INTENSITY = ("light", "standard", "deep")

# What each well-known port is asked first. Ports not listed get the generic order.
PORT_PLAN: Dict[int, List[str]] = {}
for _p in (21, 22, 23, 25, 110, 143, 587, 2525, 3306, 5900, 5901, 5902, 5903):
    PORT_PLAN[_p] = ["null"]
for _p in (80, 81, 591, 3000, 5000, 5601, 5985, 7001, 8000, 8008, 8080, 8081, 8088, 8888, 9000, 9090, 9200,
           32400):
    PORT_PLAN[_p] = ["http"]
for _p in (443, 465, 636, 853, 993, 995, 4443, 5986, 8006, 8443, 9443):
    PORT_PLAN[_p] = ["tls"]
PORT_PLAN.update({53: ["dns-tcp"], 139: ["nbss"], 445: ["smb"], 3389: ["rdp"], 5432: ["pgsql"], 6379: ["redis"]})
GENERIC = ["null", "http", "tls"]
DEEP = ["rdp", "smb", "redis", "pgsql", "dns-tcp"]
SERVER_FIRST = {21, 22, 23, 25, 110, 143, 587, 2525, 3306, 5900, 5901, 5902, 5903}


class Timing:
    """Connect / read / greeting waits in seconds. `scale` stretches all three (slow links)."""

    def __init__(self, connect: float = 1.5, read: float = 2.5, greet: float = 2.5, scale: float = 1.0):
        self.connect, self.read, self.greet = connect * scale, read * scale, greet * scale


# ------------------------------------------------------------------------------------------ socket helpers
class ConnectFailed(OSError):
    """The TCP connection itself failed (closed or filtered port). Any error AFTER a connection succeeded means
    the port is reachable - only this one may make a port "unreachable"."""


def _connect(ip: str, port: int, t: Timing) -> socket.socket:
    try:
        s = socket.create_connection((ip, port), timeout=t.connect)    # IPv4, IPv6, fe80::1%eth0
    except OSError as e:
        raise ConnectFailed(f"{type(e).__name__}: {e}") from e
    s.settimeout(t.read)
    return s


def _read(s: Any, wait: float, max_bytes: int = 16384, idle: float = 0.4, cancel: Any = None,
          done: Optional[Callable[[bytes], bool]] = None) -> bytes:
    """Read until `done(buf)`, the peer closes, `max_bytes`, an idle gap after data, `wait` runs out or
    cancel is set. Polls in short slices so cancelling is quick."""
    buf = b""
    end = time.monotonic() + max(wait, 0.05)
    quiet_until = None
    while len(buf) < max_bytes:
        now = time.monotonic()
        if cancel is not None and cancel.is_set():
            break
        limit = end if quiet_until is None else min(end, quiet_until)
        if now >= limit:
            break
        s.settimeout(min(0.25, max(limit - now, 0.01)))
        try:
            chunk = s.recv(min(65536, max_bytes - len(buf)))
        except socket.timeout:
            continue
        except (ssl.SSLWantReadError, BlockingIOError):
            continue
        except (OSError, ssl.SSLError):
            break
        if not chunk:
            break
        buf += chunk
        if done is not None and done(buf):
            break
        quiet_until = time.monotonic() + idle
    return buf


def _printable(b: bytes, n: int = 300) -> str:
    t = b[:n * 2].decode("utf-8", "replace") if b else ""
    t = re.sub(r"[^\x20-\x7e\u00a0-\uffff\n]", ".", t.replace("\r\n", "\n").replace("\r", "\n"))
    return t[:n]


def _tls_context() -> ssl.SSLContext:
    """A client that accepts anything - we only READ the certificate and the version the server picks,
    and old devices must still be identifiable. Nothing secret is ever sent over it."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    for setup in (lambda: ctx.set_ciphers("ALL:@SECLEVEL=0"),
                  lambda: setattr(ctx, "minimum_version", ssl.TLSVersion.MINIMUM_SUPPORTED)):
        try:
            setup()
        except (ssl.SSLError, ValueError, AttributeError):
            pass
    return ctx


# --------------------------------------------------------------------------------------- X.509 (DER) reader
def _der(buf: bytes, i: int) -> Tuple[int, bytes, int]:
    if i + 2 > len(buf):
        raise ValueError("truncated DER")
    tag, ln = buf[i], buf[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        if not 0 < n <= 4 or i + n > len(buf):
            raise ValueError("bad DER length")
        ln = int.from_bytes(buf[i:i + n], "big")
        i += n
    if i + ln > len(buf):
        raise ValueError("truncated DER")
    return tag, buf[i:i + ln], i + ln


def _der_items(buf: bytes) -> List[Tuple[int, bytes]]:
    out, i = [], 0
    while i < len(buf):
        t, v, i = _der(buf, i)
        out.append((t, v))
    return out


def _oid(b: bytes) -> str:
    if not b:
        return ""
    arcs = [b[0] // 40, b[0] % 40] if b[0] < 80 else [2, b[0] - 80]
    cur = 0
    for x in b[1:]:
        cur = (cur << 7) | (x & 0x7F)
        if not x & 0x80:
            arcs.append(cur)
            cur = 0
    return ".".join(map(str, arcs))


_NAME = {"2.5.4.3": "CN", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
         "2.5.4.5": "serialNumber", "1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.25": "DC"}
_SIG = {"1.2.840.113549.1.1.4": "md5WithRSA", "1.2.840.113549.1.1.5": "sha1WithRSA",
        "1.2.840.113549.1.1.11": "sha256WithRSA", "1.2.840.113549.1.1.12": "sha384WithRSA",
        "1.2.840.113549.1.1.13": "sha512WithRSA", "1.2.840.113549.1.1.10": "RSASSA-PSS",
        "1.2.840.10045.4.1": "ecdsa-with-SHA1", "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3": "ecdsa-with-SHA384", "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
        "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448"}
_CURVE = {"1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521"}


def _dstr(tag: int, v: bytes) -> str:
    if tag == 0x1E:
        return v.decode("utf-16-be", "replace")
    if tag == 0x1C:
        return v.decode("utf-32-be", "replace")
    try:
        return v.decode("utf-8")
    except UnicodeDecodeError:
        return v.decode("latin-1")


def _dname(b: bytes) -> List[Tuple[str, str]]:
    out = []
    for _t, rdn in _der_items(b):
        for _t2, atv in _der_items(rdn):
            it = _der_items(atv)
            if len(it) >= 2 and it[0][0] == 0x06:
                o = _oid(it[0][1])
                out.append((_NAME.get(o, o), _dstr(*it[1])))
    return out


def _dtime(tag: int, v: bytes) -> Optional[datetime.datetime]:
    s = v.decode("ascii", "replace").rstrip("Z")
    try:
        if tag == 0x17:                                   # UTCTime YYMMDDHHMM[SS]
            yy = int(s[:2])
            s = ("20" if yy < 50 else "19") + s
        return datetime.datetime.strptime(s[:14].ljust(14, "0"), "%Y%m%d%H%M%S")
    except ValueError:
        return None


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)


def parse_certificate(der: bytes, now: Optional[datetime.datetime] = None) -> Dict[str, Any]:
    """The facts in an X.509 certificate that identify a service and judge it - stdlib only."""
    _t, cert, _ = _der(der, 0)
    top = _der_items(cert)
    tbs = _der_items(top[0][1])
    k = 1 if tbs and tbs[0][0] == 0xA0 else 0
    serial = tbs[k][1]
    sig = _SIG.get(_oid(_der_items(top[1][1])[0][1]), _oid(_der_items(top[1][1])[0][1]))
    issuer, subject = _dname(tbs[k + 2][1]), _dname(tbs[k + 4][1])
    validity = _der_items(tbs[k + 3][1])
    nb, na = _dtime(*validity[0]), _dtime(*validity[1])
    key = "?"
    spki = _der_items(tbs[k + 5][1])
    alg = _der_items(spki[0][1])
    algo = _oid(alg[0][1])
    if algo == "1.2.840.113549.1.1.1":
        try:
            rsa = _der_items(_der(spki[1][1][1:], 0)[1])
            key = f"RSA {int.from_bytes(rsa[0][1], 'big').bit_length()}"
        except (ValueError, IndexError):
            key = "RSA"
    elif algo == "1.2.840.10045.2.1":
        key = "EC " + (_CURVE.get(_oid(alg[1][1]), _oid(alg[1][1])) if len(alg) > 1 else "?")
    elif algo in _SIG:
        key = _SIG[algo]
    san: List[str] = []
    for tag, val in tbs[k + 6:]:
        if tag != 0xA3:
            continue
        for _t3, ext in _der_items(_der(val, 0)[1]):
            parts = _der_items(ext)
            if parts and _oid(parts[0][1]) == "2.5.29.17":
                for gtag, gval in _der_items(_der(parts[-1][1], 0)[1]):
                    if gtag == 0x82:
                        san.append(gval.decode("ascii", "replace"))
                    elif gtag == 0x87 and len(gval) in (4, 16):
                        san.append(socket.inet_ntop(socket.AF_INET if len(gval) == 4 else socket.AF_INET6, gval))
    now = now or _utcnow()
    fmt = lambda parts: ", ".join(f"{a}={b}" for a, b in parts)
    cn = lambda parts: next((b for a, b in parts if a == "CN"), "")
    return {"subject": fmt(subject), "subject_cn": cn(subject), "issuer": fmt(issuer), "issuer_cn": cn(issuer),
            "san": san[:20], "not_before": nb.isoformat() if nb else "", "not_after": na.isoformat() if na else "",
            "days_left": (na - now).days if na else None, "not_yet_valid": bool(nb and nb > now),
            "self_signed": subject == issuer, "key": key, "sig": sig, "serial": serial.hex(),
            "sha256": hashlib.sha256(der).hexdigest()}


def cert_warnings(c: Dict[str, Any], tls_version: str = "") -> List[str]:
    out = []
    d = c.get("days_left")
    if d is not None and d < 0:
        out.append(f"certificate expired {-d} days ago")
    elif d is not None and d < 30:
        out.append(f"certificate expires in {d} days")
    if c.get("not_yet_valid"):
        out.append("certificate is not valid yet")
    if c.get("self_signed"):
        out.append("self-signed certificate")
    m = re.match(r"RSA (\d+)", c.get("key", ""))
    if m and int(m.group(1)) < 2048:
        out.append(f"weak key ({c['key']})")
    if re.search(r"md5|sha1", c.get("sig", ""), re.I):
        out.append(f"weak signature ({c['sig']})")
    if tls_version in ("TLSv1", "TLSv1.1", "SSLv3"):
        out.append(f"server chose {tls_version} (outdated)")
    return out


# ------------------------------------------------------------------------------------------- probes
def _http_request(ip: str, port: int) -> bytes:
    host = f"[{ip}]" if ":" in ip else ip
    if port not in (80, 443):
        host += f":{port}"
    return (f"GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\n"
            "Connection: close\r\n\r\n").encode()


def _http_done(buf: bytes) -> bool:
    head, sep, body = buf.partition(b"\r\n\r\n")
    if not sep:
        return False
    m = re.search(rb"(?im)^content-length:\s*(\d+)", head)
    return bool(m) and len(body) >= int(m.group(1))


def parse_http(data: bytes) -> Optional[Dict[str, Any]]:
    m = re.match(rb"HTTP/(\d(?:\.\d)?) (\d{3})(?: ([^\r\n]*))?\r?\n", data)
    if not m:
        return None
    head, _sep, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", "replace").split("\r\n")[1:]
    hdr: Dict[str, str] = {}
    for line in lines:
        k, sep, v = line.partition(":")
        if sep and k.strip().lower() not in hdr:
            hdr[k.strip().lower()] = v.strip()
    text = body[:16384].decode("utf-8", "replace")
    title = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    realm = re.search(r'realm="?([^",]+)', hdr.get("www-authenticate", ""))
    return {"http.status": m.group(2).decode(), "http.version": m.group(1).decode(),
            "http.server": hdr.get("server", ""), "http.powered": hdr.get("x-powered-by", ""),
            "http.title": re.sub(r"\s+", " ", title.group(1)).strip()[:160] if title else "",
            "http.realm": realm.group(1).strip()[:80] if realm else "", "http.location": hdr.get("location", ""),
            "http.headers": "\n".join(lines)[:4000], "http.page": (text[:8000] + "\n" + "\n".join(lines))}


def _probe_null(ip: str, port: int, t: Timing, cancel: Any) -> Dict[str, Any]:
    with _connect(ip, port, t) as s:
        wait = t.greet if port in SERVER_FIRST else min(t.greet, 1.5)
        data = _read(s, wait, 8192, idle=0.35, cancel=cancel)
        if data[:1] == b"\xff":                                   # telnet option negotiation: refuse all,
            text, opts = _strip_iac(data)                         # which every client may do, to get a banner
            reply = b"".join(bytes([255, 252 if c == 253 else 254, o]) for c, o in opts if c in (251, 253))
            if reply:
                try:
                    s.sendall(reply)
                    data += _read(s, 1.5, 4096, idle=0.5, cancel=cancel)
                except OSError:
                    pass
    return {"raw": data}


def _strip_iac(b: bytes) -> Tuple[bytes, List[Tuple[int, int]]]:
    out, opts, i = bytearray(), [], 0
    while i < len(b):
        c = b[i]
        if c == 255 and i + 1 < len(b):
            cmd = b[i + 1]
            if cmd in (251, 252, 253, 254) and i + 2 < len(b):
                opts.append((cmd, b[i + 2]))
                i += 3
                continue
            if cmd == 250:
                j = b.find(b"\xff\xf0", i + 2)
                i = len(b) if j < 0 else j + 2
                continue
            if cmd == 255:
                out.append(255)
            i += 2
            continue
        out.append(c)
        i += 1
    return bytes(out), opts


def _probe_http(ip: str, port: int, t: Timing, cancel: Any) -> Dict[str, Any]:
    with _connect(ip, port, t) as s:
        s.sendall(_http_request(ip, port))
        return {"raw": _read(s, t.read, 32768, idle=0.6, cancel=cancel, done=_http_done)}


def _probe_tls(ip: str, port: int, t: Timing, cancel: Any) -> Dict[str, Any]:
    raw = _connect(ip, port, t)
    s = None
    try:
        s = _tls_context().wrap_socket(raw, server_hostname=None, do_handshake_on_connect=False)
        s.settimeout(t.read)
        s.do_handshake()
        der = s.getpeercert(binary_form=True) or b""
        out: Dict[str, Any] = {"tls.version": s.version() or "", "tls.cipher": (s.cipher() or ("",))[0],
                               "tls.der": der}
        greet = _read(s, 0.8, 8192, idle=0.3, cancel=cancel)       # IMAPS/POP3S/SMTPS greet after TLS
        if greet:
            out["raw"] = greet
        else:
            s.sendall(_http_request(ip, port))
            out["raw"] = _read(s, t.read, 32768, idle=0.6, cancel=cancel, done=_http_done)
        return out
    finally:
        (s or raw).close()                 # after wrap_socket the TLS socket owns the descriptor


# SMB2 (the protocol code lives in netscout.py - one implementation for probe_smb and this engine) ----
def _nb(msg: bytes) -> bytes:
    return b"\0" + len(msg).to_bytes(3, "big") + msg


def _read_nb(s: Any, t: Timing, cancel: Any) -> bytes:
    buf = _read(s, t.read, 65536, idle=0.5, cancel=cancel,
                done=lambda b: len(b) >= 4 and len(b) >= 4 + int.from_bytes(b[1:4], "big"))
    return buf[4:4 + int.from_bytes(buf[1:4], "big")] if len(buf) >= 4 else b""


def _probe_smb(ip: str, port: int, t: Timing, cancel: Any) -> Dict[str, Any]:
    import netscout as ns
    with _connect(ip, port, t) as s:
        s.sendall(_nb(ns.smb2_negotiate_request()))
        neg = _read_nb(s, t, cancel)
        out: Dict[str, Any] = {"raw": neg}
        parsed = ns.parse_smb2_negotiate(neg)
        if parsed:
            out.update({"smb." + k: v for k, v in parsed.items()})
            if parsed.get("dialect") and not (cancel is not None and cancel.is_set()):
                s.sendall(_nb(ns.smb2_session_setup_request()))
                ch = ns.parse_ntlm_challenge(_read_nb(s, t, cancel)) or {}
                if ch.get("version"):
                    out["smb.ntlm_version"] = ".".join(map(str, ch["version"]))
                    out["smb.os_name"], out["smb.eol"] = ns.windows_version_name(ch["version"])
                for k in ("nb_computer", "nb_domain", "dns_computer", "dns_domain"):
                    if ch.get(k):
                        out["smb." + k.replace("nb_", "netbios_")] = ch[k]
        return out


def _nb_name(name: str, suffix: int = 0x20) -> bytes:
    raw = name.upper().ljust(15)[:15].encode("ascii") + bytes([suffix])
    return bytes([32]) + bytes(b for c in raw for b in (0x41 + (c >> 4), 0x41 + (c & 0xF))) + b"\0"


def _probe_nbss(ip: str, port: int, t: Timing, cancel: Any) -> Dict[str, Any]:
    with _connect(ip, port, t) as s:
        body = _nb_name("*SMBSERVER") + _nb_name("NETSCOUT")
        s.sendall(bytes([0x81, 0]) + len(body).to_bytes(2, "big") + body)
        data = _read(s, t.read, 64, idle=0.3, cancel=cancel, done=lambda b: len(b) >= 4)
    return {"raw": data}


# RDP --------------------------------------------------------------------------------------------------
# TPKT(4) + X.224 Connection Request(7) + RDP_NEG_REQ asking for TLS | CredSSP (8) = 19 bytes
RDP_REQUEST = bytes.fromhex("03000013" "0ee00000000000" "0100080003000000")
RDP_PROTOCOLS = {0: "standard RDP security", 1: "TLS", 2: "CredSSP (NLA)", 4: "RDSTLS", 8: "CredSSP with early "
                 "user authorization"}
RDP_FAILURES = {1: "TLS required by server", 2: "TLS not allowed by server", 3: "no server certificate",
                4: "inconsistent flags", 5: "CredSSP (NLA) required by server",
                6: "TLS with user authentication required"}


def parse_rdp(d: bytes) -> Optional[Dict[str, Any]]:
    if len(d) < 11 or d[0] != 3 or d[5] != 0xD0:
        return None
    out: Dict[str, Any] = {"rdp.negotiation": "none (pre-2003 server)"}
    if len(d) >= 19 and d[11] == 2:
        sel = int.from_bytes(d[15:19], "little")
        out = {"rdp.negotiation": "ok", "rdp.selected": RDP_PROTOCOLS.get(sel, str(sel)), "rdp.selected_id": sel}
    elif len(d) >= 19 and d[11] == 3:
        code = int.from_bytes(d[15:19], "little")
        out = {"rdp.negotiation": "failure", "rdp.failure": RDP_FAILURES.get(code, str(code))}
    return out


def _probe_rdp(ip: str, port: int, t: Timing, cancel: Any) -> Dict[str, Any]:
    raw = _connect(ip, port, t)
    s = None
    try:
        raw.sendall(RDP_REQUEST)
        d = _read(raw, t.read, 64, idle=0.3, cancel=cancel,
                  done=lambda b: len(b) >= 4 and len(b) >= int.from_bytes(b[2:4], "big"))
        out: Dict[str, Any] = {"raw": d}
        p = parse_rdp(d)
        if p:
            out.update(p)
            if p.get("rdp.selected_id") in (1, 2, 8):              # the TLS layer carries the host's certificate
                try:
                    s = _tls_context().wrap_socket(raw, server_hostname=None, do_handshake_on_connect=False)
                    s.settimeout(t.read)
                    s.do_handshake()
                    out["tls.der"] = s.getpeercert(binary_form=True) or b""
                    out["tls.version"] = s.version() or ""
                except (OSError, ssl.SSLError, ValueError) as e:
                    out["tls.error"] = f"{type(e).__name__}: {e}"[:120]
        return out
    finally:
        (s or raw).close()


# Databases / caches ----------------------------------------------------------------------------------
def parse_mysql(d: bytes) -> Optional[Dict[str, Any]]:
    if len(d) < 5:
        return None
    ln = int.from_bytes(d[:3], "little")
    p = d[4:4 + ln]
    if len(p) < 2 or ln > 1024:
        return None
    if p[0] == 0x0A:
        end = p.find(b"\0", 1)
        if end < 2:
            return None
        ver = p[1:end].decode("latin-1", "replace")
        if not re.match(r"^\d+\.\d+", ver):
            return None
        out = {"mysql.version": ver, "mysql.protocol": "10"}
        m = re.search(rb"(caching_sha2_password|mysql_native_password|sha256_password|client_ed25519|"
                      rb"auth_gssapi_client)", p)
        if m:
            out["mysql.auth"] = m.group(1).decode()
        return out
    if p[0] == 0xFF and len(p) > 3:
        code = int.from_bytes(p[1:3], "little")
        msg = p[3:].decode("utf-8", "replace")
        if 1000 <= code < 5000 or "MySQL" in msg or "MariaDB" in msg:
            return {"mysql.error": f"{code} {msg[:120]}"}
    return None


def _probe_redis(ip: str, port: int, t: Timing, cancel: Any) -> Dict[str, Any]:
    with _connect(ip, port, t) as s:
        s.sendall(b"PING\r\n")
        rep = _read(s, t.read, 512, idle=0.3, cancel=cancel, done=lambda b: b.endswith(b"\r\n"))
        out: Dict[str, Any] = {"raw": rep}
        if rep.startswith((b"+PONG", b"-NOAUTH", b"-DENIED", b"-ERR")):
            out["redis.reply"] = rep.split(b"\r\n", 1)[0].decode("latin-1", "replace")[:120]
        if rep.startswith(b"+PONG"):
            s.sendall(b"INFO server\r\n")                 # read-only; answers only when no password is set

            def complete(b: bytes) -> bool:
                m = re.match(rb"\$(\d+)\r\n", b)
                return bool(m) and len(b) >= m.end() + int(m.group(1))
            info = _read(s, t.read, 16384, idle=0.4, cancel=cancel, done=complete).decode("latin-1", "replace")
            out["redis.info"] = info
            for key, field in (("redis_version", "redis.version"), ("os", "redis.os"), ("redis_mode", "redis.mode")):
                m = re.search(rf"(?m)^{key}:(.+?)\r?$", info)
                if m:
                    out[field] = m.group(1).strip()
        return out


def _probe_pgsql(ip: str, port: int, t: Timing, cancel: Any) -> Dict[str, Any]:
    with _connect(ip, port, t) as s:
        s.sendall(struct.pack(">II", 8, 80877103))             # SSLRequest - asks nothing but "TLS?"
        rep = _read(s, t.read, 512, idle=0.3, cancel=cancel, done=lambda b: b[:1] in (b"S", b"N"))
    out: Dict[str, Any] = {"raw": rep}
    if rep in (b"S", b"N"):
        out["pgsql.reply"] = "ssl-yes" if rep == b"S" else "ssl-no"
    elif rep[:1] == b"E" and b"SFATAL" in rep:
        out["pgsql.reply"] = "error"
    return out


# DNS --------------------------------------------------------------------------------------------------
def _dns_query(txid: int) -> bytes:
    q = b"".join(bytes([len(p)]) + p for p in (b"version", b"bind")) + b"\0" + struct.pack(">HH", 16, 3)
    return struct.pack(">HHHHHH", txid, 0, 1, 0, 0, 0) + q


def _dns_skip(d: bytes, i: int) -> int:
    while i < len(d):
        n = d[i]
        if n == 0:
            return i + 1
        if n & 0xC0 == 0xC0:
            return i + 2
        i += 1 + n
    raise ValueError("bad name")


RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def parse_dns(d: bytes, txid: int) -> Optional[Dict[str, Any]]:
    if len(d) < 12:
        return None
    rid, flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", d[:12])
    if rid != txid or not flags & 0x8000:
        return None
    out: Dict[str, Any] = {"dns.rcode": RCODES.get(flags & 0xF, str(flags & 0xF)), "dns.version": ""}
    try:
        i = 12
        for _ in range(qd):
            i = _dns_skip(d, i) + 4
        txt = []
        for _ in range(an):
            i = _dns_skip(d, i)
            rtype, _rc, _ttl, rdlen = struct.unpack(">HHIH", d[i:i + 10])
            i += 10
            rdata, i = d[i:i + rdlen], i + rdlen
            j = 0
            while rtype == 16 and j < len(rdata):
                n = rdata[j]
                txt.append(rdata[j + 1:j + 1 + n].decode("utf-8", "replace"))
                j += 1 + n
        out["dns.version"] = " ".join(txt).strip()[:120]
    except (ValueError, struct.error):
        pass
    return out


def _probe_dns_tcp(ip: str, port: int, t: Timing, cancel: Any) -> Dict[str, Any]:
    txid = random.randint(1, 0xFFFF)
    q = _dns_query(txid)
    with _connect(ip, port, t) as s:
        s.sendall(len(q).to_bytes(2, "big") + q)
        d = _read(s, t.read, 4096, idle=0.3, cancel=cancel,
                  done=lambda b: len(b) >= 2 and len(b) >= 2 + int.from_bytes(b[:2], "big"))
    return dict(parse_dns(d[2:], txid) or {}, raw=d)


def _udp(ip: str, port: int, payload: bytes, t: Timing) -> bytes:
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    with socket.socket(fam, socket.SOCK_DGRAM) as s:
        s.settimeout(t.read)
        s.sendto(payload, (ip, port))
        try:
            return s.recvfrom(8192)[0]
        except (socket.timeout, ConnectionResetError, OSError):
            return b""


def _probe_dns_udp(ip: str, port: int, t: Timing, cancel: Any) -> Dict[str, Any]:
    txid = random.randint(1, 0xFFFF)
    d = _udp(ip, port, _dns_query(txid), t)
    return dict(parse_dns(d, txid) or {}, raw=d)


def snmp_engine_info(eid: bytes) -> Dict[str, Any]:
    """RFC 3411 snmpEngineID: enterprise number, format and the identifying data after it."""
    out: Dict[str, Any] = {"snmp.engine_id": eid.hex()}
    if len(eid) >= 5 and eid[0] & 0x80:
        ent = int.from_bytes(eid[:4], "big") & 0x7FFFFFFF
        fmt, data = eid[4], eid[5:]
        out["snmp.enterprise"] = ent
        if fmt == 3 and len(data) == 6:
            out["snmp.engine_mac"] = ":".join(f"{b:02x}" for b in data)
        elif fmt == 1 and len(data) == 4:
            out["snmp.engine_ip"] = socket.inet_ntoa(data)
        elif fmt == 4:
            out["snmp.engine_text"] = data.decode("utf-8", "replace")[:64]
    elif len(eid) >= 4:
        out["snmp.enterprise"] = int.from_bytes(eid[:4], "big")
    ent = out.get("snmp.enterprise")
    if ent in svcdb.SNMP_ENTERPRISES:
        out["snmp.vendor"], out["snmp.netdev"] = svcdb.SNMP_ENTERPRISES[ent]
    return out


def _probe_snmp(ip: str, port: int, t: Timing, cancel: Any) -> Dict[str, Any]:
    import netscout as ns                                    # the engine's own SNMPv3 message code
    msg_id, req_id = random.randint(1, 2 ** 30), random.randint(1, 2 ** 30)
    pdu = ns._ber_tlv(0xA0, ns._ber_int(req_id) + ns._ber_int(0) + ns._ber_int(0) + ns._ber_tlv(0x30, b""))
    scoped = ns._ber_tlv(0x30, ns._ber_tlv(0x04, b"") + ns._ber_tlv(0x04, b"") + pdu)
    msg, _off = ns._snmpv3_message(msg_id, 0x04, b"", 0, 0, b"", 0, scoped)
    d = _udp(ip, port, msg, t)
    out: Dict[str, Any] = {"raw": d}
    try:
        p = ns._snmpv3_parse(d) if d else None
    except (ValueError, IndexError):
        p = None
    if p and p.get("msg_id") == msg_id and p.get("engine_id"):
        out.update(snmp_engine_info(p["engine_id"]))
        out["snmp.boots"], out["snmp.engine_time"] = p.get("boots", 0), p.get("time", 0)
    return out


PROBES: Dict[str, Dict[str, Any]] = {
    "null": {"fn": _probe_null, "proto": "tcp", "about": "connect and wait for the service to speak first"},
    "http": {"fn": _probe_http, "proto": "tcp", "about": "HTTP GET / (read-only)"},
    "tls": {"fn": _probe_tls, "proto": "tcp", "about": "TLS handshake, read the certificate, then GET / or the greeting"},
    "smb": {"fn": _probe_smb, "proto": "tcp", "about": "SMB2 NEGOTIATE, then the NTLM challenge (no credentials)"},
    "nbss": {"fn": _probe_nbss, "proto": "tcp", "about": "NetBIOS session request to *SMBSERVER"},
    "rdp": {"fn": _probe_rdp, "proto": "tcp", "about": "RDP X.224 connection request, then TLS for the certificate"},
    "redis": {"fn": _probe_redis, "proto": "tcp", "about": "Redis PING, and INFO server when no password is set"},
    "pgsql": {"fn": _probe_pgsql, "proto": "tcp", "about": "PostgreSQL SSLRequest"},
    "dns-tcp": {"fn": _probe_dns_tcp, "proto": "tcp", "about": "DNS query version.bind CH TXT over TCP"},
    "dns": {"fn": _probe_dns_udp, "proto": "udp", "about": "DNS query version.bind CH TXT"},
    "snmp": {"fn": _probe_snmp, "proto": "udp", "about": "SNMPv3 engine discovery (RFC 3414) - no credentials"},
}


# ---------------------------------------------------------------------------------- what an answer is
def observe(probe: str, ans: Dict[str, Any]) -> Dict[str, Any]:
    """Turn one probe's raw answer into fields + the protocol it proves: obs["proto"] = (service, confidence,
    evidence) or None."""
    raw = ans.get("raw") or b""
    obs: Dict[str, Any] = {k: v for k, v in ans.items() if k != "raw"}
    obs["bytes"] = len(raw)
    if ans.get("tls.der"):
        try:
            obs["tls.cert"] = parse_certificate(ans["tls.der"])
            c = obs["tls.cert"]
            obs["tls.subject"], obs["tls.issuer"] = c["subject"], c["issuer"]
        except (ValueError, IndexError, struct.error) as e:
            obs["tls.cert_error"] = f"unreadable certificate ({e})"
    proto = None
    text = ""
    if raw[:1] == b"\xff" and probe == "null":
        text = _strip_iac(raw)[0].decode("utf-8", "replace")
        proto = ("telnet", 0.85, "telnet option negotiation (IAC)")
    elif raw:
        text = raw.decode("utf-8", "replace") if not raw.startswith(b"\0") else ""
    obs["banner"] = text.strip()
    obs["excerpt"] = _printable(raw, 200)
    if probe in ("http", "tls") and raw.startswith(b"HTTP/"):
        h = parse_http(raw) or {}
        obs.update(h)
        if h:
            proto = ("https" if probe == "tls" else "http", 0.95, f"HTTP {h['http.status']} response")
    elif probe == "tls" and "tls.version" in ans and not proto:
        proto = ("tls", 0.9, f"TLS handshake ({ans['tls.version']})")
    if probe == "null" and raw and not proto:
        my = parse_mysql(raw)
        if my:
            obs.update(my)
            obs["banner"] = ""                                # binary handshake, not a text greeting
            proto = ("mysql", 0.95, "MySQL protocol handshake" if "mysql.version" in my else "MySQL error packet")
    if probe in ("null", "tls", "http") and obs["banner"] and not proto:
        first = obs["banner"].splitlines()[0]
        for rx, svc, conf, what in GREETINGS:
            if re.match(rx, first):
                proto = ("|".join(x + "s" for x in svc.split("|")) if probe == "tls" else svc, conf, what)
                break
    if probe == "smb" and "smb.dialect" in obs:
        proto = ("smb", 0.97, f"SMB2 NEGOTIATE response (dialect {obs['smb.dialect']})")
    elif probe == "smb" and raw[:4] == b"\xffSMB":
        proto = ("smb", 0.9, "SMB1 response (the server does not speak SMB2)")
    if probe == "nbss" and raw[:1] in (b"\x82", b"\x83"):
        proto = ("netbios-ssn", 0.9, "NetBIOS session service " + ("accepted" if raw[:1] == b"\x82" else
                                                                  "answered (name not registered)"))
    if probe == "rdp" and "rdp.negotiation" in obs:
        proto = ("rdp", 0.95, "RDP X.224 Connection Confirm" + (f", security {obs['rdp.selected']}"
                                                              if obs.get("rdp.selected") else ""))
    if probe == "redis" and "redis.reply" in obs:
        proto = ("redis", 0.95, f"Redis reply '{obs['redis.reply'][:40]}'")
    if probe == "pgsql" and "pgsql.reply" in obs:
        proto = ("postgresql", 0.8 if obs["pgsql.reply"] != "error" else 0.9,
                 "PostgreSQL SSLRequest answered " + obs["pgsql.reply"])
    if probe in ("dns", "dns-tcp") and "dns.rcode" in obs:
        proto = ("dns", 0.95, f"DNS response to our query ({obs['dns.rcode']})")
    if probe == "snmp" and obs.get("snmp.engine_id"):
        proto = ("snmp", 0.97, "SNMPv3 engine-discovery report")
    obs["proto"] = proto
    return obs


# server-first greetings: (regex on the first line, service, confidence, what it is)
GREETINGS = [
    (r"^SSH-\d\.\d+-\S", "ssh", 0.97, "SSH identification line"),
    (r"^RFB \d{3}\.\d{3}", "vnc", 0.95, "RFB (VNC) protocol greeting"),
    (r"^220[ -].*\bE?SMTP\b", "smtp", 0.9, "SMTP 220 greeting"),
    (r"^220[ -].*\bFTP\b|^220[ -]\(vsFTPd|^220[ -]ProFTPD|^220[ -]FileZilla", "ftp", 0.9, "FTP 220 greeting"),
    (r"^\+OK\b", "pop3", 0.85, "POP3 +OK greeting"),
    (r"^\* (?:OK|PREAUTH)\b.*IMAP", "imap", 0.9, "IMAP greeting"),
    (r"^\* OK\b", "imap", 0.7, "IMAP-style '* OK' greeting"),
    (r"^220[ -]", "ftp|smtp", 0.6, "a '220' greeting (FTP and SMTP both start like this)"),
]


# --------------------------------------------------------------------------------------------- matching
class _Vars(dict):
    def __missing__(self, key: str) -> str:
        return ""


def _fill(tpl: str, v: Dict[str, Any]) -> str:
    out = re.sub(r"\{([\w.]+)\}", lambda m: str(v.get(m.group(1), "") or ""), tpl or "")
    return re.sub(r"\s+", " ", out).strip()


def _release(map_name: str, value: str, dist: str) -> Tuple[str, str]:
    """A version table only applies when its distribution is already known (an Ubuntu table needs the
    server to have said "Ubuntu") - except tables whose patterns name the distribution themselves."""
    self_identifying = map_name in ("debian-suffix", "pkg-suffix", "iis")
    for rx, d, rel in svcdb.RELEASE_MAPS.get(map_name, []):
        if re.search(rx, value or "") and (self_identifying or d == dist):
            return d, rel
    return "", ""


def match(obs_list: List[Tuple[str, Dict[str, Any]]], db: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """Every fingerprint that matches one of the observations, best first."""
    db = db or svcdb.load()
    hits = []
    for probe, obs in obs_list:
        for e in db["entries"]:
            fp = e.get("probes", [probe])
            if probe not in fp and not (probe == "tls" and "http" in fp and obs.get("http.status")) \
                    and not (probe in ("http", "tls") and "null" in fp and not obs.get("http.status")):
                continue
            v = _Vars({k: str(x) for k, x in obs.items() if isinstance(x, (str, int, float))})
            ok = True
            for field, rx in e["_re"]:
                m = rx.search(str(obs.get(field, "")))
                if not m:
                    ok = False
                    break
                v.update({k: x for k, x in m.groupdict().items() if x})
            if ok:
                hits.append({"entry": e, "vars": v, "probe": probe})
    hits.sort(key=lambda h: -h["entry"].get("confidence", 0.8))
    return hits


def os_hints(hit: Dict[str, Any]) -> List[Dict[str, Any]]:
    e, v = hit["entry"], hit["vars"]
    spec = e.get("os")
    out = []
    if spec:
        fam, dist = spec.get("family", ""), spec.get("distribution", "")
        if spec.get("from"):
            words = v.get(spec["from"], "")
            for rx, f2, d2 in svcdb.OS_WORDS:
                if words and re.search(rx, words):
                    fam = f2 if fam in ("", "Unix-like") else fam
                    dist = dist or d2
                    break
        ver = _fill(spec.get("version", ""), v)
        if spec.get("release_map"):
            d2, rel = _release(spec["release_map"], v.get(spec.get("field", "version"), ""), dist)
            if rel:
                dist, ver = dist or d2, rel
                fam = fam or ("Windows" if d2 == "Windows" else "Linux")
            elif d2 and not dist:
                dist = d2
                fam = fam or "Linux"
        if fam or dist or spec.get("netdev"):
            out.append({"family": fam, "distribution": dist if dist != "Windows" else "", "version": ver,
                        "netdev": spec.get("netdev", ""), "confidence": spec.get("confidence", 0.5),
                        "source": e["id"], "evidence": e.get("evidence", "")})
    return out


def _windows_hint(obs: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The OS an SMB server's NTLM challenge names (netscout.windows_version_name: Windows releases by build;
    build 0 is Samba)."""
    name, ver = str(obs.get("smb.os_name") or ""), str(obs.get("smb.ntlm_version") or "")
    if not name:
        return None
    if name.startswith("Samba"):
        return {"family": "Unix-like", "distribution": "", "version": "", "netdev": "", "confidence": 0.6,
                "source": "smb-ntlm", "evidence": f"NTLM challenge with build 0 ({ver}) - Samba, not Windows"}
    return {"family": "Windows", "distribution": "", "version": re.sub(r" \(build \d+\)$", "", name),
            "stated": name, "build": ver, "netdev": "", "confidence": 0.9, "source": "smb-ntlm",
            "evidence": f"NTLM challenge reports Windows version {ver}", "eol": obs.get("smb.eol", "")}


# ------------------------------------------------------------------------------------------ the engine
def _plan_parts(port: int, proto: str, intensity: str) -> Tuple[List[str], List[str]]:
    """(probes run one after another, deep probes run side by side). The deep tail is only reached when the
    first part did not prove the protocol."""
    if proto == "udp":
        return {53: ["dns"], 161: ["snmp"]}.get(port, []), []
    plan = list(PORT_PLAN.get(port, []))
    if intensity != "light" or not plan:
        plan += [p for p in GENERIC if p not in plan]
    tail = [p for p in DEEP if p not in plan] if intensity == "deep" else []
    return plan, tail


def _plan(port: int, proto: str, intensity: str) -> List[str]:
    head, tail = _plan_parts(port, proto, intensity)
    return head + tail


def expected_service(port: int, proto: str = "tcp") -> str:
    """What a well-known port is normally used for - only the curated list: the system's services file also
    registers obscure names for common alternative ports (8081 "tproxy", 8088 "omniorb"), and calling HTTP
    there "unexpected" would be noise."""
    exp = svcdb.PORT_EXPECT.get(port, "")
    return svcdb.SAME.get(exp, exp)


def registered_service(port: int, proto: str = "tcp") -> str:
    """The port's registered name - the only label left when a service gave nothing to identify it by."""
    exp = svcdb.PORT_EXPECT.get(port, "")
    if not exp:
        try:
            exp = socket.getservbyport(port, proto)
        except OSError:
            exp = ""
    return exp


def _norm(svc: str) -> str:
    s = (svc or "").split("|")[0]
    return svcdb.SAME.get(s, s)


def detect_one(ip: str, port: int, proto: str = "tcp", intensity: str = "standard", timing: Optional[Timing] = None,
               cancel: Any = None, probes: Optional[List[str]] = None) -> Dict[str, Any]:
    """Identify the service on one open port. Never raises for network trouble - it is written into
    the result ('errors')."""
    t = timing or Timing()
    started = time.monotonic()
    head, tail = (list(probes), []) if probes else _plan_parts(port, proto, intensity)
    observations: List[Tuple[str, Dict[str, Any]]] = []
    errors: List[str] = []
    best = None
    reached = False

    def take(name: str, ans: Optional[Dict[str, Any]], err: Optional[BaseException]) -> bool:
        """Record one probe's outcome; True once the protocol is proven (no more probes needed)."""
        nonlocal best, reached
        if err is not None:
            errors.append(f"{name}: {type(err).__name__}: {err}"[:160])
            reached = reached or not isinstance(err, (ConnectFailed, ConnectionRefusedError))
            return False
        reached = True
        obs = observe(name, ans or {})
        observations.append((name, obs))
        if obs["proto"] and (best is None or obs["proto"][1] > best[1][1]):
            best = (name, obs["proto"])
        return bool(best and best[1][1] >= 0.85)

    i, proven = 0, False
    while i < len(head):
        name = head[i]
        i += 1
        if cancel is not None and cancel.is_set():
            errors.append("cancelled")
            break
        _n, ans, err = _run_probe(name, ip, port, t, cancel)
        if take(name, ans, err):
            proven = True
            break
        # Only the port's usual TLS probe was planned (light), and the handshake failed after connecting:
        # something else answered (SSH on 443...) - listen once for a greeting instead of guessing.
        if (err is not None and not probes and name == "tls" and "null" not in head
                and not isinstance(err, ConnectFailed)):
            head.append("null")
    else:
        if tail and not proven and not (cancel is not None and cancel.is_set()):
            # Deep probes each use their own connection and mostly wait for a timeout on a silent port, so they
            # run side by side. Results are taken in plan order: the outcome is the same as one by one.
            ex = cf.ThreadPoolExecutor(max_workers=len(tail), thread_name_prefix="svcprobe-deep")
            try:
                futs = [ex.submit(_run_deep, n, ip, port, t, cancel) for n in tail]
                for f in futs:
                    if take(*f.result()):
                        break
            finally:
                ex.shutdown(wait=False)                      # unneeded probes end on their own timeouts
    return _assemble(ip, port, proto, observations, best, errors, time.monotonic() - started, reached)


_DEEP_SLOTS = threading.BoundedSemaphore(48)                 # deep probes running at once, over all ports


def _run_probe(name: str, ip: str, port: int, t: Timing,
               cancel: Any) -> Tuple[str, Optional[Dict[str, Any]], Optional[BaseException]]:
    try:
        return name, PROBES[name]["fn"](ip, port, t, cancel), None
    except (OSError, ssl.SSLError, ValueError, struct.error) as e:
        return name, None, e


def _run_deep(name: str, ip: str, port: int, t: Timing,
              cancel: Any) -> Tuple[str, Optional[Dict[str, Any]], Optional[BaseException]]:
    with _DEEP_SLOTS:
        if cancel is not None and cancel.is_set():
            return name, None, ConnectFailed("cancelled before it started")
        return _run_probe(name, ip, port, t, cancel)


def _assemble(ip: str, port: int, proto: str, observations: List[Tuple[str, Dict[str, Any]]],
              best: Optional[Tuple[str, Tuple[str, float, str]]], errors: List[str], took: float,
              reached: bool = False) -> Dict[str, Any]:
    expected = expected_service(port, proto)
    hits = match(observations)
    if best:
        svc_name = _norm(best[1][0])
        on_proto = [h for h in hits if not h["entry"]["service"] or _norm(h["entry"]["service"]) == svc_name
                    or (svc_name in ("http", "https", "tls") and _norm(h["entry"]["service"]) in ("http", "ipp"))]
        hits = on_proto
    product_hit = next((h for h in hits if h["entry"]["service"]), None)
    evidence, os_list = [], []
    tls = None
    for probe, obs in observations:
        if obs.get("tls.cert"):
            tls = dict(obs["tls.cert"], version=obs.get("tls.version", ""), cipher=obs.get("tls.cipher", ""))
            tls["warnings"] = cert_warnings(tls, tls["version"])
            evidence.append(f"TLS certificate: {tls['subject'] or '(no subject)'}; issuer {tls['issuer'] or '?'}; "
                            f"valid until {tls['not_after'][:10] or '?'}; {tls['key']}, {tls['sig']}")
        if obs["proto"]:
            evidence.append(f"{probe}: {obs['proto'][2]}")
        if obs.get("banner") and probe in ("null",) and obs.get("bytes"):
            evidence.append(f"greeting: {obs['banner'].strip().splitlines()[0][:120]!r}")
        if obs.get("http.server"):
            evidence.append(f"HTTP Server header: {obs['http.server'][:80]!r}")
        if obs.get("smb.ntlm_version"):
            evidence.append("NTLM challenge: version " + obs["smb.ntlm_version"]
                            + (f", computer {obs['smb.netbios_computer']}" if obs.get("smb.netbios_computer") else "")
                            + (f", domain {obs['smb.netbios_domain']}" if obs.get("smb.netbios_domain") else ""))
            w = _windows_hint(obs)
            if w:
                os_list.append(w)
        if obs.get("redis.os"):
            os_list.append({"family": _uname_family(obs["redis.os"]),
                            "distribution": "", "version": "", "kernel": obs["redis.os"], "netdev": "",
                            "confidence": 0.8, "source": "redis-info", "evidence": f"Redis INFO os: {obs['redis.os']}"})
        if obs.get("snmp.netdev"):
            os_list.append({"family": "Network OS", "distribution": "", "version": "", "netdev": obs["snmp.netdev"],
                            "confidence": 0.7, "source": "snmp-engine",
                            "evidence": f"SNMPv3 engine ID enterprise {obs.get('snmp.enterprise')} "
                                        f"({obs.get('snmp.vendor')})"})
    for h in hits[:3]:
        os_list += os_hints(h)
    if best:
        status = "confirmed" if best[1][1] >= 0.85 else "probable"
        service = best[1][0]
        conf = best[1][1]
    elif any(o.get("bytes") for _p, o in observations):
        status, service, conf = "unknown", "unknown", 0.0
    elif not observations and errors and "cancelled" not in errors and not reached:
        status, service, conf = "unreachable", registered_service(port, proto) or "unknown", 0.0
    elif proto == "udp":
        status, service, conf = "no-response", registered_service(port, proto) or "unknown", 0.0
    else:
        status, service, conf = "assumed", registered_service(port, proto) or "unknown", 0.2
    product = version = extra = vendor = ""
    fp_id, product_conf = "", 0.0
    if product_hit and status in ("confirmed", "probable", "unknown"):
        e, v = product_hit["entry"], product_hit["vars"]
        product, version, extra = _fill(e.get("product", ""), v), _fill(e.get("version", ""), v), _fill(e.get("extra", ""), v)
        vendor, fp_id = _fill(e.get("vendor", ""), v), e["id"]
        product_conf = float(e.get("confidence", 0.8))
        if status == "unknown":                  # a fingerprint matched data the protocol parsers did not prove
            status, service, conf = "probable", e["service"], min(product_conf, 0.8)
        evidence.append(f"fingerprint {e['id']}: {e.get('evidence', '')}")
    elif best and best[1][0] in ("http", "https"):
        o = next((o for _p, o in observations if o.get("http.server")), None)
        if o:
            product, product_conf = o["http.server"][:60], 0.5
            evidence.append("product is the server's own Server header (no fingerprint for it)")
    win = next((h for h in os_list if h.get("source") == "smb-ntlm"), None)
    if service == "smb" and not product and win:     # a Windows build in the NTLM challenge = Windows' own server
        product, product_conf, vendor = (("Samba", 0.6, "Samba team") if win["family"] != "Windows" else
                                         ("Microsoft Windows SMB server", win["confidence"], "Microsoft"))
        dia = next((o.get("smb.dialect") for _p, o in observations if o.get("smb.dialect")), "")
        extra = f"SMB {dia}" if dia else ""
    if status == "unknown":
        o = next((o for _p, o in observations if o.get("bytes")), {})
        evidence.append(f"answer (no fingerprint matches): {o.get('excerpt', '')[:120]!r}")
    cands = [_norm(x) for x in service.split("|")]
    mism = bool(expected and status in ("confirmed", "probable") and expected not in cands
                and not (cands == ["tls"] and expected == "http"))
    note = ""
    if mism:
        note = f"unexpected service: {service.upper()} on port {port} (usually {expected.upper()})"
    return {"ip": ip, "port": port, "proto": proto, "service": service, "product": product, "vendor": vendor,
            "version": version, "extra": extra, "status": status, "confidence": round(float(conf), 2),
            "product_confidence": round(product_conf, 2),
            "method": "+".join(p for p, _o in observations) or "none", "fingerprint": fp_id,
            "evidence": evidence[:12], "tls": tls, "os_hints": _dedupe_os(os_list), "expected": expected,
            "mismatch": mism, "note": note, "errors": errors[:6], "seconds": round(took, 2),
            "ts": datetime.datetime.now().isoformat(timespec="seconds"),
            "banner": legacy_banner(observations, tls)}


def _uname_family(u: str) -> str:
    for word, fam in (("Linux", "Linux"), ("Darwin", "macOS"), ("FreeBSD", "BSD"), ("OpenBSD", "BSD"),
                      ("Windows", "Windows"), ("CYGWIN", "Windows"), ("MINGW", "Windows")):
        if word in u:
            return fam
    return ""


def _dedupe_os(hints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen, out = set(), []
    for h in sorted(hints, key=lambda x: -x.get("confidence", 0)):
        k = (h.get("family"), h.get("distribution"), h.get("version"), h.get("netdev"))
        if k in seen:
            continue
        seen.add(k)
        out.append(h)
    return out


def legacy_banner(observations: List[Tuple[str, Dict[str, Any]]], tls: Optional[Dict[str, Any]]) -> str:
    """The short BANNER / INFO text NetScout always showed (and banner_vulns() reads): the HTTP Server
    header as 'HTTP <server>', else the first line of a greeting, else the TLS certificate summary."""
    for _p, o in observations:
        if o.get("http.server"):
            return "HTTP " + re.sub(r"[^\x20-\x7e]", "", o["http.server"])[:50]
    for p, o in observations:
        if p == "null" and o.get("banner"):
            return re.sub(r"[^\x20-\x7e]", "", o["banner"].strip().splitlines()[0])[:60]
        if p == "smb" and o.get("smb.dialect"):
            return f"SMB {o['smb.dialect']}" + (" signing required" if o.get("smb.signing_required") else "")
        if p == "rdp" and o.get("rdp.selected"):
            return f"RDP ({o['rdp.selected']})"
        if p == "redis" and o.get("redis.version"):
            return f"Redis {o['redis.version']}"
    if tls:
        left = tls.get("days_left")
        return (f"TLS {tls.get('version', '')} CN={tls.get('subject_cn') or '?'}"
                + ("" if left is None else f" ({left} days left)" if left >= 0 else " (EXPIRED)"))[:60]
    return ""


def detect(targets: Iterable[Tuple[Any, ...]], intensity: str = "standard", workers: int = 32,
           timing: Optional[Timing] = None, cancel: Any = None,
           on_result: Optional[Callable[[Dict[str, Any]], None]] = None) -> List[Dict[str, Any]]:
    """Identify many (ip, port[, "tcp"|"udp"]) targets in parallel. `workers` caps concurrent probes
    (1..128). `on_result` is called from worker threads - GUI callers must queue it to the Tk thread."""
    jobs = [(t[0], int(t[1]), t[2] if len(t) > 2 else "tcp") for t in targets]
    if intensity not in INTENSITY:
        raise ValueError(f"intensity must be one of {', '.join(INTENSITY)}")
    out: List[Dict[str, Any]] = []
    lock = threading.Lock()

    def one(job: Tuple[str, int, str]) -> Optional[Dict[str, Any]]:
        if cancel is not None and cancel.is_set():
            return None
        r = detect_one(job[0], job[1], job[2], intensity=intensity, timing=timing, cancel=cancel)
        with lock:
            out.append(r)
        if on_result:
            on_result(r)
        return r
    if jobs:
        with cf.ThreadPoolExecutor(max(1, min(int(workers), 128, len(jobs)))) as ex:
            list(ex.map(one, jobs))
    order = {(j[0], j[1], j[2]): i for i, j in enumerate(jobs)}
    out.sort(key=lambda r: order.get((r["ip"], r["port"], r["proto"]), 0))
    return out


def result_line(r: Dict[str, Any]) -> str:
    pv = " ".join(x for x in (r.get("product"), r.get("version")) if x) or "-"
    return (f"{r['ip']}:{r['port']}/{r['proto']}  {r['service']:<12} {pv:<34} {r['status']:<9} "
            f"{int(r['confidence'] * 100):>3}%  {r.get('note') or ''}").rstrip()
