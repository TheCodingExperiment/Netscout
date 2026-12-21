"""NetScout 4.0 - switch and infrastructure intelligence (read-only SNMP).

Per managed switch / router / AP it collects, where the device supports it:
  system (sysName, sysDescr, uptime, location), interfaces (IF-MIB ifTable + ifXTable: names, aliases,
  speed, admin/oper status, last change, octets/errors/discards with 64-bit counters when offered),
  duplex (EtherLike-MIB), the bridge forwarding table (Q-BRIDGE-MIB, else BRIDGE-MIB) - which MAC was
  learned on which port and VLAN, VLANs and PVIDs, LLDP and CDP neighbours, and PoE (POWER-ETHERNET-MIB).

Rules this module keeps:
  * READ-ONLY: only GET, GETNEXT and GETBULK are ever sent. There is no SET anywhere in NetScout's switch
    intelligence. (The old SWITCH LOCKDOWN tool is separate, admin-gated and asks first.)
  * SNMPv3 is preferred (authenticated: replies are signature-checked; the standard library has no AES/DES,
    so it is authNoPriv - not encrypted). SNMPv1/v2c are supported for older gear but flagged INSECURE:
    their community string crosses the network in clear text.
  * Secrets never appear in logs, errors, exports or the UI: SNMPv3 passwords live in the existing SNMPv3
    login store; v1/v2c communities are sealed with the OS secret store (DPAPI / Keychain / Secret Service)
    where available, otherwise kept only in the owner-only database - credentials_secure() says which.
  * Nothing is guessed: a section the device does not answer is recorded as UNAVAILABLE, not shown as empty
    or zero. A device's port is only named when there is evidence - LLDP/CDP (confirmed) or the forwarding
    table (inferred, with how many MACs share that port). Stale data is labelled with its age.
  * Bounded: every table walk has a row limit and the whole poll a time limit; both are reported.
"""
from __future__ import annotations

import copy
import datetime
import ipaddress
import random
import re
import socket
import sqlite3
import time
from collections import OrderedDict
from typing import Any, Callable, Dict, List, Optional, Tuple

import netscout as ns

from netscout_intel import store as st

# ---------------------------------------------------------------- OIDs
SYS = OrderedDict([("descr", "1.3.6.1.2.1.1.1.0"), ("objectid", "1.3.6.1.2.1.1.2.0"), ("uptime", "1.3.6.1.2.1.1.3.0"),
                   ("contact", "1.3.6.1.2.1.1.4.0"), ("name", "1.3.6.1.2.1.1.5.0"), ("location", "1.3.6.1.2.1.1.6.0")])
IF = "1.3.6.1.2.1.2.2.1"
IF_COLS = {2: "descr", 3: "type", 4: "mtu", 5: "speed", 6: "mac", 7: "admin", 8: "oper", 9: "last_change",
           10: "in_octets", 13: "in_discards", 14: "in_errors", 16: "out_octets", 19: "out_discards", 20: "out_errors"}
IFX = "1.3.6.1.2.1.31.1.1.1"
IFX_COLS = {1: "name", 6: "hc_in", 10: "hc_out", 15: "high_speed", 18: "alias"}
DUPLEX = "1.3.6.1.2.1.10.7.2.1.19"
BRIDGE_IF = "1.3.6.1.2.1.17.1.4.1.2"
Q_FDB_PORT = "1.3.6.1.2.1.17.7.1.2.2.1.2"
Q_FDB_STATUS = "1.3.6.1.2.1.17.7.1.2.2.1.3"
Q_VLAN_FDBID = "1.3.6.1.2.1.17.7.1.4.2.1.3"
FDB_PORT = "1.3.6.1.2.1.17.4.3.1.2"
FDB_STATUS = "1.3.6.1.2.1.17.4.3.1.3"
LLDP_REM = "1.0.8802.1.1.2.1.4.1.1"
LLDP_REM_COLS = {4: "chassis_subtype", 5: "chassis_id", 6: "port_subtype", 7: "port_id", 8: "port_desc",
                 9: "sys_name", 10: "sys_desc", 12: "caps"}
LLDP_CAPS = ("other", "repeater", "bridge", "wlan-ap", "router", "telephone", "docsis", "station")
LLDP_LOC_PORT = "1.0.8802.1.1.2.1.3.7.1"
LLDP_MAN = "1.0.8802.1.1.2.1.4.2.1.3"
CDP = "1.3.6.1.4.1.9.9.23.1.2.1.1"
CDP_COLS = {3: "addr_type", 4: "address", 6: "device_id", 7: "device_port", 8: "platform", 9: "caps"}
CDP_CAPS = ((0x01, "router"), (0x02, "bridge"), (0x04, "bridge"), (0x08, "bridge"), (0x10, "station"),
            (0x40, "repeater"), (0x80, "telephone"))
INFRA_CAPS = {"bridge", "router", "wlan-ap", "repeater"}
POE_PORT = "1.3.6.1.2.1.105.1.1.1"
POE_COLS = {3: "admin", 6: "detection", 10: "class"}
POE_MAIN = "1.3.6.1.2.1.105.1.3.1.1"

ADMIN = {1: "up", 2: "down", 3: "testing"}
OPER = {1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "not present", 7: "lower layer down"}
DUPLEX_TXT = {1: "unknown", 2: "half", 3: "full"}
POE_DET = {1: "disabled", 2: "searching", 3: "delivering power", 4: "fault", 5: "test", 6: "other fault"}
FDB_STAT = {1: "other", 2: "invalid", 3: "learned", 4: "self", 5: "mgmt"}
EXC = (0x80, 0x81, 0x82)                      # noSuchObject / noSuchInstance / endOfMibView

LIMITS = {"interfaces": 4096, "fdb": 32768, "lldp": 2048, "cdp": 2048, "poe": 4096, "vlans": 8192}
POLL_TIME_LIMIT = 180.0                       # seconds for one device, all sections
EDGE_MAX_MACS = 2                             # a port with more learned MACs is shared (uplink, unmanaged switch, AP)
FDB_KEEP_DAYS = 7
PORT_EVENT_KEEP_DAYS = 90
CISCO_VTP_VLAN_STATE = "1.3.6.1.4.1.9.9.46.1.3.1.1.2"     # vtpVlanState: 1 = operational
PER_VLAN_MAX = 64                                          # at most this many VLAN contexts per poll
STALE_AFTER = datetime.timedelta(hours=2)


class CollectError(Exception):
    pass


def oid_key(oid: str) -> Tuple[int, ...]:
    try:
        return tuple(int(x) for x in oid.split("."))
    except ValueError:
        return ()


def _under(oid: str, base: str) -> bool:
    return oid.startswith(base + ".")


# ---------------------------------------------------------------- walkers (the only network code here)
class V12Walker:
    """SNMPv1 / v2c, read-only. GETBULK on v2c (falls back to GETNEXT if the agent refuses it)."""

    def __init__(self, ip: str, community: str, version: str = "2c", timeout: float = 1.0, retries: int = 1,
                 port: int = 161, transport: Optional[Callable[[bytes], bytes]] = None, max_rep: int = 20):
        if version not in ("1", "2c"):
            raise ValueError("version must be '1' or '2c'")
        self.ip, self.port, self.timeout, self.retries = ip, port, timeout, retries
        self.version = version
        self._ver = 1 if version == "2c" else 0
        self._community = community.encode("utf-8")
        self.transport = transport or self._udp
        self.max_rep = max_rep
        self.bulk = version == "2c"
        self.incomplete = False
        self._args = (community, timeout, retries, port, transport, max_rep)
        self.last_error = ""
        self.requests = 0
        self.pdu_tags: List[int] = []

    def __repr__(self) -> str:                      # never the community
        return f"<V12Walker {self.ip} v{self.version}>"

    def _udp(self, pkt: bytes) -> bytes:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.settimeout(self.timeout)
            s.sendto(pkt, (self.ip, self.port))
            return s.recvfrom(65535)[0]
        finally:
            s.close()

    def _request(self, tag: int, oids: List[str]) -> Optional[List[Tuple[str, Tuple[int, bytes]]]]:
        rid = random.randint(1, 0x7FFFFFFF)
        f2, f3 = (0, self.max_rep) if tag == 0xA5 else (0, 0)
        vbs = b"".join(ns._ber_tlv(0x30, ns._ber_oid(o) + ns._ber_tlv(0x05, b"")) for o in oids)
        pdu = ns._ber_tlv(tag, ns._ber_int(rid) + ns._ber_int(f2) + ns._ber_int(f3) + ns._ber_tlv(0x30, vbs))
        pkt = ns._ber_tlv(0x30, ns._ber_int(self._ver) + ns._ber_tlv(0x04, self._community) + pdu)
        for _ in range(self.retries + 1):
            self.requests += 1
            self.pdu_tags.append(tag)
            try:
                data = self.transport(pkt)
                reqid, err, vb = _parse_v12(data)
            except (OSError, ValueError, IndexError, TypeError):
                continue
            if reqid != rid:
                continue
            if err:
                self.last_error = f"agent error-status {err}" + (" (noSuchName)" if err == 2 else "")
                return [] if err == 2 else None
            return vb
        self.last_error = "no answer (wrong community, SNMP off, or an ACL drops this computer)"
        return None

    def get(self, oids: List[str]) -> Dict[str, Tuple[int, bytes]]:
        vb = self._request(0xA0, list(oids)) or []
        return OrderedDict((o, tv) for o, tv in vb if tv[0] not in EXC)

    def walk(self, base: str, limit: int = 4096, cancel: Any = None) -> "OrderedDict[str, Tuple[int, bytes]]":
        out: "OrderedDict[str, Tuple[int, bytes]]" = OrderedDict()
        cur = base
        self.incomplete = False
        while len(out) < limit:
            if cancel is not None and cancel.is_set():
                self.last_error, self.incomplete = "stopped", True
                break
            tag = 0xA5 if self.bulk else 0xA1
            vb = self._request(tag, [cur])
            if vb is None and tag == 0xA5 and not out:
                self.bulk = False                      # an agent that refuses GETBULK: walk the slow way
                continue
            if vb is None:
                self.incomplete = True                 # it stopped answering part-way: say so, don't pretend
                break
            if not vb:
                break
            moved = False
            for oid, tv in vb:
                if tv[0] in EXC or not _under(oid, base) or oid_key(oid) <= oid_key(cur):
                    return out
                out[oid] = tv
                cur, moved = oid, True
                if len(out) >= limit:
                    break
            if not moved:
                break
        return out


def _parse_v12(data: bytes) -> Tuple[int, int, List[Tuple[str, Tuple[int, bytes]]]]:
    _t, body, _ = ns._ber_parse(data, 0)
    i = 0
    _, _ver, i = ns._ber_parse(body, i)
    _, _comm, i = ns._ber_parse(body, i)
    ptag, pdu, _ = ns._ber_parse(body, i)
    if ptag != 0xA2:
        raise ValueError("not a response")
    j = 0
    _, rid, j = ns._ber_parse(pdu, j)
    _, err, j = ns._ber_parse(pdu, j)
    _, _idx, j = ns._ber_parse(pdu, j)
    _, vbl, _ = ns._ber_parse(pdu, j)
    out, k = [], 0
    while k < len(vbl):
        _, one, k = ns._ber_parse(vbl, k)
        _, oidb, m = ns._ber_parse(one, 0)
        xt, xv, _ = ns._ber_parse(one, m)
        out.append((ns._oid_str(oidb), (xt, xv)))
    return (int.from_bytes(rid, "big", signed=True), int.from_bytes(err, "big") if err else 0, out)


class _BulkV3Session(ns.SNMPv3Session):
    """The engine's authenticated SNMPv3 session, plus GETBULK (same signing and reply verification)."""
    max_rep = 20

    def _scoped(self, tag, reqid, oids):
        if tag != 0xA5:
            return super()._scoped(tag, reqid, oids)
        vbs = b"".join(ns._ber_tlv(0x30, ns._ber_oid(o) + ns._ber_tlv(0x05, b"")) for o in oids)
        pdu = ns._ber_tlv(0xA5, ns._ber_int(reqid) + ns._ber_int(0) + ns._ber_int(self.max_rep) + ns._ber_tlv(0x30, vbs))
        return ns._ber_tlv(0x30, ns._ber_tlv(0x04, self.engine_id) + ns._ber_tlv(0x04, self.context) + pdu)


def _v12_with_context(self, vlan: int) -> "V12Walker":
    """Cisco's per-VLAN BRIDGE tables: the same community with @vlan (read-only, like everything here)."""
    community, timeout, retries, port, transport, max_rep = self._args
    return V12Walker(self.ip, f"{community}@{int(vlan)}", self.version, timeout=timeout, retries=retries, port=port,
                     transport=transport or self.transport, max_rep=max_rep)


V12Walker.with_context = _v12_with_context


class V3Walker:
    """SNMPv3 authNoPriv or authPriv/AES (the engine's SNMPv3Session: every reply's signature is verified;
    an encrypted login only ever accepts encrypted replies)."""
    version = "3"

    def __init__(self, session: ns.SNMPv3Session):
        self.s = session
        self.bulk = isinstance(session, _BulkV3Session)
        self.incomplete = False
        self.requests = 0
        self.pdu_tags: List[int] = []

    def __repr__(self) -> str:
        return f"<V3Walker {self.s.ip}>"

    def with_context(self, vlan: int) -> "V3Walker":
        """The SNMPv3 equivalent of community@vlan: contextName "vlan-N" (same keys, same security level)."""
        s2 = copy.copy(self.s)
        s2.context = f"vlan-{int(vlan)}".encode()
        w = V3Walker(s2)
        w.bulk = self.bulk
        return w

    @property
    def last_error(self) -> str:
        return self.s.last_error

    def _req(self, tag, oids):
        self.requests += 1
        self.pdu_tags.append(tag)
        return self.s.request(tag, oids)

    def get(self, oids: List[str]) -> Dict[str, Tuple[int, bytes]]:
        return OrderedDict((self._req(0xA0, list(oids)) or {}).items())

    def walk(self, base: str, limit: int = 4096, cancel: Any = None) -> "OrderedDict[str, Tuple[int, bytes]]":
        out: "OrderedDict[str, Tuple[int, bytes]]" = OrderedDict()
        cur = base
        self.incomplete = False
        while len(out) < limit:
            if cancel is not None and cancel.is_set():
                self.incomplete = True
                break
            tag = 0xA5 if self.bulk else 0xA1
            r = self._req(tag, [cur])
            if r is None and tag == 0xA5 and not out:
                self.bulk = False
                continue
            if r is None:
                self.incomplete = True
                break
            if not r:
                break
            moved = False
            for oid, tv in r.items():
                if not _under(oid, base) or oid_key(oid) <= oid_key(cur):
                    return out
                out[oid] = tv
                cur, moved = oid, True
                if len(out) >= limit:
                    break
            if not moved:
                break
        return out


# ---------------------------------------------------------------- value decoding
def _u(tv) -> Optional[int]:
    if not tv or tv[0] in EXC:
        return None
    tag, raw = tv
    if tag == 0x02:
        return int.from_bytes(raw, "big", signed=True) if raw else 0
    if tag in (0x41, 0x42, 0x43, 0x46, 0x47):
        return int.from_bytes(raw, "big") if raw else 0
    return None


def _txt(tv) -> str:
    if not tv or tv[0] in EXC:
        return ""
    tag, raw = tv
    if tag == 0x06:
        return ns._oid_str(raw) if raw else ""
    if tag == 0x40 and len(raw) == 4:
        return socket.inet_ntoa(raw)
    s = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw)
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", s).strip()


def _mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw) if isinstance(raw, (bytes, bytearray)) and len(raw) == 6 else ""


def _suffix(oid: str, base: str) -> List[int]:
    return [int(x) for x in oid[len(base) + 1:].split(".")] if _under(oid, base) else []


def _id_text(subtype: Optional[int], raw: bytes, chassis: bool) -> str:
    """LLDP chassis/port IDs: MAC (chassis 4 / port 3), network address (chassis 5 / port 4), else text."""
    if (chassis and subtype == 4) or (not chassis and subtype == 3):
        return _mac(raw) or raw.hex()
    if (chassis and subtype == 5) or (not chassis and subtype == 4):
        if len(raw) == 5 and raw[0] == 1:
            return socket.inet_ntoa(raw[1:])
    txt = _txt((0x04, raw))
    return txt if txt and txt.isprintable() else (_mac(raw) or raw.hex())


# ---------------------------------------------------------------- the collector
def collect(walker: Any, cancel: Any = None, time_limit: float = POLL_TIME_LIMIT,
            limits: Optional[Dict[str, int]] = None, clock: Callable[[], float] = time.monotonic) -> Dict[str, Any]:
    """Read everything the device offers. Raises CollectError if it does not answer at all."""
    lim = dict(LIMITS, **(limits or {}))
    t0 = clock()
    res: Dict[str, Any] = {"version": walker.version, "system": {}, "ports": {}, "bridge": {}, "fdb": [],
                           "neighbors": [], "vlans": {}, "pvid": {}, "poe": {}, "poe_main": {}, "sections": {}}
    sec = res["sections"]

    partial = {"why": ""}

    def note(name, available, rows=0, text=""):
        if partial["why"]:
            text = (text + "; " if text else "") + f"INCOMPLETE - the device stopped answering part-way ({partial['why']})"
            partial["why"] = ""
        sec[name] = {"available": bool(available), "rows": int(rows), "note": text, "complete": "INCOMPLETE" not in text}

    def out_of_time(name):
        if cancel is not None and cancel.is_set():
            note(name, False, 0, "not collected - stopped")
            return True
        if clock() - t0 > time_limit:
            note(name, False, 0, f"not collected - the {int(time_limit)} s time limit was reached")
            return True
        return False

    def walk(base, cap):
        rows = walker.walk(base, limit=cap, cancel=cancel)
        if getattr(walker, "incomplete", False):
            partial["why"] = walker.last_error or "no answer"
        return rows

    got = walker.get(list(SYS.values()))
    if not got:
        raise CollectError(walker.last_error or "no answer")
    for k, oid in SYS.items():
        tv = got.get(oid)
        res["system"][k] = _u(tv) if k == "uptime" else _txt(tv)
    note("system", True, len(got))

    # ---- interfaces
    if not out_of_time("interfaces"):
        ports: Dict[int, Dict[str, Any]] = {}
        truncated = False
        for tbl, col, key in [(IF, c, k) for c, k in IF_COLS.items()] + [(IFX, c, k) for c, k in IFX_COLS.items()]:
            base = f"{tbl}.{col}"
            rows = walk(base, lim["interfaces"])
            truncated = truncated or len(rows) >= lim["interfaces"]
            for oid, tv in rows.items():
                idx = _suffix(oid, base)
                if len(idx) != 1:
                    continue
                p = ports.setdefault(idx[0], {"ifindex": idx[0]})
                p[key] = tv
            if out_of_time("interfaces"):
                break
        for i, p in ports.items():
            hc = p.get("hc_in") is not None and _u(p.get("hc_in")) is not None
            spd = _u(p.get("high_speed"))
            if not spd:
                raw = _u(p.get("speed"))
                spd = (raw / 1e6) if raw is not None and raw < 4294967295 else spd
            res["ports"][i] = {
                "ifindex": i, "name": _txt(p.get("name")) or _txt(p.get("descr")) or f"if{i}",
                "descr": _txt(p.get("descr")), "alias": _txt(p.get("alias")), "type": _u(p.get("type")),
                "mtu": _u(p.get("mtu")), "speed_mbps": float(spd) if spd is not None else None,
                "mac": _mac(p["mac"][1]) if p.get("mac") and p["mac"][0] == 0x04 else "",
                "admin": ADMIN.get(_u(p.get("admin")) or 0, "unknown"),
                "oper": OPER.get(_u(p.get("oper")) or 0, "unknown"),
                "last_change": _u(p.get("last_change")),
                "in_octets": _u(p.get("hc_in")) if hc else _u(p.get("in_octets")),
                "out_octets": _u(p.get("hc_out")) if hc else _u(p.get("out_octets")),
                "counter_bits": 64 if hc else 32,
                "in_errors": _u(p.get("in_errors")), "out_errors": _u(p.get("out_errors")),
                "in_discards": _u(p.get("in_discards")), "out_discards": _u(p.get("out_discards")),
                "duplex": None, "pvid": None, "bridge_port": None, "poe": None, "poe_class": None}
        note("interfaces", bool(ports), len(ports), "truncated at the row limit" if truncated else
             ("" if ports else "the device did not return IF-MIB"))
    # ---- duplex
    if res["ports"] and not out_of_time("duplex"):
        rows = walk(DUPLEX, lim["interfaces"])
        for oid, tv in rows.items():
            idx = _suffix(oid, DUPLEX)
            if len(idx) == 1 and idx[0] in res["ports"]:
                res["ports"][idx[0]]["duplex"] = DUPLEX_TXT.get(_u(tv) or 0, "unknown")
        note("duplex", bool(rows), len(rows), "" if rows else "EtherLike-MIB not offered - duplex unavailable")
    # ---- bridge port -> ifIndex
    if not out_of_time("bridge"):
        rows = walk(BRIDGE_IF, lim["interfaces"])
        for oid, tv in rows.items():
            idx = _suffix(oid, BRIDGE_IF)
            if len(idx) == 1 and _u(tv) is not None:
                res["bridge"][idx[0]] = _u(tv)
                if _u(tv) in res["ports"]:
                    res["ports"][_u(tv)]["bridge_port"] = idx[0]
        note("bridge", bool(rows), len(rows), "" if rows else "BRIDGE-MIB not offered - no MAC-to-port data")
    # ---- forwarding table: Q-BRIDGE first (per VLAN), else BRIDGE-MIB
    if not out_of_time("fdb"):
        fdb_to_vlan: Dict[int, int] = {}
        for oid, tv in walk(Q_VLAN_FDBID, lim["vlans"]).items():
            idx = _suffix(oid, Q_VLAN_FDBID)
            if len(idx) == 2 and _u(tv) is not None:
                fdb_to_vlan[_u(tv)] = idx[1]
        rows = walk(Q_FDB_PORT, lim["fdb"])
        status = walk(Q_FDB_STATUS, lim["fdb"]) if rows else {}
        source = "Q-BRIDGE-MIB"
        if rows:
            for oid, tv in rows.items():
                idx = _suffix(oid, Q_FDB_PORT)
                if len(idx) != 7:
                    continue
                fid, mac = idx[0], ":".join(f"{b:02x}" for b in idx[1:])
                bp = _u(tv)
                stv = status.get(f"{Q_FDB_STATUS}.{'.'.join(str(x) for x in idx)}")
                res["fdb"].append({"mac": mac, "vlan": fdb_to_vlan.get(fid, fid), "vlan_assumed": fid not in fdb_to_vlan,
                                   "bridge_port": bp, "ifindex": res["bridge"].get(bp),
                                   "status": FDB_STAT.get(_u(stv) or 3, "learned")})
        else:
            source = "BRIDGE-MIB"
            rows = walk(FDB_PORT, lim["fdb"])
            status = walk(FDB_STATUS, lim["fdb"]) if rows else {}
            for oid, tv in rows.items():
                idx = _suffix(oid, FDB_PORT)
                if len(idx) != 6:
                    continue
                mac = ":".join(f"{b:02x}" for b in idx)
                bp = _u(tv)
                stv = status.get(f"{FDB_STATUS}.{'.'.join(str(x) for x in idx)}")
                res["fdb"].append({"mac": mac, "vlan": None, "vlan_assumed": False, "bridge_port": bp,
                                   "ifindex": res["bridge"].get(bp), "status": FDB_STAT.get(_u(stv) or 3, "learned")})
        n = len(res["fdb"])
        note("fdb", bool(rows), n, (f"from {source}" + ("; truncated at the row limit" if n >= lim["fdb"] else ""))
             if rows else "no forwarding table offered (or empty) - port mapping unavailable")
    # ---- 4.1: per-VLAN forwarding tables. Cisco keeps one BRIDGE-MIB table per VLAN, reachable only as
    # community@vlan (v1/v2c) or SNMPv3 context "vlan-N"; without this only VLAN 1 is visible there.
    if (hasattr(walker, "with_context") and str(res["system"].get("objectid", "")).startswith("1.3.6.1.4.1.9.")
            and not any(f.get("vlan") is not None and not f.get("vlan_assumed") for f in res["fdb"])
            and not out_of_time("fdb_vlan")):
        vlans = sorted({_suffix(oid, CISCO_VTP_VLAN_STATE)[-1] for oid, tv in walk(CISCO_VTP_VLAN_STATE, 4096).items()
                        if _u(tv) == 1 and _suffix(oid, CISCO_VTP_VLAN_STATE)})
        vlans = [v for v in vlans if not 1002 <= v <= 1005]            # Cisco's reserved FDDI / Token Ring VLANs
        done, got, skipped = [], [], max(0, len(vlans) - PER_VLAN_MAX)
        for v in vlans[:PER_VLAN_MAX]:
            if clock() - t0 > time_limit or (cancel is not None and cancel.is_set()):
                skipped += 1
                continue
            w2 = walker.with_context(v)
            bmap = {}
            for oid, tv in w2.walk(BRIDGE_IF, lim["interfaces"], cancel).items():
                idx = _suffix(oid, BRIDGE_IF)
                if idx and _u(tv) is not None:
                    bmap[idx[0]] = _u(tv)
            rows2 = w2.walk(FDB_PORT, lim["fdb"], cancel)
            status2 = w2.walk(FDB_STATUS, lim["fdb"], cancel) if rows2 else {}
            for oid, tv in rows2.items():
                idx = _suffix(oid, FDB_PORT)
                if len(idx) != 6:
                    continue
                bp = _u(tv)
                stv = status2.get(f"{FDB_STATUS}.{'.'.join(str(x) for x in idx)}")
                got.append({"mac": ":".join(f"{b:02x}" for b in idx), "vlan": v, "vlan_assumed": False,
                            "bridge_port": bp, "ifindex": bmap.get(bp, res["bridge"].get(bp)),
                            "status": FDB_STAT.get(_u(stv) or 3, "learned"), "source": "per-vlan"})
            done.append(v)
        if got:
            vl_seen = {g["vlan"] for g in got}
            # the default context's VLAN-less entries are VLAN 1's: keep them only if VLAN 1 was not read per-VLAN
            res["fdb"] = [f for f in res["fdb"] if not (f.get("vlan") is None and 1 in vl_seen)] + got
        note("fdb_vlan", bool(done), len(got),
             (f"per-VLAN forwarding tables read for {len(done)} VLAN(s) (Cisco community@vlan / context vlan-N)"
              + (f"; {skipped} VLAN(s) not read (limit {PER_VLAN_MAX} or time)" if skipped else ""))
             if done else "no per-VLAN tables offered")
    # ---- VLANs (Q-BRIDGE-MIB): names, member ports (tagged / untagged) and each port's PVID
    if not out_of_time("vlans"):
        def bpname(bp):
            ifi = res["bridge"].get(bp)
            return res["ports"].get(ifi, {}).get("name") or f"bridge port {bp}"
        names = {}
        for oid, tv in walk(ns._Q_VLAN_NAME, lim["vlans"]).items():
            idx = _suffix(oid, ns._Q_VLAN_NAME)
            if len(idx) == 1:
                names[idx[0]] = _txt(tv)
        egress, untag = {}, {}
        for base, dst in ((ns._Q_EGRESS, egress), (ns._Q_UNTAGGED, untag)):
            for oid, tv in walk(base, lim["vlans"]).items():
                idx = _suffix(oid, base)
                if len(idx) == 2 and tv[0] == 0x04:
                    dst[idx[1]] = ns._portlist(tv[1])
        for vid in sorted(set(names) | set(egress) | set(untag)):
            u = untag.get(vid, set())
            t = egress.get(vid, set()) - u
            res["vlans"][vid] = {"name": names.get(vid) or f"VLAN {vid}", "untagged": [bpname(b) for b in sorted(u)],
                                 "tagged": [bpname(b) for b in sorted(t)]}
        for oid, tv in walk(ns._Q_PVID, lim["vlans"]).items():
            idx = _suffix(oid, ns._Q_PVID)
            if len(idx) == 1 and _u(tv) is not None:
                res["pvid"][idx[0]] = _u(tv)
                ifi = res["bridge"].get(idx[0])
                if ifi in res["ports"]:
                    res["ports"][ifi]["pvid"] = _u(tv)
        note("vlans", bool(res["vlans"] or res["pvid"]), len(res["vlans"]),
             "" if (res["vlans"] or res["pvid"]) else "Q-BRIDGE-MIB VLANs not offered - VLANs unavailable")
    # ---- LLDP
    if not out_of_time("lldp"):
        cols: Dict[Tuple[int, ...], Dict[str, Any]] = {}
        for col, key in LLDP_REM_COLS.items():
            base = f"{LLDP_REM}.{col}"
            for oid, tv in walk(base, lim["lldp"]).items():
                idx = tuple(_suffix(oid, base))
                if len(idx) == 3:
                    cols.setdefault(idx, {})[key] = tv
        loc: Dict[int, Dict[str, str]] = {}
        for col, key in ((2, "subtype"), (3, "id"), (4, "desc")):
            base = f"{LLDP_LOC_PORT}.{col}"
            for oid, tv in walk(base, lim["lldp"]).items():
                idx = _suffix(oid, base)
                if len(idx) == 1:
                    loc.setdefault(idx[0], {})[key] = tv
        man: Dict[Tuple[int, ...], str] = {}
        for oid, _tv in walk(LLDP_MAN, lim["lldp"]).items():
            idx = _suffix(oid, LLDP_MAN)
            if len(idx) >= 9 and idx[3] == 1 and idx[4] == 4:           # IPv4 management address in the index
                man.setdefault(tuple(idx[:3]), ".".join(str(x) for x in idx[5:9]))
        for (tm, lp, ri), c in cols.items():
            lport = loc.get(lp, {})
            lname = _txt(lport.get("id")) or _txt(lport.get("desc")) or str(lp)
            ifi, how = _lldp_ifindex(lp, lname, res)
            res["neighbors"].append({
                "protocol": "lldp", "local_port": lname, "ifindex": ifi, "ifindex_how": how,
                "chassis_id": _id_text(_u(c.get("chassis_subtype")), (c.get("chassis_id") or (0x04, b""))[1], True),
                "port_id": _id_text(_u(c.get("port_subtype")), (c.get("port_id") or (0x04, b""))[1], False),
                "port_desc": _txt(c.get("port_desc")), "sys_name": _txt(c.get("sys_name")),
                "sys_desc": _txt(c.get("sys_desc"))[:200], "platform": "", "mgmt_ip": man.get((tm, lp, ri), ""),
                "caps": ",".join(lldp_caps((c.get("caps") or (0x04, b""))[1]))})
        note("lldp", bool(cols), len(cols), "" if cols else "no LLDP neighbours reported (LLDP off, or none)")
    # ---- CDP (Cisco and some others)
    if not out_of_time("cdp"):
        cols2: Dict[Tuple[int, ...], Dict[str, Any]] = {}
        for col, key in CDP_COLS.items():
            base = f"{CDP}.{col}"
            for oid, tv in walk(base, lim["cdp"]).items():
                idx = tuple(_suffix(oid, base))
                if len(idx) == 2:
                    cols2.setdefault(idx, {})[key] = tv
        for (ifi, _di), c in cols2.items():
            addr = (c.get("address") or (0x04, b""))[1]
            ip = socket.inet_ntoa(addr) if _u(c.get("addr_type")) == 1 and len(addr) == 4 else ""
            port = res["ports"].get(ifi, {})
            res["neighbors"].append({
                "protocol": "cdp", "local_port": port.get("name") or f"if{ifi}", "ifindex": ifi if port else None,
                "ifindex_how": "cdp index", "chassis_id": _txt(c.get("device_id")), "port_id": _txt(c.get("device_port")),
                "port_desc": "", "sys_name": _txt(c.get("device_id")), "sys_desc": "", "platform": _txt(c.get("platform")),
                "mgmt_ip": ip, "caps": ",".join(cdp_caps((c.get("caps") or (0x04, b""))[1]))})
        note("cdp", bool(cols2), len(cols2), "" if cols2 else "no CDP neighbours (CDP not supported, off, or none)")
    # ---- PoE
    if not out_of_time("poe"):
        pcols: Dict[Tuple[int, ...], Dict[str, Any]] = {}
        for col, key in POE_COLS.items():
            base = f"{POE_PORT}.{col}"
            for oid, tv in walk(base, lim["poe"]).items():
                idx = tuple(_suffix(oid, base))
                if len(idx) == 2:
                    pcols.setdefault(idx, {})[key] = tv
        for (grp, pi), c in pcols.items():
            det = POE_DET.get(_u(c.get("detection")) or 0, "unknown")
            cls = _u(c.get("class"))
            res["poe"][f"{grp}.{pi}"] = {"group": grp, "port": pi, "detection": det,
                                         "class": f"class {cls - 1}" if cls else "", "admin": _u(c.get("admin")) == 1}
            # PSE port numbers are the PSE's own; matched to a bridge port of the same number (inferred)
            ifi = res["bridge"].get(pi) if grp == 1 else None
            if ifi in res["ports"]:
                res["ports"][ifi]["poe"] = det
                res["ports"][ifi]["poe_class"] = f"class {cls - 1}" if cls else ""
        for col, key in ((2, "power_w"), (3, "status"), (4, "consumption_w")):
            base = f"{POE_MAIN}.{col}"
            for oid, tv in walk(base, 64).items():
                idx = _suffix(oid, base)
                if len(idx) == 1:
                    res["poe_main"].setdefault(idx[0], {})[key] = _u(tv)
        note("poe", bool(pcols), len(pcols), "PoE port numbers matched to bridge ports by number (inferred)"
             if pcols else "POWER-ETHERNET-MIB not offered - PoE unavailable")
    res["seconds"] = round(clock() - t0, 2)
    res["requests"] = getattr(walker, "requests", 0)
    return res


def lldp_caps(raw: bytes) -> List[str]:
    """LLDP system capabilities (BITS: the first octet's high bit is capability 0)."""
    return [LLDP_CAPS[i] for i in range(min(8 * len(raw or b""), len(LLDP_CAPS))) if raw[i // 8] & (0x80 >> (i % 8))]


def cdp_caps(raw: bytes) -> List[str]:
    v = int.from_bytes(raw or b"", "big")
    return sorted({name for bit, name in CDP_CAPS if v & bit})


def is_infrastructure(caps: str) -> bool:
    """Is a neighbour network gear (switch, router, AP)? Unknown capabilities count as yes - the safe side
    for port mapping (it stops NetScout from claiming a direct connection it cannot show)."""
    c = {x for x in (caps or "").split(",") if x}
    return not c or bool(c & INFRA_CAPS)


def _lldp_ifindex(lp: int, lname: str, res: Dict[str, Any]) -> Tuple[Optional[int], str]:
    """Which interface is LLDP's local port number? By name when the switch says (evidence), else by the
    bridge-port number (common, but inferred), else unknown."""
    low = lname.strip().lower()
    for i, p in res["ports"].items():
        if low and low in (str(p.get("name", "")).lower(), str(p.get("descr", "")).lower()):
            return i, "matched by port name"
    if lp in res["bridge"]:
        return res["bridge"][lp], "matched by port number (inferred)"
    return None, "local port not matched to an interface"


# ---------------------------------------------------------------- credentials + device registry
class InfraError(ValueError):
    pass


def add_device(ip: str, version: str, label: str = "", community: str = "", v3_user: str = "", v3_password: str = "",
               v3_proto: str = "SHA", poll_minutes: int = 15, path: Optional[str] = None,
               authz: Any = None, v3_priv: str = "", v3_priv_password: str = "") -> Dict[str, Any]:
    """Register a switch/router/AP for read-only polling. Secrets are sealed and never echoed back.
    v3_priv="AES" (4.1) makes it an encrypted (authPriv) login."""
    try:
        ip = str(ipaddress.ip_address(str(ip).strip()))
    except ValueError:
        raise InfraError(f"'{ip}' is not an IPv4 address")
    if ipaddress.ip_address(ip).version != 4:
        raise InfraError("IPv4 only")
    from netscout_intel import scope as sc
    ok, why = sc.authorization(f"{ip}/32", authz)
    if not ok:
        raise InfraError(why)
    version = str(version).strip().lower().lstrip("v")
    if version not in ("3", "2c", "1"):
        raise InfraError("SNMP version must be 3 (recommended), 2c or 1")
    secret = ""
    if version == "3":
        ok, msg = ns.snmpv3_set_login(ip, v3_user.strip(), v3_password, v3_proto, priv=(v3_priv or None),
                                      priv_password=(v3_priv_password if v3_priv else None))
        if not ok:
            raise InfraError(msg)
    else:
        if not community:
            raise InfraError("an SNMP community is required for v1/v2c")
        secret = ns._secret_seal(community, account=f"snmp-community:{ip}")
    ts = st.now_iso()
    with st.Store(path) as conn:
        if st.one(conn, "SELECT id FROM infra_devices WHERE ip = ?", (ip,)):
            conn.execute("UPDATE infra_devices SET snmp_version = ?, v3_user = ?, v3_proto = ?, secret = ?, "
                         "label = CASE WHEN ? != '' THEN ? ELSE label END, updated = ?, poll_minutes = ? WHERE ip = ?",
                         (version, v3_user.strip() if version == "3" else "", v3_proto if version == "3" else "",
                          secret, label, label, ts, max(5, min(1440, int(poll_minutes))), ip))
        else:
            conn.execute("INSERT INTO infra_devices (ip, label, snmp_version, v3_user, v3_proto, secret, enabled, added, "
                         "updated, poll_minutes) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)",
                         (ip, label.strip()[:60], version, v3_user.strip() if version == "3" else "",
                          v3_proto if version == "3" else "", secret, ts, ts, max(5, min(1440, int(poll_minutes)))))
        dev = st.one(conn, "SELECT * FROM infra_devices WHERE ip = ?", (ip,))
    ns.audit_log("switch added for polling", target=ip, method=f"snmpv{version}",
                 command=("SNMPv3 authNoPriv login stored" if version == "3" else "community stored (hidden)"), ok=True)
    return public(dev)


def public(dev: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """A device row safe to show or export: the secret is replaced by whether one is saved."""
    if not dev:
        return {}
    d = {k: v for k, v in dev.items() if k != "secret"}
    d["credential"] = ("SNMPv3 login saved" if dev.get("snmp_version") == "3" else
                       ("community saved (hidden)" if dev.get("secret") else "no community saved"))
    d["insecure"] = dev.get("snmp_version") in ("1", "2c")
    priv = ""
    if dev.get("snmp_version") == "3":
        try:
            priv = (ns.netsec_config_load()["snmpv3"].get(dev.get("ip")) or {}).get("priv") or ""
        except Exception:
            priv = ""
    d["security_level"] = ("authPriv" if priv else "authNoPriv") if dev.get("snmp_version") == "3" else "community"
    d["security_note"] = (f"SNMPv3 authenticated and encrypted ({priv}-128, authPriv)" if priv else
                          "SNMPv3 authenticated (replies signature-checked); not encrypted (authNoPriv)"
                          if dev.get("snmp_version") == "3" else
                          f"SNMPv{dev.get('snmp_version')} - INSECURE: the community string crosses the network in "
                          "clear text. Use SNMPv3 where the device supports it.")
    return d


def list_devices(path: Optional[str] = None) -> List[Dict[str, Any]]:
    with st.Store(path) as conn:
        rs = st.rows(conn, "SELECT * FROM infra_devices ORDER BY ip")
    return [public(r) for r in rs]


def get_device(dev_id: int, path: Optional[str] = None) -> Dict[str, Any]:
    with st.Store(path) as conn:
        return public(st.one(conn, "SELECT * FROM infra_devices WHERE id = ?", (int(dev_id),)))


def remove_device(dev_id: int, path: Optional[str] = None) -> bool:
    with st.Store(path) as conn:
        d = st.one(conn, "SELECT * FROM infra_devices WHERE id = ?", (int(dev_id),))
        if not d:
            return False
        for t in ("infra_ports", "infra_fdb", "infra_neighbors", "infra_vlans"):
            conn.execute(f"DELETE FROM {t} WHERE device_id = ?", (d["id"],))
        conn.execute("DELETE FROM infra_devices WHERE id = ?", (d["id"],))
    note = "device removed"
    if d.get("snmp_version") in ("1", "2c") and str(d.get("secret") or "").split(":")[0] in ("keychain", "secretservice"):
        # the OS secret store keeps its own copy: overwrite it with random junk so the community is gone
        import secrets
        ns._secret_seal(secrets.token_hex(24), account=f"snmp-community:{d['ip']}")
        note = "device removed; its community overwritten in the OS secret store"
    elif d.get("snmp_version") == "3":
        note = "device removed; its SNMPv3 login stays in NETWORK SECURITY > SNMPv3 LOGIN (shared with VLAN checks)"
    ns.audit_log("switch removed from polling", target=d["ip"], method=f"snmpv{d['snmp_version']}", command=note, ok=True)
    return True


def walker_for(dev: Dict[str, Any], transport: Optional[Callable[[bytes], bytes]] = None, timeout: float = 1.2) -> Any:
    """Build the read-only walker from a stored device row (the secret is opened only here, in memory)."""
    if dev.get("snmp_version") == "3":
        rec = ns.netsec_config_load()["snmpv3"].get(dev["ip"])
        if not rec:
            raise InfraError("no SNMPv3 login is saved for this device - add it again")
        pw = ns._secret_open(rec["secret"])
        if not pw:
            raise InfraError("the saved SNMPv3 password can't be opened on this account/PC - add it again")
        if rec.get("priv"):                     # encrypted login: never fall back to an unencrypted one
            pw2 = ns._secret_open(rec.get("priv_secret") or "")
            if not pw2:
                raise InfraError("the saved SNMPv3 privacy password can't be opened on this account/PC - add it "
                                 "again (NetScout will not poll an encrypted login unencrypted)")
            return V3Walker(_BulkV3Session(dev["ip"], rec["user"], pw, rec.get("proto", "SHA"), timeout=timeout,
                                           transport=transport, priv=rec["priv"], priv_password=pw2))
        return V3Walker(_BulkV3Session(dev["ip"], rec["user"], pw, rec.get("proto", "SHA"), timeout=timeout,
                                       transport=transport))
    comm = ns._secret_open(dev.get("secret") or "")
    if not comm:
        raise InfraError("the saved community can't be opened on this account/PC - add it again")
    return V12Walker(dev["ip"], comm, dev["snmp_version"], timeout=timeout, transport=transport)


# ---------------------------------------------------------------- polling + storage
def poll(dev_id: int, transport: Optional[Callable[[bytes], bytes]] = None, cancel: Any = None,
         time_limit: float = POLL_TIME_LIMIT, path: Optional[str] = None, ts: Optional[str] = None,
         limits: Optional[Dict[str, int]] = None) -> Dict[str, Any]:
    """Poll one device and store the result. Returns the poll record (never containing a secret)."""
    ts = ts or st.now_iso()
    with st.Store(path) as conn:
        dev = st.one(conn, "SELECT * FROM infra_devices WHERE id = ?", (int(dev_id),))
    if not dev:
        raise InfraError(f"device #{dev_id} is not registered")
    started = time.monotonic()
    try:
        walker = walker_for(dev, transport)
        res = collect(walker, cancel=cancel, time_limit=time_limit, limits=limits)
        err = ""
    except (CollectError, InfraError) as e:
        res, err = None, str(e)
    except (OSError, ValueError) as e:
        res, err = None, f"{type(e).__name__}: {e}"
    if cancel is not None and cancel.is_set() and res is None:
        err = err or "stopped"
    with st.Store(path) as conn:
        if res is None:
            cur = conn.execute("INSERT INTO infra_polls (device_id, started, ended, ok, version, sections, error) "
                               "VALUES (?, ?, ?, 0, ?, '{}', ?)", (dev["id"], ts, st.now_iso(), dev["snmp_version"], err[:300]))
            conn.execute("UPDATE infra_devices SET last_poll = ?, last_error = ? WHERE id = ?", (ts, err[:300], dev["id"]))
            return {"id": cur.lastrowid, "device_id": dev["id"], "ok": False, "error": err, "sections": {}}
        _store(conn, dev, res, ts)
        cur = conn.execute("INSERT INTO infra_polls (device_id, started, ended, ok, version, sections, error, seconds, "
                           "requests) VALUES (?, ?, ?, 1, ?, ?, '', ?, ?)",
                           (dev["id"], ts, st.now_iso(), res["version"], st.jdump(res["sections"]),
                            round(time.monotonic() - started, 2), res.get("requests", 0)))
        _prune_polls(conn, dev["id"])
    return {"id": cur.lastrowid, "device_id": dev["id"], "ok": True, "error": "", "sections": res["sections"],
            "system": res["system"], "ports": len(res["ports"]), "fdb": len(res["fdb"]),
            "neighbors": len(res["neighbors"]), "seconds": res.get("seconds"), "requests": res.get("requests")}


def _prune_polls(conn: sqlite3.Connection, dev_id: int, keep: int = 500) -> None:
    conn.execute("DELETE FROM infra_polls WHERE device_id = ? AND id NOT IN (SELECT id FROM infra_polls WHERE "
                 "device_id = ? ORDER BY id DESC LIMIT ?)", (dev_id, dev_id, keep))


def counter_delta(new: Optional[int], old: Optional[int], bits: int, max_plausible: Optional[float]) -> Optional[int]:
    """Octets moved between two readings, or None when it can't be known honestly (reset, missing)."""
    if new is None or old is None:
        return None
    if new >= old:
        return new - old
    if bits == 32:
        wrapped = new + (1 << 32) - old
        if max_plausible is None or wrapped <= max_plausible:
            return wrapped                       # one 32-bit wrap
    return None                                  # a reset (or a 64-bit counter going backwards): unknown


def _store(conn: sqlite3.Connection, dev: Dict[str, Any], res: Dict[str, Any], ts: str) -> None:
    did = dev["id"]
    sysd = res["system"]
    now = st.parse_ts(ts) or datetime.datetime.now()
    prev_up = dev.get("uptime_cs")
    new_up = sysd.get("uptime")
    restarted = prev_up is not None and new_up is not None and int(new_up) < int(prev_up)
    vendor = ""
    try:
        vendor = ns.snmp_enterprise(sysd.get("objectid"))[0] or ""
    except Exception:
        pass
    conn.execute("UPDATE infra_devices SET last_poll = ?, last_ok = ?, last_error = '', sysname = ?, sysdescr = ?, "
                 "sysobjectid = ?, uptime_cs = ?, location = ?, vendor = ? WHERE id = ?",
                 (ts, ts, sysd.get("name", "")[:120], sysd.get("descr", "")[:400], sysd.get("objectid", "")[:120],
                  new_up, sysd.get("location", "")[:120], vendor, did))
    events: List[Tuple[Optional[int], str, str, str, Optional[int]]] = []
    if res["sections"].get("interfaces", {}).get("available"):
        prev = {r["ifindex"]: r for r in st.rows(conn, "SELECT * FROM infra_ports WHERE device_id = ?", (did,))}
        for i, p in res["ports"].items():
            o = prev.get(i)
            if o is not None:                                  # 4.1: what changed on this port since the last poll
                nm = p.get("name") or str(i)
                if o.get("oper") != p.get("oper") and p.get("oper") in ("up", "down"):
                    events.append((i, "link_" + p["oper"], f"{nm}: link {o.get('oper') or '?'} -> {p['oper']}", "", None))
                if o.get("admin") != p.get("admin") and p.get("admin") in ("up", "down") and o.get("admin"):
                    events.append((i, "admin_" + p["admin"], f"{nm}: administratively {p['admin']}", "", None))
                if o.get("speed_mbps") and p.get("speed_mbps") and o["speed_mbps"] != p["speed_mbps"]:
                    events.append((i, "speed", f"{nm}: {o['speed_mbps']} -> {p['speed_mbps']} Mbit/s", "", None))
            rate = {"in_bps": None, "out_bps": None, "err_delta": None, "disc_delta": None, "window_s": None,
                    "rate_note": "first reading - rates need two polls"}
            if o and o.get("updated"):
                then = st.parse_ts(o["updated"])
                el = (now - then).total_seconds() if then else 0
                if restarted:
                    rate["rate_note"] = "the device restarted since the last poll - counters reset, no rate"
                elif o.get("counter_bits") and o["counter_bits"] != p["counter_bits"]:
                    rate["rate_note"] = "counter type changed - no rate this time"
                elif el < 5:
                    rate["rate_note"] = "polled again too soon for a rate"
                else:
                    cap = (p["speed_mbps"] or 0) * 1e6 / 8 * el * 1.1 if p.get("speed_mbps") else None
                    di = counter_delta(p["in_octets"], o.get("in_octets"), p["counter_bits"], cap)
                    do = counter_delta(p["out_octets"], o.get("out_octets"), p["counter_bits"], cap)
                    rate.update(window_s=round(el, 1),
                                in_bps=round(di * 8 / el, 1) if di is not None else None,
                                out_bps=round(do * 8 / el, 1) if do is not None else None,
                                rate_note="" if (di is not None and do is not None) else "a counter reset - rate unknown")
                    e_new = sum(x for x in (p["in_errors"], p["out_errors"]) if x is not None)
                    e_old = sum(x for x in (o.get("in_errors"), o.get("out_errors")) if x is not None)
                    d_new = sum(x for x in (p["in_discards"], p["out_discards"]) if x is not None)
                    d_old = sum(x for x in (o.get("in_discards"), o.get("out_discards")) if x is not None)
                    rate["err_delta"] = e_new - e_old if e_new >= e_old else None
                    rate["disc_delta"] = d_new - d_old if d_new >= d_old else None
            conn.execute(
                "INSERT INTO infra_ports (device_id, ifindex, name, descr, alias, iftype, mtu, speed_mbps, admin, oper, "
                "duplex, mac, last_change_cs, in_octets, out_octets, counter_bits, in_errors, out_errors, in_discards, "
                "out_discards, in_bps, out_bps, err_delta, disc_delta, rate_window_s, rate_note, pvid, bridge_port, poe, "
                "poe_class, updated) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(device_id, ifindex) DO UPDATE SET name=excluded.name, descr=excluded.descr, "
                "alias=excluded.alias, iftype=excluded.iftype, mtu=excluded.mtu, speed_mbps=excluded.speed_mbps, "
                "admin=excluded.admin, oper=excluded.oper, duplex=excluded.duplex, mac=excluded.mac, "
                "last_change_cs=excluded.last_change_cs, in_octets=excluded.in_octets, out_octets=excluded.out_octets, "
                "counter_bits=excluded.counter_bits, in_errors=excluded.in_errors, out_errors=excluded.out_errors, "
                "in_discards=excluded.in_discards, out_discards=excluded.out_discards, in_bps=excluded.in_bps, "
                "out_bps=excluded.out_bps, err_delta=excluded.err_delta, disc_delta=excluded.disc_delta, "
                "rate_window_s=excluded.rate_window_s, rate_note=excluded.rate_note, pvid=excluded.pvid, "
                "bridge_port=excluded.bridge_port, poe=excluded.poe, poe_class=excluded.poe_class, updated=excluded.updated",
                (did, i, p["name"][:80], p["descr"][:120], p["alias"][:120], p["type"], p["mtu"], p["speed_mbps"],
                 p["admin"], p["oper"], p["duplex"], p["mac"], p["last_change"], p["in_octets"], p["out_octets"],
                 p["counter_bits"], p["in_errors"], p["out_errors"], p["in_discards"], p["out_discards"],
                 rate["in_bps"], rate["out_bps"], rate["err_delta"], rate["disc_delta"], rate["window_s"],
                 rate["rate_note"], p["pvid"], p["bridge_port"], p["poe"], p["poe_class"], ts))
            if rate["err_delta"] is not None:
                conn.execute("INSERT INTO samples (series, ts, value, ok, note) VALUES (?, ?, ?, 1, 'snmp')",
                             (f"port:{did}:{i}:err_delta", ts, float(rate["err_delta"])))
            if rate["in_bps"] is not None and p["oper"] == "up":
                conn.execute("INSERT INTO samples (series, ts, value, ok, note) VALUES (?, ?, ?, 1, 'snmp')",
                             (f"port:{did}:{i}:in_bps", ts, rate["in_bps"]))
                conn.execute("INSERT INTO samples (series, ts, value, ok, note) VALUES (?, ?, ?, 1, 'snmp')",
                             (f"port:{did}:{i}:out_bps", ts, rate["out_bps"] or 0.0))
        gone = [i for i in prev if i not in res["ports"]]
        for i in gone:
            conn.execute("DELETE FROM infra_ports WHERE device_id = ? AND ifindex = ?", (did, i))
    if res["sections"].get("fdb", {}).get("available") or res["sections"].get("fdb_vlan", {}).get("available"):
        prevf = {(r["mac"], r["vlan"]): r["ifindex"] for r in
                 st.rows(conn, "SELECT mac, vlan, ifindex FROM infra_fdb WHERE device_id = ?", (did,))}
        pname = lambda i: (res["ports"].get(i) or {}).get("name") or (str(i) if i is not None else "?")
        for f in res["fdb"]:
            if f["status"] in ("self", "mgmt", "invalid"):
                continue
            key = (f["mac"], f["vlan"] if f["vlan"] is not None else -1)
            if prevf and key not in prevf:
                events.append((f["ifindex"], "mac_new", f"{f['mac']} first learned on {pname(f['ifindex'])}", f["mac"],
                               f["vlan"]))
            elif key in prevf and prevf[key] is not None and f["ifindex"] is not None and prevf[key] != f["ifindex"]:
                events.append((f["ifindex"], "mac_moved", f"{f['mac']} moved {pname(prevf[key])} -> {pname(f['ifindex'])}",
                               f["mac"], f["vlan"]))
            conn.execute("INSERT INTO infra_fdb (device_id, mac, vlan, bridge_port, ifindex, vlan_assumed, status, "
                         "first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(device_id, mac, vlan) DO "
                         "UPDATE SET bridge_port = excluded.bridge_port, ifindex = excluded.ifindex, status = excluded.status, "
                         "last_seen = excluded.last_seen",
                         (did, f["mac"], f["vlan"] if f["vlan"] is not None else -1, f["bridge_port"], f["ifindex"],
                          1 if f["vlan_assumed"] else 0, f["status"], ts, ts))
        cutoff = (now - datetime.timedelta(days=FDB_KEEP_DAYS)).isoformat(timespec="seconds")
        conn.execute("DELETE FROM infra_fdb WHERE device_id = ? AND last_seen < ?", (did, cutoff))
    for kind in ("lldp", "cdp"):
        if not res["sections"].get(kind, {}).get("available"):
            continue
        for n in [x for x in res["neighbors"] if x["protocol"] == kind]:
            conn.execute("INSERT INTO infra_neighbors (device_id, protocol, local_port, ifindex, ifindex_how, chassis_id, "
                         "port_id, port_desc, sys_name, sys_desc, platform, mgmt_ip, caps, first_seen, last_seen) VALUES "
                         "(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(device_id, protocol, local_port, chassis_id, "
                         "port_id) DO UPDATE SET ifindex = excluded.ifindex, ifindex_how = excluded.ifindex_how, "
                         "port_desc = excluded.port_desc, sys_name = excluded.sys_name, sys_desc = excluded.sys_desc, "
                         "platform = excluded.platform, mgmt_ip = excluded.mgmt_ip, caps = excluded.caps, "
                         "last_seen = excluded.last_seen",
                         (did, kind, n["local_port"][:80], n["ifindex"], n["ifindex_how"], n["chassis_id"][:80],
                          n["port_id"][:80], n["port_desc"][:120], n["sys_name"][:120], n["sys_desc"], n["platform"][:80],
                          n["mgmt_ip"], n.get("caps", ""), ts, ts))
    cutoff = (now - datetime.timedelta(days=FDB_KEEP_DAYS)).isoformat(timespec="seconds")
    conn.execute("DELETE FROM infra_neighbors WHERE device_id = ? AND last_seen < ?", (did, cutoff))
    for ifi, kind, detail, mac, vlan in events:
        conn.execute("INSERT INTO infra_port_events (device_id, ifindex, ts, kind, detail, mac, vlan) VALUES (?, ?, ?, ?, ?, ?, ?)",
                     (did, ifi, ts, kind, detail[:200], mac, vlan))
    old = (now - datetime.timedelta(days=PORT_EVENT_KEEP_DAYS)).isoformat(timespec="seconds")
    conn.execute("DELETE FROM infra_port_events WHERE device_id = ? AND ts < ?", (did, old))
    if res["sections"].get("vlans", {}).get("available"):
        conn.execute("DELETE FROM infra_vlans WHERE device_id = ?", (did,))
        for vid, v in res["vlans"].items():
            conn.execute("INSERT INTO infra_vlans (device_id, vlan, name, untagged, tagged, updated) VALUES (?, ?, ?, ?, ?, ?)",
                         (did, int(vid), str(v.get("name", ""))[:60], st.jdump(sorted(v.get("untagged") or [])),
                          st.jdump(sorted(v.get("tagged") or [])), ts))
    _config_snapshot(conn, dev, res, ts)


def _config_snapshot(conn: sqlite3.Connection, dev: Dict[str, Any], res: Dict[str, Any], ts: str) -> None:
    """4.1 drift: what this switch's configuration looks like now - firmware, name, location, VLANs and the VLAN
    of each access port. Only sections read in THIS poll are included; drift.take carries the rest over, so a
    section the switch did not answer this time is never recorded as removed."""
    from netscout_intel import drift
    sysd = res.get("system") or {}
    data: Dict[str, Any] = {}
    if sysd.get("descr"):
        data["firmware"] = str(sysd["descr"]).splitlines()[0][:200]
    for k in ("name", "location", "contact"):
        if k in sysd:
            data[k] = str(sysd.get(k) or "")[:120]
    if res["sections"].get("vlans", {}).get("available") and res.get("vlans"):
        data["vlans"] = {str(v): str(x.get("name", ""))[:60] for v, x in sorted(res["vlans"].items(), key=lambda kv: int(kv[0]))}
    if res["sections"].get("interfaces", {}).get("available"):
        pv = {str(p.get("name") or i): int(p["pvid"]) for i, p in res["ports"].items() if p.get("pvid") is not None}
        if pv:
            data["access_vlans"] = pv
    if data:
        try:
            drift.take(conn, "switch-config", f"switch {dev['ip']}", data, ts)
        except sqlite3.OperationalError:              # a store older than v8 (only inside migration tests)
            pass


# ---------------------------------------------------------------- views
def age_text(ts: Optional[str], now: Optional[datetime.datetime] = None) -> str:
    t = st.parse_ts(ts)
    if not t:
        return "never"
    s = int(((now or datetime.datetime.now()) - t).total_seconds())
    return f"{s}s ago" if s < 120 else f"{s // 60} min ago" if s < 7200 else f"{s // 3600} h ago" if s < 172800 else f"{s // 86400} d ago"


def ports(dev_id: int, path: Optional[str] = None, now: Optional[datetime.datetime] = None) -> Dict[str, Any]:
    """The port inspector: every interface with what is known about it - and what is unavailable."""
    now = now or datetime.datetime.now()
    with st.Store(path) as conn:
        dev = public(st.one(conn, "SELECT * FROM infra_devices WHERE id = ?", (int(dev_id),)))
        if not dev:
            raise InfraError(f"device #{dev_id} is not registered")
        last = st.one(conn, "SELECT * FROM infra_polls WHERE device_id = ? AND ok = 1 ORDER BY id DESC LIMIT 1", (dev["id"],))
        sections = st.jload(last["sections"], {}) if last else {}
        rows = st.rows(conn, "SELECT * FROM infra_ports WHERE device_id = ? ORDER BY ifindex", (dev["id"],))
        fdb_last = st.one(conn, "SELECT MAX(last_seen) AS t FROM infra_fdb WHERE device_id = ?", (dev["id"],))
        fresh_ts = (fdb_last or {}).get("t")
        macs: Dict[int, List[str]] = {}
        for f in st.rows(conn, "SELECT mac, ifindex, last_seen FROM infra_fdb WHERE device_id = ?", (dev["id"],)):
            if f["ifindex"] is not None and f["last_seen"] == fresh_ts:
                macs.setdefault(f["ifindex"], []).append(f["mac"])
        neigh: Dict[int, List[Dict[str, Any]]] = {}
        for n in st.rows(conn, "SELECT * FROM infra_neighbors WHERE device_id = ? ORDER BY last_seen DESC", (dev["id"],)):
            if n["ifindex"] is not None:
                neigh.setdefault(n["ifindex"], []).append(n)
    stale = bool(dev.get("last_ok")) and (now - (st.parse_ts(dev["last_ok"]) or now)) > STALE_AFTER
    unavailable = {k: v.get("note", "") for k, v in sections.items() if not v.get("available")}
    out = []
    for r in rows:
        r = dict(r)
        r["macs"] = sorted(macs.get(r["ifindex"], [])) if "fdb" not in unavailable else None
        r["neighbors"] = neigh.get(r["ifindex"], [])
        infra_nb = [n for n in r["neighbors"] if is_infrastructure(n.get("caps", ""))]
        r["role"] = ("uplink / shared" if infra_nb or (r["macs"] is not None and len(r["macs"]) > EDGE_MAX_MACS)
                     else "edge" if (r["macs"] or r["neighbors"]) else "")
        r["util_in"] = (r["in_bps"] / (r["speed_mbps"] * 1e6) * 100) if r.get("in_bps") is not None and r.get("speed_mbps") else None
        r["util_out"] = (r["out_bps"] / (r["speed_mbps"] * 1e6) * 100) if r.get("out_bps") is not None and r.get("speed_mbps") else None
        out.append(r)
    return {"device": dev, "ports": out, "unavailable": unavailable, "stale": stale,
            "age": age_text(dev.get("last_ok"), now), "last_error": dev.get("last_error", "")}


def port_history(dev_id: Optional[int] = None, ifindex: Optional[int] = None, mac: str = "", since: Optional[str] = None,
                 limit: int = 200, path: Optional[str] = None) -> List[Dict[str, Any]]:
    """4.1: what changed on switch ports, newest first: link up/down, admin changes, speed changes, MACs first
    learned and MACs that moved to another port. Recorded from real polls only (never on the first poll)."""
    q, a = "SELECT e.*, d.ip AS device_ip, d.label AS device_label FROM infra_port_events e JOIN infra_devices d " \
           "ON d.id = e.device_id WHERE 1 = 1", []
    if dev_id is not None:
        q += " AND e.device_id = ?"
        a.append(int(dev_id))
    if ifindex is not None:
        q += " AND e.ifindex = ?"
        a.append(int(ifindex))
    if mac:
        q += " AND e.mac = ?"
        a.append(ns.mac_norm(mac) if hasattr(ns, "mac_norm") else mac.lower())
    if since:
        q += " AND e.ts >= ?"
        a.append(since)
    q += " ORDER BY e.ts DESC, e.id DESC LIMIT ?"
    a.append(max(1, min(5000, int(limit))))
    with st.Store(path) as conn:
        return st.rows(conn, q, tuple(a))


def mac_analysis(dev_id: int, path: Optional[str] = None, now: Optional[datetime.datetime] = None) -> Dict[str, Any]:
    """4.1: the MAC address table, read per port - confirmed facts apart from inferences.

    One MAC on a port is a fact (one device); LLDP/CDP naming a switch/router/AP is a fact (an uplink);
    several MACs without such a neighbour is an INFERENCE (an unmanaged switch, an access point or a VM host
    behind it); a MAC that keeps moving between ports is an INFERENCE (a loop, a roaming client, a VM
    migrating). Only MACs seen in the latest successful poll count as present."""
    now = now or datetime.datetime.now()
    with st.Store(path) as conn:
        dev = st.one(conn, "SELECT * FROM infra_devices WHERE id = ?", (int(dev_id),))
        if not dev:
            raise InfraError(f"device #{dev_id} is not registered")
        ports_ = st.rows(conn, "SELECT ifindex, name, oper, speed_mbps FROM infra_ports WHERE device_id = ? ORDER BY ifindex",
                         (int(dev_id),))
        cur = dev.get("last_ok") or ""
        fdb = st.rows(conn, "SELECT mac, vlan, ifindex FROM infra_fdb WHERE device_id = ? AND last_seen >= ?",
                      (int(dev_id), cur)) if cur else []
        neigh = st.rows(conn, "SELECT ifindex, protocol, sys_name, caps FROM infra_neighbors WHERE device_id = ?",
                        (int(dev_id),))
        since = (now - datetime.timedelta(hours=24)).isoformat(timespec="seconds")
        moves = st.rows(conn, "SELECT mac, ifindex, detail, ts FROM infra_port_events WHERE device_id = ? AND "
                              "kind = 'mac_moved' AND ts >= ? ORDER BY ts", (int(dev_id), since))
    by_port: Dict[Any, set] = {}
    vlans: Dict[Any, set] = {}
    for f in fdb:
        by_port.setdefault(f["ifindex"], set()).add(f["mac"])
        if f["vlan"] is not None and f["vlan"] >= 0:
            vlans.setdefault(f["ifindex"], set()).add(f["vlan"])
    infra_n = {n["ifindex"]: n for n in neigh if n.get("ifindex") is not None and is_infrastructure(n.get("caps") or "")}
    out_ports = []
    for p in ports_:
        i = p["ifindex"]
        n = len(by_port.get(i, ()))
        if p.get("oper") != "up" and not n:
            verdict, level, why = "link down", "confirmed", "the port's link is down"
        elif i in infra_n:
            nb = infra_n[i]
            verdict, level, why = "uplink", "confirmed", f"{nb['protocol'].upper()} names {nb.get('sys_name') or 'a switch/router/AP'} on it"
        elif n > 8:
            verdict, level, why = "uplink or trunk", "inferred", f"{n} devices learned on one port"
        elif n >= 2:
            verdict, level, why = "several devices behind", "inferred", \
                f"{n} MACs on one port - an unmanaged switch, an access point or a VM host is likely behind it"
        elif n == 1:
            verdict, level, why = "one device", "confirmed", "one MAC address learned"
        else:
            verdict, level, why = "no devices learned", "confirmed", "link up, nothing learned in the last poll"
        out_ports.append({"ifindex": i, "name": p.get("name") or str(i), "macs": n, "vlans": sorted(vlans.get(i, ())),
                          "verdict": verdict, "level": level, "why": why})
    counts: Dict[str, List[Dict[str, Any]]] = {}
    for m in moves:
        counts.setdefault(m["mac"], []).append(m)
    flapping = [{"mac": mac, "moves": len(ms), "last": ms[-1]["ts"], "detail": ms[-1]["detail"], "level": "inferred",
                 "why": "moved between ports repeatedly in 24 h - a loop, a roaming client or a migrating VM"}
                for mac, ms in sorted(counts.items()) if len(ms) >= 2]
    unavailable = [] if cur else ["no successful poll yet - nothing to analyse"]
    return {"device": public(dev), "ports": out_ports, "flapping": flapping, "macs_total": len({f["mac"] for f in fdb}),
            "as_of": cur, "unavailable": unavailable}


def where_is(mac: str = "", ip: str = "", path: Optional[str] = None,
             now: Optional[datetime.datetime] = None) -> Dict[str, Any]:
    """Where is a device plugged in? Only with evidence: LLDP/CDP from the device itself (confirmed) or the
    forwarding table (inferred - the port it was learned on and how many MACs share that port)."""
    from netscout_intel import assets as am
    now = now or datetime.datetime.now()
    with st.Store(path) as conn:
        a = am.find_asset(conn, ip=ip, mac=mac)
        mac = am.norm_mac(mac) or (a or {}).get("last_mac") or ""
        ip = ip or (a or {}).get("last_ip") or ""
        devs = {d["id"]: d for d in st.rows(conn, "SELECT * FROM infra_devices")}
        cands: List[Dict[str, Any]] = []
        for n in st.rows(conn, "SELECT * FROM infra_neighbors"):
            if (mac and n["chassis_id"].lower() == mac) or (ip and n["mgmt_ip"] == ip):
                sw = devs.get(n["device_id"], {})
                cands.append({"kind": "confirmed", "device_id": n["device_id"], "switch": sw.get("sysname") or sw.get("ip"),
                              "port": n["local_port"], "ifindex": n["ifindex"], "last_seen": n["last_seen"],
                              "evidence": f"the device announced itself over {n['protocol'].upper()} on this port "
                                          f"({n['sys_name'] or n['chassis_id']}, its port {n['port_id']})"})
        if mac:
            for f in st.rows(conn, "SELECT * FROM infra_fdb WHERE mac = ?", (mac,)):
                sw = devs.get(f["device_id"], {})
                share = conn.execute("SELECT COUNT(DISTINCT mac) FROM infra_fdb WHERE device_id = ? AND ifindex IS ? AND "
                                     "last_seen = ?", (f["device_id"], f["ifindex"], f["last_seen"])).fetchone()[0]
                nb = next((x for x in st.rows(conn, "SELECT sys_name, protocol, caps FROM infra_neighbors WHERE "
                                                    "device_id = ? AND ifindex IS ?", (f["device_id"], f["ifindex"]))
                           if is_infrastructure(x["caps"])), None)
                pname = (st.one(conn, "SELECT name FROM infra_ports WHERE device_id = ? AND ifindex = ?",
                                (f["device_id"], f["ifindex"])) or {}).get("name") or (
                    f"bridge port {f['bridge_port']}" if f["ifindex"] is None else f"if{f['ifindex']}")
                vl = "" if f["vlan"] in (None, -1) else f", VLAN {f['vlan']}" + (" (assumed)" if f["vlan_assumed"] else "")
                if nb or share > EDGE_MAX_MACS:
                    kind = "behind"
                    why = (f"learned on {pname}{vl}, an uplink/shared port ({share} MACs"
                           + (f", neighbour {nb['sys_name']} over {nb['protocol'].upper()}" if nb else "") + ") - "
                           "so it is somewhere beyond that port, not plugged into it")
                else:
                    kind = "inferred"
                    why = (f"its MAC was learned on {pname}{vl} - {share} MAC(s) on that port and no switch "
                           "neighbour there, so it is most likely plugged in there")
                cands.append({"kind": kind, "device_id": f["device_id"], "switch": sw.get("sysname") or sw.get("ip"),
                              "port": pname, "ifindex": f["ifindex"], "last_seen": f["last_seen"], "evidence": why,
                              "age": age_text(f["last_seen"], now)})
    rank = {"confirmed": 0, "inferred": 1, "behind": 2}
    cands.sort(key=lambda c: (rank[c["kind"]], -(st.parse_ts(c["last_seen"]) or datetime.datetime.min).timestamp()))
    best = next((c for c in cands if c["kind"] in ("confirmed", "inferred")), None)
    return {"mac": mac, "ip": ip, "asset_id": (a or {}).get("id"), "best": best, "candidates": cands,
            "verdict": (f"{best['kind'].upper()}: {best['switch']} {best['port']}" if best else
                        "unknown - no switch has learned this MAC, and nothing announced it over LLDP/CDP"
                        + (" (it was only seen behind uplinks)" if cands else ""))}


def links(path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Topology edges with their evidence: confirmed (LLDP/CDP) and inferred (forwarding table, edge ports)."""
    from netscout_intel import assets as am
    out = []
    with st.Store(path) as conn:
        devs = {d["id"]: d for d in st.rows(conn, "SELECT * FROM infra_devices")}
        by_ip = {d["ip"]: d for d in devs.values()}
        by_name = {(d.get("sysname") or "").lower(): d for d in devs.values() if d.get("sysname")}
        for n in st.rows(conn, "SELECT * FROM infra_neighbors ORDER BY device_id, local_port"):
            a = devs.get(n["device_id"], {})
            peer = by_ip.get(n["mgmt_ip"]) or by_name.get((n["sys_name"] or "").lower())
            out.append({"kind": "confirmed", "a": a.get("sysname") or a.get("ip"), "a_port": n["local_port"],
                        "b": (peer or {}).get("sysname") or n["sys_name"] or n["chassis_id"], "b_port": n["port_id"],
                        "b_is_managed": bool(peer), "protocol": n["protocol"], "last_seen": n["last_seen"],
                        "evidence": f"{n['protocol'].upper()} neighbour",
                        # 5.0: endpoints by address, so the topology engine can join them to scanned devices
                        "a_ip": a.get("ip", ""), "a_dev": n["device_id"], "a_ifindex": n["ifindex"],
                        "b_ip": (peer or {}).get("ip") or n["mgmt_ip"] or "", "b_mac": "",
                        "b_chassis": n["chassis_id"], "b_caps": n["caps"], "b_platform": n["platform"]})
        for d in devs.values():
            fresh = conn.execute("SELECT MAX(last_seen) FROM infra_fdb WHERE device_id = ?", (d["id"],)).fetchone()[0]
            if not fresh:
                continue
            per_port: Dict[Any, List[str]] = {}
            vlan_of: Dict[str, Any] = {}
            for f in st.rows(conn, "SELECT mac, ifindex, vlan FROM infra_fdb WHERE device_id = ? AND last_seen = ?",
                             (d["id"], fresh)):
                per_port.setdefault(f["ifindex"], []).append(f["mac"])
                vlan_of[f["mac"]] = f["vlan"] if f["vlan"] is not None and f["vlan"] >= 0 else None
            nbs = st.rows(conn, "SELECT ifindex, chassis_id, caps FROM infra_neighbors WHERE device_id = ?", (d["id"],))
            nb_ports = {r["ifindex"] for r in nbs if is_infrastructure(r["caps"])}
            announced = {r["chassis_id"].lower() for r in nbs}
            for ifi, ms in per_port.items():
                if ifi in nb_ports or len(ms) > EDGE_MAX_MACS or ifi is None:
                    continue
                n_macs = len(ms)
                ms = [m for m in ms if m not in announced]          # already a confirmed (LLDP/CDP) link
                pname = (st.one(conn, "SELECT name FROM infra_ports WHERE device_id = ? AND ifindex = ?", (d["id"], ifi))
                         or {}).get("name") or f"if{ifi}"
                for m in ms:
                    asset = am.find_asset(conn, mac=m)
                    out.append({"kind": "inferred", "a": d.get("sysname") or d["ip"], "a_port": pname,
                                "b": (asset or {}).get("name") or (asset or {}).get("last_ip") or m, "b_port": "",
                                "b_is_managed": False, "protocol": "fdb", "last_seen": fresh, "mac": m,
                                "evidence": f"MAC learned on an edge port ({n_macs} MAC(s))",
                                "a_ip": d["ip"], "a_dev": d["id"], "a_ifindex": ifi, "port_macs": n_macs,
                                "b_ip": (asset or {}).get("last_ip") or "", "b_mac": m, "vlan": vlan_of.get(m)})
    return out
