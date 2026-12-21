"""NetScout 4.1 - passive DHCP fingerprints.

When a device joins the network it broadcasts a DHCP request. That request quietly says something about it:
the client software's vendor class (option 60 - "MSFT 5.0" is Windows, "android-dhcp-14" is Android), the
list of options it asks for (option 55 - each OS family asks in its own order) and often its host name
(option 12). NetScout LISTENS for those broadcasts on UDP port 67 - it never sends one, never answers one
and never touches the real DHCP server - and adds what it heard as evidence to devices it already knows
(matched by MAC address). It never creates a device from a DHCP request alone.

Limits, honestly: only requests broadcast on this PC's own network segment are heard; listening on port 67
needs administrator / root rights; a PC that runs a DHCP server itself already owns the port; and a DHCP
pattern is a hint about the OS family, never proof (see fingerprint.SERVICE_CAP).
"""
import socket
import time
from typing import Any, Callable, Dict, Optional

from . import store as st

MAGIC = b"\x63\x82\x53\x63"
MSG = {1: "discover", 3: "request", 8: "inform"}


class DhcpError(Exception):
    pass


def parse(pkt: bytes) -> Optional[Dict[str, Any]]:
    """One BOOTP/DHCP packet -> the client's fingerprint, or None (not a client request)."""
    if len(pkt) < 240 or pkt[0] != 1 or pkt[236:240] != MAGIC:
        return None
    if pkt[1] != 1 or pkt[2] != 6:                       # Ethernet hardware addresses only (htype 1, hlen 6)
        return None
    mac = ":".join(f"{b:02x}" for b in pkt[28:34])
    if mac == "00:00:00:00:00:00" or pkt[28] & 1:         # no address, or a multicast one: nothing to match
        return None
    opts: Dict[int, bytes] = {}
    i = 240
    while i < len(pkt):
        t = pkt[i]
        i += 1
        if t == 0:
            continue
        if t == 255 or i >= len(pkt):
            break
        n = pkt[i]
        i += 1
        opts[t] = pkt[i:i + n]
        i += n
    mt = opts.get(53, b"\x00")[0] if opts.get(53) else 0
    if mt not in MSG:                                     # only what clients send
        return None
    req = opts.get(50, b"")
    return {"mac": mac, "msg_type": MSG[mt], "params": ",".join(str(b) for b in opts.get(55, b"")),
            "vendor_class": opts.get(60, b"").decode("ascii", "replace")[:80],
            "hostname": opts.get(12, b"").decode("utf-8", "replace").strip()[:64],
            "requested_ip": socket.inet_ntoa(req) if len(req) == 4 else ""}


def _sock(bind: str) -> socket.socket:
    # No SO_REUSEADDR: with it, Windows (and Linux, if the server set it too) would let this socket share port 67
    # with a DHCP server running on this PC - and unicast renewals could reach NetScout INSTEAD of the server.
    # Without it, a busy port simply means "not here": NetScout never takes traffic away from a real server.
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind((bind, 67))
    except PermissionError:
        s.close()
        raise DhcpError("listening on UDP port 67 needs administrator / root rights - start NetScout as admin for this")
    except OSError as e:
        s.close()
        raise DhcpError(f"could not listen on UDP port 67 ({e}) - is a DHCP server running on this PC?")
    return s


def listen(seconds: float = 60.0, cancel: Any = None, bind: str = "0.0.0.0",
           sock_factory: Optional[Callable[[str], Any]] = None, clock: Callable[[], float] = time.monotonic) -> Dict[str, Dict[str, Any]]:
    """Listen (receive only) for `seconds`. Returns {mac: fingerprint} - the latest request heard per device."""
    seconds = max(1.0, min(600.0, float(seconds)))
    s = (sock_factory or _sock)(bind)
    heard: Dict[str, Dict[str, Any]] = {}
    end = clock() + seconds
    try:
        s.settimeout(0.5)
        while clock() < end and not (cancel is not None and cancel.is_set()):
            try:
                data, _src = s.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            r = parse(data)
            if r:
                r["ts"] = st.now_iso()
                heard[r["mac"]] = r
    finally:
        s.close()
    return heard


def record(heard: Dict[str, Dict[str, Any]], path: Optional[str] = None) -> Dict[str, int]:
    """Add what was heard to devices NetScout already knows (by MAC) - never a new device from DHCP alone."""
    from . import fingerprint as fp
    out = {"heard": len(heard), "matched": 0, "evidence": 0, "unknown_devices": 0}
    with st.Store(path) as conn:
        for mac, r in heard.items():
            row = conn.execute("SELECT asset_id FROM identifiers WHERE kind = 'mac' AND value = ? ORDER BY last_seen DESC",
                               (mac,)).fetchone()
            if not row:
                out["unknown_devices"] += 1
                continue
            aid = row[0]
            out["matched"] += 1
            ts = r.get("ts") or st.now_iso()
            val = st.jdump({k: r.get(k) for k in ("vendor_class", "params", "hostname")})
            conn.execute("INSERT INTO observations (asset_id, attr, value, source, first_seen, last_seen, times) VALUES "
                         "(?, 'dhcp_fingerprint', ?, 'dhcp', ?, ?, 1) ON CONFLICT(asset_id, attr, value, source) DO UPDATE "
                         "SET last_seen = excluded.last_seen, times = times + 1", (aid, val, ts, ts))
            out["evidence"] += len(fp.record_service_evidence(conn, aid, {"dhcp": r}, r.get("ts")))
    return out
