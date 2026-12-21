"""NetScout 5.0 topology engine - one model of what is connected to what, every link with its evidence.

Link (edge) fields: id, a, b (node ids), a_port, b_port, layer ("L2" switching, "L3" routing, "L4" observed
traffic), kind, status ("Confirmed" / "Inferred" / "Unknown"), confidence (0..1), evidence [{source, detail,
ts}], last_seen, vlan, latency_ms.

  L2  LLDP/CDP neighbours (Confirmed - the devices announced the physical link themselves); a MAC learned on a
      switch edge port (Inferred - the device sits behind that port, perhaps via an unmanaged switch or AP);
      port roles: uplink, trunk, access, shared, LAG, idle.
  L3  scanned hosts reach their gateway (Inferred - same subnet, default route); traceroute paths (Inferred -
      the routing path as observed, with hop latency and names; record_path keeps history, path changes are
      reported).
  L4  conversations in the flow history (Inferred - who talked to whom on which port). An observed
      conversation is NEVER a physical connection, and is never drawn as one.

One link per (layer, endpoint pair) - for L4 per (client, server, port): duplicates merge their evidence and
the strongest status wins (Confirmed > Inferred > Unknown). A MAC learned on two different edge ports is a
contradiction (moved, looped or mis-learned): both links become Unknown with the reason, never a guess.
snapshot() stores the link set when it changed; diff() names the links that appeared or disappeared.
All of it reads the stores - no network traffic, so it is safe to run off the Tk thread at any time.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any, Dict, Iterable, List, Optional, Tuple

from netscout_intel import store as st

RANK = {"Confirmed": 3, "Inferred": 2, "Unknown": 1}
UPLINK_MACS = 16            # more MACs than this on one port = a whole network behind it (an uplink)
SOURCE_WEIGHT = {"lldp": 0.95, "cdp": 0.95, "fdb": 0.7, "gateway": 0.55, "traceroute": 0.75, "flow": 0.6,
                 "arp": 0.5}


def _norm_mac(m: str) -> str:
    return (m or "").lower().replace("-", ":")


def node_id(ip: str = "", mac: str = "", name: str = "") -> str:
    """Stable node id: the IP if known, else the MAC, else the name."""
    return f"ip:{ip}" if ip else f"mac:{_norm_mac(mac)}" if mac else f"name:{(name or '?').lower()}"


class Model:
    def __init__(self) -> None:
        self.nodes: Dict[str, Dict[str, Any]] = {}
        self.edges: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
        self.notes: List[str] = []

    def node(self, nid: str, **info: Any) -> str:
        n = self.nodes.setdefault(nid, {"id": nid, "label": "", "ip": "", "mac": "", "kind": "host", "managed": False})
        for k, v in info.items():
            if v not in (None, "") and (not n.get(k) or k in ("kind", "managed")):
                n[k] = v
        return nid

    def link(self, a: str, b: str, layer: str, kind: str, status: str, source: str, detail: str, ts: str = "",
             a_port: str = "", b_port: str = "", vlan: Optional[int] = None, port: Optional[int] = None,
             latency_ms: Optional[float] = None, weight: Optional[float] = None) -> Dict[str, Any]:
        if a == b:
            return {}
        key = (layer, a, b, port) if layer == "L4" else (layer,) + tuple(sorted((a, b)))
        e = self.edges.get(key)
        if e is None:
            e = self.edges[key] = {"id": "|".join(str(k) for k in key), "a": a, "b": b, "a_port": a_port,
                                   "b_port": b_port, "layer": layer, "kind": kind, "status": status,
                                   "evidence": [], "last_seen": ts, "vlan": vlan, "port": port,
                                   "latency_ms": latency_ms, "_w": {}}
        if RANK[status] > RANK[e["status"]]:
            e["status"], e["kind"] = status, kind
        if e["a"] != a:                      # stored the other way round: keep the ports with their own ends
            a_port, b_port = b_port, a_port
        e["a_port"], e["b_port"] = e["a_port"] or a_port, e["b_port"] or b_port
        if vlan is not None and e["vlan"] is None:
            e["vlan"] = vlan
        if latency_ms is not None:
            e["latency_ms"] = latency_ms if e["latency_ms"] is None else min(e["latency_ms"], latency_ms)
        if ts and ts > (e["last_seen"] or ""):
            e["last_seen"] = ts
        if not any(x["source"] == source and x["detail"] == detail for x in e["evidence"]):
            e["evidence"].append({"source": source, "detail": detail, "ts": ts})
        w = SOURCE_WEIGHT.get(source, 0.5) if weight is None else weight
        e["_w"][source] = max(e["_w"].get(source, 0.0), w)
        return e

    def result(self) -> Dict[str, Any]:
        edges = []
        for e in self.edges.values():
            miss = 1.0
            for w in e["_w"].values():                     # distinct sources only - the same one twice is once
                miss *= 1.0 - w
            conf = round(min(0.99, 1.0 - miss), 2)
            if e["status"] == "Unknown":
                conf = min(conf, 0.3)
            edges.append(dict({k: v for k, v in e.items() if k != "_w"}, confidence=conf))
        edges.sort(key=lambda e: (e["layer"], -RANK[e["status"]], e["a"], e["b"]))
        return {"nodes": list(self.nodes.values()), "edges": edges, "notes": list(self.notes)}


# ------------------------------------------------------------------------------------------ L2 sources
def port_roles(conn: sqlite3.Connection) -> Dict[Tuple[int, str], Dict[str, Any]]:
    """{(device_id, port name): {"role", "why", "macs", "vlans"}} for every managed switch port."""
    from netscout_intel import infra
    out: Dict[Tuple[int, str], Dict[str, Any]] = {}
    for dev in st.rows(conn, "SELECT id FROM infra_devices"):
        did = dev["id"]
        ports = st.rows(conn, "SELECT ifindex, name, iftype, oper FROM infra_ports WHERE device_id = ?", (did,))
        fresh = conn.execute("SELECT MAX(last_seen) FROM infra_fdb WHERE device_id = ?", (did,)).fetchone()[0]
        macs: Dict[Any, int] = {}
        if fresh:
            for r in st.rows(conn, "SELECT ifindex, COUNT(*) AS n FROM infra_fdb WHERE device_id = ? AND last_seen = ? "
                                   "GROUP BY ifindex", (did, fresh)):
                macs[r["ifindex"]] = r["n"]
        nbs = st.rows(conn, "SELECT ifindex, caps FROM infra_neighbors WHERE device_id = ?", (did,))
        infra_nb = {r["ifindex"] for r in nbs if infra.is_infrastructure(r["caps"] or "")}
        tagged: Dict[str, List[int]] = {}
        untagged: Dict[str, List[int]] = {}
        for v in st.rows(conn, "SELECT vlan, tagged, untagged FROM infra_vlans WHERE device_id = ?", (did,)):
            for p in st.jload(v["tagged"], []):
                tagged.setdefault(str(p), []).append(v["vlan"])
            for p in st.jload(v["untagged"], []):
                untagged.setdefault(str(p), []).append(v["vlan"])
        for p in ports:
            name, n = p["name"] or f"if{p['ifindex']}", macs.get(p["ifindex"], 0)
            if p["iftype"] == 161:
                role, why = "LAG", "link-aggregation interface (ifType 161)"
            elif p["ifindex"] in infra_nb:
                role, why = "uplink", "an LLDP/CDP neighbour on it is a switch, router or access point"
            elif tagged.get(name):
                role, why = "trunk", f"carries tagged VLAN(s) {', '.join(map(str, sorted(tagged[name])[:8]))}"
            elif n > UPLINK_MACS:
                role, why = "uplink", f"{n} MAC addresses learned on it - more switches behind it"
            elif n > infra.EDGE_MAX_MACS:
                role, why = "shared", f"{n} MAC addresses - an unmanaged switch, hub or access point behind it"
            elif n >= 1:
                role, why = "access", "one device learned on it" if n == 1 else \
                    "two devices learned on it (e.g. an IP phone with a PC behind it)"
            else:
                role, why = "idle", "no MAC address learned on it" + (" (link down)" if p["oper"] == "down" else "")
            out[(did, name)] = {"role": role, "why": why, "macs": n,
                                "vlans": sorted(set(tagged.get(name, []) + untagged.get(name, [])))}
    return out


def _add_l2(m: Model, conn: sqlite3.Connection, path: Optional[str]) -> None:
    from netscout_intel import infra
    roles = port_roles(conn)
    for d in st.rows(conn, "SELECT id, ip, sysname FROM infra_devices"):
        m.node(node_id(ip=d["ip"]), label=d["sysname"] or d["ip"], ip=d["ip"], kind="switch", managed=True)
    by_mac: Dict[str, List[Dict[str, Any]]] = {}
    for ln in infra.links(path):
        a = node_id(ip=ln.get("a_ip"), name=ln.get("a"))
        b = node_id(ip=ln.get("b_ip"), mac=ln.get("b_mac") or (ln.get("b_chassis") if not ln.get("b_ip") else ""),
                    name=ln.get("b"))
        if ln["kind"] == "confirmed":
            kind = "switch" if infra.is_infrastructure(ln.get("b_caps") or "") else "host"
            m.node(b, label=ln.get("b") or "", ip=ln.get("b_ip"), kind=kind, managed=bool(ln.get("b_is_managed")))
            role = roles.get((ln.get("a_dev"), ln.get("a_port")), {}).get("role", "")
            m.link(a, b, "L2", "lldp-cdp", "Confirmed", ln.get("protocol") or "lldp",
                   f"{(ln.get('protocol') or 'lldp').upper()}: {ln.get('a')} port {ln.get('a_port')} <-> "
                   f"{ln.get('b')} port {ln.get('b_port') or '?'}" + (f" ({role} port)" if role else ""),
                   ln.get("last_seen") or "", a_port=ln.get("a_port") or "", b_port=ln.get("b_port") or "")
        else:
            m.node(b, label=ln.get("b") or "", ip=ln.get("b_ip"), mac=ln.get("b_mac"))
            by_mac.setdefault(_norm_mac(ln.get("b_mac")), []).append(dict(ln, _a=a, _b=b))
    for mac, seen in by_mac.items():
        places = {(s["_a"], s.get("a_port")) for s in seen}
        moved = len(places) > 1
        for s in seen:
            role = roles.get((s.get("a_dev"), s.get("a_port")), {})
            detail = (f"MAC {mac} learned on {s.get('a')} port {s.get('a_port')} "
                      f"({role.get('role', 'edge')} port, {s.get('port_macs', '?')} MAC(s))")
            if moved:
                others = ", ".join(f"{p[1]}" for p in places if p != (s["_a"], s.get("a_port")))
                m.link(s["_a"], s["_b"], "L2", "fdb", "Unknown", "fdb",
                       detail + f" - but ALSO on {others}: moved, looped or mis-learned (not resolved)",
                       s.get("last_seen") or "", a_port=s.get("a_port") or "")
            else:
                m.link(s["_a"], s["_b"], "L2", "fdb", "Inferred", "fdb", detail, s.get("last_seen") or "",
                       a_port=s.get("a_port") or "", vlan=s.get("vlan"))
        if moved:
            m.notes.append(f"MAC {mac} is learned on {len(places)} edge ports - see its links (status Unknown)")


# ------------------------------------------------------------------------------------------ L3 / L4
def _add_scan(m: Model, devs: Iterable[Dict[str, Any]], info: Dict[str, Any]) -> None:
    gw = (info or {}).get("gateway") or ""
    if gw:
        m.node(node_id(ip=gw), ip=gw, kind="router", label=gw)
    for d in devs or []:
        ip = str(d.get("ip") or "")
        if not ip:
            continue
        nid = m.node(node_id(ip=ip), ip=ip, mac=d.get("mac") or "", label=d.get("name") or d.get("label") or ip,
                     kind="router" if ip == gw else ("switch" if d.get("type") == "Network" else "host"))
        if gw and ip != gw:
            m.link(nid, node_id(ip=gw), "L3", "gateway", "Inferred", "gateway",
                   f"{ip} is on the scanned subnet; its traffic leaves through the gateway {gw}")


def _add_paths(m: Model, conn: sqlite3.Connection) -> None:
    latest: Dict[str, Dict[str, Any]] = {}
    for r in st.rows(conn, "SELECT target, ts, hops FROM topo_paths ORDER BY ts"):
        latest[r["target"]] = r
    for target, r in latest.items():
        hops = st.jload(r["hops"], [])
        prev = None
        for h in hops:
            ips = [i for i in (h.get("ips") or []) if i]
            if not ips:
                prev = None                                    # a silent hop breaks the chain - no guessed link
                continue
            ip = ips[0]
            nid = m.node(node_id(ip=ip), ip=ip, kind="router" if ip != target else "host",
                         label=(h.get("names") or {}).get(ip, "") or ip)
            rtts = [x for x in (h.get("rtts") or []) if isinstance(x, (int, float))]
            if prev:
                m.link(prev, nid, "L3", "traceroute", "Inferred", "traceroute",
                       f"traceroute to {target}: hop {h.get('hop')} {ip}" + (f" ({min(rtts):.1f} ms)" if rtts else "")
                       + (" - several routers answered this hop (load balancing)" if len(ips) > 1 else ""),
                       r["ts"], latency_ms=min(rtts) if rtts else None)
            prev = nid


def _add_flows(m: Model, flows: Iterable[Tuple[str, str, int, str, int]]) -> None:
    for src, dst, dport, proto, packets in flows or []:
        a, b = m.node(node_id(ip=src), ip=src), m.node(node_id(ip=dst), ip=dst)
        m.link(a, b, "L4", "flow", "Inferred", "flow",
               f"{src} talked to {dst} on {str(proto).lower()}/{dport} ({packets} packets) - an observed "
               "conversation, not a cable", port=int(dport or 0))


def flow_pairs(path: Optional[str] = None, days: int = 1, limit: int = 400) -> List[Tuple[str, str, int, str, int]]:
    """The busiest client -> server conversations of the last `days` from the flow history (read-only)."""
    import datetime
    import os
    import netscout as ns
    p = path or ns.FLOW_DB
    if not os.path.isfile(p):
        return []
    since = (datetime.datetime.now() - datetime.timedelta(days=days)).strftime("%Y-%m-%dT%H")
    try:
        with sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=5.0) as c:
            return [tuple(r) for r in c.execute(
                "SELECT src, dst, dport, proto, SUM(packets) FROM flows WHERE hour >= ? GROUP BY src, dst, dport, "
                "proto ORDER BY SUM(packets) DESC LIMIT ?", (since, int(limit)))]
    except sqlite3.Error:
        return []


def build(devs: Optional[Iterable[Dict[str, Any]]] = None, info: Optional[Dict[str, Any]] = None,
          path: Optional[str] = None, flows: Optional[Iterable[Tuple[str, str, int, str, int]]] = None) -> Dict[str, Any]:
    """The whole model from what NetScout already knows (stores + the last scan). No network traffic."""
    m = Model()
    with st.Store(path) as conn:
        _add_l2(m, conn, path)
        _add_paths(m, conn)
    _add_scan(m, devs or [], info or {})
    _add_flows(m, flows or [])
    res = m.result()
    res["roles"] = {}
    with st.Store(path) as conn:
        res["roles"] = {f"{k[0]}:{k[1]}": v for k, v in port_roles(conn).items()}
    return res


# ------------------------------------------------------------------------------------------ history
def _digest(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True).encode()).hexdigest()[:16]


def _edge_keys(model: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    return {e["id"]: {"a": e["a"], "b": e["b"], "layer": e["layer"], "status": e["status"],
                      "a_port": e.get("a_port", ""), "b_port": e.get("b_port", "")} for e in model["edges"]}


def snapshot(model: Dict[str, Any], path: Optional[str] = None, ts: Optional[str] = None) -> Dict[str, Any]:
    """Store the link set when it differs from the last stored one. -> {"stored", "id", "changes"}."""
    edges = _edge_keys(model)
    dg = _digest(edges)
    with st.Store(path) as conn:
        last = st.one(conn, "SELECT id, digest, edges FROM topo_snapshots ORDER BY id DESC LIMIT 1")
        if last and last["digest"] == dg:
            return {"stored": False, "id": last["id"], "changes": diff(st.jload(last["edges"], {}), edges)}
        cur = conn.execute("INSERT INTO topo_snapshots (ts, digest, edges, nodes) VALUES (?, ?, ?, ?)",
                           (ts or st.now_iso(), dg, st.jdump(edges), len(model["nodes"])))
        changes = diff(st.jload(last["edges"], {}) if last else {}, edges) if last else {"added": [], "removed": [],
                                                                                           "changed": []}
        conn.execute("DELETE FROM topo_snapshots WHERE id NOT IN (SELECT id FROM topo_snapshots ORDER BY id DESC "
                     "LIMIT 200)")
        return {"stored": True, "id": cur.lastrowid, "changes": changes}


def diff(old: Dict[str, Dict[str, Any]], new: Dict[str, Dict[str, Any]]) -> Dict[str, List[str]]:
    return {"added": sorted(set(new) - set(old)), "removed": sorted(set(old) - set(new)),
            "changed": sorted(k for k in set(old) & set(new) if old[k] != new[k])}


def history(path: Optional[str] = None, limit: int = 20) -> List[Dict[str, Any]]:
    with st.Store(path) as conn:
        rows = st.rows(conn, "SELECT id, ts, digest, nodes, edges FROM topo_snapshots ORDER BY id DESC LIMIT ?",
                       (int(limit),))
    return [{"id": r["id"], "ts": r["ts"], "nodes": r["nodes"], "links": len(st.jload(r["edges"], {}))} for r in rows]


def record_path(target: str, hops: List[Dict[str, Any]], path: Optional[str] = None,
                ts: Optional[str] = None) -> Dict[str, Any]:
    """Keep a traceroute when its route differs from the last one to the same target.
    -> {"stored", "changed", "previous_ts", "was", "now"} (routes as lists of first-answering hop IPs)."""
    route = [((h.get("ips") or [None])[0]) for h in hops]
    dg = _digest(route)
    with st.Store(path) as conn:
        last = st.one(conn, "SELECT ts, digest, hops FROM topo_paths WHERE target = ? ORDER BY id DESC LIMIT 1",
                      (target,))
        if last and last["digest"] == dg:
            return {"stored": False, "changed": False, "previous_ts": last["ts"], "was": route, "now": route}
        conn.execute("INSERT INTO topo_paths (target, ts, digest, hops) VALUES (?, ?, ?, ?)",
                     (target, ts or st.now_iso(), dg, st.jdump(hops)))
        conn.execute("DELETE FROM topo_paths WHERE target = ? AND id NOT IN (SELECT id FROM topo_paths WHERE "
                     "target = ? ORDER BY id DESC LIMIT 50)", (target, target))
        was = [((h.get("ips") or [None])[0]) for h in st.jload(last["hops"], [])] if last else []
        return {"stored": True, "changed": bool(last), "previous_ts": last["ts"] if last else "", "was": was,
                "now": route}


def path_text(change: Dict[str, Any]) -> str:
    if not change.get("changed"):
        return ""
    fmt = lambda r: " > ".join(x or "*" for x in r)
    return (f"ROUTE CHANGED since {change['previous_ts'][:16].replace('T', ' ')}:\n  was {fmt(change['was'])}\n"
            f"  now {fmt(change['now'])}")
