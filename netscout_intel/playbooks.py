"""NetScout 4.0 - incident playbooks: guided, recorded responses.

Every playbook is a fixed list of steps of three kinds:
  READ     NetScout gathers facts from what it already holds (or one read-only check) and records them.
  ACTION   something only the operator does - NetScout NEVER disconnects a device, changes a firewall rule,
           reconfigures a switch or stops a service by itself. The step shows the target and the consequences;
           the operator approves it by typing the target, does it, and records whether it worked. A failed
           action is recorded as failed, visibly, never hidden.
  VERIFY   NetScout checks the outcome with fresh, read-only data and records pass or fail with the evidence.
Each run keeps a timeline (who, what, when, result) and can be linked to an incident, where each step's
result is added as a note and each read step's facts as hashed evidence.
"""
from __future__ import annotations

import datetime
from typing import Any, Dict, List, Optional

import netscout as ns

from netscout_intel import store as st


class PlaybookError(ValueError):
    pass


# ---------------------------------------------------------------- read-only facts
def _asset(conn, subject: Dict[str, Any]) -> Dict[str, Any]:
    from netscout_intel import assets as am
    return am.find_asset(conn, ip=subject.get("ip", ""), mac=subject.get("mac", "")) or {}


def r_identify(ctx):
    from netscout_intel import fingerprint as fp
    with st.Store(ctx["path"]) as conn:
        a = _asset(conn, ctx["subject"])
        if not a:
            return {"ok": False, "summary": "the device is not in the asset store - run a scan of its range first", "data": {}}
        lines = fp.explain(conn, a["id"])
    return {"ok": True, "summary": f"asset #{a['id']} {a['last_ip']} {a['last_mac'] or '(no MAC)'}: " + lines[0],
            "data": {"asset_id": a["id"], "identity": lines}}


def r_locate(ctx):
    from netscout_intel import infra
    w = infra.where_is(mac=ctx["subject"].get("mac", ""), ip=ctx["subject"].get("ip", ""), path=ctx["path"])
    return {"ok": True, "summary": w["verdict"], "data": {"candidates": w["candidates"]}}


def r_history(ctx):
    from netscout_intel import assets as am
    with st.Store(ctx["path"]) as conn:
        a = _asset(conn, ctx["subject"])
        if not a:
            return {"ok": False, "summary": "no history - not in the asset store", "data": {}}
        det = am.asset_detail(conn, a["id"]) or {}
    ev = [f"{e['ts'][:16]} {e['event']}: {e['detail']}" for e in det.get("events", [])[:15]]
    return {"ok": True, "summary": f"first seen {a['first_seen'][:16]}, last seen {a['last_seen'][:16]}, state {a['state']}, "
                                   f"{len(det.get('events', []))} identity events", "data": {"events": ev}}


def r_gateway(ctx):
    with st.Store(ctx["path"]) as conn:
        rows = st.rows(conn, "SELECT a.id, a.last_mac, a.last_seen, a.state FROM assets a WHERE a.last_ip = ? "
                             "AND a.merged_into IS NULL ORDER BY a.last_seen DESC", (ctx["subject"].get("ip", ""),))
        evs = st.rows(conn, "SELECT e.ts, e.event, e.detail FROM identity_events e JOIN assets a ON a.id = e.asset_id WHERE "
                            "a.last_ip = ? AND e.event IN ('mac_changed', 'ip_reassigned', 'discovered') ORDER BY e.ts DESC "
                            "LIMIT 10", (ctx["subject"].get("ip", ""),))
    macs = [f"{r['last_mac']} (asset #{r['id']}, last seen {r['last_seen'][:16]}, {r['state']})" for r in rows]
    return {"ok": True, "summary": f"{len(rows)} device record(s) have answered for {ctx['subject'].get('ip')}: "
                                   + "; ".join(macs[:3]), "data": {"records": macs, "events": [dict(e) for e in evs]}}


def r_monitor(ctx):
    from netscout_intel import observatory as ob
    tid = int(ctx["subject"].get("monitor_id") or 0)
    t = ob.get_target(tid, path=ctx["path"])
    if not t:
        return {"ok": False, "summary": f"monitor #{tid} does not exist", "data": {}}
    s1, s24 = ob.stats(tid, hours=1, path=ctx["path"]), ob.stats(tid, hours=24, path=ctx["path"])
    return {"ok": True, "summary": f"{t['label'] or t['target']}: {ob.status_of(t)}, 1 h availability "
                                   f"{s1.get('availability')}%, 24 h availability {s24.get('availability')}%"
                                   + (f", last error: {t['last_error']}" if t.get("last_error") else ""),
            "data": {"monitor": {k: t.get(k) for k in ("kind", "target", "port", "label", "last_status", "last_error")},
                     "stats_1h": s1, "stats_24h": s24}}


def r_context(ctx):
    """Is it only this one? Every other monitor's state, and the hypotheses."""
    from netscout_intel import observatory as ob
    others = [(t["label"] or t["target"], ob.status_of(t)) for t in ob.list_targets(ctx["path"])]
    hs = ob.hypotheses(path=ctx["path"])
    return {"ok": True, "summary": "; ".join(f"{n}: {s}" for n, s in others[:8]) or "no monitors",
            "data": {"monitors": others, "hypotheses": [h["text"] for h in hs]}}


def r_vuln(ctx):
    from netscout_intel import vulns as vu
    v = vu.get(int(ctx["subject"].get("vuln_id") or 0), path=ctx["path"])
    if not v:
        return {"ok": False, "summary": "that vulnerability record does not exist", "data": {}}
    ctx["subject"].setdefault("ip", v.get("last_ip") or "")
    ctx["subject"].setdefault("mac", v.get("last_mac") or "")
    return {"ok": True, "summary": f"{v['cve']} in {v['name']} {v['version']} on {v.get('last_ip')} - {v['confidence']}, "
                                   f"{v['severity']}" + (" - ACTIVELY EXPLOITED (CISA KEV)" if v["kev"] else "")
                                   + (f"; CISA: {v['kev_action']}" if v.get("kev_action") else ""),
            "data": {k: v.get(k) for k in ("cve", "name", "version", "confidence", "severity", "cvss", "kev", "eol",
                                           "version_source", "caveat", "priority", "reasons")}}


def r_exposure(ctx):
    with st.Store(ctx["path"]) as conn:
        a = _asset(conn, ctx["subject"])
        ports = [o["value"] for o in st.rows(conn, "SELECT value FROM observations WHERE asset_id = ? AND attr = 'open_port' "
                                                   "ORDER BY last_seen DESC", (a.get("id", -1),))]
    return {"ok": True, "summary": f"open ports seen: {', '.join(ports[:15]) or 'none recorded'}", "data": {"ports": ports}}


def r_port(ctx):
    from netscout_intel import infra
    did, ifi = int(ctx["subject"].get("device_id") or 0), int(ctx["subject"].get("ifindex") or 0)
    try:
        v = infra.ports(did, path=ctx["path"])
    except infra.InfraError as e:
        return {"ok": False, "summary": str(e), "data": {}}
    p = next((x for x in v["ports"] if x["ifindex"] == ifi), None)
    if not p:
        return {"ok": False, "summary": "that port is not known", "data": {}}
    nb = ", ".join(n["sys_name"] or n["chassis_id"] for n in p["neighbors"]) or "none"
    return {"ok": True, "summary": f"{p['name']}: {p['oper']}, {p['speed_mbps'] or '?'} Mbit/s, duplex {p['duplex'] or 'n/a'}, "
                                   f"errors since last poll {p['err_delta'] if p['err_delta'] is not None else 'n/a'}, "
                                   f"neighbour {nb} (data {v['age']})",
            "data": {k: p.get(k) for k in ("name", "oper", "speed_mbps", "duplex", "err_delta", "disc_delta", "in_errors",
                                           "out_errors", "macs", "role", "poe")}}


# ---------------------------------------------------------------- verification (fresh, read-only)
def v_device(ctx):
    """After approve-or-isolate: does the latest COMPLETE scan agree with the decision?"""
    from netscout_intel import fingerprint as fp
    with st.Store(ctx["path"]) as conn:
        a = _asset(conn, ctx["subject"])
        if not a:
            return {"ok": False, "summary": "not in the asset store", "data": {}}
        corrected = fp.identity(conn, a["id"])["name"]["origin"] == "corrected"
        decision = ctx.get("decision", "")
        if decision == "isolate":
            ok = a["state"] in ("unconfirmed", "offline_likely")
            return {"ok": ok, "summary": ("no longer answering scans - isolation holds" if ok else
                                          f"still answering (state {a['state']}, last seen {a['last_seen'][:16]}) - "
                                          "isolation did NOT take effect"), "data": {"state": a["state"]}}
        ok = corrected
        return {"ok": ok, "summary": ("known now: it has an operator-given name" if ok else
                                      "still unnamed - give it a name in DEVICE IDENTITY > CORRECT"), "data": {}}


def v_gateway(ctx):
    with st.Store(ctx["path"]) as conn:
        rows = st.rows(conn, "SELECT last_mac, last_seen FROM assets WHERE last_ip = ? AND merged_into IS NULL AND state = "
                             "'online' ORDER BY last_seen DESC", (ctx["subject"].get("ip", ""),))
    macs = {r["last_mac"] for r in rows}
    ok = len(macs) == 1
    return {"ok": ok, "summary": (f"one MAC answers for the gateway now ({next(iter(macs))})" if ok else
                                  f"{len(macs)} MACs currently answer for the gateway - not settled"), "data": {"macs": sorted(macs)}}


def v_monitor(ctx):
    from netscout_intel import observatory as ob
    t = ob.get_target(int(ctx["subject"].get("monitor_id") or 0), path=ctx["path"])
    if not t:
        return {"ok": False, "summary": "monitor gone", "data": {}}
    r = ob.probe(t, path=ctx["path"])
    ob.record(t, r, path=ctx["path"])
    ok = r["status"] == "ok"
    return {"ok": ok, "summary": f"fresh check: {r['status']}" + (f" ({r['error']})" if r.get("error") else ""),
            "data": {"metrics": r.get("metrics"), "status": r["status"]}}


def v_vuln(ctx):
    from netscout_intel import vulns as vu
    vid = int(ctx["subject"].get("vuln_id") or 0)
    vu.assess(log=lambda m: None, path=ctx["path"])
    v = vu.get(vid, path=ctx["path"])
    ok = v.get("status") == "verified_fixed"
    return {"ok": ok, "summary": f"after a fresh assessment the record is {v.get('status', '?').replace('_', ' ')}"
                                 + ("" if ok else " - not verified fixed (the product must be observed at a fixed version)"),
            "data": {"status": v.get("status"), "history": (v.get("history") or [])[-3:]}}


def v_port(ctx):
    from netscout_intel import infra
    did = int(ctx["subject"].get("device_id") or 0)
    r = infra.poll(did, path=ctx["path"], transport=ctx.get("_transport"))
    if not r["ok"]:
        return {"ok": False, "summary": f"could not poll the switch: {r['error']}", "data": {}}
    got = r_port(ctx)
    p = got["data"]
    ok = got["ok"] and (p.get("err_delta") in (0, None)) and p.get("duplex") != "half"
    return {"ok": ok, "summary": "fresh poll: " + got["summary"], "data": p}


# ---------------------------------------------------------------- the playbooks
A = "action"
PLAYBOOKS: Dict[str, Dict[str, Any]] = {
    "unknown-device": {
        "title": "Unknown device on the network", "needs": ("ip", "mac"),
        "steps": [("read", "Identify it - what the evidence says it is", r_identify),
                  ("read", "Find where it is plugged in", r_locate),
                  ("read", "Check its history", r_history),
                  (A, "Decide: APPROVE it (give it a name in DEVICE IDENTITY) or ISOLATE it - shut its switch port or "
                      "block it in DHCP, in that system's own admin. Isolating cuts the device off the network.", None),
                  ("verify", "Check the outcome with the latest scan", v_device)]},
    "gateway-mac": {
        "title": "Gateway MAC address changed (router swap or ARP spoofing)", "needs": ("ip",),
        "steps": [("read", "Which MACs have answered for the gateway", r_gateway),
                  ("read", "Where the new MAC is plugged in", r_locate),
                  (A, "Check on the router itself: was it replaced or did it fail over? If not, find and disconnect the "
                      "device answering in its place - that cuts that device off.", None),
                  ("verify", "Exactly one MAC answers for the gateway", v_gateway)]},
    "service-down": {
        "title": "Service or host down", "needs": ("monitor_id",),
        "steps": [("read", "The monitor's state and recent availability", r_monitor),
                  ("read", "Is it only this one? Other monitors and hypotheses", r_context),
                  (A, "Restore the service (restart it, contact its owner, fix the dependency) - NetScout does not "
                      "restart anything itself. Restarting interrupts whoever is using it.", None),
                  ("verify", "A fresh check of the monitor passes", v_monitor)]},
    "slow-network": {
        "title": "Network performance degraded", "needs": ("monitor_id",),
        "steps": [("read", "The affected monitor", r_monitor),
                  ("read", "Other monitors and the correlation hypotheses", r_context),
                  (A, "Act on the most likely cause (e.g. move a backup window, upgrade a saturated link, contact the "
                      "ISP). Configuration changes are yours to make, in the device's own management.", None),
                  ("verify", "A fresh check of the monitor is within its threshold", v_monitor)]},
    "kev-vuln": {
        "title": "Known-exploited vulnerability (CISA KEV)", "needs": ("vuln_id",),
        "steps": [("read", "The vulnerability and CISA's required action", r_vuln),
                  ("read", "Where the device is", r_locate),
                  ("read", "What it exposes on the network", r_exposure),
                  (A, "Patch or mitigate it per the vendor / CISA (update, disable the feature, restrict access). Updates "
                      "may restart the device.", None),
                  ("verify", "A fresh assessment shows a fixed version", v_vuln)]},
    "port-errors": {
        "title": "Switch port errors or half duplex", "needs": ("device_id", "ifindex"),
        "steps": [("read", "The port's status, errors and neighbour", r_port),
                  ("read", "Which device is on that port", r_locate),
                  (A, "Replace the cable/patch lead, or fix speed/duplex on both ends in the switch's own management. "
                      "The link drops while you do it.", None),
                  ("verify", "A fresh poll shows no new errors and full duplex", v_port)]},
}


# ---------------------------------------------------------------- runs
def _ts(now: Optional[datetime.datetime] = None) -> str:
    return (now or datetime.datetime.now()).isoformat(timespec="seconds")


def target_text(subject: Dict[str, Any]) -> str:
    """The string an operator must type to approve an action on this subject."""
    for k in ("ip", "mac", "monitor_id", "vuln_id"):
        if subject.get(k):
            return str(subject[k])
    if subject.get("device_id"):
        return f"{subject['device_id']}:{subject.get('ifindex', '')}"
    return ""


def start(playbook: str, subject: Dict[str, Any], irm: Any = None, title: str = "", path: Optional[str] = None) -> Dict[str, Any]:
    pb = PLAYBOOKS.get(playbook)
    if not pb:
        raise PlaybookError(f"unknown playbook '{playbook}' - use {', '.join(PLAYBOOKS)}")
    subject = {k: str(v).strip() for k, v in (subject or {}).items() if v not in (None, "")}
    if not any(subject.get(k) for k in pb["needs"]):
        raise PlaybookError(f"this playbook needs: {' or '.join(pb['needs'])}")
    inc_id = ""
    if irm is not None:
        inc = irm.create(title or f"{pb['title']}: {target_text(subject)}", severity="medium", source=f"playbook:{playbook}")
        inc_id = inc["id"]
    ts = _ts()
    with st.Store(path) as conn:
        cur = conn.execute("INSERT INTO playbook_runs (playbook, title, subject, incident_id, status, started, actor, step) "
                           "VALUES (?, ?, ?, ?, 'running', ?, ?, 0)",
                           (playbook, title or pb["title"], st.jdump(subject), inc_id, ts, ns._audit_actor()))
        rid = int(cur.lastrowid)
        for i, (kind, text, _fn) in enumerate(pb["steps"]):
            conn.execute("INSERT INTO playbook_steps (run_id, idx, kind, title, status) VALUES (?, ?, ?, ?, 'pending')",
                         (rid, i, kind, text))
        _timeline(conn, rid, f"started '{pb['title']}' for {target_text(subject)}" + (f" (incident {inc_id})" if inc_id else ""))
    ns.audit_log("playbook started", target=target_text(subject), method=playbook, command=f"run #{rid}", ok=True)
    return get(rid, path)


def _timeline(conn, rid: int, text: str, ok: Optional[bool] = None) -> None:
    conn.execute("INSERT INTO playbook_timeline (run_id, ts, actor, text, ok) VALUES (?, ?, ?, ?, ?)",
                 (rid, _ts(), ns._audit_actor(), text[:500], None if ok is None else (1 if ok else 0)))


def get(rid: int, path: Optional[str] = None) -> Dict[str, Any]:
    with st.Store(path) as conn:
        r = st.one(conn, "SELECT * FROM playbook_runs WHERE id = ?", (int(rid),))
        if not r:
            return {}
        r["subject"] = st.jload(r["subject"], {})
        r["steps"] = st.rows(conn, "SELECT * FROM playbook_steps WHERE run_id = ? ORDER BY idx", (int(rid),))
        for s_ in r["steps"]:
            s_["output"] = st.jload(s_["output"], {})
        r["timeline"] = st.rows(conn, "SELECT ts, actor, text, ok FROM playbook_timeline WHERE run_id = ? ORDER BY id", (int(rid),))
    return r


def list_runs(path: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
    with st.Store(path) as conn:
        rs = st.rows(conn, "SELECT * FROM playbook_runs ORDER BY id DESC LIMIT ?", (int(limit),))
    for r in rs:
        r["subject"] = st.jload(r["subject"], {})
    return rs


def _irm_note(irm, run, text):
    if irm is not None and run.get("incident_id"):
        try:
            irm.note(run["incident_id"], text)
        except Exception as e:                       # the run goes on - but the missing note is recorded, not lost
            run.setdefault("warnings", []).append(f"incident note not saved: {type(e).__name__}: {e}")


def advance(rid: int, irm: Any = None, path: Optional[str] = None, ctx_extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Run READ / VERIFY steps until an ACTION step needs the operator (or the run ends). Returns the run."""
    run = get(rid, path)
    if not run:
        raise PlaybookError(f"run #{rid} does not exist")
    if run["status"] not in ("running", "verification_failed"):
        return run
    pb = PLAYBOOKS[run["playbook"]]
    ctx = {"subject": dict(run["subject"]), "path": path, "decision": _decision(run)}
    ctx.update(ctx_extra or {})
    for s_ in run["steps"]:
        if s_["status"] in ("done", "skipped", "failed") and s_["kind"] != "verify":
            continue
        kind, _text, fn = pb["steps"][s_["idx"]]
        if kind == "action":
            if s_["status"] == "done":
                continue
            with st.Store(path) as conn:
                conn.execute("UPDATE playbook_runs SET status = 'waiting', step = ? WHERE id = ?", (s_["idx"], rid))
            return get(rid, path)
        if s_["status"] == "done":
            continue
        try:
            out = fn(ctx)
        except Exception as e:                       # a broken check is a visible failure, not a silent skip
            out = {"ok": False, "summary": f"the check failed to run: {type(e).__name__}: {e}", "data": {}}
        ok = bool(out.get("ok"))
        status = "done" if (ok or kind == "read") else "failed"
        with st.Store(path) as conn:
            conn.execute("UPDATE playbook_steps SET status = ?, started = COALESCE(started, ?), ended = ?, actor = 'NetScout', "
                         "output = ?, note = ? WHERE run_id = ? AND idx = ?",
                         (status, _ts(), _ts(), st.jdump(out.get("data") or {}), out.get("summary", "")[:500], rid, s_["idx"]))
            label = "VERIFY" if kind == "verify" else "READ"
            _timeline(conn, rid, f"{label} step {s_['idx'] + 1}: {out.get('summary', '')}", ok if kind == "verify" else None)
            if kind == "verify":
                conn.execute("UPDATE playbook_runs SET status = ?, ended = CASE WHEN ? THEN ? ELSE ended END, step = ? "
                             "WHERE id = ?", ("completed" if ok else "verification_failed", ok, _ts(), s_["idx"], rid))
        _irm_note(irm, run, f"[playbook #{rid} {label}] {out.get('summary', '')}"
                  + ("" if kind == "read" else (" - PASSED" if ok else " - FAILED")))
        if irm is not None and run.get("incident_id") and kind == "read" and out.get("data"):
            try:
                irm.add_evidence(run["incident_id"], f"playbook-step-{s_['idx'] + 1}", out["data"], summary=out.get("summary", "")[:200])
            except Exception as e:
                run.setdefault("warnings", []).append(f"step {s_['idx'] + 1} evidence not attached to the incident: "
                                                      f"{type(e).__name__}: {e}")
        if kind == "verify":
            ns.audit_log("playbook verification " + ("passed" if ok else "FAILED"), target=target_text(run["subject"]),
                         method=run["playbook"], command=out.get("summary", "")[:200], ok=ok)
            return get(rid, path)
    return get(rid, path)


def _decision(run: Dict[str, Any]) -> str:
    for s_ in run["steps"]:
        if s_["kind"] == "action" and (s_.get("note") or "").lower().startswith("isolate"):
            return "isolate"
        if s_["kind"] == "action" and (s_.get("note") or "").lower().startswith("approve"):
            return "approve"
    return ""


def approve(rid: int, typed_target: str, note: str, path: Optional[str] = None) -> Dict[str, Any]:
    """The operator approves the waiting ACTION step by typing the exact target. NetScout performs nothing:
    approval records the decision and who made it; then complete_action() records what actually happened."""
    run = get(rid, path)
    if not run or run["status"] != "waiting":
        raise PlaybookError("no action is waiting for approval in that run")
    want = target_text(run["subject"])
    if (typed_target or "").strip().lower() != want.lower():
        raise PlaybookError(f"to approve, type the exact target: {want}")
    if len((note or "").strip()) < 3:
        raise PlaybookError("say what you will do (kept in the timeline)")
    idx = run["step"]
    with st.Store(path) as conn:
        conn.execute("UPDATE playbook_steps SET status = 'approved', started = ?, actor = ?, note = ? WHERE run_id = ? AND idx = ?",
                     (_ts(), ns._audit_actor(), note.strip()[:500], rid, idx))
        _timeline(conn, rid, f"ACTION step {idx + 1} approved for {want}: {note.strip()}")
    ns.audit_log("playbook action approved", target=want, method=run["playbook"], command=note.strip()[:200], ok=True)
    return get(rid, path)


def complete_action(rid: int, ok: bool, note: str = "", irm: Any = None, path: Optional[str] = None,
                    ctx_extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Record the outcome of the approved action. Failure is recorded as failure; the run then waits again."""
    run = get(rid, path)
    if not run or run["status"] != "waiting":
        raise PlaybookError("no action is in progress in that run")
    idx = run["step"]
    step = run["steps"][idx]
    if step["status"] != "approved":
        raise PlaybookError("approve the action first (type the target)")
    if not ok and len((note or "").strip()) < 3:
        raise PlaybookError("say what went wrong (kept in the timeline)")
    with st.Store(path) as conn:
        if ok:
            conn.execute("UPDATE playbook_steps SET status = 'done', ended = ?, note = note || ? WHERE run_id = ? AND idx = ?",
                         (_ts(), (" | done: " + note.strip()) if note else "", rid, idx))
            conn.execute("UPDATE playbook_runs SET status = 'running' WHERE id = ?", (rid,))
        else:
            conn.execute("UPDATE playbook_steps SET status = 'pending', ended = ?, note = note || ? WHERE run_id = ? AND idx = ?",
                         (_ts(), " | FAILED: " + note.strip(), rid, idx))
        _timeline(conn, rid, f"ACTION step {idx + 1} " + ("done" if ok else "FAILED") + (f": {note.strip()}" if note else ""), ok)
    _irm_note(irm, run, f"[playbook #{rid} ACTION] " + ("done" if ok else "FAILED") + (f": {note}" if note else ""))
    ns.audit_log("playbook action " + ("done" if ok else "FAILED"), target=target_text(run["subject"]), method=run["playbook"],
                 command=(note or "")[:200], ok=ok)
    if ok:
        return advance(rid, irm=irm, path=path, ctx_extra=ctx_extra)
    return get(rid, path)


def retry_verification(rid: int, irm: Any = None, path: Optional[str] = None, ctx_extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    run = get(rid, path)
    if run.get("status") != "verification_failed":
        raise PlaybookError("only a run whose verification failed can be re-verified")
    return advance(rid, irm=irm, path=path, ctx_extra=ctx_extra)


def cancel(rid: int, reason: str, path: Optional[str] = None) -> Dict[str, Any]:
    if len((reason or "").strip()) < 3:
        raise PlaybookError("a reason is required")
    with st.Store(path) as conn:
        conn.execute("UPDATE playbook_runs SET status = 'cancelled', ended = ? WHERE id = ? AND status NOT IN ('completed', "
                     "'cancelled')", (_ts(), int(rid)))
        _timeline(conn, int(rid), f"cancelled: {reason.strip()}")
    ns.audit_log("playbook cancelled", target=f"run #{rid}", method="playbook", command=reason.strip()[:200], ok=True)
    return get(rid, path)
