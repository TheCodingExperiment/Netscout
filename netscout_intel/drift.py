"""NetScout 4.1 - configuration snapshots and drift.

A snapshot is what a configuration looked like when NetScout last read it - this PC's network settings
behind a given router, a switch's firmware / name / location / VLANs / access-port VLANs. A new row is stored
only when something changed, so the table is the configuration's change history (bounded per subject).

Missing data never looks like a change: a section that could not be read this time (a switch that did not
answer its VLAN table, say) is carried over from the previous snapshot instead of being recorded as removed.
The first snapshot of a subject is its baseline - it is never reported as a change.
"""
import hashlib
import json
from typing import Any, Dict, List, Optional

from . import store as st

KEEP_PER_SUBJECT = 200
LABELS = {"host-network": "this PC's network settings", "switch-config": "switch configuration"}


def digest(data: Dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def latest(conn, kind: str, subject: str) -> Optional[Dict[str, Any]]:
    r = st.one(conn, "SELECT * FROM config_snapshots WHERE kind = ? AND subject = ? ORDER BY id DESC LIMIT 1",
               (kind, subject))
    if r:
        r["data"] = st.jload(r["data"], {})
    return r


def _fmt(v: Any) -> str:
    if isinstance(v, (list, tuple)):
        return ", ".join(str(x) for x in v) or "(none)"
    return str(v) if v not in (None, "") else "(empty)"


def diff(old: Dict[str, Any], new: Dict[str, Any]) -> List[str]:
    """Plain-language lines: what was added, removed or changed between two snapshots."""
    out: List[str] = []
    for k in sorted(set(old) | set(new)):
        a, b = old.get(k), new.get(k)
        if a == b:
            continue
        if isinstance(a, dict) and isinstance(b, dict):
            for kk in sorted(set(a) | set(b), key=str):
                x, y = a.get(kk), b.get(kk)
                if x == y:
                    continue
                if kk not in a:
                    out.append(f"{k} {kk}: added ({_fmt(y)})")
                elif kk not in b:
                    out.append(f"{k} {kk}: removed (was {_fmt(x)})")
                else:
                    out.append(f"{k} {kk}: {_fmt(x)} -> {_fmt(y)}")
        elif isinstance(a, list) and isinstance(b, list):
            add = [x for x in b if x not in a]
            rem = [x for x in a if x not in b]
            if add:
                out.append(f"{k}: added {_fmt(add)}")
            if rem:
                out.append(f"{k}: removed {_fmt(rem)}")
            if not add and not rem:
                out.append(f"{k}: order changed ({_fmt(a)} -> {_fmt(b)})")
        elif a is None:
            out.append(f"{k}: now {_fmt(b)}")
        else:
            out.append(f"{k}: {_fmt(a)} -> {_fmt(b)}")
    return out


def take(conn, kind: str, subject: str, data: Dict[str, Any], ts: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Record `data` if it differs from the last snapshot of (kind, subject). Sections absent from `data`
    are carried over (unknown is not removed). Returns None when nothing changed, else
    {"id", "first": bool, "changes": [lines]} - first=True is the baseline, not a change."""
    ts = ts or st.now_iso()
    prev = latest(conn, kind, subject)
    merged = dict(prev["data"]) if prev else {}
    merged.update({k: v for k, v in data.items() if v is not None})
    dg = digest(merged)
    if prev and prev["digest"] == dg:
        return None
    cur = conn.execute("INSERT INTO config_snapshots (ts, kind, subject, data, digest) VALUES (?, ?, ?, ?, ?)",
                       (ts, kind, subject, st.jdump(merged), dg))
    sid = int(cur.lastrowid or 0)
    old_ids = [r["id"] for r in st.rows(conn, "SELECT id FROM config_snapshots WHERE kind = ? AND subject = ? ORDER BY id "
                                              "DESC LIMIT -1 OFFSET ?", (kind, subject, KEEP_PER_SUBJECT))]
    if old_ids:
        conn.execute(f"DELETE FROM config_snapshots WHERE id IN ({','.join('?' * len(old_ids))})", old_ids)
    return {"id": sid, "first": prev is None, "changes": diff(prev["data"], merged) if prev else []}


def changes_since(conn, since: str) -> List[Dict[str, Any]]:
    """Every recorded change (not baselines) at or after `since`, oldest first, with its diff."""
    out = []
    for r in st.rows(conn, "SELECT * FROM config_snapshots WHERE ts >= ? ORDER BY id", (since,)):
        prev = st.one(conn, "SELECT data, ts FROM config_snapshots WHERE kind = ? AND subject = ? AND id < ? ORDER BY "
                            "id DESC LIMIT 1", (r["kind"], r["subject"], r["id"]))
        if not prev:
            continue
        old, new = st.jload(prev["data"], {}), st.jload(r["data"], {})
        out.append({"id": r["id"], "ts": r["ts"], "kind": r["kind"], "subject": r["subject"], "since": prev["ts"],
                    "old": old, "new": new, "changes": diff(old, new)})
    return out


def history(kind: Optional[str] = None, subject: Optional[str] = None, limit: int = 100,
            path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Newest first: each snapshot with what changed against the one before it (empty for a baseline)."""
    q, args = "SELECT * FROM config_snapshots WHERE 1 = 1", []
    if kind:
        q += " AND kind = ?"
        args.append(kind)
    if subject:
        q += " AND subject = ?"
        args.append(subject)
    q += " ORDER BY id DESC LIMIT ?"
    args.append(int(limit))
    out = []
    with st.Store(path) as conn:
        for r in st.rows(conn, q, tuple(args)):
            prev = st.one(conn, "SELECT data FROM config_snapshots WHERE kind = ? AND subject = ? AND id < ? ORDER BY "
                                "id DESC LIMIT 1", (r["kind"], r["subject"], r["id"]))
            new = st.jload(r["data"], {})
            out.append({"id": r["id"], "ts": r["ts"], "kind": r["kind"], "subject": r["subject"], "data": new,
                        "baseline": prev is None, "changes": diff(st.jload(prev["data"], {}), new) if prev else []})
    return out
