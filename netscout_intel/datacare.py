"""NetScout 4.0 - data reliability for the intelligence store.

  * Backups through SQLite's online backup API (consistent while NetScout runs), each VERIFIED after writing:
    PRAGMA integrity_check on the copy, its schema version, and a SHA-256 kept in a manifest beside it.
  * Automatic daily backups; old AUTOMATIC ones are pruned - logged, never silently - and the newest verified
    backup is never deleted. Manual and pre-restore backups are never pruned automatically.
  * Restore is explicit: the operator types RESTORE, the backup is re-verified first, the current store is
    backed up first (so nothing is lost), and a backup from a newer NetScout is refused.
  * Integrity checks, storage usage, duplicate-asset repair (logged, history kept), export/import of the
    store as JSON (credentials are never exported), and clean-up of files left by an interrupted write.
  * Schema changes only ever happen through the numbered migrations in schema.py (each backed up first).
"""
from __future__ import annotations

import datetime
import glob
import hashlib
import json
import os
import re
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

import netscout as ns

from netscout_intel import store as st

BACKUP_DIR = os.path.join(os.path.expanduser("~"), ".netscout_backups")
AUTO_EVERY_HOURS = 24
KEEP_AUTO = 14
SECRET_COLUMNS = {"infra_devices": ("secret",)}
EXPORT_SKIP = {"meta"}


class DataError(ValueError):
    pass


def _bdir(dest_dir: Optional[str]) -> str:
    d = dest_dir or BACKUP_DIR
    os.makedirs(d, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _size_text(n: int) -> str:
    return f"{n / 1048576:.1f} MB" if n >= 1048576 else f"{n / 1024:.0f} KB"


def _tables(conn) -> Dict[str, int]:
    out = {}
    for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"):
        out[name] = conn.execute(f'SELECT count(*) FROM "{name}"').fetchone()[0]
    return out


# ---------------------------------------------------------------- backups
def backup(kind: str = "manual", dest_dir: Optional[str] = None, path: Optional[str] = None,
           now: Optional[datetime.datetime] = None) -> Dict[str, Any]:
    """Write a verified backup of the store. Returns its manifest."""
    if kind not in ("manual", "auto", "pre-restore", "pre-import"):
        raise DataError("unknown backup kind")
    src = path or st.DB_PATH
    with st.Store(path):
        pass                                             # make sure it exists and is migrated
    now = now or datetime.datetime.now()
    d = _bdir(dest_dir)
    name = f"netscout_intel-{now:%Y%m%d-%H%M%S}-{kind}.db"
    dest = os.path.join(d, name)
    n = 1
    while os.path.exists(dest):
        dest = os.path.join(d, name.replace(".db", f"-{n}.db"))
        n += 1
    tmp = dest + ".part"
    a = sqlite3.connect(src, timeout=10)
    b = sqlite3.connect(tmp)
    try:
        with b:
            a.backup(b)
    finally:
        a.close()
        b.close()
    os.replace(tmp, dest)
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass
    ver = verify_file(dest)
    man = {"file": os.path.basename(dest), "kind": kind, "created": now.isoformat(timespec="seconds"),
           "sha256": _sha(dest), "size": os.path.getsize(dest), "schema": ver["schema"], "tables": ver["tables"],
           "verified": ver["ok"], "check": ver["check"], "netscout": ns.VERSION}
    ns.durable_write_json(dest + ".json", man, private=True)
    ns.audit_log("data backup", target=os.path.basename(dest), method=kind,
                 command=("verified" if ver["ok"] else f"VERIFY FAILED: {ver['check']}"), ok=ver["ok"])
    if not ver["ok"]:
        raise DataError(f"the backup was written but did not verify ({ver['check']}) - kept as {dest} for inspection")
    return dict(man, path=dest)


def verify_file(path: str) -> Dict[str, Any]:
    try:
        c = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            check = c.execute("PRAGMA integrity_check").fetchone()[0]
            schema = int(c.execute("PRAGMA user_version").fetchone()[0])
            tables = _tables(c)
        finally:
            c.close()
    except sqlite3.Error as e:
        return {"ok": False, "check": f"unreadable: {e}", "schema": None, "tables": {}}
    ok = check == "ok" and "assets" in tables
    return {"ok": ok, "check": check if check == "ok" else f"integrity: {check}", "schema": schema, "tables": tables}


def list_backups(dest_dir: Optional[str] = None) -> List[Dict[str, Any]]:
    d = dest_dir or BACKUP_DIR
    out = []
    for p in sorted(glob.glob(os.path.join(d, "netscout_intel-*.db")), reverse=True):
        man = {}
        try:
            with open(p + ".json", encoding="utf-8") as f:
                man = json.load(f)
        except (OSError, ValueError):
            pass
        size = os.path.getsize(p)
        out.append({"path": p, "name": os.path.basename(p), "kind": man.get("kind") or _kind_of(p),
                    "created": man.get("created") or datetime.datetime.fromtimestamp(os.path.getmtime(p)).isoformat(timespec="seconds"),
                    "size": size, "size_text": _size_text(size), "schema": man.get("schema"),
                    "sha256": man.get("sha256", ""), "verified": "yes" if man.get("verified") else "no manifest"})
    return out


def _kind_of(p: str) -> str:
    m = re.search(r"-(manual|auto|pre-restore|pre-import)(?:-\d+)?\.db$", p)
    return m.group(1) if m else "unknown"


def verify_backup(path: str) -> Dict[str, Any]:
    """Re-check a backup: the SHA-256 still matches its manifest, and SQLite finds it intact."""
    try:
        with open(path + ".json", encoding="utf-8") as f:
            man = json.load(f)
    except (OSError, ValueError):
        man = {}
    v = verify_file(path)
    sha_ok = bool(man.get("sha256")) and man["sha256"] == _sha(path)
    ok = v["ok"] and sha_ok
    why = "ok" if ok else ("the file changed since it was written (SHA-256 differs)" if man.get("sha256") and not sha_ok
                           else "no manifest - integrity unknown" if not man else v["check"])
    return {"ok": ok, "why": why, "schema": v["schema"], "tables": v["tables"]}


def auto_backup_if_due(dest_dir: Optional[str] = None, path: Optional[str] = None,
                       now: Optional[datetime.datetime] = None) -> Optional[Dict[str, Any]]:
    now = now or datetime.datetime.now()
    newest = next((b for b in list_backups(dest_dir) if b["verified"] == "yes"), None)
    if newest and (now - (st.parse_ts(newest["created"]) or now)) < datetime.timedelta(hours=AUTO_EVERY_HOURS):
        return None
    man = backup("auto", dest_dir, path, now)
    prune(dest_dir)
    return man


def prune(dest_dir: Optional[str] = None, keep_auto: int = KEEP_AUTO) -> List[str]:
    """Delete AUTOMATIC backups beyond the newest `keep_auto` - never a manual or pre-restore one, never the
    newest verified backup. Every deletion is written to the audit log."""
    bs = list_backups(dest_dir)
    newest_verified = next((b["path"] for b in bs if b["verified"] == "yes"), None)
    autos = [b for b in bs if b["kind"] == "auto"]
    gone = []
    for b in autos[keep_auto:]:
        if b["path"] == newest_verified:
            continue
        for p in (b["path"], b["path"] + ".json"):
            try:
                os.remove(p)
            except OSError:
                pass
        gone.append(b["name"])
        ns.audit_log("old automatic backup removed", target=b["name"], method="retention",
                     command=f"keeping the newest {keep_auto} automatic backups", ok=True)
    return gone


def restore(backup_path: str, confirm: str, dest_dir: Optional[str] = None, path: Optional[str] = None,
            copier: Optional[Any] = None) -> Dict[str, Any]:
    """Replace the store with a backup - only when the operator typed RESTORE, only from a backup that verifies,
    and only after the current store itself was backed up."""
    if confirm != "RESTORE":
        raise DataError("type RESTORE (in capitals) to confirm - this replaces the current NetScout 4.0 data")
    _service_quiet(path)
    v = verify_backup(backup_path)
    if not v["ok"]:
        raise DataError(f"that backup does not verify: {v['why']} - nothing was changed")
    if (v["schema"] or 0) > st.latest_version():
        raise DataError(f"that backup is from a newer NetScout (schema v{v['schema']}; this one knows v{st.latest_version()})")
    live = path or st.DB_PATH
    safety = backup("pre-restore", dest_dir, path) if os.path.exists(live) else None
    _copy_db(backup_path, live, copier)
    # 4.1: prove the restore BEFORE anything else touches it - the live store must pass SQLite's integrity check
    # and hold exactly the backup's rows, table by table. If it does not, the previous data is put back.
    post = verify_file(live)
    diff = {t: (n, post["tables"].get(t)) for t, n in (v["tables"] or {}).items() if post["tables"].get(t) != n}
    if not post["ok"] or diff:
        why = post["check"] if not post["ok"] else "; ".join(f"{t}: {a} rows expected, {b} found" for t, (a, b) in
                                                            list(diff.items())[:4])
        if safety:
            _copy_db(safety["path"], live)
        ns.audit_log("data restore rolled back", target=os.path.basename(backup_path), method="restore",
                     command=why[:200], ok=False)
        raise DataError(f"the restored data did not verify ({why}) - "
                        + ("your previous data was put back" if safety else "nothing was there before"))
    with st.Store(path) as conn:                         # an older backup is migrated forward (backed up first)
        ver = conn.execute("PRAGMA user_version").fetchone()[0]
    rows = sum((v["tables"] or {}).values())
    ns.audit_log("data restored", target=os.path.basename(backup_path), method="restore",
                 command=f"verified: {len(v['tables'] or {})} tables, {rows} rows; previous data kept in "
                         f"{os.path.basename(safety['path']) if safety else 'n/a'}", ok=True)
    return {"restored": os.path.basename(backup_path), "schema": ver, "safety_backup": safety["path"] if safety else "",
            "verified": True, "tables": len(v["tables"] or {}), "rows": rows}


def _service_quiet(path: Optional[str]) -> None:
    """4.1: the background service writes to the store all the time - it must be stopped for a restore/import."""
    if not os.path.exists(path or st.DB_PATH):
        return
    from netscout_intel import service
    if service.status(path)["running"]:
        raise DataError("the background service is running and writing to this data - stop it first "
                        "(PERFORMANCE > SERVICE > stop), then try again; nothing was changed")


def _copy_db(src_path: str, dest_path: str, copier: Optional[Any] = None) -> None:
    src = sqlite3.connect(f"file:{src_path}?mode=ro", uri=True)
    dst = sqlite3.connect(dest_path, timeout=10)
    try:
        with dst:
            (copier or (lambda a, b: a.backup(b)))(src, dst)
    finally:
        src.close()
        dst.close()


# ---------------------------------------------------------------- integrity, usage, repair
def integrity(path: Optional[str] = None) -> Dict[str, Any]:
    with st.Store(path) as conn:
        check = conn.execute("PRAGMA integrity_check").fetchone()[0]
        fks = conn.execute("PRAGMA foreign_key_check").fetchall()
        orphans = conn.execute("SELECT count(*) FROM observations WHERE asset_id NOT IN (SELECT id FROM assets)").fetchone()[0]
    problems = []
    if check != "ok":
        problems.append(f"SQLite integrity: {check}")
    if fks:
        problems.append(f"{len(fks)} broken reference(s)")
    if orphans:
        problems.append(f"{orphans} observation(s) of a missing device")
    return {"ok": not problems, "problems": problems, "checked": st.now_iso()}


def health(path: Optional[str] = None, dest_dir: Optional[str] = None) -> Dict[str, Any]:
    p = path or st.DB_PATH
    with st.Store(path) as conn:
        schema = conn.execute("PRAGMA user_version").fetchone()[0]
        tables = _tables(conn)
    size = sum(os.path.getsize(x) for x in (p, p + "-wal", p + "-shm") if os.path.exists(x))
    integ = integrity(path)
    bs = list_backups(dest_dir)
    from netscout_intel import observatory as ob
    return {"path": p, "schema": schema, "size": size, "size_text": _size_text(size), "tables": tables,
            "integrity": "ok" if integ["ok"] else "; ".join(integ["problems"]), "checked": integ["checked"],
            "backups": bs, "newest_backup": next((b["created"] for b in bs if b["verified"] == "yes"), ""),
            "retention": {"raw measurements": f"{ob.RAW_KEEP_HOURS} hours, then hourly summaries",
                          "hourly summaries": f"{ob.ROLLUP_KEEP_DAYS} days",
                          "switch forwarding table / neighbours": "7 days",
                          "automatic backups": f"newest {KEEP_AUTO} (manual and pre-restore kept)",
                          "devices, identity history, vulnerabilities, playbooks": "kept until you delete them"}}


def dedup(path: Optional[str] = None) -> List[Tuple[int, int]]:
    """Fold together asset records that share the same STRONG MAC (left over from older data or a race). The
    older record is kept; the newer one becomes a pointer; both histories survive. Every merge is logged."""
    from netscout_intel import assets as am
    merged = []
    with st.Store(path) as conn:
        dups = st.rows(conn, "SELECT i.value, group_concat(a.id) AS ids FROM identifiers i JOIN assets a ON a.id = i.asset_id "
                             "WHERE i.kind = 'mac' AND i.strength = 'strong' AND a.merged_into IS NULL GROUP BY i.value "
                             "HAVING count(DISTINCT a.id) > 1")
        for d in dups:
            ids = sorted({int(x) for x in d["ids"].split(",")})
            for drop in ids[1:]:
                if am.merge_assets(conn, ids[0], drop, f"same MAC {d['value']} (duplicate repair)"):
                    merged.append((ids[0], drop))
    for keep, drop in merged:
        ns.audit_log("duplicate devices merged", target=f"asset #{drop} -> #{keep}", method="data repair",
                     command="same strong MAC", ok=True)
    return merged


def recover_interrupted(dirs: Optional[List[str]] = None, older_than_s: int = 3600) -> List[str]:
    """Files left behind by a write that was interrupted (power cut, crash): '*.part' backups and '*.tmp'
    exports. The real files were never replaced by them (every write goes to a temp file, then an atomic
    rename), so they are only leftovers; removed after an hour, each one logged."""
    dirs = dirs or [BACKUP_DIR, os.path.dirname(st.DB_PATH) or "."]
    gone = []
    now = datetime.datetime.now().timestamp()
    for d in dirs:
        for p in glob.glob(os.path.join(d, "*.part")) + glob.glob(os.path.join(d, "netscout*.tmp")) + \
                glob.glob(os.path.join(d, ".netscout*.tmp")):
            try:
                if now - os.path.getmtime(p) >= older_than_s:
                    os.remove(p)
                    gone.append(p)
                    ns.audit_log("interrupted write cleaned up", target=os.path.basename(p), method="recovery",
                                 command="leftover temporary file", ok=True)
            except OSError:
                pass
    return gone


# ---------------------------------------------------------------- export / import
def export_json(dest: str, path: Optional[str] = None) -> Dict[str, Any]:
    """The whole store as JSON (schema version, every table) - without credentials."""
    with st.Store(path) as conn:
        schema = conn.execute("PRAGMA user_version").fetchone()[0]
        data = {}
        for t in _tables(conn):
            if t in EXPORT_SKIP:
                continue
            rows = st.rows(conn, f'SELECT * FROM "{t}"')
            for col in SECRET_COLUMNS.get(t, ()):
                for r in rows:
                    r.pop(col, None)
            data[t] = rows
    doc = {"format": "netscout-intel-export", "schema": schema, "netscout": ns.VERSION, "exported": st.now_iso(),
           "note": "credentials are never exported", "tables": data}
    ns.durable_write_json(dest, doc, private=True)
    ns.audit_log("data exported", target=os.path.basename(dest), method="json", command=f"{len(data)} tables", ok=True)
    return {"tables": {k: len(v) for k, v in data.items()}, "schema": schema}


def import_json(src: str, confirm: str, path: Optional[str] = None, dest_dir: Optional[str] = None) -> Dict[str, Any]:
    """Load an export into an EMPTY store (a new installation). Refuses to mix into existing data."""
    if confirm != "IMPORT":
        raise DataError("type IMPORT (in capitals) to confirm")
    _service_quiet(path)
    try:
        with open(src, encoding="utf-8") as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        raise DataError(f"could not read that file: {e}")
    if doc.get("format") != "netscout-intel-export" or not isinstance(doc.get("tables"), dict):
        raise DataError("not a NetScout 4.0 export")
    if int(doc.get("schema") or 0) > st.latest_version():
        raise DataError("that export is from a newer NetScout")
    with st.Store(path) as conn:
        if conn.execute("SELECT count(*) FROM assets").fetchone()[0]:
            raise DataError("this store already has data - import only into an empty one (restore a backup instead)")
    backup("pre-import", dest_dir, path)
    n = 0
    skipped: Dict[str, int] = {}
    with st.Store(path) as conn:
        cols = {t: [r[1] for r in conn.execute(f'PRAGMA table_info("{t}")')] for t in _tables(conn)}
        for t, rows in doc["tables"].items():
            if t not in cols or t in EXPORT_SKIP:
                if rows and t not in EXPORT_SKIP:
                    skipped[t] = len(rows)                # a table this version does not have - said, not hidden
                continue
            for r in rows:
                keep = {k: v for k, v in r.items() if k in cols[t]}
                if not keep:
                    continue
                cur = conn.execute(f'INSERT OR IGNORE INTO "{t}" ({", ".join(keep)}) VALUES ({", ".join("?" * len(keep))})',
                                   tuple(keep.values()))
                if cur.rowcount == 1:
                    n += 1
                else:
                    skipped[t] = skipped.get(t, 0) + 1    # a duplicate of a row already there
    # 4.1: verify the import - SQLite's integrity check, and every row accounted for
    integ = integrity(path)
    expected = sum(len(r) for t, r in doc["tables"].items() if t not in EXPORT_SKIP)
    ns.audit_log("data imported", target=os.path.basename(src), method="json",
                 command=f"{n} of {expected} rows" + (f", skipped {sum(skipped.values())}" if skipped else ""),
                 ok=integ["ok"])
    if not integ["ok"]:
        raise DataError("the imported data did not pass the integrity check: " + "; ".join(integ["problems"])
                        + " - the store as it was before is in the pre-import backup")
    return {"rows": n, "expected": expected, "skipped": skipped, "verified": True}
