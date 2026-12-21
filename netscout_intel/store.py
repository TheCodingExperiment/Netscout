"""The 4.0 intelligence store: one SQLite database, private to the user, upgraded by numbered migrations.

* ~/.netscout_intel.db, 0600, WAL journal, synchronous=FULL (a commit is on disk when it returns).
* The schema is built ONLY by migrations (1, 2, 3 ...). A new database runs them all; an existing one runs the
  ones it lacks. Before any migration of a database that holds data, netscout.db_migrate() takes a full
  SQLite backup (<db>.pre-vN.bak) and runs each step in its own transaction - a failed step leaves the data
  as it was, with the backup beside it.
* Every phase of 4.0 registers its own migration here, so a 4.0.0 database opened by a later version is
  upgraded in place, and an older one is never silently rewritten.
"""
from __future__ import annotations

import datetime
import json
import os
import sqlite3
import threading
from typing import Any, Callable, Dict, Iterable, List, Optional

import netscout as ns

DB_PATH = os.path.join(os.path.expanduser("~"), ".netscout_intel.db")
_LOCK = threading.RLock()
MIGRATIONS: Dict[int, Callable[[sqlite3.Connection], None]] = {}


def now_iso() -> str:
    return datetime.datetime.now().isoformat(timespec="seconds")


def parse_ts(ts: Any) -> Optional[datetime.datetime]:
    try:
        return datetime.datetime.fromisoformat(str(ts)[:19])
    except (TypeError, ValueError):
        return None


def migration(version: int) -> Callable[[Callable[[sqlite3.Connection], None]], Callable[[sqlite3.Connection], None]]:
    def reg(fn: Callable[[sqlite3.Connection], None]) -> Callable[[sqlite3.Connection], None]:
        if version in MIGRATIONS:
            raise RuntimeError(f"intel migration {version} registered twice")
        MIGRATIONS[version] = fn
        return fn
    return reg


def run_ddl(conn: sqlite3.Connection, sql: str) -> None:
    """Statement by statement (executescript would COMMIT the migration's transaction half-way)."""
    for stmt in (s.strip() for s in sql.split(";")):
        if stmt:
            conn.execute(stmt)


def latest_version() -> int:
    _load_all_migrations()
    return max(MIGRATIONS) if MIGRATIONS else 0


def _load_all_migrations() -> None:
    # every module that owns tables registers its migration on import; import them all so a database is
    # always brought to the newest schema, whichever module opened it first
    from netscout_intel import schema  # noqa: F401


def connect(path: Optional[str] = None) -> sqlite3.Connection:
    """A new connection (one per thread - sqlite3 objects must not cross threads), migrated to the latest
    schema. Raises sqlite3.Error if the database can't be opened or a migration failed (the original data
    and its backup are left in place)."""
    _load_all_migrations()
    p = path or DB_PATH
    with _LOCK:
        fresh = not os.path.exists(p)
        conn = sqlite3.connect(p, timeout=10.0)
        try:
            conn.row_factory = sqlite3.Row
            if fresh:
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass
            try:
                conn.execute("PRAGMA journal_mode=WAL")
            except sqlite3.Error:
                pass                                   # e.g. a network share - the default journal still works
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA foreign_keys=ON")
            have = int(conn.execute("PRAGMA user_version").fetchone()[0])
            if have < max(MIGRATIONS):
                r = ns.db_migrate(conn, p, MIGRATIONS, "4.0 intelligence store")
                if r.get("error"):
                    raise sqlite3.OperationalError(r["error"])
            elif have > max(MIGRATIONS):
                raise sqlite3.OperationalError(
                    f"{p} was written by a newer NetScout (schema v{have}, this version knows v{max(MIGRATIONS)}) - "
                    "not opened, so nothing is lost. Update NetScout.")
        except BaseException:
            conn.close()
            raise
    return conn


class Store:
    """Small helper: `with Store() as c:` gives a migrated connection that commits on success, rolls back on
    an exception, and is always closed."""

    def __init__(self, path: Optional[str] = None) -> None:
        self.path = path
        self.conn: Optional[sqlite3.Connection] = None

    def __enter__(self) -> sqlite3.Connection:
        self.conn = connect(self.path)
        return self.conn

    def __exit__(self, et: Any, ev: Any, tb: Any) -> None:
        assert self.conn is not None
        try:
            if et is None:
                self.conn.commit()
            else:
                self.conn.rollback()
        finally:
            self.conn.close()


def rows(conn: sqlite3.Connection, sql: str, args: Iterable[Any] = ()) -> List[Dict[str, Any]]:
    return [dict(r) for r in conn.execute(sql, tuple(args)).fetchall()]


def one(conn: sqlite3.Connection, sql: str, args: Iterable[Any] = ()) -> Optional[Dict[str, Any]]:
    r = conn.execute(sql, tuple(args)).fetchone()
    return dict(r) if r is not None else None


def jdump(v: Any) -> str:
    return json.dumps(v, sort_keys=True, default=str)


def jload(s: Any, default: Any = None) -> Any:
    try:
        return json.loads(s) if s else default
    except (TypeError, ValueError):
        return default


def schema_version(path: Optional[str] = None) -> int:
    p = path or DB_PATH
    if not os.path.exists(p):
        return 0
    c = sqlite3.connect(p)
    try:
        return int(c.execute("PRAGMA user_version").fetchone()[0])
    finally:
        c.close()
