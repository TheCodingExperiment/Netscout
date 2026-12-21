"""Every migration of the 4.0 intelligence store, in order. Add new ones at the END with the next number;
never edit one that has shipped (a database that already ran it would never see the change)."""
from __future__ import annotations

import sqlite3

from netscout_intel.store import migration, run_ddl


@migration(1)
def _v1_scope_assets(conn: sqlite3.Connection) -> None:
    """Phase 1: configured ranges, scan jobs, assets with identity history, the observation ledger, and a
    small time-series table (scan latency per asset) for the baselines."""
    run_ddl(conn, """
    CREATE TABLE IF NOT EXISTS ranges (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        cidr        TEXT NOT NULL UNIQUE,
        label       TEXT NOT NULL DEFAULT '',
        enabled     INTEGER NOT NULL DEFAULT 1,
        iface       TEXT NOT NULL DEFAULT '',
        polite      INTEGER NOT NULL DEFAULT 0,
        max_minutes INTEGER NOT NULL DEFAULT 30,
        notes       TEXT NOT NULL DEFAULT '',
        created     TEXT NOT NULL,
        updated     TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS jobs (
        id       INTEGER PRIMARY KEY AUTOINCREMENT,
        kind     TEXT NOT NULL DEFAULT 'scan',
        created  TEXT NOT NULL,
        started  TEXT NOT NULL DEFAULT '',
        ended    TEXT NOT NULL DEFAULT '',
        status   TEXT NOT NULL DEFAULT 'planned',
        scope    TEXT NOT NULL DEFAULT '[]',
        options  TEXT NOT NULL DEFAULT '{}',
        stats    TEXT NOT NULL DEFAULT '{}',
        actor    TEXT NOT NULL DEFAULT '',
        error    TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS assets (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        inv_key      TEXT NOT NULL DEFAULT '',
        first_seen   TEXT NOT NULL,
        last_seen    TEXT NOT NULL,
        last_success TEXT NOT NULL DEFAULT '',
        state        TEXT NOT NULL DEFAULT 'unknown',
        misses       INTEGER NOT NULL DEFAULT 0,
        last_ip      TEXT NOT NULL DEFAULT '',
        last_mac     TEXT NOT NULL DEFAULT '',
        last_range   TEXT NOT NULL DEFAULT '',
        name         TEXT NOT NULL DEFAULT '',
        importance   INTEGER NOT NULL DEFAULT 3,
        merged_into  INTEGER
    );
    CREATE INDEX IF NOT EXISTS idx_assets_ip ON assets(last_ip);
    CREATE INDEX IF NOT EXISTS idx_assets_inv ON assets(inv_key);
    CREATE TABLE IF NOT EXISTS identifiers (
        asset_id   INTEGER NOT NULL REFERENCES assets(id),
        kind       TEXT NOT NULL,
        value      TEXT NOT NULL,
        strength   TEXT NOT NULL,
        first_seen TEXT NOT NULL,
        last_seen  TEXT NOT NULL,
        PRIMARY KEY (kind, value, asset_id)
    );
    CREATE INDEX IF NOT EXISTS idx_ident_value ON identifiers(kind, value);
    CREATE TABLE IF NOT EXISTS observations (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        asset_id   INTEGER NOT NULL REFERENCES assets(id),
        attr       TEXT NOT NULL,
        value      TEXT NOT NULL,
        source     TEXT NOT NULL,
        first_seen TEXT NOT NULL,
        last_seen  TEXT NOT NULL,
        times      INTEGER NOT NULL DEFAULT 1,
        first_job  INTEGER,
        last_job   INTEGER,
        UNIQUE (asset_id, attr, value, source)
    );
    CREATE INDEX IF NOT EXISTS idx_obs_asset ON observations(asset_id, attr);
    CREATE TABLE IF NOT EXISTS identity_events (
        id       INTEGER PRIMARY KEY AUTOINCREMENT,
        asset_id INTEGER NOT NULL REFERENCES assets(id),
        ts       TEXT NOT NULL,
        event    TEXT NOT NULL,
        detail   TEXT NOT NULL DEFAULT '',
        job_id   INTEGER
    );
    CREATE INDEX IF NOT EXISTS idx_idev_asset ON identity_events(asset_id, ts);
    CREATE TABLE IF NOT EXISTS samples (
        series TEXT NOT NULL,
        ts     TEXT NOT NULL,
        value  REAL,
        ok     INTEGER NOT NULL DEFAULT 1,
        note   TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS idx_samples ON samples(series, ts)
    """)


@migration(2)
def _v2_fingerprints(conn):
    """4.0 Phase 3: inferences (what a device is, with confidence and evidence, versioned) kept apart from
    observations, and operator corrections that never overwrite either."""
    run_ddl(conn, """
    CREATE TABLE IF NOT EXISTS inferences (
        id INTEGER PRIMARY KEY,
        asset_id INTEGER NOT NULL REFERENCES assets(id),
        attr TEXT NOT NULL,
        value TEXT NOT NULL,
        confidence REAL NOT NULL,
        method TEXT NOT NULL DEFAULT '',
        evidence TEXT NOT NULL DEFAULT '[]',
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        times INTEGER NOT NULL DEFAULT 1,
        current INTEGER NOT NULL DEFAULT 1,
        first_job INTEGER,
        last_job INTEGER
    );
    CREATE INDEX IF NOT EXISTS inferences_asset ON inferences(asset_id, attr, current);
    CREATE TABLE IF NOT EXISTS corrections (
        id INTEGER PRIMARY KEY,
        asset_id INTEGER NOT NULL REFERENCES assets(id),
        attr TEXT NOT NULL,
        value TEXT NOT NULL,
        reason TEXT NOT NULL DEFAULT '',
        actor TEXT NOT NULL DEFAULT '',
        created TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1,
        removed TEXT,
        removed_by TEXT
    );
    CREATE INDEX IF NOT EXISTS corrections_asset ON corrections(asset_id, attr, active);
    """)


@migration(3)
def _v3_infrastructure(conn):
    """4.0 Phase 2: managed switches/routers/APs polled read-only over SNMP - their ports, forwarding tables,
    LLDP/CDP neighbours and VLANs, and a record of every poll (what each device did and did not answer)."""
    run_ddl(conn, """
    CREATE TABLE IF NOT EXISTS infra_devices (
        id INTEGER PRIMARY KEY,
        ip TEXT NOT NULL UNIQUE,
        label TEXT NOT NULL DEFAULT '',
        snmp_version TEXT NOT NULL,
        v3_user TEXT NOT NULL DEFAULT '',
        v3_proto TEXT NOT NULL DEFAULT '',
        secret TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        poll_minutes INTEGER NOT NULL DEFAULT 15,
        added TEXT NOT NULL,
        updated TEXT NOT NULL,
        last_poll TEXT,
        last_ok TEXT,
        last_error TEXT NOT NULL DEFAULT '',
        sysname TEXT NOT NULL DEFAULT '',
        sysdescr TEXT NOT NULL DEFAULT '',
        sysobjectid TEXT NOT NULL DEFAULT '',
        uptime_cs INTEGER,
        location TEXT NOT NULL DEFAULT '',
        vendor TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS infra_polls (
        id INTEGER PRIMARY KEY,
        device_id INTEGER NOT NULL,
        started TEXT NOT NULL,
        ended TEXT,
        ok INTEGER NOT NULL,
        version TEXT NOT NULL DEFAULT '',
        sections TEXT NOT NULL DEFAULT '{}',
        error TEXT NOT NULL DEFAULT '',
        seconds REAL,
        requests INTEGER
    );
    CREATE INDEX IF NOT EXISTS infra_polls_dev ON infra_polls(device_id, id);
    CREATE TABLE IF NOT EXISTS infra_ports (
        device_id INTEGER NOT NULL,
        ifindex INTEGER NOT NULL,
        name TEXT, descr TEXT, alias TEXT, iftype INTEGER, mtu INTEGER, speed_mbps REAL,
        admin TEXT, oper TEXT, duplex TEXT, mac TEXT, last_change_cs INTEGER,
        in_octets INTEGER, out_octets INTEGER, counter_bits INTEGER,
        in_errors INTEGER, out_errors INTEGER, in_discards INTEGER, out_discards INTEGER,
        in_bps REAL, out_bps REAL, err_delta INTEGER, disc_delta INTEGER, rate_window_s REAL, rate_note TEXT,
        pvid INTEGER, bridge_port INTEGER, poe TEXT, poe_class TEXT,
        updated TEXT NOT NULL,
        PRIMARY KEY (device_id, ifindex)
    );
    CREATE TABLE IF NOT EXISTS infra_fdb (
        device_id INTEGER NOT NULL,
        mac TEXT NOT NULL,
        vlan INTEGER NOT NULL DEFAULT -1,
        bridge_port INTEGER,
        ifindex INTEGER,
        vlan_assumed INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL DEFAULT 'learned',
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        PRIMARY KEY (device_id, mac, vlan)
    );
    CREATE INDEX IF NOT EXISTS infra_fdb_mac ON infra_fdb(mac);
    CREATE TABLE IF NOT EXISTS infra_neighbors (
        device_id INTEGER NOT NULL,
        protocol TEXT NOT NULL,
        local_port TEXT NOT NULL,
        ifindex INTEGER,
        ifindex_how TEXT NOT NULL DEFAULT '',
        chassis_id TEXT NOT NULL DEFAULT '',
        port_id TEXT NOT NULL DEFAULT '',
        port_desc TEXT NOT NULL DEFAULT '',
        sys_name TEXT NOT NULL DEFAULT '',
        sys_desc TEXT NOT NULL DEFAULT '',
        platform TEXT NOT NULL DEFAULT '',
        mgmt_ip TEXT NOT NULL DEFAULT '',
        caps TEXT NOT NULL DEFAULT '',
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        PRIMARY KEY (device_id, protocol, local_port, chassis_id, port_id)
    );
    CREATE TABLE IF NOT EXISTS infra_vlans (
        device_id INTEGER NOT NULL,
        vlan INTEGER NOT NULL,
        name TEXT NOT NULL DEFAULT '',
        untagged TEXT NOT NULL DEFAULT '[]',
        tagged TEXT NOT NULL DEFAULT '[]',
        updated TEXT NOT NULL,
        PRIMARY KEY (device_id, vlan)
    );
    """)


@migration(4)
def _v4_performance(conn):
    """4.0 Phase 6: performance monitors, their state changes, and hourly rollups that keep long history small."""
    run_ddl(conn, """
    CREATE TABLE IF NOT EXISTS perf_targets (
        id INTEGER PRIMARY KEY,
        kind TEXT NOT NULL,
        target TEXT NOT NULL,
        port INTEGER,
        label TEXT NOT NULL DEFAULT '',
        interval_s INTEGER NOT NULL DEFAULT 60,
        timeout_ms INTEGER NOT NULL DEFAULT 1000,
        count INTEGER NOT NULL DEFAULT 5,
        enabled INTEGER NOT NULL DEFAULT 1,
        paused INTEGER NOT NULL DEFAULT 0,
        options TEXT NOT NULL DEFAULT '{}',
        state TEXT NOT NULL DEFAULT '{}',
        created TEXT NOT NULL,
        updated TEXT NOT NULL,
        last_run TEXT,
        last_ok TEXT,
        last_status TEXT NOT NULL DEFAULT '',
        last_error TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS perf_events (
        id INTEGER PRIMARY KEY,
        target_id INTEGER NOT NULL,
        ts TEXT NOT NULL,
        old TEXT NOT NULL,
        new TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT ''
    );
    CREATE INDEX IF NOT EXISTS perf_events_t ON perf_events(target_id, ts);
    CREATE TABLE IF NOT EXISTS perf_rollups (
        series TEXT NOT NULL,
        bucket TEXT NOT NULL,
        n INTEGER NOT NULL,
        ok INTEGER NOT NULL,
        min REAL, max REAL, sum REAL, sumsq REAL,
        PRIMARY KEY (series, bucket)
    );
    """)


@migration(5)
def _v5_anomalies(conn):
    """4.0 Phase 4: anomaly records with a lifecycle, suppressions, per-scan sightings (for 'usually present'),
    and a small key/value table for bookkeeping."""
    run_ddl(conn, """
    CREATE TABLE IF NOT EXISTS anomalies (
        id INTEGER PRIMARY KEY,
        key TEXT NOT NULL,
        kind TEXT NOT NULL,
        category TEXT NOT NULL DEFAULT '',
        series TEXT NOT NULL DEFAULT '',
        subject TEXT NOT NULL DEFAULT '',
        severity TEXT NOT NULL,
        confidence TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'open',
        active INTEGER NOT NULL DEFAULT 1,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        cleared TEXT,
        count INTEGER NOT NULL DEFAULT 1,
        value REAL, baseline REAL, spread REAL, score REAL,
        samples INTEGER,
        explanation TEXT NOT NULL DEFAULT '',
        evidence TEXT NOT NULL DEFAULT '[]',
        group_key TEXT NOT NULL DEFAULT '',
        suppressed_until TEXT,
        resolved TEXT,
        resolution TEXT,
        notes TEXT NOT NULL DEFAULT '[]',
        updated TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS anomalies_key ON anomalies(key, status);
    CREATE TABLE IF NOT EXISTS anomaly_suppressions (
        id INTEGER PRIMARY KEY,
        key_pattern TEXT NOT NULL,
        until TEXT NOT NULL,
        reason TEXT NOT NULL,
        actor TEXT NOT NULL DEFAULT '',
        created TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sightings (
        asset_id INTEGER NOT NULL,
        job_id INTEGER,
        ts TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS sightings_asset ON sightings(asset_id, ts);
    CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL DEFAULT ''
    );
    """)


@migration(6)
def _v6_vulnerabilities(conn):
    """4.0 Phase 5: software observed per asset, vulnerability records with confidence/status/history,
    imported lifecycle (end-of-life) data, and a log of assessments."""
    run_ddl(conn, """
    CREATE TABLE IF NOT EXISTS software (
        id INTEGER PRIMARY KEY,
        asset_id INTEGER NOT NULL,
        vendor TEXT NOT NULL, product TEXT NOT NULL, part TEXT NOT NULL DEFAULT 'a', name TEXT NOT NULL DEFAULT '',
        version TEXT NOT NULL,
        source_kind TEXT NOT NULL, source TEXT NOT NULL DEFAULT '', evidence TEXT NOT NULL DEFAULT '',
        first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
        UNIQUE (asset_id, vendor, product, version, source)
    );
    CREATE TABLE IF NOT EXISTS vulns (
        id INTEGER PRIMARY KEY,
        asset_id INTEGER NOT NULL,
        cve TEXT NOT NULL,
        vendor TEXT NOT NULL DEFAULT '', product TEXT NOT NULL, name TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '',
        confidence TEXT NOT NULL, version_source TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'open',
        severity TEXT NOT NULL DEFAULT 'medium', cvss REAL, vector TEXT NOT NULL DEFAULT '',
        kev INTEGER NOT NULL DEFAULT 0, kev_added TEXT NOT NULL DEFAULT '', kev_action TEXT NOT NULL DEFAULT '',
        kev_ransomware INTEGER NOT NULL DEFAULT 0,
        summary TEXT NOT NULL DEFAULT '', affected TEXT NOT NULL DEFAULT '{}', eol TEXT NOT NULL DEFAULT '',
        priority REAL NOT NULL DEFAULT 0, reasons TEXT NOT NULL DEFAULT '[]', caveat TEXT NOT NULL DEFAULT '',
        first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, remediated_at TEXT, verified_at TEXT,
        note TEXT NOT NULL DEFAULT '', history TEXT NOT NULL DEFAULT '[]',
        UNIQUE (asset_id, cve, product)
    );
    CREATE INDEX IF NOT EXISTS vulns_status ON vulns(status, priority);
    CREATE TABLE IF NOT EXISTS eol_data (
        product TEXT NOT NULL, cycle TEXT NOT NULL, eol TEXT NOT NULL, source TEXT NOT NULL DEFAULT '',
        imported TEXT NOT NULL,
        PRIMARY KEY (product, cycle)
    );
    CREATE TABLE IF NOT EXISTS vuln_runs (
        id INTEGER PRIMARY KEY, started TEXT NOT NULL, ended TEXT, assets INTEGER, software INTEGER, matches INTEGER,
        new INTEGER, fixed INTEGER, still_vulnerable INTEGER, sources TEXT NOT NULL DEFAULT '{}'
    );
    """)


@migration(7)
def _v7_playbooks(conn):
    """4.0 Phase 7: playbook runs, their steps and their timeline."""
    run_ddl(conn, """
    CREATE TABLE IF NOT EXISTS playbook_runs (
        id INTEGER PRIMARY KEY, playbook TEXT NOT NULL, title TEXT NOT NULL, subject TEXT NOT NULL DEFAULT '{}',
        incident_id TEXT NOT NULL DEFAULT '', status TEXT NOT NULL, started TEXT NOT NULL, ended TEXT,
        actor TEXT NOT NULL DEFAULT '', step INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS playbook_steps (
        run_id INTEGER NOT NULL, idx INTEGER NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'pending', started TEXT, ended TEXT, actor TEXT NOT NULL DEFAULT '',
        output TEXT NOT NULL DEFAULT '{}', note TEXT NOT NULL DEFAULT '',
        PRIMARY KEY (run_id, idx)
    );
    CREATE TABLE IF NOT EXISTS playbook_timeline (
        id INTEGER PRIMARY KEY, run_id INTEGER NOT NULL, ts TEXT NOT NULL, actor TEXT NOT NULL DEFAULT '',
        text TEXT NOT NULL, ok INTEGER
    );
    CREATE INDEX IF NOT EXISTS playbook_timeline_run ON playbook_timeline(run_id, id);
    """)


@migration(8)
def _v8_41(conn):
    """4.1: switch-port history, report schedules, configuration snapshots (drift) and CVE advisory links."""
    run_ddl(conn, """
    CREATE TABLE IF NOT EXISTS infra_port_events (
        id INTEGER PRIMARY KEY, device_id INTEGER NOT NULL, ifindex INTEGER, ts TEXT NOT NULL, kind TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '', mac TEXT NOT NULL DEFAULT '', vlan INTEGER
    );
    CREATE INDEX IF NOT EXISTS infra_port_events_dev ON infra_port_events(device_id, ts);
    CREATE INDEX IF NOT EXISTS infra_port_events_mac ON infra_port_events(mac, ts);
    CREATE TABLE IF NOT EXISTS report_schedules (
        id INTEGER PRIMARY KEY, kind TEXT NOT NULL, fmt TEXT NOT NULL, every_hours REAL NOT NULL,
        dest_dir TEXT NOT NULL, filters TEXT NOT NULL DEFAULT '{}', enabled INTEGER NOT NULL DEFAULT 1,
        created TEXT NOT NULL, last_run TEXT, last_result TEXT NOT NULL DEFAULT '', next_run TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS config_snapshots (
        id INTEGER PRIMARY KEY, ts TEXT NOT NULL, kind TEXT NOT NULL, subject TEXT NOT NULL,
        data TEXT NOT NULL, digest TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS config_snapshots_subject ON config_snapshots(kind, subject, ts);
    CREATE TABLE IF NOT EXISTS cve_refs (
        cve TEXT NOT NULL, url TEXT NOT NULL, source TEXT NOT NULL DEFAULT '', tags TEXT NOT NULL DEFAULT '[]',
        fetched TEXT NOT NULL, PRIMARY KEY (cve, url)
    );
    """)


@migration(9)
def _v9_50(conn):
    """5.0: topology history - change-only snapshots of the link model, and traceroute paths per target."""
    run_ddl(conn, """
    CREATE TABLE IF NOT EXISTS topo_snapshots (
        id INTEGER PRIMARY KEY, ts TEXT NOT NULL, digest TEXT NOT NULL, edges TEXT NOT NULL,
        nodes INTEGER NOT NULL DEFAULT 0
    );
    CREATE INDEX IF NOT EXISTS topo_snapshots_ts ON topo_snapshots(ts);
    CREATE TABLE IF NOT EXISTS topo_paths (
        id INTEGER PRIMARY KEY, target TEXT NOT NULL, ts TEXT NOT NULL, digest TEXT NOT NULL, hops TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS topo_paths_target ON topo_paths(target, ts);
    """)
