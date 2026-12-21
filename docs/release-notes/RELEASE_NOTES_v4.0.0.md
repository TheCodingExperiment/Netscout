# NetScout 4.0.0 — Network Intelligence

**Released:** 16 December 2026 · **Platforms:** Windows, macOS, Linux · **Editions:** Company and GitHub

NetScout 4.0 adds a network-intelligence layer on top of the 3.0 app. It covers many subnets instead of
just one, tracks each device's identity with evidence, and reads switches over read-only SNMP. It also adds
continuous performance monitoring, baselines and anomaly detection, a vulnerability workflow that checks
whether fixes actually worked, guided incident playbooks, a report center and verified backups.

All 49 tools from 3.0 are still there, in the same places, and still work the same way. Nine new
workspaces bring the total to **58 tools**.

Every new feature follows the same rules:

- It only touches networks you configured or are authorised to assess.
- It never changes a device on its own.
- It never shows a number nobody measured.
- It never stores or prints a secret in clear text where the OS offers better.
- It says plainly what it can't know.

---

## The nine new workspaces

| Workspace | Section | What it does |
|---|---|---|
| **Subnets & scope** | RECON | Configured ranges (CIDR) with interface, polite mode and time limit; scope preview before anything is sent; scan jobs; per-range device counts |
| **Device identity** | HOME | Every device's type / vendor / model / OS / name with confidence and the evidence for and against; operator corrections that never erase evidence |
| **Switches & ports** | DIAGNOSE | Read-only SNMP (v3 preferred): ports, speed, duplex, VLANs, traffic, errors, learned MACs, LLDP/CDP neighbours, PoE; where a device is plugged in, with evidence |
| **Performance** | MONITOR | Ping / gateway / DNS / TCP / HTTP(S) / switch-port monitors at their own intervals; availability, latency, p95; hypotheses |
| **Anomalies** | MONITOR | Baselines learned from this network's own history; explainable anomaly verdicts with a lifecycle |
| **Vuln remediation** | SECURITY | CVE matching against version ranges, confirmed / possible / unverified, KEV, end-of-life from imported data, remediation verified by observation |
| **Playbooks** | SECURITY | Six guided incident responses: read → operator-approved action → verify |
| **Report center** | HOME | Ten reports as PDF, HTML, CSV or JSON, each with scope, period, freshness and limitations |
| **Data & backups** | MANAGE (new) | Verified daily backups, explicit restore, integrity, repair, export / import |

| Subnets & scope | Device identity — EXPLAIN |
|---|---|
| ![Subnets](../../screenshots/subnets-4.0.png) | ![Identity](../../screenshots/identity-4.0.png) |

| Switches & ports — PORTS | Performance |
|---|---|
| ![Switches](../../screenshots/infra-4.0.png) | ![Performance](../../screenshots/observatory-4.0.png) |

| Anomalies | Vuln remediation |
|---|---|
| ![Anomalies](../../screenshots/anomalies-4.0.png) | ![Remediation](../../screenshots/remediation-4.0.png) |

| Playbooks | Data & backups |
|---|---|
| ![Playbooks](../../screenshots/playbooks-4.0.png) | ![Data](../../screenshots/datahealth-4.0.png) |

---

## Phase by phase

### Phase 0 — Audit and plan
- The codebase was audited, and every 4.0 capability was rated Missing, Partial or Strong.
- The 3.0 state is tagged `v3.0.0`. All 4.0 work is on the `netscout-4.0` branch, and a full backup was
  taken first.
- **Reordering decision:** the database and migration groundwork from Phase 10 was pulled forward, so every
  later phase builds on it.

### Foundation — the intelligence store
- **New package `netscout_intel/`** (standard library only). It sits next to `netscout_gui.py` and is
  imported one way: the package imports the engine, and the engine never imports it.
- **One SQLite database:** `~/.netscout_intel.db`.
    - Owner-only (0600), WAL mode, `synchronous=FULL`, foreign keys on.
    - Built only by numbered migrations (`schema.py`, v1 to v7).
    - Each migration runs through the engine's `db_migrate`, which copies the database to
    `<db>.pre-v<N>.bak` first. A newer schema is refused.
- **Engine fix:** `db_migrate` now opens an explicit transaction for each step. Before, a `CREATE`/`ALTER`
  inside a failed migration could survive half-done; now the whole step rolls back. A test proves it.

### Phase 1 — Multi-subnet discovery and the asset inventory
- **Ranges** are validated (IPv4 CIDR, normalised).
    - Refused: loopback, multicast, reserved and anything larger than a /16.
    - Only private ranges are accepted, or ranges inside SECURITY SETTINGS › SCOPE when one is configured.
    - Each range has a label, an enabled flag, an optional interface, polite mode, a time limit (1–240 min)
    and notes. Adding, changing and removing ranges is audited.
- **Scope preview:** SCAN RANGES shows exactly what will be scanned before anything is sent: addresses per
  range, the interface and its address, whether the range is directly attached or routed, polite mode,
  time limit, overlaps, anything refused and why, and an estimated duration. Then it asks for confirmation.
- **Scan jobs:**
    - Ranges are scanned one after another.
    - When a range is on an interface, discovery uses that interface's address.
    - **Polite mode** caps the number of connections in flight (new engine knob `SCAN_INFLIGHT_CAP`).
    - A time limit applies per range.
    - STOP cancels cleanly.
    - Each range ends as completed / timed out / cancelled / failed / skipped, and the job as completed /
    partial / cancelled / failed.
    - Classic DEVICE SCAN and SITES scans are recorded as jobs too.
- **Identity across subnets and interfaces:**
    - Identifiers are strong (a globally unique MAC) or weak (a random MAC, a name, an IP).
    - The same MAC seen on two ranges or two interfaces is **one** device.
    - An IP change keeps the device's identity and history.
    - An IP taken over by a *different* MAC is a different device. The old record gets an `ip_reassigned`
    event.
- **Observations** are kept apart from conclusions. Each record carries its source (arp-table, mdns,
  tcp-connect, snmp, smb, oui-database…), first and last seen, and the scan jobs that saw it.
- **Offline rules:**
    - *Unconfirmed* after one complete scan that misses the device.
    - *Likely offline* only after two or more complete misses **and** 30 minutes without an answer.
    - A stopped or failed scan never counts against a device.

### Phase 3 — Fingerprinting with evidence (built before Phase 2)
- The engine now keeps the raw type signals for **and** against each verdict (`dev["type_evidence"]`).
- **Inferences:**
    - Each one has a confidence and a level: high ≥ 0.8, medium ≥ 0.5, else low.
    - The evidence behind it carries the source, the detail and the weight.
    - Each inference is versioned. A changed verdict becomes a new record, the old one stays in the history,
    and a `type_changed` event is added.
    - **Unknown stays unknown:** no evidence means no inference.
    - A MAC prefix from a network-chip maker (Intel, Realtek, …) counts as weak evidence of the vendor, and
    the explanation says why.
- **Corrections:**
    - A reason is required, and the person, the date and the change are logged in the audit log.
    - The correction takes precedence for display, but the evidence and the scans' own verdict stay visible
    underneath.
    - A strong contrary verdict is flagged. Names are exempt, because renaming a device is not a conflict.
- **EXPLAIN** lists every evidence item and every raw observation, with source and time. **HISTORY**
  shows each inference and correction. **MERGE** folds a duplicate record into the right one, and the
  merge is audited.

### Phase 2 — Switch and infrastructure intelligence
- **Read-only:** only GET, GETNEXT and GETBULK are ever sent. Tests prove no SET ever leaves NetScout.
- **SNMP versions:**
    - **v3 is preferred:** authNoPriv, and every reply's signature is checked. It walks with GETBULK and
    falls back to GETNEXT if the device refuses.
    - **v1 / v2c** are supported but flagged **INSECURE**, because the community string crosses the network
    in clear text. You're warned before adding such a device.
- **Secrets:**
    - v3 logins use the existing SNMPv3 store.
    - v1/v2c communities are sealed with DPAPI, the Keychain or the Secret Service, and never shown, logged
    or exported.
    - When a device is removed, its community is overwritten in the OS store.
- **What it collects:**
    - System information.
    - IF-MIB and ifXTable: names, aliases, speed, admin/oper status, last change, 64-bit counters when
    available.
    - Duplex (EtherLike-MIB).
    - Bridge port → ifIndex.
    - The forwarding table (Q-BRIDGE, else BRIDGE-MIB), per VLAN.
    - VLANs and PVIDs.
    - LLDP neighbours: chassis/port ids, names, management IPv4, capabilities.
    - CDP neighbours: platform, address, capabilities.
    - PoE: detection, class, PSE power.
- **Unavailable, not empty:** a section the device doesn't answer is shown as *n/a* with the reason. A
  device that stops answering part-way is marked **INCOMPLETE**.
- **Bounds:** every walk has a row limit and each poll a time limit, and both are reported.
- **Rates:**
    - Taken from counter deltas.
    - A single 32-bit wrap is accepted only if it's plausible for the link speed.
    - A device restart (uptime going backwards) or a counter reset gives **no** rate, never a fake one.
- **Freshness:** the last good data stays visible after a failed poll, with its age, marked stale after
  2 h.
- **Port mapping only with evidence:**
    - **confirmed:** the device announced itself over LLDP/CDP.
    - **inferred:** its MAC was learned on an edge port with at most 2 MACs and no switch/AP neighbour.
    - **behind:** it was seen on an uplink or shared port.
    - **unknown:** otherwise.
- **LINKS** separates confirmed links (LLDP/CDP) from inferred ones (the forwarding table).

### Phase 6 — Performance Observatory (built before Phase 4)
- **Monitors:** ping, gateway (auto or a given router), DNS (resolver + name), TCP connect, HTTP(S) with
  certificates verified unless you say otherwise, and a switch port's traffic over SNMP.
    - Each has its own interval (10 s – 24 h), timeout and probe count, and can be paused and resumed.
    - Adding, changing and removing monitors is audited.
- **Scheduler:**
    - A fixed worker pool, one run per monitor at a time, and no in-memory history.
    - Runs while NetScout is open. **START / STOP** controls it, and the Reaper shows **WATCHING** while
    monitors run and nothing else does.
- **States:**
    - **ok / degraded / down** for a measurement that was made.
    - **unavailable** when it couldn't be made (no gateway, no SNMP login).
    - **stale** when there's no recent data.
    - **paused**.
    - Outages are stored as explicit failed samples. Missing data is never shown as an outage.
- **Retention:** raw readings are kept for 48 h, then rolled up into hourly summaries (count, ok, min, max,
  sum, sum of squares) for 180 days. This covers monitors, device latency and switch ports.
- **"What might explain it":** correlation **hypotheses**, labelled as such, each with its evidence and a
  confidence. Possible patterns: upstream / WAN, local / gateway, DNS, congestion, or isolated to one
  target.

### Phase 4 — Guardian baselines and anomalies
- **Baselines:**
    - The median and 1.4826 × MAD of hourly means over 28 days.
    - The **same hour of the week** is used when 3 or more values exist, otherwise all hours.
    - The spread has a floor, so a perfectly steady series doesn't alarm on noise.
    - Direction is respected: a faster ping is not an anomaly; traffic is checked both ways.
- **No verdict without data:**
    - A series is in **LEARNING** until it has 24 hourly values.
    - Fewer than 3 readings in the window gives no verdict.
    - No readings at all gives no verdict either way.
- **The numbers behind every verdict:** current value, normal value, spread, score in spreads, sample
  size, profile and period.
- **Lifecycle:**
    - open → investigating / acknowledged → resolved (a note is required), or suppressed (hours plus a
    required reason; "this condition" or "the whole series").
    - A repeat updates the same record.
    - A recurrence within 60 min reopens the resolved record.
    - Anomalies that start together are grouped.
    - A cleared anomaly says *back to normal*. After 24 h it's closed as *returned to normal*, and that's
    audited.
- **INVESTIGATE** opens an incident with the anomaly's numbers attached as hashed evidence.
- **Inventory and security events:**
    - The default gateway answering from another MAC. Router replacement and ARP spoofing are both named as
    possible explanations, without claiming which.
    - A device's type changed.
    - A burst of new devices compared with the usual hourly rate (the first day of discovery is excluded).
    - A usually-present device no longer answering complete scans (90 % presence in the last 14 days).
- **Reaper:** only *security* findings of high severity with at least medium confidence raise **THREAT**.
  A slow ping never does.

### Phase 5 — Vulnerability Intelligence 2.0
- **Software sources:**
    - Service banners: one short read per port the scans saw open, on request.
    - HTTP Server headers.
    - SNMP sysDescr: Cisco IOS / IOS XE, MikroTik RouterOS, Juniper Junos, FortiOS.
    - SMB-announced Windows builds.
    - **Versions you enter** (`vendor:product version`).
- **Matching:** NVD affected version ranges, matched locally (engine `cve_matches`). Operating-system CPEs
  are supported (`nvd_product_cves(..., part="o")`).
- **Confidence — a banner alone is never proof:**
    - **confirmed:** the version came from SNMPv3 or from an operator.
    - **possible:** the version came from a banner, HTTP header or SNMPv2c. There's an extra warning when the
    banner names a Linux distribution, because distributions back-port fixes.
    - **unverified:** the version or patch level is unknown, e.g. Windows over SMB.
- **CISA KEV:** severity is raised to at least high, and CISA's required action and ransomware use are
  shown. **No exploit code or exploit details**, ever.
- **End-of-life:** only from lifecycle data you import (endoflife.date-style JSON). Without it, the status
  is *unknown*.
- **Remediation is verified, not assumed:**
    - **REMEDIATED** marks a record *remediation pending*.
    - The next assessment that **observes** a version outside the affected range sets **VERIFIED FIXED**.
    - Still the same version gives **STILL VULNERABLE**.
    - Not observed changes nothing.
    - Statuses need reasons. *Fixed* can't be typed in by hand.
- **Priority:** 0–100, built from CVSS, KEV, exposure, asset importance, end-of-life and confidence, with
  its reasons shown.
- **History:** every change. **Export:** CSV with spreadsheet-formula protection, or JSON with limitations.

### Phase 7 — Incident playbooks
- **The six playbooks:**
    - Unknown device
    - Gateway MAC changed
    - Service or host down
    - Network degraded
    - Known-exploited vulnerability
    - Switch port errors or half duplex
- **Step kinds:**
    - **READ:** NetScout gathers facts from its own records.
    - **ACTION:** only you do it. You approve by **typing the exact target**, then record **DONE** or
    **FAILED**.
    - **VERIFY:** a fresh, read-only check (a new probe, a poll, an assessment).
- **NetScout never disconnects a device, changes a firewall rule, reconfigures a switch or restarts a
  service on its own.** A test replaces every disruptive engine function with a trap while all playbooks
  run.
- **Traceability:** a timeline of who, what and when, with failed actions kept visible.
- **Incidents:** a run can open an incident. Each step becomes a note, and each read step's facts become
  SHA-256-hashed evidence.

### Phase 8 — Reports
- **Ten types:** asset inventory, subnet and scan coverage, device identity confidence, switches and ports,
  network performance, anomalies, vulnerabilities, remediation progress, incident playbooks, data health.
- **Four formats:**
    - **PDF:** NetScout's own dependency-free PDF writer, with a cover band, tables that wrap free text, and
    page numbers. It passes `qpdf --check`.
    - **HTML:** self-contained and escaped.
    - **CSV:** formula-safe.
    - **JSON.**
- **Every report states** its generation time, scope, period, how fresh its data is, and its limitations.
  It reads stored data only.
- **Filters:** period, range and status. Large tables note when they're truncated.
- **Built off the UI thread.** No credential can appear in a report, because the module never reads one.

### Phase 10 — Data reliability
- **Backups:**
    - Written with SQLite's online backup API, then **verified**: an integrity check, the schema version,
    and a SHA-256 in a manifest.
    - **Daily automatic backup** at start-up, once the store has data.
    - Owner-only files in `~/.netscout_backups/`.
- **Retention:**
    - Keeps the newest 14 automatic backups. Manual and pre-restore backups are never removed
    automatically.
    - Never removes the newest verified backup.
    - Every removal is logged.
- **Restore:** you type **RESTORE**. The backup must verify (a changed file is refused). Backups from a
  newer NetScout are refused. **The current data is backed up first.**
- **Check & repair:**
    - Integrity check, broken references, observations of missing devices.
    - Duplicate devices with the same MAC are merged (logged, history kept).
    - Leftovers of interrupted writes are cleaned up after 1 h.
    - Retention runs.
- **Export / import:** JSON without credentials. Import goes only into an empty store, after you type
  IMPORT.
- Transactions are atomic: a write interrupted half-way leaves nothing behind (tested).

### Phase 9 — Fleet: architecture proposal only
`FLEET_ARCHITECTURE.md` describes how several installations could report to one central, read-only view.
**Data flows up only. No commands come back down. There is no remote command execution of any kind.** It
also covers signed bundles, enrolment, TLS pinning, per-category consent, no credentials, and a threat
model. Nothing of this is implemented in 4.0.

### Also
- **Dashboard:** SECURITY STATUS now shows **Anomalies (4.0)** and **Vuln remediation (4.0)**. The footer
  shows devices tracked on configured ranges, monitors OK, and the last verified backup.
- **Reaper:**
    - Range scans and switch polls → SCANNING.
    - Identity, anomalies, remediation, playbooks, reports, data → INVESTIGATING.
    - Running monitors → WATCHING.
    - Credible security findings → THREAT.
    - Verified playbooks → SUCCESS.
    - No active work → IDLE (WATCHING only while monitors actually run).

---

## Tests

- **307 tests pass**, up from 193 in 3.0. They include all original check scripts, plus:
    - `test_v40_scope.py` (33): validation, scope, plan preview, jobs, cancel, partial failure, time limits,
    identity, offline rules, interface parsing on every OS, migrations and rollback.
    - `test_v40_fingerprint.py` (12): evidence for and against, unknown, chip vendors, ledger, corrections,
    merge, migration with backup.
    - `test_v40_infra.py` (16): against a **packet-level fake SNMP agent** (v1, v2c, v3 with independent
    HMAC; GET/GETNEXT/GETBULK).
    - `test_v40_observatory.py` (11): including real TCP and HTTP probes against local servers.
    - `test_v40_baselines.py` (11), `test_v40_vulns.py` (11), `test_v40_playbooks.py` (6),
    `test_v40_reports.py` (4) and `test_v40_datacare.py` (9).
    - `test_v400_gui.py`: every new workspace driven end to end.
- **Run them:** `python run_pytest.py` (needs pytest; on Linux without a display it starts Xvfb).

## Installing or updating (all OSes)

- **Windows:** build with `build_windows.bat` → `NetScout-Setup.exe`, then run it on each PC. The new
  `netscout_intel` folder is packed into the program.
- **Linux:** `sudo ./install-netscout-linux.sh`, or `sudo apt install ./netscout_4.0.0_all.deb`. The
  package lives in `/opt/netscout/netscout_intel`.
- **macOS:** double-click `install-netscout-macos.command`. The package goes inside `NetScout.app`.
- **From source:** keep the `netscout_intel/` folder **next to** `netscout_gui.py`.

## Migrating from 3.x (no action needed)

- Nothing from 3.x is changed or moved. The classic inventory, settings, incidents, findings and logs stay
  where they were.
- The 4.0 store `~/.netscout_intel.db` is created on first use. Later schema changes are applied by
  numbered migrations, each backed up first to `~/.netscout_intel.db.pre-v<N>.bak`.
- **Before you update**, you can take a full backup of everything: SECURITY SETTINGS › BACK UP DATA
  (all NetScout files, SHA-256 manifest). After updating, DATA & BACKUPS › BACK UP NOW makes the first
  verified 4.0 backup.
- **To roll back to 3.0:** reinstall 3.0. It ignores `~/.netscout_intel.db`, so the 4.0 data stays for
  when you come back.
- **SNMP switches:** add them in SWITCHES & PORTS. Existing SNMPv3 logins (NETWORK SECURITY › SNMPv3
  LOGIN) are reused.

## Feature matrix

| Capability | Status | Notes |
|---|---|---|
| Multi-subnet ranges, scope preview, jobs, polite mode, time limits | **Complete** | Tested |
| Asset identity across subnets/interfaces, IP changes, offline rules | **Complete** | Tested |
| Fingerprints with evidence, confidence, corrections, history | **Complete** | Tested |
| SNMPv3 (signed, authNoPriv) + v1/v2c (flagged) read-only collection | **Complete** | Tested at packet level |
| SNMPv3 encryption (authPriv: AES/DES) | **Blocked** | No AES/DES in the Python standard library; NetScout stays standard-library-only |
| Port mapping (LLDP/CDP confirmed, FDB inferred), links | **Complete** | Tested |
| Cisco per-VLAN forwarding tables (community@vlan indexing) | **Planned** | LLDP/CDP and Q-BRIDGE switches work today |
| PoE port → interface mapping | **Partial** | Matched by number, and labelled *inferred* |
| Performance monitors, states, retention, hypotheses | **Complete** | Tested, including real local TCP/HTTP servers |
| Monitors while NetScout is closed (system service) | **Planned** | Today monitors run while the app is open |
| Baselines and anomalies, lifecycle, incidents | **Complete** | Tested |
| Vulnerability intelligence 2.0, verified remediation, priority, export | **Complete** | Tested |
| Authenticated software inventory (SSH/WinRM logins to read package versions) | **Planned** | Versions come from banners, SNMP or an operator today |
| End-of-life data | **Partial** | Only from imported lifecycle files; nothing built in |
| Six playbooks with approval and verification | **Complete** | Tested, including a trap for disruptive functions |
| Ten reports × PDF / HTML / CSV / JSON | **Complete** | Tested; PDFs checked with qpdf |
| Scheduled / e-mailed reports | **Planned** | Reports are generated on demand |
| Verified backups, restore, retention, integrity, repair, export/import | **Complete** | Tested |
| Fleet aggregation | **Proposal** | `FLEET_ARCHITECTURE.md`; not implemented by design |
| DHCP fingerprinting | **Planned** | Needs packet capture on the DHCP path; the existing capture tools need admin rights |

## Known limitations (the honest list)

- **Routed ranges** are probed through the OS routing table. NetScout sees IP addresses there, but no MAC
  addresses beyond the router, so identity on routed ranges is weaker (weak IP identifiers) until a MAC is
  learned.
- **SNMPv3 is signed, not encrypted** (authNoPriv), because the standard library has no AES/DES.
- **Monitors run only while NetScout is open.** History has gaps when it's closed, and those gaps are
  shown as gaps, not outages.
- **Version-based CVE matching:** a banner is never proof. Distributions back-port fixes. Windows patch
  levels can't be read over the network.
- **Switch features were verified against a protocol-accurate simulated switch,** not against every
  vendor's firmware. Unknown MIB layouts degrade to *unavailable*, not to wrong data.
- **The interface binding of a range** affects broadcast/multicast discovery. Unicast probes always follow
  the OS routing table.
