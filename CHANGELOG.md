# NetScout — Changelog

## 5.0.0 — Detection overhaul (2026-12-21)

Full notes: `RELEASE_NOTES_v5.0.0.md`. Methods and measurements: `DETECTION_AND_COMPATIBILITY.md`.

- **Service detection** (`netscout_intel/svcdb.py`, `svcprobe.py`):
    - probes: null, http, tls (+ X.509 DER parser), smb (SMB2 + NTLM, shared with the engine), nbss, rdp,
      redis, pgsql, dns-tcp, UDP dns, snmp (v3 engine discovery);
    - intensities light / standard / deep; 91 fingerprints / 14 services; user overlay
      `~/.netscout_fingerprints.json`;
    - statuses confirmed / probable / assumed / unknown / unreachable / no-response;
    - port_scan(intensity="auto"); PORT SCAN columns PRODUCT / VERSION and IDENTIFIED; UDP 53/161 rows.
- **OS detection** (`netscout_intel/osprobe.py`):
    - evidence classes: TTL, stack via raw SYN (Linux root) or TCP_INFO, banners, SMB/NTLM, device APIs, SNMP;
    - max within a class, noisy-OR across classes, contradicting evidence lowers the score;
    - statuses identified / probable / conflicting / unknown; device-stated names kept;
    - `identify_extras()`; CLI `identify HOST [--ports]`.
- **Topology** (`netscout_intel/topology.py`):
    - links L2 (LLDP/CDP Confirmed, FDB Inferred/Unknown), L3 (gateway, traceroute Inferred), L4 (flows
      Inferred);
    - merge/dedupe, port roles, snapshots/diff/history;
    - schema v9 (`topo_snapshots`, `topo_paths`; backup first). The map gets a Links control.
- **Platforms** (`netscout_intel/platforms.py`): feature matrix with tested status; View › What works on this
  computer…; CLI `platform`; `docs/COMPATIBILITY.md`; CI workflow for Windows/macOS/Linux (runs after a
  push).
- **Security:** no SNMP community guessing (typed community, or the opt-in netsec key `snmp_try_public`).
- **Fixes:**
    - PORT SCAN table crash on TCP+UDP rows of one port (row id now `ip:port/proto`);
    - protocol errors after connecting no longer give "unreachable"; light mode greeting fallback;
    - deep probes side by side (cap 48);
    - IPv6 internal addresses in PORT SCAN + mixed-family sort;
    - German Windows link-local IPv6 line; ping time in FR/IT/ES/PT;
    - anomaly-check errors surfaced; report "Incidents opened" shows *unavailable*; playbook warnings;
    - `utcnow()` replaced.
- **Dependencies:** `bleak<4` (API checked against 1.x–3.x), PyInstaller `>=6,<7` in all build scripts.
- **Tests:** 470 passed on Linux.
    - New: `tests/test_v50_*.py`, `test_v50_map_links_gui.py`, `test_v50_ports_gui.py`.
    - The lab (`tests/svclab.py`) and the evaluation (`tests/eval_detection.py`).

## 4.1.2 — 2026-12-17

- SETTINGS (DEVICE SCAN) opens a small Scan settings window beside the device list instead of four rows above it, so the table keeps its full height. Also from View › Scan settings… and Ctrl+, (works with BIGGER TABLE on). Movable; reopens where it was put; DONE / Esc / Enter close it. LIVE MONITOR / BACKGROUND WATCH keep their inline rows.
- Fixed: F11 / Escape relabelled the View menu's last entry ("Reaper: lively") instead of Fullscreen. The Tk test stub now records radio-button menu entries and has Toplevel.

## 4.1.1 — More devices on screen, a wheel that always scrolls (2026-12-17)

A small update. 4.1.0 data and settings are untouched. Full notes: `RELEASE_NOTES_v4.1.1.md`.

- DEVICE SCAN's set-once settings (intervals, webhook, sites, profiles) fold behind **SETTINGS ▾**, with a
  one-line summary of what they are set to. LIVE MONITOR and BACKGROUND WATCH still show the rows they
  need. The fold is remembered (`scan_more` in `~/.netscout_ui.json`).
- **BIGGER TABLE ▴** in the table header, *View ▾ › Bigger table* or **Ctrl+B**: the stat tiles and the tool's
  options step aside. It is remembered (`big_table`), and the map's Expand / Restore leaves it alone.
- Mouse wheel: an own handler (`wheel_steps`, `_wheel_bind`) on every table and log scrolls 3 rows a notch
  from anywhere over the panel. Small touchpad / smooth-mouse deltas accumulate; before, Tk's integer
  `%D/120` turned them into 0. Button-4/5 scroll 3 rows too.
- New real-Tk test `test_v410_table_gui.py`. 417 tests pass.

## 4.1.0 — The Reaper wakes up, Guardian keeps watch (2026-12-17)

The same 58 tools. The store moves to schema v8 (a backup is taken first). Full notes:
`RELEASE_NOTES_v4.1.0.md`.

### Reaper and icons
- New package `netscout_reaper/` (standard library only): 19 spring-driven body channels, behaviour timelines,
  24 idle behaviours, reactions to 18 real event kinds, a priority manager, attention (inactive / dormant /
  wake), intensity (calm / normal / lively), a bounded particle pool and an adaptive frame rate.
- A unique choreography for all 58 tools (16 motifs). New tools get an automatic one. TRACEROUTE follows the
  real hops.
- New art layers cut from the approved SVG: jaw, hood, skull tilt, left hand, wider scythe and arm range,
  robe sway. The design is unchanged.
- `SkullStage` renders the Director's pose from fixed item pools and cancels its loop on destroy.
- Icons hand-hinted for 16 / 20 / 22 / 24 px. The ICO (10 sizes), the ICNS (every slot, written directly)
  and the Linux icons were rebuilt.

### SNMP and switches
- SNMPv3 authPriv AES-128 (RFC 3826): pure-Python AES from FIPS-197, or `cryptography` when installed.
  Signature before decryption. Clear-text replies to an encrypted session are rejected. DES is refused.
  The privacy password is sealed separately.
- Per-VLAN forwarding tables (community@vlan / context vlan-N, bounded).
- Schema v8: `infra_port_events` (link / admin / speed, new and moving MACs, 90 days), `report_schedules`,
  `config_snapshots` and `cve_refs`.
- MAC TABLE (confirmed vs inferred, flapping) and HISTORY in SWITCHES & PORTS.

### Identity and vulnerabilities
- Service evidence (SSH greeting, web server and title, TLS certificate names, DHCP request) in the identity
  ledger. It supports or contradicts verdicts and is never "high" on its own.
- Scans keep the SSH greeting. DHCP LISTEN (receive only, known devices only, never the port of a real DHCP
  server).
- NVD references (vendor advisory / patch / mitigation). WHAT TO DO with a source for every step.
  endoflife.date lifecycle download.

### Guardian, Observatory, service
- Failing = half the window or 5 in a row, even while learning. Unusual failure rates (DNS named). Intermittent
  failures. Steady trends (least squares, R²). This week vs last week. Same hour last week.
- Configuration drift (`drift.py`): DNS servers per router, switch firmware / name / location / VLANs /
  access-port VLANs, and risky services seen for the first time. Changes stay open until handled.
- FALSE POSITIVE feedback (one confidence step lower for 30 days) and CHANGES.
- Background service (`service.py`, `NetScout service run|start|stop|status|install|uninstall`). Status and
  requests go through the data store (no socket). One instance with a lock and a stale-lock takeover.
  Backoff, low priority, and start at login on Linux, macOS and Windows (shown first, confirmed, audited).
  The app never measures twice.

### Incidents, reports, data
- Incident ACTIONS: assignee and due date, ADMIN approval for disruptive actions, a result when done,
  verification, cancel with a reason, an overdue list. Closure requires every action handled.
- THEN AND NOW report (11 reports in all). Scheduled reports write a new file every run, record failures
  and retry.
- A restore is verified (integrity + row counts per table) and rolled back if it doesn't match. An import
  accounts for every row. Both wait for the service to stop.

### Bug sweep
- The builds now ship `netscout_reaper` and `dhcpwatch`; `--selftest` exits 6 without them.
- Worker threads no longer touch Tk. The app's timers are cancelled on close. One progress loop.
- UTF-8 file reading, and `errors="replace"` for command output (German / Swiss Windows codepages). Port
  table columns. Engine nits.
- Workspace button rows wrap evenly at six buttons.
- 416 tests pass.

## 4.0.1 — The Reaper says why it's still (2026-12-16)

A fix release. 4.0.0 data and settings are untouched. Full notes: `RELEASE_NOTES_v4.0.1.md`.

- When the OS asks for reduced motion (Windows animations off, macOS Reduce motion, GNOME animations
  off), the Reaper stood still with no explanation. A **MOTION OFF** note under its header now says why.
  One click animates the Reaper and saves that choice in `~/.netscout_ui.json`.
- *View ▾ › Reduce motion* names the OS when the OS made the choice.
- `SkullStage.anim_problem()`: a Reaper that can't be built, or whose frames keep failing, shows
  **REAPER ERROR** with the reason instead of freezing silently.
- While broken, the Reaper redraws itself from scratch about once a second. A failed redraw during a
  resize used to leave it half-built.
- New real-Tk test `test_v401_motion_note.py`. 308 tests pass.

## 4.0.0 — Network Intelligence (2026-12-16)

A network-intelligence layer on top of 3.0. All 49 tools from 3.0 are unchanged, and nine new workspaces
bring the total to 58. Full notes: `RELEASE_NOTES_v4.0.0.md`.

### Foundation
- New package `netscout_intel/` (standard library only).
- One store, `~/.netscout_intel.db`: 0600, WAL, `synchronous=FULL`, foreign keys. It is built only by
  numbered migrations v1–v7 through `db_migrate`, each backed up first. Newer schemas are refused.
- Engine: `db_migrate` uses an explicit transaction per step, so a failed migration rolls back
  completely, DDL included.
- Engine: `SCAN_INFLIGHT_CAP` (polite mode), `identify()` keeps `type_evidence`, and
  `nvd_product_cves(..., part=)` supports OS CPEs.

### Phase 1 — Subnets & scope
- Validated ranges, scope enforcement (private ranges or the authorized scope) and a plan preview with
  confirmation.
- Sequential scan jobs with interface binding, polite mode, per-range time limits, and cancel / partial /
  failed outcomes. Classic scans are recorded as jobs.
- Asset identity from strong and weak identifiers, with IP-change and re-assignment events. The
  observation ledger records source and time. Offline rules need 2 complete misses plus 30 minutes.

### Phase 3 — Device identity
- Versioned inferences with confidence, level and evidence for and against. Unknown stays unknown, and
  MACs from network-chip makers are treated as weak evidence.
- Corrections need a reason and are attributed and audited. They never touch the evidence, and a
  contrary verdict is flagged.
- EXPLAIN, HISTORY and MERGE.

### Phase 2 — Switches & ports
- Read-only SNMP collection only (GET / GETNEXT / GETBULK; no SET anywhere).
- v3 preferred (signed); v1/v2c flagged INSECURE, with the community sealed and never shown.
- Collects IF-MIB/ifX, duplex, the Q-BRIDGE/BRIDGE forwarding table, VLANs/PVID, LLDP/CDP with
  capabilities, and PoE.
- Sections a device doesn't answer show as *unavailable*; partly answered ones as INCOMPLETE. Walks and
  polls are bounded.
- Counter rates handle wrap and reset; a reset gives no rate. Stale data is labelled.
- Evidence-based port mapping (confirmed / inferred / behind) and links.

### Phase 6 — Performance
- Monitors: ping, gateway, DNS, TCP, HTTP(S) and switch port, each with its own interval and timeout.
- A bounded worker pool, pause/resume, and states ok / degraded / down / unavailable / stale.
- Explicit outage samples and state-change events.
- 48 h of raw readings, then hourly rollups for 180 days.
- Correlation hypotheses, labelled as hypotheses.

### Phase 4 — Anomalies
- Robust baselines (median / MAD, same hour of the week), a learning period, direction-aware checks, and
  no verdict without readings.
- Lifecycle with dedup, cooldown reopen, suppression with a reason, clear and auto-resolve (audited),
  groups, and incidents.
- Detects a gateway MAC change, a type change, a burst of new devices, and a usually-present device gone.

### Phase 5 — Vuln remediation
- Software from banners, HTTP headers, SNMP sysDescr, SMB and operator entry.
- NVD version ranges (apps and OS CPEs); confirmed / possible / unverified; KEV with CISA's action.
- End-of-life only from imported lifecycle data.
- Remediation verified by a later observation (verified fixed / still vulnerable). History, priority with
  reasons, and CSV/JSON export.

### Phase 7 — Playbooks
- Six playbooks of READ / ACTION (approved by typing the target) / VERIFY steps.
- Timeline with failed actions visible; incident notes and hashed evidence.
- No disruptive function is ever called; a test proves it.

### Phase 8 — Report center
- Ten report types in PDF (own writer, `qpdf`-clean), HTML (escaped), CSV (formula-safe) or JSON.
- Each states scope, period, freshness and limitations. Built off the UI thread; no credentials.

### Phase 10 — Data & backups
- Verified backups (integrity check + SHA-256 manifest), taken automatically every day.
- Retention never removes manual backups or the newest verified one.
- Explicit restore with a safety backup first.
- Integrity checks, duplicate repair, interrupted-write cleanup, and export/import without credentials.

### Phase 9 — Fleet
- `FLEET_ARCHITECTURE.md`: a proposal only. Data flows up, no commands come down, and there's no remote
  command execution.

### Also
- The dashboard shows Anomalies (4.0), Vuln remediation (4.0), tracked devices, monitors and the last
  backup.
- Reaper state mapping for every new workspace.
- Packaging on every OS ships `netscout_intel/`: PyInstaller spec hiddenimports, `.deb` 4.0.0, the Linux
  and macOS installers, and build-script checks.
- Docs and all PDFs updated; new `NetScout_Fleet_Architecture.pdf`.
- Tests: 307 pass (193 → 307), including a packet-level fake SNMP agent.

## 3.0.0 — Reaper Evolution (2026-12-15)

A redesign of the whole interface plus a state-driven Reaper. All 49 tools, their IDs and sections are
unchanged. Full notes: `RELEASE_NOTES_v3.0.0.md`.

### Phase 1 — Foundation
- Git repository with the 2.0.0 state tagged `v2.0.0`; all 3.0 work is on the `netscout-3.0` branch, plus a full backup.
- **Inter** and **JetBrains Mono** bundled under the SIL OFL, in a `fonts/` folder.
- The fonts are registered privately per process:
    - Windows: `AddFontResourceExW`, FR_PRIVATE
    - macOS: `CTFontManagerRegisterFontsForURL`, process scope
    - Linux: `FcConfigAppFontAddFile`
- Automatic fallback when the fonts can't be loaded, including a proportional fallback on Tk builds without Xft.
- Design tokens added: type scale, spacing, glow / ember accents.
- The fonts ship in the PyInstaller spec, the `.deb` and the Linux and macOS installers.

### Phase 2 — Shell
- **Line icons:** 31 icons rendered anti-aliased from SVG (`build_line_icons.py`); every tool has one.
- **Sidebar:** tools in sentence case. **Find a tool (Ctrl+K)**: Enter opens the first match, Esc clears the
  box. Sections fold, show how many tools they hold, and the folded state is remembered.
- **Tabs:** the open tab is lifted out of the strip and shows its tool's icon.
- **Workspace header:** shows the tool, its section and the tab's real run state
  (READY / RUNNING / COMPLETE / STOPPED / FAILED), with a progress line while it runs.
- **Empty states:** a fresh or cleared tab shows a card instead of a blank log.
- **Footer:** shows running tasks and the failed runs this session.
- **Failed runs:** a worker that crashed now counts as a FAILED run instead of being just another log line.

### Phase 3 — The Reaper
- **State machine:** idle, watching, scanning, investigating, threat detected, threat neutralised, success, error.
    - Driven only by real events: run started / completed / failed, alerts, incidents contained / resolved /
    closed, containment applied.
    - Event states are ranked and held for a few seconds. A threat stays up while its alert is unseen.
- **Movement:** eased transitions, a short move when each state arrives, and idle variations.
- **Reduced motion:** follows the OS setting, or View › Reduce motion.
- **Compact Reaper** on narrow windows instead of hiding the panel.
- **Reaper panel:** a state chip, Activity and Recent events.
- **API:** `set_context_state(state, event=None)` is new; `set_mode()` still works as before.
- **State eye frames:** cold eyes for ERROR, a flare for THREAT (`build_reaper_states.py`).
- **New icon set** (`make_icons_v3.py`): `.ico` with 10 sizes, `.icns`, PNGs, window icons, the top-bar
  logo, the compact head and a splash / banner image.

### Phase 4 — Dashboard 3.0
- **Security status:** findings, incidents, vulnerabilities past their fix-by date, the last recorded
  posture score, the Guardian and threat intel. Each says "not assessed yet" when nothing is on record.
- **Monitoring calendar** for the last 28 days.
- **Recent actions** from the audit log, as a timeline.
- **Reusable components:** DashPanel, MetricTile, MiniChart, StatusIndicator, EventTimeline, Heatmap, ActivityFeed.
- **Engine:** new `dashboard_security()`, which reads local records only.

### Phase 5 — Topology 3.0
- **Separate data and drawing:** a pure `topo_model()` / `topo_layout()` with a renderer on top.
- **Layouts and grouping:** Rings / Groups / Grid layouts; group by Type, Risk or Subnet.
- **Controls:** zoom at the cursor, pan, drag a node to pin it, search with Enter to focus, click to inspect,
  and Expand (Esc restores).
- **Performance:** labels hide at low zoom or with very many devices; the layout is cached.
- **Honest lines:** only device → hub lines are drawn — nothing a scan can't see.

### Phases 6–7 — Workspaces, testing, release
- **No new workspaces:** Dashboard 3.0, Topology 3.0, Incident Center and Threat Hunting already cover them.
- **New tests:**
    - `test_v30_shell_gui.py`: 63 checks
    - `test_v30_dash_topo_gui.py`: 60 checks
    - `test_v30_reaper_realtk.py`: real Tk
- **193 tests pass.**
- **Version 3.0.0 everywhere**, including the installers, the `.deb`, the macOS app and both editions for
  all three OSes.
- **Redesigned PDFs**, plus a new **NetScout_Update_Notes.pdf**.

## 2.0.0 — Security Edition (2026-12-15)

### Phase 8 — Security workspace, pytest, release (DONE)
- **Security workspace:** the SECURITY sidebar group now has the 12 sections in the order of the
  specification. Six new screens were added: **Threat Intelligence**, **Vulnerability Management**, **Asset
  Security**, **Automation**, **Evidence & Audit** and **Security Settings**. **Background Watch (Guardian)**
  moved into the workspace. No tool was removed; there are 49 tools in total.
- **Automation:** a new CLI and built-app command `secassess`. It runs a headless scan, assessment, CVE check
  and posture update, and alerts only on **new** high or critical findings. Exit codes are 0 / 1 / 2. The
  SCHEDULE button prints the Task Scheduler / cron line.
- **Security Settings:** role, authorized scope (ADMIN only), CVE online mode (saved and audited),
  password-protection status, the list of data files, and **BACK UP DATA**, a single zip with a SHA-256
  manifest. Databases are copied with SQLite's online backup, and the zip is re-read and verified before it
  reports success.
- **Database migrations:** `db_migrate()` keeps a schema version (`PRAGMA user_version`) for the asset
  inventory and the flow history. It **backs the database up before upgrading**, upgrades inside a
  transaction, and leaves the version untouched if an upgrade fails.
- **Credential storage fixed (security):** on macOS and Linux, passwords were saved as typed while the status
  line said "Keychain" / "Secret Service". They're now really stored in the macOS Keychain (Security
  framework) or Linux libsecret (`secret-tool`, password over stdin), with a separate entry each for SMTP,
  power and SNMPv3. `credentials_secure()` decides its message from a real store-and-read-back. Old as-typed
  SMTP passwords are moved into the store.
- **pytest:** `tests/` with isolated-home fixtures and seven categories (unit, integration, security,
  migration, credentials, platform, plus regression, which wraps every original check script). Run it with
  `run_pytest.py`. 190 tests pass.
- **Version 2.0.0** everywhere: window title, Windows installer, `.deb`, macOS app.

### Phase 7 — Security Posture & Compliance (DONE)
- New **POSTURE & COMPLIANCE** tool (43 tools in total) with ATTEST and EXPORT.
- **One explainable 0–100 score** over the nine areas from the spec: network infrastructure, server
  exposure, device security, Wi-Fi, firewall, vulnerability exposure, credential protection, monitoring
  coverage, and backup & recovery readiness. The model is documented in the code and printed with every report:
    - each open finding costs **severity points × confidence factor** (critical 30 / high 15 / medium 6 /
    low 2, × confirmed 1.0 / suspected 0.6 / unverified 0.3);
    - failed checks and **NO** attestations cost their own points;
    - the overall score is the **weighted mean of the assessed areas only**.
- **Coverage and confidence are shown next to the score, never mixed into it.** Coverage is the share of
  each area's checks that ran in the last 14 days; confidence is high / medium / low / not assessed.
  Unassessed areas are left out instead of counted as perfect, and **below 20 % coverage there is no overall
  score** ("not enough assessed yet"). Every point lost is listed with its reason, and every uncovered area
  names the tool that covers it.
- **Attestations** for what NetScout can't observe: backups, an off-site copy, a restore test (valid 90
  days), MFA, unique admin passwords, anti-malware, automatic updates, an incident owner and awareness
  training. Each answer is stored with who and when, expires, and goes into the audit log.
- **CIS Controls v8 IG1 self-assessment** (17 safeguards: 1.1, 1.2, 3.10, 4.4, 4.7, 5.2, 6.3–6.5, 7.1,
  7.3/7.4, 8.2, 10.1, 11.1–11.4, 12.1, 12.2, 13.1, 14.1, 17.1), each **PASS / FAIL / PARTIAL / not
  assessed** with its evidence. It's labelled as a self-assessment aid, not a certification. An unanswered
  question is never a pass.
- The assessments now record when they last ran (coverage marks): Security Overview, CVE checks, Network
  Security (and its DHCP, DNS, firewall and Wi-Fi parts), Threat Hunting and Background Watch. The score
  history is kept for a trend.

### Phase 6 — Threat Hunting (DONE)
- New **THREAT HUNTING** tool with LISTEN seconds, HISTORY, APPROVE and EXPORT.
- **Traffic metadata only** (who talked to whom, port, size, time, DNS query names — never contents) from the
  **passive packet capture** (receive-only, needs admin) **and this PC's own connection table** (no admin
  needed; names the program behind each connection: Windows `netstat -ano` + `tasklist`, Linux `ss`, macOS
  `lsof`). Traffic with **neither end inside the authorized scope is dropped**, not stored.
- **Historical flow analysis:** a local SQLite flow history (owner-only), aggregated per hour and kept 90
  days, with connection times kept 72 h for timing analysis. HISTORY shows the busiest devices, the top
  outside destinations (with the program), outside addresses **first seen in the last 24 h**, and one
  device's hourly timeline.
- **Hunts** (each with "what it means" and the innocent explanations):
    - **regular check-ins / beaconing** (very even intervals to one outside address);
    - **lateral fan-out** (admin ports on 10 or more devices in an hour);
    - **port scans**;
    - **risky outbound ports** (IRC, Tor, backdoor ports, SMB / RDP / Telnet / databases to the internet);
    - **plaintext logins** (FTP, Telnet, POP3, IMAP, LDAP, MQTT, VNC);
    - **possible DNS tunnelling** (many long, random-looking names under one domain);
    - **DNS bypass** (clients querying public resolvers directly);
    - **unusually large uploads** compared with the device's own history.
- Behaviour-based leads are *suspected*; things that were plainly observed (a port was used) are
  *confirmed*. NetScout's own scanning is never reported. **APPROVE** allow-lists a known-good destination
  or a management server or scanner (audited).
- Tool icons fixed: NETWORK SECURITY was pointing at an icon that doesn't exist.

### Installers for every OS, Company + GitHub editions for every OS
- **Windows installer** (`NetScout-Setup.exe`): new artwork made from the real in-app reaper (100% + 200% DPI),
  and a ticked option **"Install or update Python and Bluetooth support (bleak)"** (`installer/Install-PythonAndBleak.ps1`).
  It reads the newest stable Python from python.org, installs it if none is present, updates the same version
  line in place, adds a newer line *next to* an older one (so nothing breaks), and runs only installers with a
  **valid Python Software Foundation Authenticode signature**. Then it installs/updates pip and bleak. There's a
  Start Menu entry to run it again, and silent installs run it hidden.
- **Linux installer** (`install-netscout-linux.sh`): apt/dnf/yum/zypper/pacman. Python 3 + Tk are installed and
  updated to the newest version the distribution ships. bleak comes from the distro package, else `pip --user`.
  NetScout is installed from the .deb, falling back to `/opt/netscout` + a menu entry. `--remove` uninstalls.
  Tested here end to end, offline.
- **macOS installer** (`install-netscout-macos.command`): the same Python rules with the python.org package,
  which must be signed by the Python Software Foundation **and** pass notarization. It installs bleak and
  creates `~/Applications/NetScout.app`.
- **Remote power for Linux and Mac machines** (`netscout-remotepower-setup.sh`): the same menu as the Windows
  setup. It creates a dedicated account with no password that only the NetScout PC's key can use; the key is
  marked `restrict`, and a sudoers rule allows **only `shutdown`**. It also offers daily and idle auto
  power-off, silent `--enable --key` roll-outs, and a full undo. Tested here: account, key, permissions,
  refusal of other root commands, cron jobs, removal.
- **NetScout Builds**: `NetScout Windows / Linux / macOS Build`, each with a **Company version** and a
  **GitHub version** (same program, edition README) plus `docs` (all PDFs updated).
- The macOS DMG background was redrawn, with the arrow aligned to the icon positions.

### Phase 5 — Network Infrastructure Security (DONE)
- New **NETWORK SECURITY** tool (41 tools in total) with SNMPv3 LOGIN, ZONES, APPROVE DHCP, APPROVE WIFI and
  EXPORT.
- **SNMPv3** (USM, authNoPriv; MD5 / SHA / SHA-256), standard library only. It discovers the engine,
  localizes the key, **signs every request and verifies the signature on every reply**, so a reply altered in
  transit is rejected. Checked against the **RFC 3414 A.3** key-localization test vectors. The password is
  stored sealed by the OS credential store. Read-only (GET/GETNEXT).
- **VLAN visibility** from Q-BRIDGE-MIB: VLAN names, untagged and tagged ports, and each port's access VLAN.
  Findings: one flat network, ports left on VLAN 1, trunks carrying every VLAN with VLAN 1 native. Switches
  that answer v1/v2c are flagged.
- **Segmentation testing** between zones you define, run from this PC. Only hosts the scan found **inside the
  authorized scope** are probed, a few per zone, with one TCP connect per port.
- **Firewall policy review:** Windows (PowerShell, works in any Windows language), ufw, iptables and the macOS
  application firewall. It checks for the firewall being off, inbound traffic allowed by default,
  any-port-from-anywhere rules, and risky services open to anyone.
- **Rogue DHCP**: an unapproved server that answers is a *confirmed* finding. **Rogue / look-alike Wi-Fi**:
  unknown radios using your network name, look-alike names, mixed security on one name. These are detection
  only.
- **DNS anomalies:** wrong answers for fixed-address names (one.one.one.one, dns.google, dns.quad9.net), public
  names resolving to private addresses, and NXDOMAIN redirection.
- **Fixed (old bug, all SNMP):** `_ber_int` stripped a leading 0x00 that was needed, so about 1 in 250 request
  IDs were sent as **negative numbers**. Their replies then didn't match and were thrown away, which made
  switch table reads stop early now and then. It now encodes minimal two's complement, checked over 200,000
  values.

### Phase 4 — Advanced Guardian (DONE)
Everything the Guardian did before still works the same: the change feed against the last pass, baseline
drift, approved devices, e-mail/webhook/desktop alerts and trends. On top of it:

- **Long-term device profile** (`GuardianState`, `~/.netscout_guardian_state.json`, owner-only): compact
  per-device counters for how often it's seen, on which addresses, with which ports and at which hours, plus
  which device usually holds each address and the device count per pass. It's kept for months (devices drop
  out after 90 days unseen) instead of only the last 30 scans, and is filled from the existing scan history
  the first time it runs. History-based checks wait for 3 passes.
- **Unexpected devices:** a device never seen in the whole history. A fixed MAC gives a WARN (85). A
  private/random MAC gives only an INFO (45) that says it may be a known phone under a new address. Approved
  devices are never reported.
- **Service changes:** a port never seen on that device in its history (an ALERT if risky, e.g. telnet), and a
  usually-open service that stops answering (a WARN for SSH/HTTP/HTTPS/SMB/RDP/DNS, otherwise an INFO).
- **Unusual hours:** a device showing up at an hour it's never been seen at gets an INFO note only.
- **Address takeover:** an address usually held by one device is now answered by another (both MACs named).
- **Configuration drift of the network itself:** a change in the router's hardware address is an ALERT, and it
  names the innocent explanation (a replaced router) alongside the one worth checking. Router address, DNS
  server, DHCP server, network and this PC's own address changes are reported too.
- **Network anomalies:** a device-count spike or a mass drop measured against history (mean ± 3σ, with
  floors), and one MAC answering for several addresses in the same scan.
- **Event correlation (RELATED):** several changes on one device, the same port opening on 3 or more devices
  ("find the common cause"), a router identity change together with a new or re-addressed device, and a
  device-count drop together with this PC's own address changing. These are explanations, not verdicts.
- **Alert escalation:** each issue is tracked across passes. If it's seen 3 passes in a row it goes up one step
  (info → warn → alert), up to alert. Only new, escalated, or day-old unresolved alerts are sent, so an ongoing
  issue no longer rings on every pass.
- **Monitoring health checks**, at the start of a watch, after each pass, and in the new menu item
  *Guardian health check*: no pass completed recently (asleep or stuck), a pass that found no devices, a pass
  slower than the interval, scan history not writable, no alert channel on, e-mail or webhook misconfigured,
  the last alert delivery failing, baseline drift on with no baseline, and how far learning has got.
- Guardian events now feed the finding store, which feeds SECURITY OVERVIEW and INCIDENT CENTER.
- Wording: every new event has a confidence and a "why" with innocent explanations. Nothing is called an
  attack.

### Phase 3 — Incident Response Center (DONE)
- **New INCIDENT CENTER tool** (SECURITY group, under Security Overview) backed by a new
  `IncidentResponseManager` (`~/.netscout_incidents.json`).
- **Identification:** incidents get IDs like `INC-20261214-001` and can be opened from a **suggestion**
  (sure, high/critical findings not yet in any incident, grouped by device), from **Security Overview finding
  numbers**, or **by hand**. Opening the same findings twice returns the existing incident. NetScout only
  suggests incidents. It never opens one on its own.
- **Case file:** severity (raised automatically when a worse finding is linked, never lowered automatically),
  affected devices, linked findings (set to *acknowledged* with a pointer to the incident), owner, status
  (new → investigating → contained → remediating → resolved), notes, remediation history, and a full
  **investigation timeline**. Every change is also written to the sealed audit log.
- **Tamper-evident evidence:** EVIDENCE takes a snapshot of the linked findings, the affected devices' latest
  records and their audit trail, and stores it as its own file with a **SHA-256 hash**, so any later change
  to the file is detected.
- **Containment safeguards:** needs **ADMIN**, a **written recovery step** (refused without one), and a
  separate **explicit approval** that shows the action, the device and the recovery. It moves through
  pending → approved → applied → recovered. NetScout records the containment but doesn't carry it out on its
  own. You do that with the existing role- and scope-gated tools.
- **Closure verification:** CLOSE only passes when every linked finding is resolved or dismissed with a
  verdict, every applied containment has its recovery recorded, nothing is left pending, the evidence still
  matches its hashes, and the outcome is documented. An ADMIN can close over failed checks only with a written
  reason, and that override is kept on the record. A closed incident can be reopened with a reason.
- **Guardian connected:** Guardian's alert and warning changes (for example, a risky port opening, or a new or
  unexpected device) now become findings (`findings_from_guardian`). They're worded as changes, never called
  malicious, so the Incident Center can suggest incidents for them.
- EXPORT writes the full case report as a text file.

### Phase 2 — Vulnerability Intelligence (DONE)
- **Real CVE matching.** Software versions announced by your devices (service banners on ports already found
  open, and the HTTP `Server` header) are mapped to CPE vendor/product (OpenSSH, Apache, nginx, IIS, lighttpd,
  vsftpd, ProFTPD, Exim, OpenSSL, Dropbear). Each product's CVE list comes from the **NVD 2.0 API**, and the
  observed version is matched **locally** against every CVE's affected ranges (start/end, including/excluding,
  exact versions). A CVE whose configuration gives no version bounds is treated as too vague and never claimed.
  Software announced without a version gives no CVE claim at all.
- **CVSS + CISA KEV.** Severity follows the CVSS base score (v3.1 > v3.0 > v2). Each match is checked against
  CISA's **Known Exploited Vulnerabilities** catalog: an actively exploited CVE is raised to at least HIGH, and
  its evidence and fix carry the KEV date, its ransomware use and CISA's required action.
- **Honest confidence.** A banner can be wrong or back-patched, so a banner-based CVE match is **suspected**
  (62, or 72 when exploited in the wild), never confirmed. Only an administrator can confirm it.
- **Verification + false-positive management.** New `SecurityEventManager.verify()` and a **VERIFY FINDING**
  button let an admin or operator record a verdict: *confirmed*, *false positive*, *not applicable* (e.g. the
  vendor back-ported the fix) or *resolved*. Every status change now keeps a **history** (time, change and
  reason), and each verdict is written to the sealed audit log. Suppressed findings stay suppressed on
  rescans, and resolved ones reopen if the problem comes back.
- **Online + offline cache, never fails closed.** Feeds are cached under `~/.netscout_vulncache` (KEV
  refreshed daily, product CVE lists weekly). The order is a fresh cache, then the network, then a stale cache
  — with no network the scan still runs and says **OFFLINE**. **UPDATE CVE DATA** refreshes on demand.
  **IMPORT FEED** loads a CISA KEV or NVD JSON file downloaded elsewhere, for air-gapped networks, and checks
  the file before it replaces anything. An `NVD_API_KEY` environment variable is used if set.
- SECURITY OVERVIEW runs the CVE check after the posture assessment, shows a CVE-data status line, and
  numbers the open findings for VERIFY FINDING. Read-only: only ports already found open are read, one short
  read each.

### Phase 0 — Security hardening
- **Credential protection is never silent (S1, part 1).** New `security_backend()` / `credentials_secure()`
  detect the OS secret store (Windows DPAPI / macOS Keychain / Linux Secret Service) and, when none is
  present, say so plainly in the GUI instead of silently storing a file-only password. (Full Keychain /
  Secret Service *write* integration is the next item.)

### Phase 1 (cont.) — More detectors + safety gates
- SECURITY OVERVIEW now also reports **router impersonation (ARP)** and **this machine's firewall being off**,
  using the same checks as SECURITY AUDIT (shared `_audit_extras`). The classic SECURITY AUDIT feeds the same
  finding store, so both screens agree.
- **Power actions are gated**: the ROLE must be ADMIN, and every target must be inside the authorized scope
  (your own network unless deliberately widened). Refusals are explained and written to the sealed audit log.
- **ROLE selector** (VIEWER / OPERATOR / ADMIN) on SECURITY OVERVIEW — a least-privilege safe mode; every
  change is audited.

### Phase 1 (cont.) — Findings pipeline wired + Security Overview screen
- **The existing `security_audit` now feeds the Finding pipeline.** `findings_from_audit()` reshapes its
  severity-ranked findings into structured Findings (independent severity + confidence); `assess_network()`
  runs the read-only audit and ingests the findings into the Event Manager (deduplicated, persistent).
  Confidence is honest: an observed open port is *confirmed*, a banner-based vuln is *suspected*, a
  default-password heuristic is *unverified* — a guess is never shown as confirmed.
- **New SECURITY OVERVIEW tool** (top of the SECURITY group) — the Security Edition's home screen: posture
  grade + score, finding counts per severity, open findings worst-first (each tagged with how bad AND how
  sure), the assets with the most findings (correlation), and the audit-integrity / role / scan-scope
  context on one line. Re-running updates findings in place — they never pile up. EXPORT writes the full
  list. Read-only; it acts on nothing.

### Phase 1 — Security Core
- **Structured Finding model** with **independent severity and confidence** (a HIGH-severity, low-confidence
  finding is shown as *suspected*, never *confirmed*); stable id from category+asset+title so repeats dedup.
- **SecurityEventManager**: ingest + deduplicate (repeat observations update last_seen, union evidence, raise
  confidence — never a second copy), durable persistence, query/filter, status workflow
  (open/acknowledged/resolved/suppressed), and light **correlation by asset** (precursor to the Incident
  Center). Status changes are written to the hash-sealed audit log.
- **AuthorizationManager**: viewer / operator / admin privilege separation; every sensitive action is gated
  and denials are audited. (Honest scope: a least-privilege + audited gate for a single-user desktop, the
  hook for real RBAC — not multi-user authentication.)
- **ScanScopeManager**: explicit authorized-network scopes; with none set, NetScout stays within your own
  subnet(s). Out-of-scope targets are refused — "only assess what you're authorized to."
- Zero new dependencies.

### Phase 0 — Security hardening (cont.)
- **Tamper-evident audit log.** Every action record (shutdowns, power policies, firewall blocks, switch-port
  changes) is now sealed with SHA-256 and chained to the record before it. Editing, inserting or deleting a
  record breaks the chain and is detected and pinpointed by the new `audit_verify()`.
    - GUI: **VERIFY INTEGRITY** button in the ACTION LOG, and an integrity banner at the top of the log.
    - Backward compatible: records written before 2.0 carry no seal and are reported as "older, unsealed",
    never as failures. The chain is continuous across log rotation.
    - Zero new dependencies (stdlib `hashlib`).

_1.6.0 remains the stable line; 2.0 is additive and does not change existing behaviour._
