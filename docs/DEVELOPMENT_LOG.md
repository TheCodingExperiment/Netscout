# NetScout — Development Log

## 2026-12-21 — NetScout 5.0.0 "Detection overhaul"

Worked from the 11-phase 5.0 spec (`docs/specs/NETSCOUT_5.0_SPEC.md`). The audit is `docs/AUDIT_5.0.md`, the
phase log is `docs/PROGRESS_5.0.md` and the final report is `docs/ENGINEERING_REPORT_5.0.md`.

- **P1:** audit. 763 lint findings triaged and the high-signal rules reviewed; findings DET/SEC/OS/TOP/PLAT/
  NET/DUP/DEP/CODE/REL/TEST.
- **P2–P4:** service detection, OS correlation and topology links built test-first against a local lab with
  real servers and protocol emulators. 32/32 lab targets were right on the first full run.
- **P5:** platform matrix, German Windows / localized ping fixes, CI workflow.
- **P6/P7:** silent failures surfaced, broad excepts narrowed, deprecated `utcnow`, dependency caps. Leak
  check: flat memory over 3 rounds, no unclosed sockets.
- **P9:** the evaluation found two bugs (*unreachable* on a protocol error; serial deep probes). The real-app
  screenshot run found a third (TCP+UDP row crash). All three are fixed with tests. Deep lab identification
  went from 19.0 s to 9.0 s.
- **Not possible here:** Nmap comparison (not installed, no network), Windows/macOS execution (no such
  machines; CI prepared, needs a push), IPv6 network tests (no IPv6 stack; mocks only).

## 4.1.2 — 2026-12-17

User report: SETTINGS "takes half the tab away". The fold became a transient Toplevel (_scan_win_build / _show / _hide / _place): placed beside the main window if the screen has room, else inside its right edge over the Reaper panel, level with the button; position remembered for the session; same tk variables. Inline rows kept only for LIVE/WATCH. View › Scan settings… + Ctrl+,. Found and fixed: _sync_fullscreen_btn relabelled index('end') (the Reaper-level radio since 4.1.0) - now its own _fs_menu_index; tkstub gained Toplevel and records add_radiobutton. 417 tests pass.

## 2026-12-17 — NetScout 4.1.1

**Report** (with a screenshot of 4.1.0 on Windows, 1917 × 1011, 206 devices): "Can you make the bar bigger so
I see more devices, can you also make it that I can scroll with the mouse."

**Findings:**

- The device table showed two rows. The six DEVICE SCAN option rows, the stat tiles and the DETAIL line used
  the height.
- The wheel relied on Tk's built-in Treeview binding, `yview scroll [expr {-(%D/120)}] units`. That is
  integer division, so the small deltas of touchpads and smooth-scrolling mice did nothing. Even a normal
  mouse moved only one row a notch.

**Fix:**

- The set-once settings fold behind SETTINGS, with a summary.
- BIGGER TABLE (header, View menu, Ctrl+B), remembered.
- Our own wheel handler: accumulates deltas, 3 rows a notch, over the whole table panel, plus Button-4/5.
- Measured at 1917 × 980 with 206 devices: 7 rows before, 10 with the settings folded, 15 with BIGGER TABLE.
- The old `test_scroll_and_spacing.py` expected 1 unit per Button-4/5. It now expects `WHEEL_ROWS`.

## 2026-12-17 — NetScout 4.1.0

**Spec:** "NetScout 4.1 — complete development & Reaper evolution", 14 phases. It is built on branch
`netscout-4.1` from a full backup (`backup/netscout-4.0.1-full.tgz`), one commit per phase, with the full
suite run after every phase.

**Phase 1 audit** (`NETSCOUT_4.1_AUDIT.md`):

- The Reaper had 5 generic profiles for 58 tools.
- SNMPv3 had no privacy, and there were no per-VLAN tables or port history.
- TLS and SSH evidence weren't in the ledger, and NVD references weren't shown.
- Guardian had no failure-rate, streak, drift or week-over-week checks.
- Monitoring ran only while the app was open.
- Incidents had no assigned actions, and there were no comparison or scheduled reports.
- The SkullStage and App after-loops outlived destroy.

**Decisions:**

- The Reaper engine is a separate stdlib package (`netscout_reaper`), and Tk only renders its pose.
- AES comes from FIPS-197 in pure Python (no DES). `cryptography` is used when present.
- The service talks through the data store, not a socket.
- Drift snapshots are change-only, with carry-over of missing sections.
- Service evidence is capped below "high".

**Bug sweep** (the user asked mid-release):

- The builds didn't include `netscout_reaper` or `dhcpwatch`. Without `dhcpwatch` the whole intel import
  would fail.
- Two worker threads touched Tk.
- Timers survived closing.
- Codepage decoding of command output, and UTF-8 for the OUI file.
- Port table columns.
- Fixed with tests. 58 tools and 56 workspace actions were run under real Tk without an error.

**Result:**

- 416 tests pass (1 skipped: the `cryptography` cross-check, as that package is absent from the test
  interpreter).
- Windows and macOS were not run here. The service plans for them are generated and validated (XML and
  plist parsed), and `--selftest` now fails incomplete builds (exit 6).

## 2026-12-16 — NetScout 4.0.1

**Report:** "The Reaper isn't any different, it's not doing any animations."

**Findings:**

- On the build machine the 4.0 Reaper animates normally under the real Tk main loop: about 38 different
  poses in 3 seconds, with no drawing errors.
- With reduced motion on, it holds exactly one pose.
- NetScout turns reduced motion on by itself when the OS asks for it. On Windows that means animations
  are switched off. The app never said so.
- This is the likely cause on the reporter's PC, but it isn't confirmed there yet.

**Fix:**

- A clickable MOTION OFF note, and the View menu names the OS.
- REAPER ERROR for drawing failures.
- Self-healing redraws. Writing the test exposed the half-built-after-resize case, which is fixed in the
  same change.

**Tests:** 308 pass, including the new real-Tk test `test_v401_motion_note.py`.

## 2026-12-16 — NetScout 4.0.0 "Network Intelligence"

**Branch:** `netscout-4.0`, taken from `v3.0.0`. A full backup was made first:
`backup/netscout-3.0.0-full.tgz`. All work happened in phases. Each phase was committed only once the
complete suite passed.

| Commit | Phase | Tests |
|---|---|---|
| Foundation + Phase 1 | `netscout_intel` store and migrations; ranges, scope, jobs, identity, observations; SUBNETS & SCOPE | 227 |
| Phase 3 + Phase 2 | evidence ledger and corrections, DEVICE IDENTITY; read-only SNMP collector and fake agent, SWITCHES & PORTS | 255 |
| Phase 6 + Phase 4 | Observatory and PERFORMANCE; baselines, anomaly lifecycle and ANOMALIES | 277 |
| Phases 5, 7, 8, 10 + 9 | vuln intel 2.0, playbooks, reports (own PDF writer), data care; dashboard; Fleet proposal | 307 |
| Release | 4.0.0 everywhere: packaging on all OSes, docs, PDFs, editions, dev kit | 307 |

**Decisions**

- **Order:** Phase 10's store and migrations came first, Phase 3 before Phase 2, Phase 6 before Phase 4.
  In each case the later phase needs what the earlier one produces: identity before ports, measurements
  before baselines.
- **One SQLite store** (`~/.netscout_intel.db`), changed only by numbered migrations through the engine's
  `db_migrate`. While building it, a real `db_migrate` bug turned up: DDL inside a step wasn't
  transactional. It's fixed and has a regression test.
- **Observations vs inferences** live in separate tables. Corrections are a third table and never touch
  either.
- **SNMP:** the read-only collector reuses the engine's signed SNMPv3 session, adding GETBULK. v1/v2c
  communities are sealed with the existing `_secret_seal` (DPAPI / Keychain / Secret Service). There's no
  new crypto.
- **Monitors run in-process while the app is open.** A system service would be a separate install
  surface per OS; it's deferred.
- **Reports use a small stdlib PDF writer.** ReportLab and similar would break the standard-library-only
  rule. PDFs are validated with qpdf and pypdf in tests.
- **Fleet stays a proposal.** The spec forbids remote command execution, and an "up only" design is
  documented instead.

**Not done (and why):** SNMPv3 authPriv (no stdlib AES/DES); Cisco community@vlan forwarding tables;
monitors as a system service; scheduled/e-mailed reports; authenticated software inventory over
SSH/WinRM; DHCP fingerprinting (needs capture on the DHCP path). All of these are listed in the release
notes' feature matrix.

## 2026-12-15 — NetScout 3.0.0 "Reaper Evolution"

- **Audit first.** I read the real code paths before changing them:
    - the template → `build_gui.py` pipeline;
    - the per-tab queue/poll architecture;
    - the Reaper assets pipeline (SVG → Playwright layers → `SkullStage`), whose only input was `set_mode()`;
    - the 2.0 dashboard and the static hub-and-spoke map.

  The 2.0.0 state is committed and tagged `v2.0.0`. All 3.0 work is on the `netscout-3.0` branch, one commit
  per phase, with a full tarball backup.
- **Fonts.** Inter + JetBrains Mono are registered per process, using a different call on each OS.
    - On Linux, registration was verified at the fontconfig level. This machine's Tk has no Xft, so it can't
    render them; the fallback path is verified instead.
    - The Windows and macOS paths still need real hardware.
- **Reaper.** States change only on real events:
    - `run_tool` / `finish` (complete / stopped / failed — "failed" is a new `failed` queue message from `_guard`);
    - `alert` queue messages;
    - incident `set_status` / `containment_progress` / `close` — only when they return ok.

  Unseen alert badges keep THREAT up. Explicit base states hold until the background picture changes
  (`set_idle_base` only acts on a change). A real-Tk test caught that.
- **Dashboard.** `dashboard_security()` returns None for anything with no record, so nothing is shown as a
  measured zero.
- **Topology.** The edges come only from `topo_model()`: device → hub.
    - 2.0's test contract kept: plain wheel scrolls, hub hit radius > 17, `topo_nodes` for hit-testing.
    - Zoom moved to Ctrl+wheel.
- **Tests:** 193 pytest tests pass (three new 3.0 scripts with 123 checks + one real-Tk script). CPU with
  the Reaper idle at 25 fps is about 6 % of one core under Xvfb.

## Phase 0 — Audit + hardening (2026-12-10) — IN PROGRESS

**Done**

- Full source audit of `netscout.py` (14,983 lines, stdlib-only) and `gui_template.py`. See `SECURITY_AUDIT.md`.
- Inventoried existing security/admin functions; mapped the 2.0 spec onto what already exists (~40% has roots: Guardian, audit log, risk/threat scoring, vuln_scan, SNMP, email+webhook alerts).
- Identified weaknesses (S1 plaintext cred fallback off Windows, S2 audit log not hash-chained, S3 SNMP v1/v2c only, S4 no scan-scope/authz gate, S5 banner-based vuln hints) and the hard constraints (C1 SNMPv3 priv needs crypto not in stdlib; C2 NVD/KEV need egress + cache; C3 defensive-only/passive; C4 keep 1.6.0 working).
- Produced the phased plan and a recommended sequencing (Phase 0 → 1 → 4 → decide 2/5).

**Decisions received:** all phases approved; SNMPv3 **auth-only** (stay stdlib-only); CVE data **online + offline cache**.

**Done — hardening item 1 of 3: tamper-evident audit log (resolves S2).**

- `audit_log` now seals each record with SHA-256 and chains it to the previous one (under the write lock, so concurrent writers can't fork the chain).
- New `audit_verify()` → (ok, message, sealed, legacy): detects and pinpoints any edit/insert/delete of a sealed record; tolerant of pre-2.0 unsealed records and of log rotation.
- GUI: **VERIFY INTEGRITY** button + integrity banner in the ACTION LOG.
- New test `test_v20_audit_chain.py` (clean-verify, edit, middle-delete, forged-insert, legacy mix, rotation continuity). Full suite re-run.
- Documented limit: a pure chain can't detect removal of the *newest* record(s) (no forward anchor); middle tampering — the realistic case — is caught. A future item can anchor the latest hash externally (e.g. in the Guardian e-mail).

**Next in Phase 0:** OS secret stores (macOS Keychain / Linux Secret Service) replacing the silent plaintext fallback (S1); centralized network-input validation (S5 groundwork); seed `core/ security/ storage/` adapter seams.

**Regression guard:** full 82-file suite must stay green at the end of every phase.

**Outstanding decisions:** see `SECURITY_AUDIT.md` §9.


## Phase 1 — Security Core (2026-12-10) — IN PROGRESS

**Done**

- `Finding` class: structured finding, independent severity/confidence, confidence tiers (confirmed/suspected/unverified/informational), stable dedup id, dict round-trip.
- `SecurityEventManager`: ingest + dedup (first_seen kept, last_seen advanced, evidence unioned, confidence raised; resolved→reopen, suppressed stays), durable JSON persistence, `query`, `set_status` (audited + sealed), `summary`, `correlate` (by asset).
- `AuthorizationManager`: viewer/operator/admin, `require(action)` gate, denials audited, role persisted.
- `ScanScopeManager`: explicit CIDR scopes with validation; auto = local subnet(s); `check`/`in_scope` refuse out-of-scope.
- Phase 0 S1 part 1: `security_backend()` + `credentials_secure()`; GUI surfaces how passwords are protected (non-silent fallback).
- New tests `test_v20_security_core.py` (Finding, dedup, query, status, correlation, authz, scope, backend detection). Full suite re-run.

**Next**

- Phase 1 cont.: wire existing detectors (Guardian changes, Security Audit, vuln_scan) to EMIT Findings into the EventManager; gate scan/power with ScanScope + Authorization.
- Phase 0 S1 part 2: Keychain / Secret Service write-integration with migration.
- Then Phase 2 (NVD/CVE/KEV intelligence, online + offline cache).

**Regression:** full suite green at each step.


## Phase 1 (cont.) — Findings pipeline + Security Overview (2026-12-14) — IN PROGRESS

**Done**

- `findings_from_audit()` + `assess_network()`: the existing (tested) `security_audit` is now the first detector feeding the structured Finding store; confidence gradient keeps guesses from reading as confirmed (observed port 92 → confirmed; banner vuln 65 → suspected; default-password 40 → unverified).
- GUI **SECURITY OVERVIEW** (`w_secops`): posture grade/score, severity counts, open findings worst-first with confidence tiers, asset correlation, audit-integrity/role/scope context, EXPORT. Registered in TOOLS, the SECURITY sidebar group, and dispatch; `SecurityEventManager` / `AuthorizationManager` / `ScanScopeManager` instantiated on the App.
- New tests `test_v20_security_core.py` (emitters) and `test_v20_secops_gui.py` (the screen renders, feeds the store, dedups on re-run, exports). Full suite re-run.

**Next**

- Wire Guardian changes + firewall/ARP extras into the same pipeline (more detectors → more findings).
- Gate the scan/power entry points through `ScanScopeManager` + `AuthorizationManager`.
- Phase 2: NVD/CVE/CISA-KEV intelligence (online + offline cache) → raises vuln findings' confidence from "suspected" to CVE-backed.


## Phase 1 (cont.) — detectors + gates (2026-12-14) — DONE
- `_audit_extras` shared by SECURITY AUDIT and SECURITY OVERVIEW (ARP/gateway integrity + local firewall); SECURITY AUDIT ingests into the finding store.
- `_power_gate`: role (admin) + scope (local network or explicit CIDRs) before power off / restart / cancel / bulk / IPMI; refusals explained + audited. Scope steps aside only when no network is known and none is configured.
- ROLE selector on SECURITY OVERVIEW (`set_role`, audited).
- New `test_v20_gates_gui.py`. Full suite 86/86.
- Phase 1 complete. **Next: Phase 2 — NVD/CVE/CISA-KEV intelligence (online + offline cache).**

## Phase 2 — Vulnerability Intelligence (2026-12-14) — DONE
- Engine (`netscout.py`): `SOFTWARE_PATTERNS`, `version_cmp` / `version_in_range` (mixed numeric/alpha tokens,
  so p-releases and letters never raise), `software_from_banner`, `software_inventory`, `collect_banners`,
  `vuln_fetch` (fresh cache -> online -> stale cache -> none), `kev_catalog`, `nvd_product_cves`
  (`virtualMatchString`, one fetch per product serves every version), `parse_nvd`, `cve_matches`,
  `vuln_findings_for_device`, `cve_assess`, `vuln_intel_status`, `vuln_import_feed`.
  `SecurityEventManager.verify()` + per-finding `history`.
- Design decision: match versions **locally** against NVD ranges instead of asking NVD per version, so the
  cache works offline for any version and the NVD rate limit is a non-issue.
- Design decision: a banner-derived match is capped at *suspected* (spec §5). *Confirmed* only via VERIFY.
- GUI (`gui_template.py`): CVE step inside `w_secops`, status line, numbered findings, VERIFY FINDING /
  UPDATE CVE DATA / IMPORT FEED buttons (verdicts gated by role `acknowledge`).
- Tests: `test_v20_vulnintel.py` (a local fake NVD + CISA server: online, cache, stale fallback, ranges, KEV,
  tiers, dedup, verdicts, offline, import — 30 checks) and `test_v20_vulnintel_gui.py`. The older secops tests
  are pinned offline. Full suite **88/88**.
- Limits (honest): product coverage is the 10 patterns above (extendable in `SOFTWARE_PATTERNS`); no
  authenticated (credentialed) version checks yet, so nothing is auto-confirmed; vendor advisories beyond
  NVD/KEV are not pulled. A real `cisa.gov` / `nvd.nist.gov` fetch could not be exercised from this build
  environment (network blocked) — the online path is tested against a local HTTP server with the same JSON
  formats.

## Phase 3 — Incident Response Center (2026-12-14) — DONE
- Engine: `INCIDENTS_FILE`, `EVIDENCE_DIR`, `INCIDENT_STATUSES`, `CONTAINMENT_STATES`, `findings_from_guardian`,
  `IncidentResponseManager` (create / open_from_findings / link_findings / suggest / note / assign /
  set_severity / set_status / remediation / add_evidence / collect_evidence / verify_evidence /
  request_containment / decide_containment / containment_progress / verify_closure / close / reopen /
  summary / report).
- GUI: INCIDENT CENTER tool (40 tools now) with NEW INCIDENT, SELECT, NOTE, OWNER, STATUS, EVIDENCE,
  REMEDIATION, CONTAINMENT, CLOSE, REOPEN and EXPORT. The Guardian loop now feeds the finding store.
- Design decision: containment is **recorded and gated, not executed** by the Incident Center. Executing it
  from here would add a second, less-guarded path to power and port actions. The existing tools already
  enforce credentials, role and scope.
- Design decision: closing requires recorded recovery for anything applied, so a device can't be forgotten
  in an isolated state when the case is closed.
- Bug caught by tests: `AuthorizationManager.allows()` takes a role, not an action. The override path now
  asks `allows("admin")`.
- Tests: `test_v20_incidents.py` (engine, 44 checks) and `test_v20_incidents_gui.py` (every button, through
  stubbed dialogs). 4 older tests bumped to 40 tools. Full suite **90/90**.
- Limits (honest): one-person role model (the approver can be the requester, since NetScout has no
  multi-user accounts yet). Evidence hashes detect changes but aren't signed. Containment execution stays
  manual by design.

## Phase 4 — Advanced Guardian (2026-12-14) — DONE
- Engine: `GuardianState` (learn / seed_from_history / escalate / record_pass), `guardian_insights`,
  `network_config_snapshot`, `network_config_drift`, `network_anomalies`, `correlate_events`,
  `guardian_health`, `guardian_analyze`, plus helpers `_mac_is_random`, `_gkey`, `_gev`.
- GUI: BACKGROUND WATCH calls `_guardian_advanced` after the classic `_guardian_pass`. Dispatch now only sends
  what escalation marks as new, escalated or stale, health lines are logged after each pass, and there's a
  menu item *Guardian health check*. The classic per-pass list no longer repeats the explained insights.
- Design decision: a separate long-term profile instead of raising HISTORY_MAX. Full snapshots × months
  would grow without limit; counters stay small (caps: 16 IPs per device, 8 holders per IP, 500 counts).
- Design decision: insights fire on the first pass a change appears, and the profile then learns it. What
  persists (e.g. a service staying down) is what escalates.
- Bugs caught by tests: (1) an unknown device taking over a known address was skipped before the takeover
  check ran; (2) the correlation port parser tripped on the "(s)" in "port(s)"; (3) the "usually open"
  bar of 80% let a young profile accept an outage after 2 passes. It's now 60%.
- Tests: `test_v20_guardian_adv.py` (engine, simulated week of history) and `test_v20_guardian_gui.py`
  (11 real watch passes end to end). Full suite **92/92**.
- Limits (honest): service banners aren't kept in snapshots, so a version change on the same port isn't
  detected as drift yet (Phase 2's CVE scan covers versions). The router-MAC check uses this PC's ARP table.
  Statistics need about 5 passes before they say anything.

## Phase 5 — Network Infrastructure Security (2026-12-15) — DONE
- Engine: SNMPV3_AUTH, snmpv3_password_to_key / snmpv3_localize_key, _snmpv3_message / _snmpv3_parse,
  SNMPv3Session (discover / request / get / walk), snmp_walk_raw, vlan_inventory / vlan_findings / _portlist,
  netsec_config_load/save, snmpv3_set_login / snmpv3_session_for, segmentation_check, firewall_review_* (windows /
  iptables / ufw / macos) + firewall_review, dhcp_findings, ap_findings / _ssid_lookalike, dns_anomalies,
  netsec_assess. `import hmac` added (stdlib).
- GUI: NETWORK SECURITY tool (SECURITY group). Its scan forces port/vendor/deep flags like Security Overview.
- Design: authNoPriv only (the user's decision: stay stdlib-only). Every reply's HMAC is verified, not just
  sent. Segmentation probes are scope-gated and capped per zone. The Windows firewall is read through
  PowerShell objects, not `netsh` text (that text is translated in German, French etc. Windows).
- Bugs found: (1) `_ber_int` negative request IDs (pre-existing, affected v1/v2c too); (2) finding titles with
  counts broke deduplication; (3) Wi-Fi records without a `risk` field skipped the consistency check;
  (4) `test_v160_gui.py` used a fixed date that fell out of the 30-day dashboard window on 2026-12-15. It now
  uses relative dates.
- Tests: test_v20_netsec.py (RFC vectors, a fake SNMPv3 switch with independent HMAC, 60 complete walks,
  parsers, DHCP/Wi-Fi/DNS, full assessment) and test_v20_netsec_gui.py. Full suite **94/94**.
- Installers + editions (same day): see CHANGELOG. The Linux installer and the Linux/Mac remote-power setup
  ran for real in this environment (offline). The Windows PowerShell step and the macOS installer couldn't be
  run here (no Windows / macOS); they were checked by syntax and logic only.
- Limits: no authPriv (encryption); segmentation is tested from this PC's position only; the Linux firewall
  review needs root; DNS checks rely on the canary names keeping their well-known addresses.

## Phase 6 — Threat Hunting (2026-12-15) — DONE
- Engine: FlowStore (SQLite flows, events, dns; WAL, 0600, prune), _flow_direction, flows_from_capture
  (scope filter), parse_netstat_ano / parse_ss / parse_lsof, connection_table, flows_from_connections,
  hunt_beacons / hunt_fanout / hunt_portscan / hunt_risky_outbound / hunt_plaintext / hunt_dns / hunt_volume,
  threat_hunt, flow_history, hunt_config_load/save.
- Design: it reuses the existing receive-only capture and its metadata-only records. Without admin rights it
  falls back to this PC's own connection table, which also names the program. Beacon timing uses the
  coefficient of variation of the intervals (≤ 0.15, 10 s–1 h), and chatty-by-design ports are ignored.
- Test note: the documentation address ranges (203.0.113/24, 198.51.100/24) count as *private* in Python's
  ipaddress module, so the tests use public-style addresses.
- Tests: test_v20_hunt.py (should-flag and should-not-flag cases for every hunt) and
  test_v20_hunt_gui.py. Limits: no GeoIP (offline); encrypted DNS (DoH) can't be seen; beaconing needs about
  10 minutes of regular connections to show up.

## Phase 7 — Security Posture & Compliance (2026-12-15) — DONE
- Engine: POSTURE_DOMAINS / POSTURE_ATTESTATIONS / COMPLIANCE_CONTROLS, posture_mark / posture_attest /
  posture_context / posture_assess (pure) / compliance_report / posture_run / posture_lines.
- Design: the score is a documented, linear deduction model (easy to explain line by line). Coverage and
  confidence are separate outputs. There's no overall score below 20 % coverage, so a single live check
  can't produce "100/100" (a test caught that case). CIS 12.2 requires zones to exist before it can pass
  (found on the screenshot). A broken control evaluator can't hide the others.
- Tests: test_v20_posture.py (the exact arithmetic, caps, weights, freshness, expiry, CIS mapping, marks
  written by the real assessments, history) and test_v20_posture_gui.py. Full suite **98/98**.

## Phase 8 — Security workspace, pytest, release preparation (2026-12-15) — DONE
- Engine: VERSION / EDITION, db_migrate + INVENTORY_MIGRATIONS (typed, inside the inventory module so the
  strict-typing gate still passes) + FLOW_MIGRATIONS, security_setting / apply_security_settings,
  threat_intel_summary, vuln_worklist (SLA), asset_security, security_assess_headless + CLI `secassess`,
  automation_schedule_command, evidence_index, netscout_data_files, security_backup. Real Keychain
  (ctypes / Security.framework) and Secret Service (secret-tool, stdin) storage, and credentials_secure()
  verified by a round trip.
- GUI: the six new workspace screens with their actions, the SECURITY group in spec order (Guardian moved in),
  the window title shows the version, and the built app accepts `secassess`.
- Regressions caught and fixed along the way: (1) start-up settings overrode the module default and
  re-enabled CVE downloads in tests, so a setting now applies only once saved; (2) the inventory migration
  first lived outside the strictly typed inventory module; (3) a test that faked Windows now also fakes a
  working DPAPI, because the honest self-test correctly reported a fake one as unusable; (4) a GUI check
  written with `or True` was replaced by a real assertion.
- pytest: 190 passed (unit 35, integration 8, security 13, migration 7, credentials 9, platform 19,
  regression 99). Legacy runner: 99/99. `secassess` was run for real (exit 0, audited, the log verifies).
- Not verifiable here: real Windows (PowerShell Python step, DPAPI), real macOS (installer, Keychain via
  ctypes), real switch hardware for SNMPv3. All are documented as such in the release notes.
