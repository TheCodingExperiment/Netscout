# NetScout 2.0 — Security Edition: Source Audit & Implementation Plan

**Audit date:** 2026-12-10
**Auditor:** architecture/security review of the existing NetScout codebase
**Subject:** `netscout.py` (engine) + `gui_template.py` → `netscout_gui.py` (GUI), v1.6.0 (unreleased)
**Purpose:** Phase 0 of the NetScout 2.0 upgrade — understand what exists before changing anything. No code was modified for this audit.

---

## 1. Method & scope

I read the engine and GUI, inventoried every networking/security/admin function, and checked credential handling, storage, logging, SNMP, dependencies, platform-specific code and unsafe patterns. Findings below are grounded in the actual code, not assumptions. Per the brief: **nothing is rewritten blindly, no working feature is removed, and the defensive-only identity is preserved.**

---

## 2. What NetScout is today (facts)

| Fact | Value |
|---|---|
| Engine size | `netscout.py` — **14,983 lines / 782 KB**, 606 functions, 2 classes |
| GUI size | `gui_template.py` — **7,413 lines** (builds `netscout_gui.py`) |
| Dependencies | **None beyond the Python standard library** (argparse, asyncio, sqlite3, ssl, hashlib, hmac, socket, struct, urllib, ipaddress, …) |
| Tests | **82 test files**, custom runner `run_all.py` (not pytest), run under Xvfb; all green |
| Unsafe execution | **0** uses of `eval` / `exec` / `shell=True`; 20 `subprocess` calls, all argv-list form |
| Tech debt markers | **0** TODO / FIXME / XXX |
| Storage | SQLite asset inventory + JSON config files, all under `~/.netscout_*`, written through a durable layer (temp + fsync + atomic rename + backup, file locks, corruption quarantine) |
| Credentials | SMTP + remote-power password sealed with **Windows DPAPI**; elsewhere stored as text in a `0600` file |

**Architecture:** a single-module procedural engine with a thin generated Tkinter GUI. Not layered, but **not spaghetti** — functions are cohesive and well-named, there's a durable-storage discipline, and the test coverage is unusually high for a project this size.

---

## 3. The 2.0 spec already has deep roots here

This is the most important finding: **NetScout 2.0 is ~40% an extension of code that already exists**, not a greenfield build. Mapping the spec to reality:

| 2.0 component (spec) | Already in the code | Gap to close |
|---|---|---|
| Guardian (advanced) | `guardian_baseline_*`, `guardian_changes`, `guardian_drift`, `guardian_record`, `guardian_timeline`, `guardian_trends`, `guardian_dispatch` | Formalize baselines, correlation, escalation, health checks |
| Audit integrity | `audit_log` (append-only, fsync, lock, rotation) + `audit_entries/lines/server` | **No SHA-256 hash chain yet** → add |
| Risk / posture | `risk_summary`, `threat_score`, `threat_lines`, `security_audit`, `security_header_report` | Turn into an explainable 0–100 posture model with coverage/confidence |
| Vulnerability intel | `vuln_scan`, `vuln_scan_lines` (heuristic/banner today) | Add NVD CVE / CPE / CISA KEV + confidence tiers |
| Network security | `snmp_*` (get/walk/set/enterprise/ports/find_mac), router/firewall/Wi-Fi tools | Add SNMPv3, VLAN/segmentation view, rogue DHCP/AP **detection** |
| Alerting | email (`smtp_*`, 37 refs) + **webhook** (13 refs) | Reuse for Teams/Slack + escalation |
| Credential mgmt | DPAPI sealer `_secret_seal/_open`, env overrides | Add macOS Keychain / Linux Secret Service; remove silent plaintext fallback |

So the "Security Core / Event Manager / Finding model" (Phase 1) is mostly **plumbing the existing detectors into one structured pipeline** — high value, moderate effort, low risk.

---

## 4. Strengths (keep these — do not regress)

1. **Zero-dependency, stdlib-only.** Huge for a security tool: nothing to supply-chain-attack, trivial to audit, runs anywhere. *This is a selling point; protect it.*
2. **Durable storage discipline** (fsync + atomic rename + backups + locks + corruption quarantine). Better than most hobby and some commercial tools.
3. **No unsafe execution** — no shell injection surface; all subprocess calls are argv lists; passwords go through env/DPAPI, never a command line.
4. **Defensive-only, credentialed-by-design power/switch actions** with an audit log.
5. **82 passing tests** — a real regression safety net for the migration.

---

## 5. Weaknesses & risks (what 2.0 should fix)

### Security
- **S1 — Plaintext credential fallback off Windows.** **PARTIAL (Phase 0):** `security_backend()`/`credentials_secure()` make the fallback non-silent (the GUI states how passwords are protected). Remaining: Keychain / Secret Service *write* integration + migration.
- **S2 — Audit log is not tamper-evident.** ~~Append-only + fsync, but no hash chain.~~ **RESOLVED (Phase 0):** SHA-256 hash chaining + `audit_verify()` + GUI VERIFY INTEGRITY. Middle edits/inserts/deletes detected; pre-2.0 lines tolerated; continuous across rotation.
- **S3 — SNMP is v1/v2c only**, community strings, `"public"` default present. Spec §3C/§9. *Fix: SNMPv3 (see constraint C1).*
- **S4 — No explicit scan-scope / authorization gate.** **ADDRESSED (Phase 1):** `AuthorizationManager` (viewer/operator/admin, gated + audited) and `ScanScopeManager` (explicit CIDR scopes, local-only by default) added. Next: route existing scan/power entry points through the gates.
- **S5 — Banner-based vuln hints** can over-claim. Spec §5 explicitly warns against this. *Fix: confirmed/suspected/unverified/N-A tiers + version confidence.*

### Architecture / maintainability
- **A1 — 15k-line monolith.** Hard for a team to work in parallel; the spec's `core/ security/ collectors/ …` split addresses this. **This migration is the single biggest risk** — see §7.
- **A2 — Custom test runner, not pytest.** Spec §11 wants pytest. *Plan: add pytest alongside; keep the 82 tests working.*
- **A3 — GUI is one 7.4k-line generated file.** A 12-tab Security workspace must not make it unmaintainable.

### None found
- No obvious injection, no `shell=True`, no hardcoded real secrets, no plaintext password on a command line.

---

## 6. Hard constraints & conflicts (must decide before building)

- **C1 — SNMPv3 privacy needs crypto the stdlib doesn't have.** SNMPv3 **auth** (HMAC-MD5/SHA) is fine in pure stdlib (`hmac`/`hashlib`). SNMPv3 **priv** (AES/DES encryption) is **not** — Python's stdlib has no AES/DES. Options: **(a)** ship SNMPv3 auth-only now, document priv as needing a dependency; **(b)** allow one vetted dependency (`pycryptodome`) for priv; **(c)** defer SNMPv3. *Recommendation: (a) now, revisit (b) later.*
- **C2 — NVD / CISA KEV need outbound HTTPS.** `nvd.nist.gov`, `cisa.gov`. Doable with `urllib` + a local offline cache (spec §5 asks for caching). But company networks and this build's egress allowlist may block it. *Plan: online refresh when allowed, otherwise ship a cached feed; never fail closed.*
- **C3 — Defensive-only is non-negotiable.** Rogue AP / rogue DHCP / anomaly items are **detection and reporting only** — no deauth, no active jamming, no countermeasures. "Containment" stays credentialed + explicit per-action approval + recovery safeguards (the spec already says this). Packet work stays **passive and within authorized scope**; NetScout has no raw traffic capture today and I will **not** add surveillance of other people's traffic — "traffic metadata" will come from SNMP counters / flow stats on gear you administer, not sniffing.
- **C4 — Keep v1.6.0 working throughout.** 2.0 is additive; the existing GUI and engine keep running during migration (adapters, not cuts).

---

## 7. "Must not break" inventory (regression guard)

Device scan & recognition; active neighbour discovery; printer/SNMP intel; POWER CONTROL (wake/confirm/stored-login/IPMI/WinRM); IP camera; Power Saver; switch tools (SNMP); Guardian monitoring + email/webhook; Security Audit / risk / threat views; audit log; durable storage + inventory; TLS/web grader; traceroute/ping/MTU/DNS tools; the exports; all 82 tests. **Every phase ends by running the full suite; a red suite blocks the phase.**

---

## 8. Proposed plan — adapted to NetScout's reality

Principle: **build the security layer *alongside* the monolith using adapters that wrap existing functions**, then point the GUI at it. Each phase ships, is tested, and leaves 1.6.0 working.

- **Phase 0 — Hardening (low risk, high value, mostly stdlib).** Hash-chained audit log + verify; remove silent plaintext cred fallback → Keychain/Secret Service with safe failure; centralize input validation for network responses. Seed `core/`, `security/`, `storage/` packages as thin adapters over existing code. *Ship first.*
- **Phase 1 — Security Core.** The structured **Finding** model (independent severity & confidence), **SecurityEventManager** (dedup + correlation), **AuthorizationManager** + **ScanScopeManager**. Wire existing detectors (Guardian, Security Audit, vuln_scan) to emit Findings.
- **Phase 2 — Vulnerability Intelligence.** NVD CVE + CPE + CISA KEV + offline cache; confirmed/suspected/unverified/N-A tiers; remediation + false-positive tracking (subject to C2). — **DONE 2026-12-14** (C2 decided: online + offline cache). Banner matches are capped at *suspected*; confirmation is a recorded admin verdict.
- **Phase 3 — Incident Response Center.** Incidents from correlated findings; evidence, timeline, ownership, closure; containment gated by approval + recovery. — **DONE 2026-12-14**: containment gated (ADMIN + mandatory recovery + explicit approval), recorded not executed; closure verified; evidence SHA-256 hashed.
- **Phase 4 — Advanced Guardian.** Historical baselines, drift, escalation, monitoring-health. — **DONE 2026-12-14**: long-term profile, drift, anomalies, correlation, escalation with notification de-duplication, health checks; unusual is never labelled malicious.
- **Phase 5 — Network Security.** SNMPv3 (auth-first, C1), VLAN/segmentation view, rogue DHCP/AP **detection**, DNS anomaly. — **DONE 2026-12-15**: SNMPv3 authNoPriv with reply-signature verification (RFC 3414 vectors pass), scope-gated segmentation probes, detection-only rogue DHCP/AP, DNS anomaly checks. Also fixed a pre-existing BER integer sign bug in all SNMP code.
- **Phase 6 — Threat Hunting.** Passive metadata/flow analysis within scope only (C3). — **DONE 2026-12-15**: metadata only, passive / receive-only capture, scope-filtered storage, owner-only flow DB with retention; leads are labelled suspected, never verdicts.
- **Phase 7 — Posture & Compliance.** Explainable 0–100 model, coverage & confidence shown separately. — **DONE 2026-12-15**: documented 0–100 model, coverage and confidence separate, no score below 20 % coverage, attestations audited and expiring, CIS v8 IG1 mapping labelled as a self-assessment.
- **Phase 8 — GUI Security workspace (12 views), pytest, release prep.** — **DONE 2026-12-15**.

**End of every phase:** summary, files created/changed, decisions, test results (honest), outstanding issues, regression risks — logged in `DEVELOPMENT_LOG.md`; findings/resolutions in this file; releases in `CHANGELOG.md`.

### Recommended sequencing (my honest advice)
Do **Phase 0 + Phase 1 first** — they are foundational, almost entirely stdlib, low-risk, and make everything after them clean. Then **Phase 4 (Guardian)** and a thin slice of **Phase 8** so there's visible UI value early. Treat **Phase 2 (NVD)** and **Phase 5 (SNMPv3)** as the two that need your decisions (C1/C2) before they start. This is a multi-session effort; I'd rather ship each phase solid than rush all eight.

---

## 9. Decisions I need from you

1. **SNMPv3 privacy (C1):** auth-only in pure stdlib now, or allow `pycryptodome` for encryption?
2. **CVE data (C2):** may NetScout fetch NVD/CISA online (with offline cache), or offline-cache only?
3. **Versioning:** 2.0 as a new line while 1.6.0 stays the stable build? (Recommended.)
4. **Sequencing:** go with my Phase 0 → 1 → 4 → (decide 2/5) order, or your own priority?
5. **pytest:** add pytest alongside the 82 existing tests (recommended), or convert them?

No code changes yet — this is the audit the brief asked for. On your go-ahead (and the two decisions), I start **Phase 0** and report back with files, tests and risks before touching Phase 1.

## Installers and remote-power setup (2026-12-15)
- The Windows Python step runs a downloaded installer only after `Get-AuthenticodeSignature` reports
  **Valid** with a Python Software Foundation subject. Anything else is deleted. HTTPS only, TLS 1.2.
- The macOS Python step requires `pkgutil --check-signature` showing "Developer ID Installer: Python Software
  Foundation" **and** `spctl -a -t install` acceptance (notarization).
- Linux never replaces the distribution's Python. pip installs are `--user` only (`~/.local`).
- Linux/Mac remote power: a dedicated account with **no password** (locked), key-only, key prefixed `restrict`,
  sudoers drop-in validated with `visudo -cf` before install (0440): `shutdown` and `killall shutdown` only.
  Verified here that `sudo -n cat /etc/shadow` as that account is refused. Option 7 / `--disable` removes the
  rule and the keys.

## Finding S7 (2026-12-15): credential storage over-claimed on macOS / Linux — FIXED
`credentials_secure()` reported "macOS Keychain" / "Secret Service" whenever the tool existed, but
`_secret_seal()` only sealed on Windows, so SMTP, power and SNMPv3 passwords were stored as typed (0600) on
macOS and Linux while the UI claimed otherwise. Resolution: real Keychain and Secret Service storage (no
password on any command line), one store entry per secret, the status decided by a store-and-read-back
self-test, a fallback that is reported as such, and old as-typed values migrated. Covered by
`tests/test_credentials.py` (9 tests, using a stand-in `secret-tool` that reads stdin like the real one).
Residual: the macOS Keychain path couldn't be executed in this environment.

## Data protection (2026-12-15)
- Schema changes are versioned; a database is backed up (`.pre-vN.bak`) before any upgrade; failed upgrades
  roll back and keep the version.
- BACK UP DATA writes all NetScout data with a SHA-256 manifest, verifies it before reporting success, and
  saves it owner-only. Saved secrets stay sealed by the OS store inside the backup.


## NetScout 4.0 security review (2026-12-16)

The new `netscout_intel` package was reviewed against the 4.0 spec's absolute rules.

| Rule | How 4.0 keeps it | Proof |
|---|---|---|
| Scan only configured / authorised ranges | Ranges are validated (private or inside SCOPE; refuses public, loopback, multicast, reserved, > /16). Every job shows its plan first and filters results to the range. | `test_v40_scope.py` (public refused, authorized scope, out-of-range results dropped) |
| Active and disruptive actions are explicit, bounded and audited | Range/job/monitor/switch changes are audited. There are time limits, row limits, a polite mode and a bounded worker pool. Playbook ACTION steps are approved by typing the target and are **performed by the operator**. | `test_v40_playbooks.py` replaces every disruptive engine function with a trap |
| Secrets never logged or shown | SNMPv3 logins reuse the sealed store. v1/v2c communities are sealed with DPAPI / Keychain / Secret Service (else the 0600 DB) and are absent from audit, UI, exports and reports. `repr()` of a walker hides them. | `test_v40_infra.py`, `test_v40_reports.py`, `test_v40_datacare.py` |
| No home-made crypto | Only HMAC (USM, as in 2.0) and SHA-256 manifests. Sealing uses the OS stores. | code review |
| Schema changes only by migration, with backup / rollback | `schema.py` v1–v7 through `db_migrate` (a backup before each step, an explicit transaction per step). Newer schemas are refused. | `test_v40_scope.py`, `test_v40_fingerprint.py` |
| No fake data or claims | Unknown stays unknown. *n/a*, *stale* and *unavailable* are distinct from zero or down. A banner is at most *possible*. EOL only from imported data. A fix only counts when observed. | the 4.0 test files |
| No auto-disconnect / firewall / switch change | The SNMP collector sends GET, GETNEXT and GETBULK only. Playbooks never call disruptive functions. | `test_v40_infra.py` (PDU tags), `test_v40_playbooks.py` |
| No remote command execution | Fleet is a proposal with an up-only protocol. Nothing listens for commands. | `FLEET_ARCHITECTURE.md` |
| Threat animation only for credible events | THREAT only for high-severity security anomalies with at least medium confidence. Performance never triggers it. | `test_v400_gui.py` |
| Report and export safety | HTML is escaped, CSV formula injection is neutralised, files are 0600, and there are no credentials. | `test_v40_reports.py`, `test_v40_vulns.py` |

**Residual risks:**

- SNMPv3 traffic is readable (authNoPriv).
- On Linux without libsecret, or macOS without the Keychain, a v2c community is protected only by the
  0600 database. CREDENTIALS SECURE says which applies.
- Backups contain the same sealed or 0600 secrets as the store. They're written 0600 in a 0700 folder.

## NetScout 4.1 security review (2026-12-17)

Reviewed against the 4.1 spec's rules.

| Rule | How 4.1 keeps it | Proof |
|---|---|---|
| Don't silently downgrade secure configurations | An encrypted (authPriv) SNMPv3 login only ever talks encrypted. A clear-text Response is rejected. An unreadable privacy secret makes the poll fail instead of running unencrypted. DES is refused. | `tests/test_v41_snmp_priv.py` |
| No home-made crypto | AES-128 is FIPS-197, checked against the official vectors (FIPS-197 C.1, SP 800-38A F.3.13/14) and 200 random cross-checks against `cryptography`. CFB-128 and the key localisation follow RFC 3826 exactly. `cryptography` is used when installed. No new scheme was invented. | `tests/test_v41_snmp_priv.py` |
| Secrets never logged or shown | The privacy password is sealed separately (`snmpv3priv:<ip>`). Only derived keys are kept in memory. `repr()` shows the security level, not secrets. Snapshots (drift) hold no credentials. Reports never contain them. | `tests/test_v41_snmp_priv.py`, `tests/test_v41_guardian.py` |
| Don't present uncertain fingerprints as confirmed | Service evidence is capped below "high" unless a strong signal of another kind backs it. Contradictions are recorded. DHCP never creates a device or replaces a verdict. | `tests/test_v41_fingerprint.py` |
| Don't claim a vulnerability from an uncertain banner | Scanned SSH greetings give *possible* matches only. WHAT TO DO begins with "confirm the version" for unverified records. | `tests/test_v41_fingerprint.py` |
| Don't label statistics as attacks | Failure rates, trends and intermittent failures are *performance* anomalies (never THREAT). DNS drift is worded "also what DNS hijacking looks like - possible explanations only". | `tests/test_v41_guardian.py` |
| Passive DHCP must not disturb the network | DHCP LISTEN only receives. It never sends, never answers, and never shares UDP 67 with a real DHCP server (no SO_REUSEADDR, so a busy port means "not here"). | `tests/test_v41_fingerprint.py` |
| Disruptive actions need explicit approval | Incident ACTIONS marked disruptive need an explicitly confirmed ADMIN approval before they can be done. Recording an action changes nothing on the network. The background service never runs power, block or switch-change code. | `tests/test_v41_reports_incidents.py`, `netscout_intel/service.py` |
| Secure local communication | The service has no socket and no port. Status and requests go through the user's own data file (0600). One instance per user (lock file + live pid). | `tests/test_v41_service.py` (including a real process) |
| Installing persistence only with consent | "Start at login" shows every file and command first and runs only after a yes (or `--yes` on the CLI). It is per user, with no administrator rights, and audited. | `tests/test_v41_service.py` |
| Never silently overwrite user data | A scheduled report always writes a new file. A restore is verified and rolled back if it doesn't match. An import counts every row. | `tests/test_v41_reports_incidents.py`, `tests/test_v41_datacare.py` |
| Never block the Tk main thread | Network and long work run in tool workers or background threads, which hand their results to the UI thread (the 4.1 sweep fixed two that didn't). | `tests/test_v41_sweep.py`, `test_v410_shutdown_gui.py` |
| Reaper never fakes events | Unknown event kinds are refused, and only real app events drive reactions. | `tests/test_v41_reaper.py`, `test_v410_reaper_gui.py` |

**Residual risks:**

- An SNMPv3 login that stays at authNoPriv (because the switch has no privacy configured) is still
  readable on the wire. The device list shows its security level.
- The Linux systemd *user* service stops at logout unless lingering is enabled by an administrator.
- The 2.0 DHCP SERVER CHECK still binds the DHCP client port with address reuse during its few seconds of
  listening. 4.1 leaves that existing behaviour unchanged (documented).


## 5.0 security review (2026-12-21)

| Rule | How 5.0 meets it | Test |
|---|---|---|
| No credential guessing | SNMP no longer tries "public"/"private" by itself. Only a typed community, or "public" after an explicit opt-in (audited). | `test_switch_xray.py`, `test_wifi_switch.py`, `test_v160_intel.py` |
| Probes never carry credentials | Every svcprobe request is checked for passwords and auth data. Redis INFO only without a password; SMB stops at the NTLM challenge. | `tests/test_v50_svcdetect.py::test_probes_never_carry_credentials` |
| No exploitation, no destructive tests | Probes only read: greeting, GET /, TLS handshake, negotiate, version.bind, SNMPv3 discovery. | `tests/test_v50_svcdetect.py` |
| Bounded load on targets | Up to 128 ports at once, 48 deep probes over all ports, connect and read timeouts, prompt cancel. | `test_cancel_stops_identification_quickly`, `test_deep_probes_run_side_by_side_with_the_same_outcome` |
| No invented identifications | Unknown stays unknown, versions come only from the answer, OS verdicts can be *conflicting*. | `tests/test_v50_svcdetect.py`, `tests/test_v50_osdetect.py`, `tests/eval_detection.py` |
| Schema changes are versioned | Migration v9 (topology tables) runs through the migration framework, which backs up first. | `tests/test_v50_topology.py`, `tests/test_migration.py` |
| Dependencies bounded | `bleak<4`, PyInstaller `>=6,<7`; the runtime is still the standard library only. | `test_ensure_bleak_wheel.py` |

**Residual risks (5.0):**

- **Passwords without an OS keyring.** On a system without a secret store (for example Linux without
  `secret-tool`), saved passwords are kept in an owner-only file (mode 0600) and are **not encrypted**. View ›
  What works on this computer… says so.
- **Unverified stack signatures.** Non-Linux TCP/IP stack signatures haven't been checked on real systems.
  They count for less and are labelled *unverified*.
