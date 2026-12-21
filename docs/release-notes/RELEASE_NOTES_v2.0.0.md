# NetScout 2.0.0 — Security Edition

NetScout grows from a network scanner into a **defensive security platform**, without removing or changing
any existing tool. Everything new is **read-only or passive**, works only inside your **authorized scope**,
and reports **how sure** it is separately from **how bad** a finding is. No new dependencies: still pure
Python standard library (Bluetooth via the optional `bleak`, as before).

## The Security workspace (sidebar → SECURITY, in this order)
1. **Security Overview**: posture grade, every finding worst-first with its confidence, correlations.
2. **Threat Intelligence**: the CVE feeds, NVD (CVE / CVSS / affected version ranges) and CISA KEV
   (actively exploited), online with an offline cache, import for air-gapped networks.
3. **Incident Center**: incidents from findings, with an owner, timeline, SHA-256-hashed evidence and
   remediation. Containment needs an ADMIN, a written recovery step and an explicit approval. Closing an
   incident is checked against all of this.
4. **Vulnerability Management**: a worklist with fix-by dates (actively exploited / critical 7 days, high 30,
   medium 90, low 180), OVERDUE flags, verdicts (confirmed / false positive / not applicable / resolved).
5. **Asset Security**: every known device with its open findings, a 0–100 device score and its incidents.
6. **Guardian** (Background Watch): a long-term network profile, config drift, anomalies, correlation,
   escalation without alert spam, and health checks on the monitoring itself.
7. **Network Security**: SNMPv3 switches and VLANs, segmentation tests between your zones, firewall policy
   review, rogue DHCP, rogue / look-alike Wi-Fi, DNS tampering.
8. **Threat Hunting**: traffic **metadata** (never contents) with a 90-day flow history. It looks for
   beaconing, lateral movement, port scans, risky outbound ports, plaintext logins, DNS tunnelling and
   bypass, and unusual uploads, and names the program behind this PC's connections.
9. **Posture & Compliance**: an explainable 0–100 score over 9 areas, with **coverage and confidence shown
   separately**, attestations, and a CIS Controls v8 (IG1) self-assessment.
10. **Automation**: `secassess`, a headless assessment for Task Scheduler / cron that alerts only on **new**
    high or critical findings.
11. **Evidence & Audit**: the hash-chained action log (verified on screen), all incident evidence with hash
    checks, and the attestations.
12. **Security Settings**: role (viewer / operator / admin), authorized scope, CVE online mode, password
    protection status, where the data lives, and a **verified backup** of all NetScout data.

## Installers for every OS, Company and GitHub versions
- Windows `NetScout-Setup.exe` (reaper artwork at 100 % and 200 %) can **install or update Python and bleak**.
  It only runs installers signed by the Python Software Foundation.
- Linux `install-netscout-linux.sh` (apt / dnf / zypper / pacman) and macOS `install-netscout-macos.command`
  (signed + notarized python.org packages) do the same in each platform's own way.
- Remote power setup for **Windows** machines and now **Linux and Mac** machines too
  (`netscout-remotepower-setup.sh`). It uses a password-less account that only your NetScout PC's key opens,
  and that account may run *only* `shutdown`.

## Fixes worth knowing about
- **SNMP:** request IDs were sometimes encoded as negative numbers (an old bug that affected every SNMP
  version), which made switch table reads stop early now and then.
- **Saved passwords on macOS and Linux:** NetScout said they were kept in the Keychain or Secret Service, but
  it stored them as typed. They're now really stored there, and the status is checked by an actual round trip
  so it can't over-claim again. Old as-typed SMTP passwords are moved into the store automatically.
- **Databases** now carry a schema version; any upgrade **backs the database up first**.

## Testing
- **pytest** (`python run_pytest.py`): 190 tests. Unit 35, integration 8, security 13, migration 7,
  credentials 9, platform 19, plus **regression: all 99 original check scripts** (about 2,900 checks over
  the engine and the GUI). Everything passes, and the real GUI launch is part of the suite.

## Known limits (honest)
- SNMPv3 is **authenticated, not encrypted** (that would need a crypto library). It's tested against the
  RFC 3414 test vectors and a simulated switch, not yet against real switch hardware.
- The Windows Python step and the macOS installer and Keychain code were written and reviewed but **not run
  on real Windows or macOS** in this build environment. The Linux installer and the Linux/Mac remote-power
  setup were run for real.
- Threat hunting sees metadata only; its findings are leads, not verdicts. Whole-network capture needs admin
  rights and sees what reaches this PC.
- The posture score is a self-assessment and the CIS mapping is an aid, not a certification.

## Upgrading
Install over 1.6.0. Settings, inventory, history and audit log are kept. The inventory database is backed up
(`.pre-v1.bak`) before its first schema-version upgrade, and an older unsealed audit log keeps verifying.
