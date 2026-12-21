# NetScout 4.1.0 — The Reaper wakes up, Guardian keeps watch

**Released:** 17 December 2026 · **Platforms:** Windows, macOS, Linux · **Editions:** Company and GitHub

4.1 does two big things. First, the Reaper becomes a real animated character: every tool has its own
choreography, and he reacts to what NetScout actually finds. Second, NetScout gets a background service that
keeps monitoring while the app is closed, so Guardian can keep watch around the clock.

It's the same 58 tools, plus new buttons in the 4.0 workspaces. Your data is upgraded automatically: the
store moves to schema v8, and a backup is taken first.

![The Reaper's per-tool choreography: eight tools, eight different ways of working](../../screenshots/reaper-4.1-tools.png)

## Highlights

- **The Reaper.**
    - A new animation engine moves every body part separately on springs: hood, skull, jaw, eyes, arm,
      hand, scythe, robe.
    - Each of the 58 tools has its own multi-stage choreography.
    - He reacts to 18 kinds of real events and has 24 idle behaviours, including rare ones.
    - Choose *calm / normal / lively* in the View menu. Reduced motion is still respected.
- **Icons** are redrawn pixel by pixel for 16–24 px, so the Reaper stays readable in the taskbar and file
  lists.
- **SNMPv3 encryption.** authPriv with AES-128 (RFC 3826). An encrypted login is never downgraded to plain
  text. DES is refused, with the reason.
- **Switch history.** Per-VLAN forwarding tables, a history for each port (link, admin, speed, new and
  moving MACs), and a MAC-table analysis.
- **Device identity** now also uses each device's SSH greeting, web server, TLS certificate and DHCP
  request. DHCP LISTEN only listens.
- **Vulnerabilities say what to do.**
    - WHAT TO DO gives each step with its source: CISA's required action, the NVD's fixed version, the vendor
      advisory, the end-of-life date.
    - The vendor advisory links come from the NVD.
    - End-of-life dates can be downloaded from endoflife.date.
- **Guardian.**
    - Outages are flagged as soon as 5 checks in a row fail.
    - It flags unusual DNS failure rates, failures that come and go through the day, and slow steady
      slowdowns.
    - It catches configuration changes: this PC's DNS servers, switch firmware and VLANs, and risky ports
      opening for the first time.
    - New FALSE POSITIVE and CHANGES buttons.
- **Background service.** Monitors, analysis, switch polls, backups and scheduled reports keep running with
  the app closed. It only reads, and it opens no network port.
- **Incidents** get assigned actions. Disruptive ones need an ADMIN approval, and done ones are verified.
- **Reports.**
    - A new report, THEN AND NOW, compares this period with the one before.
    - Reports can be scheduled into a folder. Each run writes a new file, so nothing is overwritten.
- **Data.** Every restore is checked table by table. If it doesn't match, your previous data is put back.

![ANOMALIES with 4.1's new findings: a DNS server change, DNS lookups failing 1 in 3, a latency that has been creeping up for two weeks, a switch firmware and VLAN change](../../screenshots/anomalies-4.1.png)

*ANOMALIES with demo data: a DNS server change behind the same router, DNS lookups failing 1 in 3, latency
creeping up for two weeks, and a switch whose firmware and VLANs changed.*

## The Reaper (Phases 2–4)

The Reaper was a set of fixed poses. Now he is assembled from 19 body channels, and each one moves on its
own spring:

| Channel | Moves |
|---|---|
| float, drift, lean | the whole figure: hovering, swaying, leaning in |
| yaw, pitch, roll | the skull turning, nodding and tilting |
| gaze x/y, eye, blink, jaw | where he looks, the glow of his eyes, blinking, the jaw |
| hood x/y | the hood following the head |
| arm, hand, scythe | the scythe arm, the left hand, the blade |
| robe | the hem swaying |
| glow, grey | how strongly his eyes burn, and how drained he looks after an error |

- **One choreography per tool.** There are 16 motifs: sweep, track, skyward, stream, route, guard, watch,
  read, survey, listen, vigil, interrogate, measure, work, trace and count. Each tool gets a motif plus its
  own entry, exit, secondary behaviour, effects, tempo and reactions.
    - DEVICE SCAN sweeps the room. PORT SCAN taps target after target. TRACEROUTE follows the **real** hops,
      and a timeout makes him flinch.
    - A tool added in the future gets its own choreography automatically.
- **Real events only.** He reacts to 18 event kinds that NetScout actually produces: security alert, a
  vulnerability, an incident opened or resolved, a failed operation, a database error, a lost connection, a
  device found or gone, a risky port, a scan starting, progressing or finishing, a tool opened or closed, a
  backup done or failed, and a report saved.
    - He never invents an event. An unknown kind is refused.
- **A priority manager.** A security alert interrupts anything. Smaller news waits its turn and is dropped
  if it goes stale. A quiet app lets him idle.
- **Idle.** 24 behaviours, with cooldowns, no repeats, and rare surprises such as a blade glint or an ember
  sigh. When nobody touches the app he gets calmer, then goes into a dormant watch, and wakes when you
  come back.
- **Effects.** Embers, ash, sparks, rings, trails and glints, drawn from one bounded pool of 72 particles,
  plus a light shaft and a layered shadow.
- **Smooth and cheap.**
    - Frames are drawn from fixed canvas item pools, so nothing is created per frame. A frame takes about
      1.7 ms.
    - The frame rate adapts: 60 / 45 / 30 / 24 / 15 per second, and 2 per second when the window is hidden.
- **Calm / normal / lively** in the View menu (remembered). *Reduce motion* still holds him still, with the
  note from 4.0.1.
- **Clean shutdown.** Closing the app cancels his animation loop.

## Icons (Phase 5)

- The Reaper icon is hand-hinted on a pixel grid for 16, 20, 22 and 24 px, so the skull, hood and scythe
  stay readable in the taskbar, Explorer and Finder lists.
- Rebuilt: the Windows `.ico` (10 sizes), the macOS `.icns` (every slot, including true 16 px and 32 px),
  and the Linux hicolor PNGs and window icons. The 32 px and larger artwork is unchanged.

## SNMPv3 encryption and switch intelligence (Phase 6)

- **authPriv with AES-128** (RFC 3826, CFB-128).
    - The privacy key is derived from the privacy password and localized with the authentication hash. The
      IV is the engine boots, time and a fresh salt.
    - The signature is checked **before** anything is decrypted.
    - The cipher is AES from FIPS-197 in pure Python, checked against the FIPS-197 and SP 800-38A test
      vectors. When Python's `cryptography` package happens to be installed, NetScout uses it instead.
- **Never downgraded.** If an agent answers an encrypted request in clear text, the reply is rejected:
  "a secure session is never downgraded".
- **DES is refused**, with the reason. It's broken; use AES on the switch.
- The privacy password is sealed separately in the OS secret store and never logged. `repr()` of a session
  shows no secret.
- **Per-VLAN forwarding tables.** On Cisco switches the MAC table is per VLAN: community@vlan for v1/v2c,
  context `vlan-N` for v3. The number of VLANs read is bounded.
- **Port history** (schema v8, `infra_port_events`). Link up/down, admin up/down, speed changes, new MACs
  and MACs moving between ports. Events are recorded from real polls only, never on the first poll, and
  kept 90 days.
- **MAC TABLE** analysis: which MACs are *confirmed* where and which are *inferred*, and MACs that flap
  between ports (2 or more moves in 24 h).
- **HISTORY**: a port's history, newest first.

## Fingerprinting and vulnerability intelligence (Phase 7)

- **Service evidence in the identity ledger.**
    - These sources add evidence to the type, vendor and OS verdicts: the SSH greeting (e.g. `OpenSSH_9.6p1
      Ubuntu`), the web server's header and page title, the names in the TLS certificate, and the DHCP
      request (vendor class, parameter list).
    - Each piece either supports a verdict or contradicts it, and the contradiction is shown.
    - OS families and vendor aliases are understood: "Ubuntu" agrees with "Unix-like", and "Routerboard.com"
      agrees with "MikroTik".
    - Service evidence alone never makes a verdict "high". A banner is a hint, not proof.
    - A TTL-only "Unix-like" can be refined to the OS the device names itself.
- **Scans keep the SSH greeting.** On port 22 only: one connect, one read.
- **DHCP LISTEN** in DEVICE IDENTITY.
    - It listens on UDP 67 for up to 10 minutes and never sends or answers a DHCP message.
    - It never shares the port with a real DHCP server on the same PC.
    - It adds evidence to devices NetScout already knows, matched by MAC. It never creates a device, and it
      never replaces a verdict between scans.
    - The next scan includes the stored request. It needs administrator / root rights.
- **WHAT TO DO** in VULN REMEDIATION > DETAILS. Each step names its source:
    - the CISA KEV required action;
    - the first fixed version from the NVD's affected range;
    - the vendor advisory or patch link from the NVD references (https only, best first);
    - the end-of-life line;
    - the banner caveat;
    - the reminder that a fix counts once a later ASSESS sees it.
- **Lifecycle download**: DATA > lifecycle fetches end-of-life dates from endoflife.date for the products
  NetScout has seen. It is online with an offline cache, and every miss is explained.
- Scanned SSH greetings now feed ASSESS too, as *possible* matches.

![The long view of a monitor: a steady rise over 15 days, and this week against last week](../../screenshots/observatory-trend-4.1.png)

## Guardian and Observatory (Phase 8)

- **Failing** now means half the window failed **or** 5 checks in a row failed.
    - An outage is a fact, so it's reported even while a new monitor's statistics are still learning.
    - The last error is shown.
- **An unusual failure rate** is measured against the monitor's own hourly history. Example: DNS lookups
  failing 1 in 3 when they normally never fail. DNS monitors say "DNS lookups".
- **Intermittent failures**: failures in many separate hours of the last day, when that isn't normal for
  the monitor. It recovers each time, so this is easy to miss.
- **Trends.**
    - A least-squares line runs through the daily medians, with its R². It's reported only when the rise is
      consistent (R² ≥ 0.6) and large (half again its start).
    - DETAILS shows the trend, and this week against last week (median, p95, availability).
    - Latency anomalies show the same hour last week as context.
- **Configuration drift** (new `drift.py`, change-only snapshots, bounded history). Missing data is never a
  change.
    - **This PC's DNS servers, per router.** Snapshots are keyed by the router's MAC, so carrying a laptop
      between networks isn't drift.
    - **A switch's firmware, name, location, VLANs and access-port VLANs**, read at every poll.
    - **A risky service open for the first time** (Telnet, RDP, SMB, VNC, databases…) on a device that had
      been port-scanned before.
    - A change stays open until a person has looked at it. CHANGES lists the history with exactly what
      changed.
- **FALSE POSITIVE** resolves an anomaly with a reason. If the same condition comes back within 30 days,
  it's recorded one confidence step lower. It is never hidden.

![The background service, running as its own process](../../screenshots/service-4.1.png)

## The background monitoring service (Phase 9)

`NetScout service run` is a separate process. In the app, it's PERFORMANCE > SERVICE.

- **What it runs:** the Observatory monitors, Guardian's analysis, due switch polls, the automatic backup
  and scheduled reports. Credible anomalies go out through your alert channels.
- **No port, no password.** The app and the service talk through your own data file: status, heartbeat
  and stop / reload requests. Nothing outside your user account can reach it.
- **Read-only.** Power, blocking and every other action stay in the app, behind your confirmation.
- **Safe to leave running.**
    - One instance per user. A stale lock left by a crash is taken over and logged.
    - It stops gracefully on request or on a signal.
    - A failing round is recorded and retried after 5 s, growing to 5 minutes.
    - It runs at low priority with a small worker pool, and its log is bounded.
- **Start at login** on each OS:
    - Linux: a systemd user unit.
    - macOS: a LaunchAgent.
    - Windows: a Task Scheduler task for your account, no admin needed.
- NetScout shows every file and command before it does anything, and audits the change.
- **Never measured twice.** While the service measures, the app doesn't start its own monitors.

![An incident with assigned actions: one verified, one disruptive and waiting for approval, one open](../../screenshots/incident-actions-4.1.png)

## Incidents and reports (Phase 10)

- **ACTIONS** in INCIDENT CENTER: what has to be done, by whom, by when.
    - A **disruptive** action needs an explicitly confirmed ADMIN approval before it can be marked done. A
      rejected one is cancelled.
    - "Done" needs a result. Verification needs a note, and a failed check reopens the action.
    - Overdue actions are listed. An incident can't close while an action is open or unverified.
- **THEN AND NOW**, the 11th report. It compares this period with the one before:
    - scans, devices seen, seen for the first time, and gone;
    - new anomalies, vulnerability records and verified fixes;
    - configuration changes and incidents;
    - every monitor's median and availability.
- It states its own limitations, e.g. fewer scans can mean fewer devices.
- **SCHEDULE** in REPORT CENTER. Any report, in any format, every N hours into a folder.
    - Each run writes a **new** file named after the time, so nothing is ever overwritten.
    - A failure is recorded on the schedule and retried within the hour.
    - The background service runs the schedules, or the app does while the service is off.

## Data management (Phase 11)

- **A restore is proven** before anything else touches it.
    - SQLite's integrity check must pass, and every table must hold exactly the backup's rows.
    - If either fails, your previous data is put back automatically, and the reason is logged.
- **An import accounts for every row**: inserted, duplicates, and tables this version doesn't have. It is
  integrity-checked.
- Restore and import wait until the background service is stopped.

## Bug sweep

Bugs found and fixed while building 4.1, each with a test:

- **The builds didn't include the new Reaper engine or the DHCP module.**
    - Without the engine, the Reaper would have been frozen.
    - Without the DHCP module, every 4.0 intelligence feature would have been switched off.
    - Every build script and installer now ships both, and `--selftest` fails a build without them (exit
      6).
- Two background threads (bulk shutdown and "Update CVE data") touched the window directly, which Tk
  doesn't allow. They now hand their result to the main window.
- Closing the app left its timers running. They are cancelled now.
- Command output in a German / Swiss Windows codepage could break firewall and remote-power calls. It's
  now decoded safely.
- The MAC vendor list was read in the Windows codepage, which garbled names like "Société".
- A quick progress-bar off/on could start a second animation loop.
- Five-digit ports ran into the SERVICE column of the port table.
- All 58 tools and 56 workspace buttons were also run in a real window. Nothing failed.

## Feature matrix

| Area | Status in 4.1.0 |
|---|---|
| Reaper animation engine, per-tool choreography, events, idle, intensity, reduced motion | **done** |
| Icon family (ICO, ICNS, Linux PNGs, window, taskbar sizes) | **done** |
| SNMPv3 authPriv AES-128 | **done** (DES refused by design) |
| Per-VLAN FDB, port history, MAC analysis | **done** (per-VLAN reading: Cisco-style community@vlan / context vlan-N) |
| SSH / HTTP / TLS / DHCP evidence | **done** |
| NVD references, recommendations, endoflife.date | **done** (endoflife.date for the products whose name there is known; others by import) |
| Failing streaks, failure rates, intermittent failures, trends, week-over-week | **done** |
| Configuration drift (DNS per router, switch config, first-seen risky services) | **done** |
| False-positive feedback | **done** |
| Background service + start at login on 3 OSes | **done** (tested on Linux; the macOS and Windows plans are generated and checked, but not run on those systems here) |
| Incident actions, approvals, verification | **done** |
| THEN AND NOW report, scheduled reports | **done** |
| Restore / import verification with rollback | **done** |
| Fleet | **proposal only** (extended: nodes, auth, telemetry, sync, lifecycle, updates) |

## What 4.1 doesn't do (the honest list)

- **The Reaper's fingers aren't animated** (the hand moves as one piece), and the shoulders are
  approximated by the arm and hood channels. A "distortion of the air" effect isn't possible in Tk's canvas.
- **Windows and macOS were not run here.** The background service's Task Scheduler and LaunchAgent plans
  are generated and checked by tests, and the selftest guards the builds. The first install on each OS is
  the real test.
- **DHCP LISTEN** only hears requests on this PC's own network segment, needs admin / root rights, and
  can't run on a PC that is itself a DHCP server.
- **A systemd user service** runs while you're logged in. To keep it running after logout, an administrator
  enables lingering (`loginctl enable-linger`). NetScout doesn't do that for you.
- **The 2.0 DHCP SERVER CHECK** still shares the DHCP client port during its few seconds of listening, as
  before. Only the new DHCP LISTEN refuses to share a port.
- **Configuration drift reads what SNMP exposes** (firmware string, name, location, VLANs, access-port
  VLANs), not a switch's full running configuration.

## Updating

Install 4.1.0 over 4.0.x the same way as before: the installers, the `.deb`, or the source files. **The
`netscout_reaper` folder must sit next to `netscout_gui.py`**, just like `netscout_intel`. The build
scripts check this.

On first start, the store is migrated to schema v8 (four new tables) after a backup. To keep monitoring with
the app closed, open PERFORMANCE > SERVICE.

## Tests

416 tests pass, and 1 is skipped: a cross-check against Python's `cryptography` package, which isn't
installed in the test interpreter. The AES code is also checked against the official FIPS-197 and SP 800-38A
test vectors. New in 4.1:

- `tests/test_v41_reaper.py`, `test_v410_reaper_gui.py` (real Tk)
- `tests/test_v41_snmp_priv.py`, `tests/test_v41_switch.py`
- `tests/test_v41_fingerprint.py`, `tests/test_v41_guardian.py`
- `tests/test_v41_service.py` (including a real independent process)
- `tests/test_v41_reports_incidents.py`, `tests/test_v41_datacare.py`, `tests/test_v41_sweep.py`
- `test_v410_intel_gui.py`, `test_v410_shutdown_gui.py` (real Tk)
