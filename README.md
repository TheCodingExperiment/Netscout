<p align="center">
  <img src="screenshots/icon.png" alt="NetScout" width="110">
</p>

<h1 align="center">NetScout</h1>

<p align="center"><strong>A cross-platform network scanner and defensive security toolkit — in a single window, with no Python required to run it.</strong><br><em>5.0 · Detection Overhaul · Reaper &amp; Guardian · Network Intelligence · Security Edition</em></p>

<p align="center">
  <img src="https://img.shields.io/badge/license-AGPL%20v3-E01E37">
  <img src="https://img.shields.io/badge/version-5.0.0-E01E37">
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-333">
  <img src="https://img.shields.io/badge/python-stdlib%20only-3776AB">
  <img src="https://img.shields.io/badge/tools-58-E01E37">
  <img src="https://img.shields.io/badge/pytest-470%20passing-2ea44f">
  <img src="https://img.shields.io/badge/scope-defensive%20only-8A8F99">
</p>

<p align="center">
  <a href="https://github.com/TheCodingExperiment/Netscout/releases/latest"><strong>⬇ Download v5.0.0</strong></a> ·
  <a href="docs/USER_MANUAL.md">User manual</a> ·
  <a href="docs/DETECTION_AND_COMPATIBILITY.md">Detection &amp; compatibility</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="#install--run">Install</a>
</p>

<p align="center">
  <img src="screenshots/netscout-5.0.gif" alt="NetScout 5.0 identifying every open port of a test lab" width="880">
</p>

NetScout shows you every device on your network, what each one is, and whether anything looks wrong — then gives you the tools to look closer and keep it safe. It runs on **Windows, macOS and Linux**, is written in **pure Python standard library** (no third-party runtime dependencies), and ships as a **standalone app** that needs nothing installed on the machines you run it on.

> **Scope:** NetScout is a *defensive* tool for networks **you own or are authorised to administer** — your home, your company, your lab. It only ever acts through equipment you control, and it will not perform attacker techniques (see *Philosophy* below). Don't point it at networks that aren't yours.

---

## What's new in 5.0 — Detection overhaul

NetScout now identifies what runs on every open port and decides the operating system from all the evidence,
and it tells you how sure it is. Full notes are in the [5.0.0 release notes](docs/release-notes/RELEASE_NOTES_v5.0.0.md). The measurements, the methods
and the Windows / macOS / Linux matrix are in the [Detection and Compatibility](docs/DETECTION_AND_COMPATIBILITY.md) document ([PDF](docs/NetScout_Detection_and_Compatibility.pdf)).

![PORT SCAN in 5.0: product, version and how sure NetScout is, for every open port](screenshots/portscan-5.0.png)

| The OS verdict, with its evidence (`identify`) | What works on this computer |
|---|---|
| ![The OS verdict and its evidence](screenshots/identify-5.0.png) | ![What works on this computer](screenshots/platform-5.0.png) |

- **Service identification.** Safe, read-only probes on every open port: greeting, HTTP, TLS certificate,
  SMB2/NTLM, RDP, Redis, PostgreSQL, DNS (TCP and UDP) and SNMPv3. There are 91 fingerprints and two new
  columns, **PRODUCT / VERSION** and **IDENTIFIED** (confirmed / probable / assumed / unknown). An
  unidentified service stays *unknown*, and a version is shown only when the answer contains it. A service on
  an unexpected port is flagged.
- **One OS verdict with its evidence.** It weighs the TTL, the TCP/IP stack, banners, the SMB/NTLM build,
  device APIs and SNMP. The result is *identified / probable / conflicting / unknown*, and the version is
  never invented. Try `identify HOST` on the command line.
- **Real topology links.** LLDP/CDP links are *Confirmed*. Switch tables, the gateway, traceroutes and
  recorded traffic are *Inferred*. Traffic is drawn as communication, never as a cable. Port roles and
  snapshots are included.
- **SNMP stops guessing.** It uses only the community you type, or "public" if you switch it on in NETWORK
  SECURITY.
- **What works on this computer.** View › *What works on this computer…* lists each feature for Windows,
  macOS and Linux, and where it was tested.
- **Measured on the test lab:** precision 100% at every intensity, recall 100% at deep, and real server
  programs 6/6. Nmap wasn't available for a comparison.

## What's new in 4.1 — The Reaper wakes up, Guardian keeps watch

The same 58 tools, plus a Reaper who really works and a NetScout that keeps watch when its window is closed.
Full notes are in the [4.1.0 release notes](docs/release-notes/RELEASE_NOTES_v4.1.0.md) and the [Update Notes PDF](docs/NetScout_Update_Notes.pdf).

![The Reaper's per-tool choreography](screenshots/reaper-4.1-tools.png)

- **New in 4.1.1: more devices on screen.**
- **4.1.2:** SETTINGS opens a small Scan settings window beside the device list, so opening it no longer shrinks the table (also View › Scan settings… / Ctrl+,). F11 no longer renames the View menu's Reaper level.
    - DEVICE SCAN's set-once settings fold behind **SETTINGS ▾**.
    - **BIGGER TABLE ▴** (or Ctrl+B) gives the list the whole height.
    - The mouse wheel scrolls three rows a notch, touchpads included.
- **The Reaper, animated for real.**
    - Hood, skull, jaw, eyes, arm, hand, scythe and robe each move on springs.
    - Every tool has its own choreography: DEVICE SCAN sweeps the room, PORT SCAN taps target after target,
      TRACEROUTE follows the real hops.
    - He reacts only to real events (a new device, a risky port, an alert, a finished backup…), idles with
      24 behaviours, and goes calm when you're away.
    - *View ▾ › Reaper: calm / normal / lively*. Reduce motion is still respected.
- **Icons** hand-drawn for 16–24 px.
- **SNMPv3 encryption (AES-128)**, never downgraded; DES is refused. **Switch history**: port events, new and
  moving MACs, per-VLAN MAC tables, flapping MACs.
- **Smarter identity**: SSH greetings, web servers, TLS certificates and DHCP requests count as evidence.
  DHCP LISTEN only listens.
- **WHAT TO DO** for every vulnerability, each step with its source (CISA, NVD fixed version, vendor
  advisory, end of life). End-of-life dates can be downloaded from endoflife.date.
- **Guardian.**
    - An outage is flagged after 5 failed checks in a row.
    - It flags unusual DNS failure rates, on-and-off failures and slow steady slowdowns, and shows this week
      against last week.
    - It catches configuration changes: DNS servers, switch firmware and VLANs, and risky ports opening for
      the first time.
    - New FALSE POSITIVE and CHANGES buttons.
- **Background service** (PERFORMANCE › SERVICE). Monitors, analysis, switch polls, backups and scheduled
  reports keep running with the app closed.
    - It only reads, and it opens no network port.
    - It can start at login on Windows, macOS and Linux, always shown before it's set up.
- **Incident ACTIONS**: tasks with an owner and a due date. Disruptive ones need ADMIN approval, and done ones
  are verified.
- **THEN AND NOW** report (this period vs the one before) and **scheduled reports**. Each run writes a new
  file, so nothing is overwritten.
- **Verified restores**: if a restored database doesn't match its backup table for table, your previous data
  is put back.

| ANOMALIES — drift, failure rates, trends | Background service |
|---|---|
| ![Anomalies](screenshots/anomalies-4.1.png) | ![Service](screenshots/service-4.1.png) |

| Performance — the long view | Incident actions |
|---|---|
| ![Trend](screenshots/observatory-trend-4.1.png) | ![Actions](screenshots/incident-actions-4.1.png) |

*Screenshots use demo data.*

---

## What's new in 4.0 — Network Intelligence

NetScout 4.0 now covers your **whole** network, not just the subnet you're sitting on. It knows each
device by evidence, reads your switches, watches performance, learns what's normal, and follows a
vulnerability all the way to a **verified** fix. All 49 tools from 3.0 are unchanged, and nine new
workspaces bring the total to **58**. Full notes are in the [4.0.0 release notes](docs/release-notes/RELEASE_NOTES_v4.0.0.md) and the **Update Notes**
PDF.

- **Subnets & scope.**
    - Configure the ranges you're allowed to scan, each with its interface, polite mode and time limit.
    - Before anything is sent, NetScout shows the exact scope (addresses, interface, limits, overlaps) and
    waits for your OK. Public ranges are refused.
    - Each device is tracked by its MAC across subnets and interfaces. IP changes keep its history.
- **Device identity.**
    - Type, vendor, model, OS and name, each with a **confidence** and the evidence **for and against**.
    - With no evidence, it says *unknown*.
    - **CORRECT** overrides a verdict, with a reason, without erasing the evidence.
- **Switches & ports.**
    - **Read-only** SNMP. v3 is preferred and signed; v1/v2c are flagged insecure and their community is
    never shown.
    - Shows ports, speed, duplex, VLANs, traffic, errors, learned MACs, LLDP/CDP neighbours and PoE.
    - **FIND DEVICE** says where a device is plugged in: *confirmed* (LLDP/CDP), *inferred* (an edge port in
    the forwarding table), or *behind an uplink*.
- **Performance.**
    - Ping, gateway, DNS, TCP, HTTP(S) and switch-port monitors at their own intervals.
    - States are honest: *unavailable* and *stale* are not outages.
    - Correlation **hypotheses** are labelled as hypotheses.
- **Anomalies.**
    - Each monitor is compared with its own history, ideally the same hour on earlier weeks. Every verdict
    shows its numbers and sample size.
    - New monitors stay in LEARNING until there's enough history.
    - Anomalies can be acknowledged, investigated, suppressed with a reason, or resolved with a note.
- **Vuln remediation.**
    - CVEs are matched against NVD version ranges.
    - Each match is *confirmed* (an authenticated or operator-entered version), *possible* (a banner, not
    proof) or *unverified*.
    - CISA KEV entries are marked. End-of-life is shown only from data you import.
    - A fix counts only when a later check **sees** a fixed version.
- **Playbooks.**
    - Six guided responses. NetScout gathers the facts and verifies the outcome.
    - Every change to the network is yours: you approve it by typing the target, and failures stay visible.
- **Report center.** Ten reports as PDF, HTML, CSV or JSON, each stating scope, period, data freshness
  and limitations.
- **Data & backups.**
    - The database is backed up every day, and each backup is verified.
    - Restore asks you to type RESTORE, and backs up the current data first.
    - Integrity checks, repair, and export / import without credentials.

| Device identity — EXPLAIN | Switches & ports — PORTS |
|---|---|
| ![Device identity](screenshots/identity-4.0.png) | ![Switches and ports](screenshots/infra-4.0.png) |

| Performance | Vuln remediation |
|---|---|
| ![Performance](screenshots/observatory-4.0.png) | ![Vuln remediation](screenshots/remediation-4.0.png) |

A future **fleet view** is described as a proposal only, in [FLEET_ARCHITECTURE.md](docs/FLEET_ARCHITECTURE.md). Data would flow up
to a central view, no commands would ever come down, and there'd be no remote command execution.

---

## What's new in 3.0 — Reaper Evolution

NetScout 3.0 redesigns the whole interface and gives the Reaper real work to do. All 49 tools are still here,
in the same places (full notes: [3.0.0 release notes](docs/release-notes/RELEASE_NOTES_v3.0.0.md), or the [Update Notes PDF](docs/NetScout_Update_Notes.pdf)).

- **A sharper shell.**
    - Every tool has its own line icon.
    - **Ctrl+K** finds a tool by name, and sidebar sections fold away.
    - The open tab is lifted out of the strip.
    - A **workspace header** shows the run state (READY / RUNNING 00:12 / COMPLETE / FAILED) with a progress line.
    - New tabs show a helpful empty state.
    - The footer counts running tasks and failed runs.
    - **Inter** and **JetBrains Mono** ship with the app (OFL) and fall back to system fonts if needed.
- **The Reaper reacts to what really happens.**
    - It has eight states: idle, watching, scanning, investigating, **threat detected**, **threat
    neutralised**, success and error. Only real events trigger them: a run starting, finishing or failing,
    an alert, or an incident that was actually contained or closed.
    - States are ranked and held, so a threat is never hidden by a later "done".
    - It eases between states and makes small idle moves.
    - **Reduced motion** follows your OS setting or *View › Reduce motion*. Since 4.0.1 a note under the
    Reaper says when motion is off and why, and one click on it animates the Reaper again.
    - On small windows it shrinks to a compact head and never disappears.
- **Dashboard 3.0.**
    - A **Security status** panel shows findings, incidents, vulnerabilities past fix-by, the last posture
    score, the Guardian and threat intel. When NetScout has nothing on record, it says *"not assessed yet"*
    instead of showing a number.
    - A 28-day **monitoring calendar** shows the days the network was (and wasn't) scanned.
    - An actions timeline lists recent actions.
- **Topology 3.0.**
    - **Rings / Groups / Grid** layouts, grouped by **Type / Risk / Subnet**.
    - **Ctrl+wheel** zooms at the cursor, **right-drag** pans, and **dragging a node** pins it in place.
    - **Search** finds a device; **Enter** jumps to it.
    - **Expand** gives the map the whole window.
    - The only lines are device → gateway, because a scan can't see cabling, and the map says so.
- **A new icon set.** The reaper inside a crimson scope ring. It is used for the window, the taskbar, the
  `.ico` / `.icns` / PNG files, the installers and the splash.

| Dashboard 3.0 | Topology 3.0 (Groups layout) |
|---|---|
| ![Dashboard 3.0](screenshots/dashboard-3.0.png) | ![Topology 3.0](screenshots/topology-3.0.png) |

| The Reaper's states | Compact Reaper on a small window |
|---|---|
| ![Reaper states](screenshots/reaper-states-3.0.png) | ![Compact Reaper](screenshots/compact-3.0.png) |

---

## Security Edition (2.0) — what it added

**The Security workspace** (sidebar → SECURITY, in this order): **1** Security Overview · **2** Threat Intelligence · **3** Incident Center · **4** Vulnerability Management · **5** Asset Security · **6** Guardian · **7** Network Security · **8** Threat Hunting · **9** Posture & Compliance · **10** Automation (`secassess` for Task Scheduler / cron) · **11** Evidence & Audit · **12** Security Settings (role, authorized scope, verified data backup). See `RELEASE_NOTES_v2.0.0.md`.

NetScout's Security Edition turns the scanner into a defensive security platform. Everything below is **read-only or passive**, only touches networks inside your **authorized scope**, and every result says **how sure** it is (confirmed / suspected / unverified) separately from **how bad** it is.

- **Security Overview** — one screen with your posture grade, every finding worst-first with its confidence, the assets with the most problems, and correlations (e.g. *several issues on one device*). Findings are **deduplicated** across runs and never pile up.
- **Vulnerability intelligence** — software versions your devices announce are matched against the **NVD** (CVE + CVSS + affected version ranges) and **CISA's Known Exploited Vulnerabilities** catalog. Works **online with an offline cache**, never fails closed, and you can **import feed files** on air-gapped networks. A banner-based match is at most *suspected* — only an administrator's **VERIFY FINDING** verdict (confirmed / false positive / not applicable / resolved) makes it confirmed.
- **Incident Center** — turn findings into incidents and work them to a **verified closure**: owner, notes, timeline, **SHA-256-hashed evidence** (tampering is detected), remediation history. **Containment** needs ADMIN, a written **recovery step** and an explicit approval; closing checks that everything was handled and recovered.
- **Network Security** — managed switches over **SNMPv3** (authenticated, stdlib-only, checked against the RFC 3414 test vectors) with **VLAN visibility**, **segmentation testing** between zones you define, a **firewall policy review** (Windows, ufw/iptables, macOS), **rogue DHCP** and **rogue / look-alike Wi-Fi** detection, and **DNS tampering** checks. Rogue devices are reported, never attacked.
- **Advanced Guardian** — a long-term profile of your network (months, not hours): never-seen devices, services that appear or vanish, unusual hours, address takeovers, router/DNS/DHCP **configuration drift**, device-count anomalies, **correlated** changes, **escalation** for issues that persist (without re-alerting every pass) and **health checks** on the monitoring itself.
- **Threat Hunting** — listens **passively** to traffic *metadata* (never contents) — the packet capture when run as admin, otherwise this PC's own connections with the **program behind each one** — keeps a **90-day flow history**, and hunts for **regular check-ins (beaconing)**, **lateral movement**, **port scans**, **risky outbound ports** (IRC, Tor, SMB/RDP to the internet…), **plaintext logins**, **possible DNS tunnelling**, **DNS bypass** and **unusually large uploads**. Every lead explains what it means and the innocent explanations; known-good servers can be approved.
- **Posture & Compliance** — one **explainable 0–100 score** over nine areas (network, servers, devices, Wi-Fi, firewall, vulnerabilities, credentials, monitoring, backups) where **every lost point is listed**, with **coverage and confidence shown next to the score, never mixed into it** (unchecked areas aren't counted as perfect; too little checked = no score). **ATTEST** records what a scanner can't see (backups, MFA, training), and a **CIS Controls v8 (IG1) self-assessment** shows PASS / FAIL / not assessed with evidence.
- **Tamper-evident action log** — every record is hash-chained; **VERIFY INTEGRITY** shows whether anything was edited or removed.
- **Roles and scope** — VIEWER / OPERATOR / ADMIN gates on actions, and an authorized-scope list nothing is ever assessed outside of.
- **Installers for every OS** — Windows `NetScout-Setup.exe`, Linux `install-netscout-linux.sh`, macOS `install-netscout-macos.command`, each able to **install or update Python and Bluetooth support (bleak)**, plus **remote-power setup for Windows, Linux and Mac machines** (Company and GitHub versions).

---

## Highlights

- **58 tools** in one interface (49 since 3.0 + 9 network-intelligence workspaces in 4.0) — a **home dashboard**, a durable **asset inventory**, device discovery, WiFi/Bluetooth, monitoring, a one-click security audit, deep **server** and **vulnerability** scans, an **emailable weekly health report** and an **action audit log**, a passive packet inspector, credentialed **power control** and **power policy** (sleep-when-idle, after-hours shutdown, fleet deployment pack), and everyday network utilities (subnet calculator, DNS toolkit, website health).
- **Scans your whole site, not just one LAN** *(v1.5.0)* — sweep several subnets/VLANs in one run, each device tagged with the network it's on, and save the set as a reusable **scan profile** ("Server VLAN", "Guest WiFi").
- **Opens on a live dashboard, and never forgets a device** *(v1.6.0)* — every scan feeds a local **asset inventory** (SQLite, still zero-dependency), so the home screen shows your network's grade, devices, risks and **30-day trends**, and you can look up any device ever seen — its owner, every IP it's used, when it first appeared.
- **A new scan engine, several times faster** *(v1.6.0)* — ping, ARP, port checks and name lookups now run natively through the OS with every packet of a phase in flight at once (measured: a full 254-address scan **18.4 s → 3.7 s**, same results). Every device gets a **confidence score with the evidence behind it**, and **printers report their state, alerts and toner/ink levels**.
- **Devices introduce themselves** *(v1.6.0)* — NetScout asks devices in their own language: Chromecast, Roku, Sonos, Hue, Shelly, AirPlay, Samsung TV, Kasa and Ubiquiti answer with their exact model; Windows PCs reveal their **exact Windows version** (and Windows 10 / 7 end-of-support is flagged) without NetScout ever logging in; Apple model codes become real names (*iPhone 15 Pro Max*).
- **Power control that confirms, cameras with more** *(v1.6.0)* — WAKE UP waits until the machine really answers, POWER OFF / RESTART until it really went off or came back, **WAKE OFFLINE** wakes computers that are off (from the inventory), DELAY takes a time like **19:00**, and every button works on **several selected machines** at once. IP CAMERA finds the cameras on your network, shows model / firmware / clock, has **PTZ presets** on keys 1–9, **saves pictures**, and checks the camera's security.
- **Nothing you saved can get lost** *(v1.6.0)* — crash-safe all-or-nothing saves, automatic backups and self-repair of damaged files, cross-process locking, a self-checking inventory database, and the alert-mail password encrypted on Windows.
- **Pure standard library.** No `pip install` needed to run from source; Bluetooth is the only optional extra.
- **Truly standalone builds.** The packaged app bundles its own Python and Tcl/Tk — target machines need nothing installed. The build scripts *prove* it before they finish.
- **Cross-platform**, with per-OS backends that degrade gracefully when a feature isn't available on a given machine.
- **470 automated tests** across 140 test files covering the engine and the GUI — including processes killed mid-save and a simulated network driving the native engine end to end.
- **Switch X-ray.** Point it at a managed switch and read it (read-only SNMP): every port's **cable health** *and* a **port map** of which device is plugged into each port — named from your scan, with its VLAN — so you can see your whole switch at a glance and find exactly where a device lives.
- **Find it instantly.** A live **search box** filters the device table as you type — by IP, name, brand, vendor, type, even risk level — and a **PRIORITY** column ranks every device by a 0–100 threat score, so whatever needs your attention is already at the top.
- **24/7 Guardian.** Leave it running and NetScout watches over time: it diffs every scan into a plain-language **"what changed" feed** (new/departed devices, newly opened ports, rising risk), learns an approved **baseline** and flags drift from it, and pushes alerts to **desktop, e-mail, and Slack/Teams/Discord** — so you hear about it even with the app closed.
- **Honest by design.** Where a result is an estimate or a guess, it says so; where something can't be done safely, it explains why instead of faking it.

---

## Screenshots

| The Reaper: standing by, scanning, threat detected | Scan settings in their own window |
|---|---|
| ![The Reaper's states](screenshots/reaper-states-5.0.png) | ![Scan settings](screenshots/settings-4.1.2.png) |

| Data & backups | Security overview |
|---|---|
| ![Data and backups](screenshots/datahealth-5.0.png) | ![Security overview](screenshots/secops-5.0.png) |

All screenshots come from the real app (5.0, running against a local test lab). Every IP and MAC address is blurred.

---

## What it does

### Discovery & inventory
- **Device Scan** — every device on the network, with best-effort identification of type, brand and model (MAC vendor, hostnames, mDNS/Bonjour, **WS-Discovery**, UPnP, SNMP, open ports, TTL). Tells a **laptop from a desktop** and names the actual product line when the device reveals it — *XPS, Latitude, ThinkPad, IdeaPad, Legion, EliteBook, Pavilion, ROG, ZenBook, Aspire, Predator, MacBook, Surface, Galaxy Book, MateBook, Framework, LG gram, TERRA* and more, across Dell, HP, Lenovo, ASUS, Acer, MSI, Apple, Samsung, Huawei, Microsoft, Razer, Fujitsu and others — even from a bare model code (*FX506 → ASUS TUF*). It reports the **maker of the computer, not the maker of its Wi-Fi card**: a laptop with an Intel/Realtek/MediaTek card still reads "ASUS TUF", not "Intel". Finds devices that ignore ping — phones with randomised MAC addresses, and the cameras, printers and Windows PCs that only answer WS-Discovery — and **drops devices that have left** instead of listing stale ARP-cache entries (it checks the OS's own neighbour re-probe on Linux and Windows). On Linux with admin rights it also runs an **active ARP sweep** — asking every address on the segment for its MAC — which uncovers devices that are silent to ping *and* to every other probe; discovery is **fast on every network**: a quick first ping pass with a full-wait retry only for the addresses that stay silent, then a single **parallel probe sweep** across every remaining address and port at once — tuned to the network's measured round-trip time — in place of the old one-address-at-a-time check. A firewalled, ping-silent device is now found in a fraction of the time, so faster scans and *more* devices come together, not at each other's expense.
- **Precise identification & printers** *(v1.6.0)* — each device's type comes with a **confidence %** and the evidence (what it announced over IPP / WS-Discovery / Bonjour, open ports, maker, names, TTL); the maker is read from the device's own SNMP enterprise number where it answers. **Printers** are asked over IPP and the Printer-MIB for **model, state, alerts (paper jam, toner low…), toner/ink levels, page count and serial**. Two machines answering for one IP are flagged as an **IP address conflict**.
- **Set it up once, then no logins** *(v1.6.0)* — store one Windows admin login (encrypted) and NetScout signs in to each PC itself before a shutdown, so you never retype it; on a domain, store nothing and it uses your own Windows sign-in. A one-time setup script makes each machine permanently ready and can even have servers **power themselves off** when idle. No password ever reaches a command line.
- **Finds the quiet devices too** *(v1.6.0)* — a phone or laptop in *private / stealth* mode (drops pings, randomised MAC, no open ports, no announcements) still has to answer ARP to use the network, so NetScout actively pokes every address on your own subnet and reads the neighbour cache — turning up the devices a ping sweep misses. Works on **Windows, macOS and Linux with no admin rights**.
- **Recognition 2.0** *(v1.6.0)* — devices are asked what they are in their own language, read-only: Google Cast, Roku, Sonos, Philips Hue, Shelly, AirPlay, Samsung TV, TP-Link Kasa and Ubiquiti APIs give the **exact model and name**; the SMB handshake gives a Windows PC's **exact version** (*Windows 11 23H2, build 22631*) and name without logging in, and end-of-support Windows (10, 8.1, 7, XP) is flagged; Apple model IDs become names (*MacBook Pro 14" (M3, 2023)*); ~45 web-page signatures and more ports (WinRM, Proxmox, Home Assistant, Plex, Synology, camera makers).
- **Network Info** — your IP, subnet, gateway, DHCP and DNS at a glance, plus **Internet Check** (reachability, latency, DNS tampering detection) and a **Speed Test**.
- **Topology Map** — a picture of the network with the router at the centre. *(5.0)* **Links** shows the real connections: LLDP/CDP *Confirmed*; switch tables, gateway, traceroutes and recorded traffic *Inferred*; traffic drawn as communication, never as a cable.
- **Service & OS identification** *(5.0)* — every open port identified with read-only probes (91 fingerprints, PRODUCT / VERSION and IDENTIFIED columns, *unknown* when nothing matches). One OS verdict per device from TTL, TCP/IP stack, banners, SMB/NTLM, device APIs and SNMP: *identified / probable / conflicting / unknown*, with the evidence for and against.
- **Interfaces**, **Ping** (native, timed to the microsecond, with median / p95 / jitter; **Trace Route** that probes every hop at once; **Path MTU**), **Router Scan** (including a **UPnP port-forward audit**).

### WiFi
- **Network Scan** — every WiFi network in range, sortable/filterable by band. On Windows each pass triggers a **fresh scan** through the WLAN API (no admin rights), instead of re-reading Windows' cached list.
- **Access Points** — physical access points nearest-first, with a "warmer/colder" locator to walk to one.
- **WiFi Audit** — open networks, weak encryption, possible evil twins, rogue hotspots, A–F security grades.
- **Spectrum** — per-channel interference map and the best channel for your own network.
- **Coverage Survey** — walk room to room and build a signal heatmap to find dead spots.
- **WiFi Password** (for the network you're on).

### Bluetooth
- **Bluetooth** — passive BLE (and, on Linux, classic) discovery with median-smoothed signal and a calibrated distance range. Decodes what devices announce: Apple Continuity (AirPods, Watch, Handoff, Hotspot…), iBeacon and Eddystone beacons (including the URL), makers from Bluetooth company IDs.
- **Computers nearby** — reads the Windows *Connected Devices* (CDP) beacon, which states **laptop vs desktop** outright, and recognises laptops by name, so the Bluetooth scan surfaces a **"COMPUTERS NEARBY"** line listing the laptops and desktop PCs physically around you — whether or not they're on your network.
- **Item-tracker detection** — AirTags / Find My items (and whether one is *separated from its owner*), Tile, Samsung SmartTag, Chipolo and Google Find My Device tags are flagged and listed first.

### Monitoring
- **Live Monitor** — continuous latency/packet-loss view.
- **Background Watch — the 24/7 Guardian.** Re-scans on an interval and turns NetScout into a continuous watch. Every pass is diffed against the one before it into a **severity-tagged change feed** — *new device joined*, *departed*, *new open port* (risky ones flagged louder), *risk rose LOW→HIGH*, *vendor changed on the same MAC* — shown live with a **trend sparkline** of devices and risks. Approve the current network as a **golden baseline** and it flags anything that drifts from it. Alerts go out at a severity you choose via **desktop notification, e-mail (SMTP), and a Slack/Teams/Discord webhook**, so you're told the moment something changes even if NetScout is closed. Already-approved devices are filtered out so it never cries wolf.
- **Threat Monitor** — watches for attacks in progress: deauthentication floods, evil twins, security downgrades, a vanishing network, beacon floods, and ARP-spoofing / man-in-the-middle.
- **Packet Inspector** — a passive, tcpdump/Wireshark-style look at live traffic on a link you administer: a packet-by-packet list plus an analysis of the protocol mix, who is talking to whom, the busiest ports, and **plaintext protocols** worth securing. It only *listens* (never transmits), keeps packet **headers and metadata only** — never message contents — and is admin-gated (Linux `AF_PACKET`; Windows `SIO_RCVALL`; on macOS it points you at `sudo tcpdump`).
- Optional **desktop notifications** so alerts are seen when the window is minimised.

### Security & control (for infrastructure you administer)
- **Security Audit** — one read-only pass that reuses the device scan, WiFi scan and router/firewall checks, then scores the network **A–F** and lists every issue **worst-first with a concrete fix** (open admin ports, open/weak WiFi, WPS, missing PMF, known-vulnerable software, router/ARP integrity, this machine's firewall). It also flags **devices that may still have their factory-default password** (cameras, routers, printers, NAS, server BMCs like iDRAC/iLO/Supermicro — advice only, it never tries a login) and **network conflicts**: one MAC address answering on several IPs (a classic sign of ARP spoofing or a misconfigured bridge) and **more than one gateway** (a rogue router or accidental double-NAT). It only reads what a scan can see — it changes nothing, and it's a posture check, not a penetration test.
- **Server Scan** — point it at the servers on your LAN and get a full per-server audit: a confirmed scan across ~100 service ports, service/version detection, known-vulnerability flags, exposed-datastore and risky-service detection, and TLS-certificate checks — each server graded **A–F** with a fix for every issue. Reads only; never exploits anything.
- **Vulnerability Scan** — the same deep audit aimed at *every* device, flattened into one **worst-first list** of everything known-vulnerable or dangerously exposed (outdated/EOL software, unauthenticated databases, exposed admin panels and management consoles, remote-control / backdoor / C2 ports, an open X11 display, expired/self-signed certificates, and other risky open services) — each with a plain-English fix. Version- and exposure-based ("update, or confirm it's patched") — not an exploit scanner.
- **Full Report** — one click runs the audit + server scan + vulnerability scan and produces a single **branded, self-contained HTML report** (NetScout reaper + wordmark, overall **A–F** grade, executive summary, every finding with a fix). Opens in any browser and **prints cleanly to PDF** to email or attach to a ticket. All scanned text is HTML-escaped, so a hostile banner can't tamper with the page.
- **Port Scan** — open ports with service/version detection and **outdated / known-vulnerable software** warnings, plus TLS certificate checks.
- **Firewall** — shows your real attack surface and whether the OS firewall is guarding it.
- **MAC Privacy** — a randomised hardware address, the way phones do it.
- **Switch X-ray** — read-only SNMP on a managed switch: every port's cable health (the gigabit port quietly linking at 100 because a pair is broken), **plus a port map of which device is on each port** (named from your scan, with its VLAN; uplinks/trunks flagged). Plus **Switch Port** (locate one device's port) and **DHCP Check** (catch a rogue DHCP server).
- **Power Control** — Wake-on-LAN, a usage check, and **credentialed** shutdown/restart over Windows admin, **WinRM**, SSH+sudo, or a server's **IPMI/BMC** — which can also **power the server on** and **hard-cycle** it when it's off or hung (the target authenticates; the BMC password is passed via the environment, never the command line or stored), including **bulk shutdown of idle machines**. *(v1.6.0)* Every button works on **several selected machines**; **WAKE UP confirms** the machine really came on (ping or a TCP answer, found by its MAC if DHCP moved it) and **WAKE OFFLINE** wakes computers the inventory knows but that are off; **POWER OFF / RESTART confirm** the machine really went off / came back; **DELAY** takes seconds, durations (`1h30`) or a **time of day** (`19:00`); WinRM gains delays and CANCEL; IPMI gains a power **status**. There is no uncredentialed / forced power-off, by design.
- **Power Policy** *(v1.4.0)* — push a **lasting** power policy to a machine you administer, over the same credentialed channel (WinRM into Windows, SSH into Linux/Mac): **sleep-when-idle**, **after-hours shutdown**, and the **root-cause fix for laptops on the Public firewall profile** — a *scoped* firewall allow for your IT-management subnet only (WinRM/RDP/SMB), so IT can reach them without weakening anything else. Pick a device, see the **exact command before it runs**, and every "set" has a matching "clear" — all reversible.
- **Power Saver** *(v1.4.0)* — estimate the **energy and money wasted** by machines left on after hours (worst offenders first, your own watt/price assumptions), and **save a fleet deployment pack**: ready-to-roll **GPO / PowerShell / cron** scripts (sleep + nightly shutdown + the root-cause allow) plus a plain-English root-cause guide, to roll the policy out to the whole fleet at once. *(v1.6.0: **any currency**, converted at the ECB's daily rate, exact per hour / night / week / month / year, typical watts per device type.)*
- **Health Report** *(v1.5.0)* — a branded weekly summary: how many devices, an **A–F grade**, the **risks worst-first with reasons**, and **what changed since last week**. Save it as HTML or **email it** with your Guardian settings — and one command schedules it to **send itself every week** (the built app runs `wreport` headless, so NetScout needn't be open).
- **Action Log** *(v1.5.0)* — an append-only accountability trail of **every state-changing action** NetScout sends (shutdowns, power policies, firewall blocks, switch-port changes): who ran it, when, the **exact command**, and whether it worked. Export it for your records.
- **Dashboard** *(v1.6.0)* — NetScout now **opens on a home screen**: the network's **A–F grade** (and whether it went up or down), devices online vs. known, what's **at risk**, what's **new this week**, a **30-day trend** of the network with each scan's grade, a worst-first **needs attention** list, the latest **actions** from the audit log, what kinds of device are on the network, and the **after-hours power** picture. **SCAN NOW** refreshes it in one click.
- **Asset Inventory** *(v1.6.0)* — every device NetScout has **ever** seen, one row per device (keyed on its hardware ID, so a laptop that DHCP moved to a new IP is still *one* asset), with **first seen / last seen**, how often it's been seen, every IP and site it has used, an **owner** and a **note**. Searchable, sortable, and **EXPORT CSV** gives you an asset register; **FORGET** retires a decommissioned device. Stored privately on this machine in a single SQLite file.
- **IP Camera** — live picture and pan/tilt/zoom (W/A/S/D, E/Q) for ONVIF cameras you administer, using the camera's own login (WS-Security digest; the camera authenticates every frame and move). No access to cameras you have no login for. *(v1.6.0)* **FIND CAMERAS** lists the cameras on your network; after login it shows the camera's **model, firmware, clock and video streams**, **PTZ presets** on keys 1–9 (Ctrl+1–9 saves), **SAVE PICTURE** (or P), a smoother live view that follows the camera's own speed, and a **security check** of that camera (video stream without a password, wrong clock, HTTP-only web page, model readable without a login).
- **Attack response** — cut an offending host off without powering anything off: **block it at this machine's own OS firewall** (Windows/Linux, reversible, needs local admin) or, with a managed switch, **disable its switch port** (SNMP, reversible). The ARP-spoofing check names the specific host impersonating the router.

### Network toolkit
- **Subnet Calculator** — IPv4/IPv6 subnet maths: network, broadcast, usable host range and count, netmask and wildcard — from a CIDR, an IP + mask, or a bare address — plus splitting a block into equal subnets. Pure, no traffic.
- **DNS Toolkit** — forward and reverse lookups and the common record types (A, AAAA, MX, TXT, NS, CNAME, SOA, PTR) against the system resolver or one you name, with the response time and status — plus a **DNS speed test** of your DNS server against Cloudflare, Google, Quad9 and OpenDNS *(v1.6.0)*.
- **Website Health** — fetch a site (following redirects), report status and response time, inspect the TLS certificate and its expiry, and check the common security response-headers (HSTS, CSP, X-Frame-Options…) — graded **A–F**.

### Reporting
- Save results as **TXT / CSV / JSON**, or a self-contained **HTML report** to share with a colleague.

---

## Company version vs. GitHub version

NetScout comes in two versions. They are **the same program with the same 58 tools**. The only difference is how
**remote power** (switching PCs off and on from NetScout) is set up:

| | 🌐 GitHub version | 🏢 Company version |
|:--|:--|:--|
| **Made for** | Homes, labs and small networks | A managed company network: a Windows domain with many PCs |
| **Remote-power login** | One shared admin login, saved once in NetScout | No login to remember: NetScout uses your domain sign-in |
| **Setting up the PCs** | Windows: run the setup once per PC (option 4). Linux / Mac: run the script, pick option 1 and paste NetScout's key | Windows: run option 1 once per PC, or push it to all of them silently (`-EnableRemote`). Linux / Mac: push the script with Ansible, Jamf / MDM or SSH |
| **Download** | `Windows-` / `macOS-` / `Linux-NetScout-Build-v5.0.0.zip` on [Releases](https://github.com/TheCodingExperiment/Netscout/releases/latest) | `Windows-` / `macOS-` / `Linux-NetScout-Company-Build-v5.0.0.zip` on [Releases](https://github.com/TheCodingExperiment/Netscout/releases/latest) |
| **Price & license** | Free, open source (AGPL-3.0) | Free, open source (AGPL-3.0) |

Everything else (scanning, security, Guardian, the Reaper, the manuals) is identical. Both downloads contain the same
program and the same remote-power setup; only the included guide explains a different way to set it up, so pick the one
that fits your network.

## Install & run

### Option A — the installers (recommended)
Download the zip for your system from **[Releases](https://github.com/TheCodingExperiment/Netscout/releases/latest)**: `Windows-NetScout-Build-v5.0.0.zip`, `macOS-NetScout-Build-v5.0.0.zip` or `Linux-NetScout-Build-v5.0.0.zip` (or `netscout_5.0.0_all.deb` for Debian, Ubuntu and Mint). Every zip includes all eight manuals as PDFs.

- **Windows:** run `build_windows.bat` once to produce **`NetScout-Setup.exe`**, then run that on every PC — no admin rights needed. The ticked option **"Install or update Python and Bluetooth support (bleak)"** installs Python if the PC has none, updates it when a newer release is out (a different version line is added *next to* the old one, so nothing breaks), and installs/updates bleak. It only runs python.org installers with a **valid Python Software Foundation signature**. `NetScout.exe` itself doesn't need Python — the option is for running from source, the command line and Bluetooth. Re-run it any time from *Start Menu → NetScout → Update Python and Bluetooth*.
- **Linux:** `sudo ./install-netscout-linux.sh` — installs Python 3 + Tk if missing and updates them to the newest version **your distribution** ships (replacing the system Python with another version would break the OS), installs/updates bleak (distro package, else pip into `~/.local` only), and installs NetScout with a menu entry (the `.deb` on Debian/Ubuntu/Mint, otherwise `/opt/netscout`). `--remove` uninstalls.
- **macOS:** double-click `install-netscout-macos.command` — installs, updates or adds the newest **python.org** Python (it must be signed *Developer ID Installer: Python Software Foundation* and pass Apple's notarization check), installs/updates bleak, and puts **NetScout.app** in `~/Applications`. `--remove` uninstalls.

If SmartScreen (Windows) or Gatekeeper (macOS) warns about an unknown app the first time, choose *More info → Run anyway* / right-click → *Open*.

### Remote power for every OS
Every download contains **NetScout-RemotePower-Setup** with a setup for **Windows** machines (`Setup-NetScout-RemotePower.bat`) and for **Linux and Mac** machines (`netscout-remotepower-setup.sh`). Use the one matching the machine you set up.

- **Windows domain / managed fleet** — run option 1 once per machine (or push it silently with `-EnableRemote`) and leave the login blank — NetScout uses your domain sign-in. Linux/Mac fleets: push `netscout-remotepower-setup.sh --enable --key "<NetScout PC's public key>"` with Ansible, Jamf/MDM or a loop over SSH.
- **Workgroup / home** — one shared admin login (Windows option 4) saved once in NetScout; Linux/Mac: run the script, option 1, paste the key.
- On Linux/Mac the setup creates a **password-less account that only your NetScout PC's key can use**, with the key **restricted** (no tunnels) and permission to run **only `shutdown`** as admin. Both setups also offer **daily** and **idle** auto power-off, and undo everything from the same menu.

### Running the tests
The automated test suite (470 tests: the engine, the GUI under real Tk, a detection lab with real servers, the database migrations) is kept with the developer kit; it isn't included in this repository.

### Option B — from source
Requires Python 3.8+ (3.11–3.13 recommended). No third-party packages are needed to run.

```bash
python3 netscout_gui.py       # the graphical app
python3 netscout.py --help    # the command-line interface
```

Bluetooth scanning is optional and uses [`bleak`](https://pypi.org/project/bleak/) — the installers above set it up, or:

```bash
pip install bleak
```

---

## Building a standalone app

NetScout is packaged with [PyInstaller](https://pyinstaller.org/). PyInstaller can't cross-compile, so build **once on each OS** you want a copy for:

```
Windows:   build_windows.bat
macOS:     bash build_macos.sh
Linux:     bash build_linux.sh
```

Each script finds a suitable Python, bundles Tcl/Tk, builds the app, and then **starts it with Python hidden from it** to verify it really is standalone before finishing. Full details — including why a build can "still need Python on some PCs" and how that's prevented — are in **BUILD_README** / the Build Guide PDF.

> Build with a standard **python.org** Python (not the Microsoft Store build, not a "free-threaded" `3.13t` build). The Windows script will refuse the Store build and tell you why.

---

## A quick first run

1. Open NetScout and click **Device Scan → Run**. In a few seconds you'll see everything on your network.
2. Turn on **Background Watch** to get alerted when something new joins.
3. **Right-click** any device for notes, approval, or power actions.
4. Explore — everything that only *reads* is completely safe; anything that *changes* something asks first.

A full beginner's guide is included as [USER_MANUAL](docs/USER_MANUAL.md) / the [User Manual PDF](docs/NetScout_User_Manual.pdf).

---

## Philosophy — why it's defensive-only

NetScout is deliberately built so it can't be turned into an attack tool, because that's what makes it safe to hand to everyone on a team:

- It **reads** by default. The few actions that change something (firewall, MAC, disconnect, power) warn first and act only through infrastructure you administer.
- Even the capture tool is **passive and metadata-only**: the Packet Inspector opens a receive-only socket, never transmits, and keeps packet headers and summaries — not the contents of anyone's messages. There is no stream reassembly, no credential scraping, and no payload capture.
- Every powerful action is **gated on credentials the target itself checks** — SNMP write community for a switch port, admin rights or SSH for a shutdown. NetScout never forces a device that hasn't accepted the command.
- It **won't** do attacker techniques: no deauthentication/jamming, no ARP/IP spoofing, no evil-twin creation, no credential or handshake cracking, no forcing devices it has no rights over.
- It doesn't pretend. "Make me untraceable" isn't a real thing, so it offers MAC randomisation and points to a VPN/Tor instead of faking it.

---

## Limitations (the honest list)

- **5.0 was measured on Linux only.** Windows and macOS weren't run for this release (a CI workflow is included and runs after a push). The measurements used a loopback lab, not a real network. IPv6 handling is tested with simulated addresses. Nmap wasn't available, so there's no comparison with it.
- **OS stack signatures:** only Linux's was checked on a real system. Windows, macOS, BSD and network-OS signatures come from published defaults, are marked *unverified* and count for less. Raw-SYN checks need Linux and administrator rights.
- **Saved passwords without an OS keyring** are kept in an owner-only file (0600), not encrypted.
- **Vulnerability warnings are version-based.** A vendor that back-ports a fix without changing the version string will still be flagged — the wording is always "update, *or confirm it's patched*".
- **Device identification is best-effort.** NetScout names the specific model line (laptop vs desktop, *XPS / ThinkPad / Galaxy Book*…) when the device reveals it in its hostname, mDNS or UPnP; when it reveals nothing, the label falls back to the broad **"Computer"** ("a PC/laptop but can't tell which") — still correct, just less specific.
- **Some tools need the right environment.** SNMP tools need a managed switch; true deauth-frame detection needs monitor mode (NetScout uses the OS's own disconnect log instead, which works everywhere but is indirect); spectrum analysis sees only WiFi, not microwaves or other RF.
- **Distances are estimates** from signal strength — a radius, not a GPS fix.
- **Power confirmations need the machine to answer something.** A machine whose firewall drops pings *and* every usual port can't be confirmed as awake or off — NetScout says *can't confirm* instead of guessing. Wake-on-LAN usually needs a cable connection, and WAKE OFFLINE only knows computers a scan has seen switched on.
- **Discovery is limited to your own subnet.** Active neighbour discovery finds the quiet devices *on the network you're connected to* (they must answer ARP there). It can't reach devices on another subnet/VLAN or a neighbour's network — and nothing lets NetScout act on devices it has no credentials for; finding a device never means it can be switched off.
- **Speed Test / Internet Check** may be blocked on some corporate networks.
- **SNMPv3 encryption is AES-128 only** *(4.1)* — authPriv with AES (RFC 3826) in pure Python (Python's `cryptography` package is used when it happens to be installed). DES is refused because it's broken; set the switch to AES.
- **CVE matches from banners are *suspected*, never confirmed** — a vendor can back-port a fix without changing the version. Coverage is the common server software (OpenSSH, Apache, nginx, IIS, lighttpd, vsftpd, ProFTPD, Exim, OpenSSL, Dropbear).
- **Firewall policy review on Linux needs root** to read the rules; without it NetScout reports only whether a firewall is active.
- **Threat hunting sees metadata, not intent.** Beaconing, fan-out or a big upload are *leads* — update checkers, management tools and backups look the same — and encrypted DNS (DoH) isn't visible. Whole-network capture needs admin rights; it sees what reaches this PC's network port (on a switched network, mostly this PC's own traffic plus broadcasts, unless it's on a mirror port).
- **The posture score is a self-assessment**, only as complete as what was checked — which is why coverage and confidence are always shown beside it. The CIS Controls mapping is an aid, not a certification.
- **Monitors run while NetScout or its background service runs** *(4.1)* — with neither running, the history has gaps (shown as gaps, never as outages). A Linux systemd *user* service stops at logout unless an administrator enables lingering. Routed ranges are probed through your OS routing table, so devices there are known by IP until a MAC is learned. Switch features were verified against a protocol-accurate simulated switch, not every vendor's firmware: an unknown MIB layout shows as *unavailable*, not as wrong data. Configuration drift sees what SNMP exposes (firmware string, name, location, VLANs), not a switch's full running configuration.
- **The Reaper's fingers aren't animated** *(4.1)* — the hand moves as one piece.
- **The installers' download steps need internet** — offline they keep what's installed and say so. The Windows Python step was written for PowerShell 5.1 and hasn't been run on every Windows build yet.

---

## Project layout

| File | What it is |
|---|---|
| `netscout.py` | The engine — all the network logic and the CLI. |
| `netscout_gui.py` | The graphical app (generated; Tkinter). |
| `netscout_intel/` | 4.0 network intelligence: ranges & jobs, identity, switches, performance, anomalies, vulnerabilities, playbooks, reports, backups — in 4.1 configuration drift, DHCP listening and the background service — and in 5.0 service detection (`svcdb`, `svcprobe`), OS correlation (`osprobe`), topology links (`topology`) and the platform matrix (`platforms`). Must sit next to `netscout_gui.py`. |
| `docs/DETECTION_AND_COMPATIBILITY.md` | 5.0: how identification works, measured accuracy, the Windows / macOS / Linux matrix. |
| `netscout_reaper/` | 4.1 the Reaper's animation engine (springs, behaviours, per-tool choreography, particles, the director) — must sit next to `netscout_gui.py`. |
| `docs/FLEET_ARCHITECTURE.md` | Fleet proposal (up-only, no remote commands; extended in 4.1) — not implemented. |
| `netscout.spec` | PyInstaller build recipe (same file for all three OSes). |
| `build_windows.bat` / `build_macos.sh` / `build_linux.sh` | Per-OS build scripts. |
| `docs/USER_MANUAL.md` | Beginner's guide. |
| `BUILD_README.txt` | How to build the standalone app. |
| `docs/` | The eight manuals as PDF, and the release notes of every version (`docs/release-notes/`). |
| `CHANGELOG.md` | Every change, version by version. |
| `NetScout-RemotePower-Setup/` | Remote power setup for Windows and for Linux / Mac machines. |

---

## License

**© 2026 TheCodingExperiment — free software under the [GNU AGPL v3](LICENSE).** You may use, study, share and modify NetScout freely. The condition that matters: if you distribute it — **or run a modified version as a network service** — you must keep it open, publishing your source under the same AGPL-3.0 licence and keeping the author's copyright notice intact. That's what makes NetScout *open source that nobody can quietly close up and resell as their own product*. It comes with **no warranty**. Full terms in [`LICENSE`](LICENSE).

---

## Disclaimer

NetScout is provided for legitimate network administration and defensive security on networks you own or are explicitly authorised to manage. **You are responsible for how you use it.** Scanning or interacting with networks and devices without authorisation may be illegal in your jurisdiction. The authors accept no liability for misuse or for any damage arising from its use.
