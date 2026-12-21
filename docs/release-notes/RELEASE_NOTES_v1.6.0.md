# NetScout v1.6.0 — Command Center

The biggest release so far. NetScout gets a **new scan engine** that is several times faster and more precise,
a **bulletproof data layer**, devices that are identified from what they **say about themselves** (down to the
**exact Windows version**), printers that report their **toner and paper**, **power control that confirms** every
wake-up and shutdown, **IP cameras** with presets, snapshots and a security check, sharper **network tools**, **POWER SAVER in any currency**, and a **live dashboard**
plus an **asset inventory** that remembers every device. **38 tools**, still **zero dependencies**.

## New engine — up to 5x faster, and more precise
The scan core was rebuilt so every phase does its work the way the operating system does it itself, with
**every packet of a phase in flight at once**:

- **Native ping.** The old sweep started one `ping` program per address — 254 programs for a home network —
  and read the reply time out of text (which broke on non-English Windows). NetScout now pings **directly
  through the OS**: the Windows ICMP API (no admin rights needed), an ICMP socket on macOS/Linux. Timing is
  measured to the **microsecond** and the TTL comes from the reply packet itself.
- **ARP as the final word.** The neighbour (ARP) table is read **through the OS API** (Windows
  `GetIpNetTable`, Linux `/proc/net/arp`) instead of parsing `arp -a`. ARP can't be firewalled, so on your
  own subnet it decides who is there — and NetScout no longer wastes time knocking on empty addresses.
- **Active neighbour discovery — finds the quiet devices, on every OS.** A phone or laptop in *private /
  stealth* mode (drops ping, randomised MAC, no mDNS, no open ports) used to be easy to miss. But to be on
  the LAN at all it must still answer ARP, so NetScout now **pokes every address on your own subnet** with
  one harmless packet — which makes your OS resolve it — then reads the neighbour cache and folds in anyone
  who answered. The raw ARP sweep was Linux-and-root only; this runs on **Windows, macOS and Linux with no
  admin rights**, benign (ordinary outbound packets from this machine's own address — never a forged ARP
  reply), and overlaps the sweep so it barely costs any time. *"3 more device(s) found by active neighbour
  discovery."*
- **All port checks at once.** Hundreds of TCP checks run in parallel from **one** thread, each with its exact
  deadline; a closed port's instant reply proves a device is there. Ports that stay silent on a live device
  get a **second try**, so a lost packet on busy Wi-Fi can't hide an open port.
- **Names in one wait.** Reverse DNS goes **straight to your DNS server**, NetBIOS and Bonjour names are asked
  in single bursts — instead of one slow lookup per device.
- **Phases overlap.** Ports and names start while the discovery listeners are still waiting for late
  answers; fingerprinting runs every probe of every device as its own job.
- **Measured:** on a simulated 254-address office network (22 devices answering ping, 90 firewalled ones),
  a full scan with fingerprinting went from **18.4 s to 3.7 s (4.9x)**, a quick scan from **13.0 s to 2.3 s
  (5.7x)** — with **identical** devices and open ports found. Each scan now ends with one line saying how long
  every phase took and which method this machine allowed.
- **Never worse than before:** every native path checks itself once and falls back to the previous method
  wherever the OS says no. `NETSCOUT_ICMP=cmd` forces the classic ping command if ever needed.
- **IP conflicts:** two different machines answering for one address are flagged (with both MACs) as an
  **IP ADDRESS CONFLICT**; a mismatch between a device's ARP and NetBIOS hardware address is noted as a
  possible one. A proxy-ARP router no longer turns into hundreds of phantom devices.

## New — bulletproof data: nothing you saved can get lost
Everything NetScout keeps — notes and approvals, scan profiles, Guardian settings and baseline, scan history,
the coverage survey, the gateway record, the action log, the inventory, exports — now goes through one
storage layer built so that a **crash, a power cut, a full disk or two NetScout windows saving at once**
cannot lose or corrupt it:

- **All-or-nothing saves:** temp file → flush → fsync → atomic rename → folder sync. A file on disk is always
  the complete old version or the complete new one. *Tested by killing NetScout mid-save 12 times — the file
  was intact every time.*
- **Automatic backups + self-repair:** the previous good version is kept in a private `.netscout_safe` folder.
  A damaged file is **never deleted** — it is moved aside and the backup restored; the app tells you in plain
  words when that happened.
- **No lost updates:** read-change-write cycles hold a lock that works **across processes**, so two windows
  saving at the same moment both keep their change (tested: 4 processes × 25 notes at once → all 100 kept).
- **The inventory database protects itself:** `synchronous=FULL` (a recorded scan survives a power cut), an
  integrity check each day, verified snapshots after scans, and automatic restore from the newest good snapshot
  if the database is ever damaged.
- **Durable action log:** every entry is written and flushed to disk before the action is reported done;
  rotation is one atomic rename (older entries stay readable).
- **The alert-mail password is encrypted on Windows** (DPAPI — only your Windows account on this PC can read
  it; older plain-text settings are converted automatically). Set `NETSCOUT_SMTP_PASS` to supply it at run time
  without it ever being written to disk. Settings files are now owner-only.

## New — precise identification, and printers that tell you their status
- **Every device gets a confidence score** ("Printer, 99% sure") and **the evidence behind it** — announced
  over IPP / WS-Discovery / Bonjour, open ports, maker, names, TTL — including signals that point elsewhere
  ("but: open ports 139, 445"). Shown in the device detail line and as a **SURE** column in CLI scans.
- **Printers are asked directly** over **IPP** (the query every print dialog sends) and the standard
  **Printer-MIB** over SNMP — read-only — for their exact **model**, **state** (idle / printing / stopped),
  **alerts** (paper jam, out of paper, toner low, cover open…), **toner / ink levels** with a LOW warning,
  **page count**, **serial number**, location and firmware. A printer that answers IPP is classified as a
  printer even if it also runs file-sharing ports.
- **The maker as the device states it:** an SNMP agent's enterprise number (HP, Cisco, Brother, Synology…) now
  outranks the MAC prefix, which often only names the Wi-Fi chip's maker.
- Fixed: SNMP integers are now decoded as **signed** values (printer tables use −2/−3 for "unknown" /
  "some left", which were misread as 254/253).

## New — devices that introduce themselves (Recognition 2.0)
Many devices say exactly what they are when they're asked in their own language. NetScout now asks — read-only,
and it never logs in:

- **Device APIs:** Google Cast / Chromecast and Nest speakers, Roku, Sonos, Philips Hue bridges, Shelly relays,
  Apple devices over AirPlay, Samsung TVs, TP-Link Kasa plugs and Ubiquiti gear answer with their **exact model
  and name** (*"Sonos One — Kitchen"*).
- **The exact Windows version — without logging in.** The first step of a file-sharing (SMB) connection, before
  any password is asked for, carries the PC's Windows build. NetScout reads it and names it (*"Windows 11 23H2
  (build 22631)"*, *"Windows Server 2022"*), together with the PC's own name and its workgroup or domain — and
  stops there: it never authenticates.
- **End-of-support warnings:** a PC still on **Windows 10** (support ended on 14 Oct 2025), 8.1, 7 or XP is
  flagged as a risk — Windows 7 and XP as HIGH — with what to do about it.
- **Apple names instead of codes:** *iPhone16,2* becomes **iPhone 15 Pro Max**, *Mac15,3* becomes **MacBook Pro
  14" (M3, 2023)** — from the model ID the device announces.
- **More fingerprints:** ~45 web-page signatures (NAS systems, Proxmox, Home Assistant, Plex, routers and firewalls
  such as FRITZ!Box, MikroTik, pfSense and Fortinet, server management such as iDRAC and iLO, camera makers),
  UPnP device types, Bonjour model keys, and a camera's maker from its RTSP server.
- **More ports checked:** WinRM (5985 / 5986), Synology (5001), Proxmox (8006), Home Assistant (8123), Plex
  (32400), Roku (8060), Samsung TV (8001), Kasa (9999), and the camera makers' own ports (Dahua 37777, XMeye 34567).
- The detail line now shows the **exact OS**, **what identified the device** (*"identified via Sonos API"*) and the
  **Windows name**.

## New — set it up once, then no logins to type
Shutting a machine down over the network always needs a login that the TARGET checks (that's what keeps this
an admin tool and not a weapon). What changed is you only deal with it **once**:

- **Store one Windows login.** POWER CONTROL has a **WINDOWS LOGIN** field: type an admin user and password
  once and press **SAVE LOGIN**. NetScout seals it (Windows DPAPI, the same way it stores the e-mail password)
  and from then on signs in to each PC *for* you before a shutdown — you never retype it, and nobody has to
  remember it. Leave it blank on a company **domain**: NetScout then uses your own Windows sign-in, so there's
  nothing to store at all.
- **No password ever touches a command line.** For the Windows route NetScout authenticates in memory
  (Windows' own `WNetAddConnection2`); for WinRM it passes the password to PowerShell through the environment
  and builds a `-Credential`. Neither shows up in the process list.
- **A one-time setup script** (shipped separately, `NetScout-RemotePower-Setup`) makes each machine permanently
  ready — firewall, WinRM, the workgroup registry key — and can create one shared admin account for the whole
  fleet, or set a machine to **power itself off** at a set time or when idle. Run once per machine; it survives
  reboots. The 20-minute-every-startup ritual becomes a 30-second-once job.

## New — POWER CONTROL that confirms
- **WAKE UP confirms the machine is really on.** The wake-up packet goes out three times, then NetScout watches
  until the machine answers (up to 3 minutes): *"192.168.1.20 is AWAKE — it answered 41 s after the wake-up
  packet"*. A ping **or** an answer on a usual computer port counts, because Windows often ignores pings. If DHCP
  gave the machine a new address while it slept, it's found by its hardware ID. If it doesn't come up, NetScout
  says what to check (Wake-on-LAN in the BIOS and the network adapter, a cable, Windows Fast Startup).
- **WAKE OFFLINE** *(new button)* — a machine that is off can't appear in a scan. The asset inventory remembers
  every computer it has seen, so WAKE OFFLINE adds the ones that are off right now to the list (red dot, already
  selected): press WAKE UP and each row turns green as its machine answers.
- **POWER OFF and RESTART confirm they happened.** After sending, each machine is watched until it has really
  gone off (*"is OFF — it stopped answering after 38 s"*, and its dot turns red) or has restarted (went down and
  came back). A machine that never answered at all is reported as *can't confirm* — not guessed.
- **DELAY takes a time:** seconds (`30`), a duration (`10m`, `1h30`) or a **time of day** (`19:00`, also
  `19.00`): *"POWER OFF these 4 machine(s) at 19:00 (in 3 h 12 min)?"*. A time stays fixed however long the
  question is left open; anything up to 24 hours ahead. The target's own countdown holds it, so CANCEL OFF can
  still call it back.
- **Every button works on several machines at once.** Shift- or Ctrl-click to select several, then WAKE UP,
  CHECK IN USE, POWER OFF, RESTART or CANCEL OFF: one question for all of them; machines someone is using right
  now are **left running** (and named), devices with no power route are skipped (and named). The right-click
  menu does the same, and Ctrl+C copies every selected row.
- **WinRM gets delays and CANCEL.** With a DELAY, WinRM now runs Windows' own shutdown on the target — the same
  warning and countdown as the WINDOWS route — so CANCEL OFF works over WinRM too.
- **IPMI power status:** with METHOD IPMI, CHECK IN USE asks the server's BMC whether the server is on or off.
- The POWER CONTROL list now shows each machine's power routes and its OS.

## New — IP CAMERA, much more than a picture
- **FIND CAMERAS** *(new button)* — scans the network and lists only the cameras, with what each one offers
  (RTSP, web page, Dahua / XMeye ports). Click one and its address goes into CAMERA.
- **After login, what the camera is:** maker, model, firmware, serial number, **its clock** (and how far off it
  is) and every video stream's codec, resolution and frame rate.
- **PTZ presets:** keys **1–9** go to the camera's saved positions; **Ctrl+1–9** saves the current view there (the
  number pad works too).
- **SAVE PICTURE** *(new button, or the P key)* — keeps the picture on screen as a JPEG in *Pictures/NetScout*.
- **A smoother live view:** the picture follows the camera's own speed — up to about 10 pictures a second from a
  quick camera (it was about 3), never faster than a slow one answers — and each frame takes about half the work
  to show (a 4-megapixel frame: 84 → 38 ms in a test), because large frames are decoded straight at the size on
  screen and handed to the display as raw pixels instead of a PNG.
- **A security check of that camera:** whether its **video stream plays without a password** (HIGH), a wrong
  clock (wrong times on recordings), a web page on plain HTTP only, model and firmware readable without a login,
  and the main admin account in everyday use — each with the fix, in the log, in the status line and on a
  SECURITY tile. The stream check asks only the camera you just logged in to, about its own stream address, and
  reads nothing but the answer's status line: no video is requested.

## New — network tools
- **PING** is native and precise: replies timed to the microsecond, the **same output on every OS and in
  every language**, and a full summary — min / avg / **median / p95** / max, **standard deviation, jitter**,
  loss and a link-quality word.
- **TRACE ROUTE** probes **every hop at the same time** — seconds instead of the minutes `tracert` spends
  waiting on silent routers one after another (falls back to the system traceroute where native ICMP isn't
  available).
- **PATH MTU** *(new button)* finds the largest packet that reaches a host unfragmented — and explains the
  answer (1500 = normal Ethernet, 1492 = PPPoE, less = a VPN/tunnel; the classic cause of "ping works but big
  downloads hang").
- **DNS SPEED TEST** *(new button in DNS TOOLKIT)* times your own DNS server against Cloudflare, Google, Quad9
  and OpenDNS — fresh and cached answers — and tells you if switching would make websites open faster.
- CLI: `netscout ping HOST --trace`, `netscout ping HOST --mtu`, and the new `netscout dnsbench`.

## New — POWER SAVER in any currency, exact to the cent
- **Pick any of 160+ currencies** (CHF, EUR, USD, GBP, JPY, KWD, …). Switching converts your electricity
  price at the **European Central Bank's daily reference rate** (cached for offline use); a currency the ECB
  doesn't quote still works when you enter the price in it.
- Shows exactly what the always-on machines cost **per hour, per night, per week, per month and per year**,
  per device (hourly and yearly) and per device type — computed with exact decimal arithmetic and shown with
  each currency's own decimals (0 for JPY, 3 for KWD).
- **IDLE WATTS "auto"** uses typical figures per device type (desktop 50 W, laptop 12 W, PC 40 W, server 90 W)
  instead of one flat number. Your currency and price are remembered — and the dashboard uses them too.

## New — status dots you can read at a glance
The device table's dots are now a **traffic light**: **green** = online (answering), **yellow** = idle (on the
network but not answering pings — asleep, or behind a firewall), **red** = offline. They now also show on
Windows (the tree column's hidden expand-arrow slot could squeeze them out), and follow the state live.

## New — the Dashboard (your home screen)
NetScout opens on a status board for your whole network, built from every scan you've run:

- **Network grade** (A–F) — and whether it went **up or down** since the scan before.
- **Devices** online at the last scan, out of how many are known in total.
- **At risk** right now, and **new this week**.
- A **30-day trend** of the network's size, with each scan's grade marked underneath (green / amber / red),
  so you can *see* it getting better or worse.
- **Needs attention** (worst first), the latest **actions** from the audit log, what **kinds of device** are on
  the network, and the **after-hours power** picture (estimated yearly waste + power policies applied).

**SCAN NOW** runs a device scan and drops you straight back on the refreshed board.

## New — the Asset Inventory
Every device NetScout has **ever** seen, one row per device:

- Recognised by its **hardware ID**, so a laptop that DHCP moved to a new IP is still **one** asset — and the
  inventory shows **every IP it has used** and every network it has been on.
- **First seen / last seen**, how often it's been seen, its **owner** and a **note**.
- **Search** across name, IP, MAC, vendor, type, owner and site; **EXPORT CSV** for an asset register;
  **FORGET** to retire a decommissioned device.
- Kept **only on this machine**, in one private SQLite file (`~/.netscout_inventory.db`, readable by your user
  only). Nothing is sent anywhere.

## Engine — the keystone: a real data layer
- A new **SQLite store** (standard library — still **zero dependencies**) holds three things: **devices**
  (stable identity + latest state + owner), **sightings** (one row per device per scan — the history) and
  **scans** (a graded summary of each run — the trends).
- **Every scan path feeds it**: device scans (always the *full* list — the SHOW filter only narrows the view,
  it never makes the history think the network shrank), RANGE scans and multi-site scans (each device tagged
  with its own network), Background Watch passes, and the CLI (`scan`, `wreport`).
- Built to be safe under load: one short-lived connection per call, WAL mode so the GUI can read while a scan
  writes, every query **parameterised** (search text can never become SQL), history bounded so a long-running
  install doesn't grow forever, and every function **best-effort** — the inventory can never break a scan.
- A new `dashboard_summary()` gathers everything the home screen shows in one call — kept in the engine so a
  future fleet server can serve exactly the same summary.

## Quality — the first fully-typed module (the package-split pattern)
The inventory is written as the engine's **first fully type-hinted, self-contained module**: its own schema,
connection helper and public API, borrowing nothing from the rest of the engine but one risk table. It passes
**`mypy --strict`** and **pyright** with zero issues, and a new test extracts it into its *own file* and proves
it runs standalone. It's the template for splitting the engine into a package — this module could move to
`netscout/inventory.py` unchanged.

## Fixed / hardened
- A device's NetBIOS name found by the network-wide broadcast could be **blanked** when the follow-up
  per-device lookup didn't answer; names found by one method are now never erased by another.
- **`build_windows.bat` now uses Windows (CRLF) line endings.** It had Unix line endings, which can make
  cmd.exe intermittently fail to find a `goto`/`call` label depending on where it falls in the file — a
  latent, hard-to-reproduce build failure, now gone.
- **The build self-test now checks SQLite.** `--selftest` opens a real database, so a build that's missing the
  native SQLite library fails **on the build machine** with a clear message (exit code 4) instead of on a
  colleague's PC. `sqlite3` is also listed explicitly in `netscout.spec`.
- The dashboard never relies on special arrow glyphs and **measures** text with the real font before fitting
  it to a panel, so it stays clean even on a Tk build without a font engine.

## Under the hood
- **38 tools** (new **HOME** group: DASHBOARD + ASSET INVENTORY); the reaper has a personality for both.
- **82 test files, 2,000+ checks**, all green — and the test runner gives every run its own empty home folder,
  so running the tests never touches your real NetScout data. New this release: processes killed mid-save, damaged-file
  repair, four processes writing at once, a damaged inventory restoring itself; a simulated network on loopback
  (firewalled hosts via iptables, real listeners, fake DNS / NetBIOS / mDNS servers) driving the native engine
  end to end; a real IPP printer and a real SNMP Printer-MIB agent on loopback; the Windows ICMP and ARP paths
  exercised against a fake iphlpapi; exact-money checks in CHF, EUR, JPY and INR; active neighbour discovery (the poke targets, the cache filtering, and a full scan turning up a stealth device that answers neither ping nor a probe); the stored-login round-trip and that NetScout signs in before a shutdown with no password on any command line; fake device APIs and SMB servers (Windows 11, 10, 7, Samba) for
  Recognition 2.0; wake-up and power-off watchers against a silent address (iptables); several machines powered off
  at once from the GUI; and a fake ONVIF camera (device info, clock, presets) with a real RTSP listener answering
  200 / 401. Plus concurrency, SQL-injection
  attempts through the search box, and the strict type-check gate. The undefined-reference check is clean.
- Still **defensive-only**: the inventory and dashboard only *record and show* what your own scans found.

## Still open source
NetScout remains free and open source under the **GNU AGPL v3** — see `LICENSE`.

## Downloads
| Platform | File |
|---|---|
| Windows | `Windows - NetScout Build v1.6.0.zip` (build with `build_windows.bat` + Inno Setup) |
| macOS | `macOS - NetScout Build v1.6.0.zip` (build with `build_macos.sh`) |
| Linux | `Linux - NetScout Build v1.6.0.zip` — includes the ready-to-install `netscout_1.6.0_all.deb` |
