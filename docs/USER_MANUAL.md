# NetScout — Beginner's Guide

Welcome! This guide assumes you've **never used a tool like this before**. No technical
knowledge needed. We'll explain every word as we go.

---

## What is NetScout, in one sentence?

NetScout shows you **every device connected to your network** (your phones, laptops,
TV, printer, smart bulbs, and anything else) and helps you check that everything is
safe and working.

Think of it like a **guest list for your WiFi**: it tells you who's there, what they
are, and whether anyone looks out of place.

**You can't break anything just by looking.** Most of NetScout only *watches* — it
reads information, it doesn't change your devices. The few buttons that *do* change
something will always warn you first. So feel free to click around and explore.

> One rule: only use NetScout on **your own** network (your home or your company's),
> or one you're allowed to look after. Don't point it at networks that aren't yours.

---

## A few words you'll see (read this once, it'll save you confusion)

Don't memorise these — just glance at them. NetScout uses these words a lot:

- **Device** = anything connected to your network. Your phone is a device. So is your
  printer, your TV, your router.
- **Network** = your WiFi (and anything plugged in by cable). Everything in your home
  or office that's online.
- **IP address** = a device's **address on your network**, like `192.168.1.42`. Like a
  house number — it's how devices find each other. It can change over time.
- **MAC address** = a device's **permanent serial number**, like `a4:83:e7:1b:0c:9f`.
  Unlike the IP, this almost never changes, so it's the reliable way to recognise a
  device.
- **Router / Gateway** = the box from your internet provider that your WiFi comes from.
  It's the "front door" between your home and the internet.
- **Port** = think of a device as a building with many **doors**, each numbered. Some
  doors should be locked. An "open port" is an unlocked door — useful to know about,
  because open doors are how attackers get in.
- **Scan** = NetScout looking around and making a list. "Run a scan" just means "go
  look and tell me what you find."

That's it. If you forget one, come back here.

---

## Step 1 — Install and open NetScout

**Installing (once per computer).** Open the folder for your computer (*NetScout Windows Build*,
*NetScout Linux Build* or *NetScout macOS Build*), then the **Company version** or **GitHub version**
folder (same program — see "Switching computers off from NetScout" further down), and:

- **Windows:** run **NetScout-Setup.exe**. Leave **"Install or update Python and Bluetooth support"**
  ticked: it puts Python on the PC if it's missing, updates it if there's a newer one, and adds
  Bluetooth scanning. It only installs Python's official, signed installer. (NetScout itself works
  without Python — this is a bonus for Bluetooth and the command line.)
- **Linux:** open a terminal in the folder and type `sudo ./install-netscout-linux.sh`. It installs or
  updates Python and Bluetooth support the safe way for Linux, then adds NetScout to your apps menu.
- **Mac:** double-click **install-netscout-macos.command**. It installs or updates Python (only
  Python's official, Apple-checked installer), adds Bluetooth support, and puts **NetScout** in your
  Applications folder. Your Mac asks for *your* password once — that's normal.

You can run the installer again later — it only updates what's out of date.

- **Easiest way to open it:** double-click the **NetScout** icon (the skull).
    - **Windows** might show a blue box saying *"Windows protected your PC."* Don't worry —
    this is **not** a virus warning. It just means the app isn't from the Microsoft
    Store. Click **More info**, then **Run anyway**.
    - **Mac** might say it can't check the app. **Right-click** the icon → **Open** →
    **Open**. You only do this once.

- **If you only have files ending in `.py`:** those need a program called Python
  installed first. The skull icon version is much easier — if you're not sure, ask
  whoever gave you the files for the **NetScout app** (the one you just double-click).
  If you do want to run the `.py` files, the download links are at the end of this guide
  (see **Downloads**).

When it opens you'll see:

- a **skull** and a **list of buttons** down the **left side** — these are the tools;
- your own network info across the **top**;
- the **DASHBOARD** in the middle — your whole network at a glance. Before your very first scan
  it simply says *"No scans yet"*; it fills in by itself as you scan. (When you run a tool, its
  results appear in this same space.)

---

## Step 2 — Your very first scan

Let's find everything on your network. This is completely safe.

1. On the left, click **DEVICE SCAN**.
2. Click the big red **RUN** button.
3. Wait about 5–15 seconds.

A list fills the middle of the screen — **one row per device**. You'll probably
recognise most of them (your phone, your laptop, the printer…).

**What the columns mean (left to right, the important ones):**

- a coloured dot and the **STATUS** — **green / ONLINE**: switched on and answering. **Yellow / NO PING**:
  it's on the network but doesn't answer pings — usually asleep (idle), or a firewall that ignores pings.
  **Red / OFFLINE**: it answered before and has stopped (you'll see this in LIVE MONITOR).

  **New in v1.6.0 — the quiet ones show up too.** Some phones and laptops are set to be "invisible":
  they ignore pings, hide their real hardware address and run nothing you can connect to. NetScout now
  finds them anyway. To be on the network at all, a device *must* answer a low-level "who is at this
  address?" question (ARP), so NetScout quietly asks for every address on your network and lists whoever
  answers — even the stealthy ones. This needs no administrator rights and works on Windows, Mac and
  Linux. (It only covers **your own** network — the one you're connected to; it can't see a neighbour's
  WiFi, and finding a device still doesn't let you switch it off unless you have its login.)
- **IP ADDRESS** — its address right now (e.g. `192.168.1.42`).
- **TYPE / DEVICE** — NetScout's best guess at what it is (Phone, Laptop, Desktop,
  Printer, Camera…). When a device gives away its model, NetScout names it — so instead
  of a bland "Computer" you'll often see **"Dell XPS"**, **"Lenovo ThinkPad"**,
  **"HP EliteBook"**, **"Samsung Galaxy Book"** or **"Apple MacBook"**. It knows the
  common laptop and desktop lines from Dell, HP, Lenovo, ASUS, Acer, MSI, Apple, Samsung,
  Huawei, Microsoft and more, and tells a laptop apart from a desktop.
  **New in v1.6.0:** click a device and the line at the bottom says **how sure NetScout is**
  (e.g. *"type: Printer (99% sure)"*) and **why** — what the device announced about itself, its
  open ports, its maker, its name. A low percentage means "best guess"; a high one means the
  device said so itself. **Printers** also show their **state, any alerts (paper jam, out of
  paper…), toner/ink levels with a LOW warning, page count and serial number** — read straight
  from the printer, the same way your computer's print dialog asks it.
  **Also new in v1.6.0:** many devices now **say exactly what they are** — a Chromecast, Sonos
  speaker, Roku, Hue bridge, Shelly plug, Samsung TV or Apple device gives its real model and
  name, and a Windows PC its **exact Windows version** (e.g. *Windows 11 23H2*) and its own
  name. The line at the bottom shows the **os** and what **identified** the device. A PC still on
  **Windows 10** (no more security updates since 14 October 2025) or an even older Windows is
  marked as a risk. NetScout only *asks* — it never logs in to anything.
- **RISK** — a safety rating. Blank or "NONE" is fine. "LOW/MEDIUM/HIGH" means it's
  worth a closer look (click the row to see why at the bottom).
- **PRIORITY** — NetScout's own **0–100 score for how much a device should worry you**,
  combining its risk, any known-vulnerable software, default-password hints, and whether
  it's brand-new on the network. The list is **sorted worst-first**, so the device that
  needs your attention most sits right at the top. "OK" means nothing of concern.

Above the list, a line like **"DETECTED 9 DEVICES: 3 phones, 2 laptops, 1 printer, 1 router…
BRANDS: Apple x3, Samsung…"** tells you at a glance **what NetScout found**. The same line
appears at the bottom of the screen while you look through the list.

The column **POWER OFF VIA** shows which devices could be switched off remotely (see
POWER CONTROL below). A dash just means that device can't be — phones, TVs and gadgets
never can.

**Search the list:** there's a little search box at the **top-right of the list**. Start
typing and the table narrows **instantly** — by name, brand, type, IP address, even a risk
word like "high". It shows how many match (e.g. *"3 / 40"*); press **Esc** or clear the box
to see everything again. It's a lifesaver on a big office network with dozens of devices.
(Tip: **Ctrl + F** jumps straight into it.)

**It's faster now, on every network:** NetScout does a quick first pass and only spends
the extra time on addresses that stay quiet, and it checks those in one big batch instead
of one-at-a-time — so a scan that used to crawl on a large network now finishes in a
fraction of the time, **without missing anything**.

**It finds more than ever:** while it scans, NetScout also listens for devices that
**announce themselves** (the same way your phone finds a printer or a Chromecast). That
catches devices that ignore the usual "are you there?" check — iPhones especially — and
tells it exactly what they are, often down to the model (e.g. *iPhone15,2*). Click a
device and the bottom line shows what it **announces** (AirPlay, printing, file
sharing…). If a device's web page runs **outdated, known-vulnerable software**, its RISK
says so.

It also asks the network the way **Windows' own "Network" folder** does (a standard called
*WS-Discovery*). Security **cameras, printers and Windows PCs** that ignore everything else
answer that — with what they are and often their **name and model** (*cam lobby,
DS-2CD2143G2-I*). And devices that have **left** the network are no longer listed by
mistake: your computer remembers recently-seen devices for a while, so NetScout now checks
each remembered one is really still there before showing it.

The four boxes above the list sum it up: **DEVICES**, **AT RISK** (red when anything is),
**NEW** (never seen before) and **SCAN TIME**.

**That's the heart of NetScout.** If you only ever use DEVICE SCAN, you're already
getting a lot of value.

---

## Step 3 — Finding your way around

### The NetScout 3.0 screen, piece by piece (new in 3.0)

- **Top bar.**
    - **NETSCOUT** with its version on the left.
    - On the right: your computer's address, then a small pill that shows what NetScout is doing right now
    (**IDLE**, **SCAN**, **WATCH**, **THREAT** …), then **Refresh**.
- **Tabs** (under the top bar).
    - Every tab shows its tool's icon.
    - A **red dot** means something is running in that tab.
    - A **red number** counts alerts in that tab you haven't looked at yet.
- **Sidebar** (left). All the tools, in sections (HOME, RECON, SECURITY …).
    - **Find a tool:** press **Ctrl + K** (or click the box at the top) and start typing, e.g. *port* or
    *camera*. **Enter** opens the first match and **Esc** clears the box.
    - **Too many tools?** Click a section's name to **fold it away**; click it again to open it. NetScout
    remembers which sections you folded.
- **Workspace header** (above the buttons). The tool's name and section, plus what this tab is doing:
    - **READY** — nothing has run here yet
    - **RUNNING 00:12** — with a thin red line sweeping underneath
    - **COMPLETE 4.2 s**
    - **STOPPED**
    - **FAILED** — something went wrong; the log says what
- **An empty tab** shows the tool's icon and *"Press Run to start"* instead of a blank page.
- **The Reaper** (right). NetScout's mascot. It tells you what's happening, and it only ever reacts to things
  that really happened:

  | What the Reaper shows | What it means |
  |---|---|
  | **Idle** — calm, eyes low | Nothing is running. Now and then it blinks or looks around. |
  | **Watching** | A monitor is running (LIVE MONITOR, BACKGROUND WATCH, THREAT MONITOR). |
  | **Scanning** — eyes brighter | A scan is running. |
  | **Investigating** — eyes hot | A security tool or audit is running. |
  | **Threat detected** — red glow, blade raised | A tool found something that needs your attention. It stays like this until you look at that tool. |
  | **Threat neutralised** — one stroke of the scythe, green chip | You really contained, resolved or closed an incident. |
  | **Done** — a nod, green chip | A run finished. |
  | **Something went wrong** — cold grey eyes, blade lowered | A run failed. Check its log. |

  Under the Reaper you'll see **Activity** (what's running, and for how long) and **Recent events** (the
  last things that happened). On a **small window** the Reaper shrinks to a little head with coloured eyes
  and one word. It never disappears.
- **Footer** (bottom). The status line, plus how many tasks are running and how many runs failed this
  session.
- **Prefer less movement?** Use **View ▾ › Reduce motion**. The Reaper and the progress line stop moving and
  only change colour. NetScout also follows your computer's own "reduce motion" or "animations off"
  setting (on Windows: Settings › Accessibility › Visual effects › Animation effects).
- **Reaper standing still?** Look just under its header. A **MOTION OFF** note says why: your computer's
  animations are off, or you turned on Reduce motion. **Click the note** to animate the Reaper in
  NetScout; NetScout remembers that. If the Reaper can't draw at all, the same place shows
  **REAPER ERROR** with the reason.

**Handy keys:**

| Key | What it does |
|---|---|
| **Ctrl + K** | Find a tool |
| **Ctrl + F** | Search the current table |
| **Ctrl + / Ctrl − / Ctrl 0** | Zoom the table in / out / back to normal |
| **F11** | Fullscreen |
| **Esc** | Leave Fullscreen or the expanded map |

The buttons you'll use most:

| Button | What it does |
|---|---|
| **Run** | Starts the tool you've selected. |
| **Stop** | Stops a tool that keeps running (like LIVE MONITOR). |
| **Back** | Go back to what you were looking at before. |
| **All / At risk / High** | Show every device, only the ones with a risk, or only HIGH risk. |
| **View ▾** | **Compare with last scan**, **Clear results**, **Zoom in / out / reset** (Ctrl + / Ctrl − / Ctrl 0) and **Fullscreen** (F11; Escape to shrink back). |
| **Save report** | Save a **nice-looking report** (a web page) of what's on screen — what was found, the risks, and the full list. Opens in any browser, prints well, easy to email to a colleague. |
| **Export ▾** | Save the current list as **TXT / CSV / JSON**, plus two settings: *TXT readable by everyone* and *Desktop alerts*. |
| **+ NEW TAB** (top) | Open another tab so you can run two things at once. |

**Scrolling:** if a list is too long or too wide to fit, red **scrollbars** appear on
the right and bottom edges — drag them, or use your mouse wheel (hold **Shift** while
scrolling to go sideways). If a scrollbar looks dark/dim, it just means there's nothing
more to scroll that way right now — that's normal.

**Tip:** You can **right-click a device** in the list for extra actions, and
**double-click a device** to quickly ping it (check it's reachable).

---

## Step 4 — The tools, explained simply

You don't need to learn all of these. Start with the ones marked **⭐**.

### ⭐ Your home screen — DASHBOARD (new in v1.6.0)

NetScout now **opens on the DASHBOARD** — a status board for your network, built from every scan
you've ever run. Across the top:

- **NETWORK GRADE** — A (great) to F (needs work), from the most serious problem found. It also
  tells you if it went **up** or **down** since the scan before (*"down from C"*).
- **DEVICES** — how many were on the network at the last scan, out of how many NetScout knows.
- **AT RISK** — devices with a medium-or-worse problem right now.
- **NEW THIS WEEK** — devices that appeared for the very first time in the last 7 days.

Below that:

- **Devices over the last 30 days** — a line showing your network growing or shrinking, with each
  scan's grade written underneath (green A/B, amber C, red D/F), so you can *see* things getting
  better or worse.
- **Needs attention** — the devices with problems, worst first.
- **Security status** *(new in 3.0)* — six quick lines:
    - open findings (by severity)
    - open incidents
    - vulnerabilities past their fix-by date
    - your last posture score (with its date)
    - the Guardian's last check
    - how fresh the threat-intelligence data is
    - *(new in 4.0)* **Anomalies** — how many unusual things are going on right now (from ANOMALIES)
    - *(new in 4.0)* **Vuln remediation** — open vulnerability records, how many are actively exploited, and
    how many fixes are still waiting to be confirmed (from VULN REMEDIATION)

  The line at the very bottom of the board also shows, since 4.0, how many devices NetScout tracks on your
  configured ranges, how many performance monitors are OK, and when the last verified backup was made.

  Every line comes from what NetScout has recorded. If something hasn't been checked yet, it says
  **"not assessed yet"** (and which tool to run) instead of showing a number.
- **Monitoring** *(new in 3.0)* — a little calendar of the last 4 weeks. Each square is a day; the redder it
  is, the more scans ran that day. Empty squares are days nobody was watching. A square outlined in amber
  had a bad grade (D or F).
- **Recent actions** — the last few things NetScout *did* (from the ACTION LOG).
- **On the network** — what kinds of devices you have (laptops, cameras, phones…).
- **After-hours power** — roughly what machines left on overnight cost per year (an estimate,
  from POWER SAVER), and how many power policies you've applied.

**SCAN NOW** scans your network and brings you straight back to a refreshed dashboard. The more
you scan (or leave BACKGROUND WATCH running), the more useful the trend line gets.

### ⭐ Every device you've ever seen — ASSET INVENTORY (new in v1.6.0)

NetScout now **remembers** every device it finds, across every scan and every network. Open
**ASSET INVENTORY** and you get one row per device — even if it got a new IP address since last
time (it's recognised by its hardware ID, not its address) — showing when it was **first seen**,
when it was **last seen**, how often, its **owner** and a **note**.

- **Search** — type in the search box above the table (a name, an IP, part of a MAC, a vendor, an
  owner, a site…) to filter.
- Select a row and its **whole history** appears at the bottom: every IP it has used and every
  network it has been on.
- **SET OWNER** — who it belongs to (a person, a team, a department).
- **EDIT NOTE** — a note or tag (the same note you see in DEVICE SCAN).
- **EXPORT CSV** — the whole list as a spreadsheet, ready to use as an asset register.
- **FORGET** — removes a device you've retired, and its history. (If it ever shows up again it
  comes back as **NEW**.)

**Where it's kept:** only on this computer, in one small private file in your home folder
(`.netscout_inventory.db`) that only your user account can read. Nothing is sent anywhere. To wipe
the whole inventory, close NetScout and delete that file.

### The everyday ones

- **⭐ DEVICE SCAN** — lists everything on your network. Your main tool.
- **NETWORK INFO** — shows your own address details. A quick "is everything normal?" check.
  Two extra buttons:
    - **INTERNET CHECK** — is the internet working, how quickly does it answer, what's
      your public IP address, and is anything **tampering** with your connection (e.g. your
      provider redirecting mistyped web addresses, or a login page intercepting traffic).
    - **SPEED TEST** — measures your **download and upload speed** (takes about 20
      seconds) and tells you in plain words what that's enough for.
- **PING** — asks one device "are you there?" and times the reply — to the thousandth of a
  millisecond, with the same output on every computer and in every language. The summary tells you
  the typical time (**median**), the worst normal time (**p95**), how much it jumps around
  (**jitter**) and a one-word **link quality**. The **TRACE ROUTE** button shows **every stop on
  the way** to a website or device, with the delay at each one — it asks all the stops at the same
  time, so it's done in seconds — and points out where your internet provider starts and where
  things get slow. **PATH MTU** finds the biggest packet that gets through in one piece: 1500 is
  normal, 1492 is typical for DSL/fibre logins, less means a VPN or tunnel is in the way (the classic
  reason for "ping works but big downloads hang").
- **INTERFACES** — the network connections on *this* computer (WiFi, cable, etc.).
- **ROUTER SCAN** — a closer look at your router (the box your internet comes from). It also
  checks **"UPnP"**: a router setting that lets any program on your network open doors from
  the internet into your home without asking. NetScout lists every door that's open right
  now and flags the dangerous ones (like remote desktop). It also warns if the router's
  own software is outdated.

### Keeping an eye on things

- **⭐ BACKGROUND WATCH — the 24/7 Guardian.** This is NetScout's "leave it running and
  it watches your network for you" mode. It keeps re-scanning (you choose how often with
  **WATCH EVERY … min**), and instead of just noticing new devices it tells you **everything
  that changed** since the pass before, in plain English:
    - **a new device joined**, or one **left**;
    - a device **opened a new port** (and it shouts louder if it's a risky one, like remote-desktop or Telnet);
    - a device's **risk went up** (e.g. *LOW → HIGH*);
    - a device's **maker suddenly changed** while keeping the same hardware address (a classic sign of spoofing).

  Each line is colour-coded by how much it matters (**ALERT / WARN / INFO**), and a little
  **trend line** shows whether the number of devices and risks is going up or down over time.

  **It can tell you even when NetScout is closed.** Pick how it reaches you:
    - **Desktop pop-up** — on by default (untick *Desktop alerts* in the **Export ▾** menu to stop it).
    - **A chat message** — paste a **Slack, Teams or Discord "incoming webhook" URL** into the
    **ALERT WEBHOOK** box, and changes get posted straight into your chat.
    - **E-mail** — tick *Guardian: e-mail alerts* in the **Export ▾** menu (your mail-server details
    go in a small settings file, `~/.netscout_guardian.json`).
  Use the menu's *Guardian alerts: …* choice to decide how much to be told — everything, just
  things worth a look, or only act-now alerts.

  **A "known-good" baseline.** Once your network looks the way it should, open **Export ▾ ▸
  _Approve current devices as Guardian baseline_**. From then on, Guardian flags **anything that
  drifts** from that approved list — a device that isn't supposed to be there, or an approved
  device that opened a new port. Turn it off again with *Clear Guardian baseline*.

  (You can also mark individual devices as "approved" so it stops alerting on them — see Step 5 —
  and it quietly ignores those, so a house full of phones coming and going doesn't bury the one
  alert that matters.)
- **LIVE MONITOR** — watches your devices continuously and shows if a connection is
  slow or dropping. Press **STOP** when you're done.
- **TOPOLOGY MAP** — draws a picture of your network: your router in the middle, every
  device around it, coloured exactly like the device list. *New in 3.0:*
    - **Layouts:** **Rings**, **Groups** (one slice per device type, risk level or subnet — choose with
    **Type / Risk / Subnet**) or **Grid**.
    - **Zoom:** hold **Ctrl** and use the mouse wheel to zoom where the pointer is, or use **− / Fit / +**.
    - **Move around:** **right-drag** (or middle-drag) to move the whole map.
    - **Tidy it up:** **drag a device** to put it somewhere else; it stays there.
    - **Find a device:** type an IP, name or brand in the map's search box. Matches light up, and **Enter**
    jumps to the first one.
    - **Details:** **click** a device to see everything NetScout knows about it.
    - **More room:** **Expand** gives the map the whole window; **Esc** brings everything back.
    - The lines only show *how each device is reached* (through your router). They are **not** the real
    cables or switch ports, because a scan can't see those, so NetScout doesn't pretend to.
- **PACKET INSPECTOR** — a simple version of the classic "Wireshark" / tcpdump tool, for
  seeing **what is actually travelling on your network**. Set how many **SECONDS** (and an
  optional **MAX PACKETS** cap) and press RUN; it **listens** and then shows a packet-by-packet
  list plus a summary: **which protocols** are in use, **which devices are talking to which**,
  the busiest ports, and — most useful — any **plaintext protocols** (like Telnet or plain
  HTTP) where someone on the same network could read the traffic, so you know to switch those
  to the encrypted version. It only ever **listens** (it never sends a thing) and keeps only
  packet **headers and summary** — never the actual contents of your messages. It needs
  **administrator / sudo** (press that way — see Step 6), and you should only ever use it on a
  network you own or run. *(On macOS, use the built-in `sudo tcpdump` instead — NetScout will
  say so.)*

### Looking more closely

- **⭐ SECURITY AUDIT** — the "how safe is my network?" button. Press RUN and it does a device
  scan, a WiFi check and a router/firewall check all at once, then gives you a **grade from A
  to F** and a **worst-first list of anything worth fixing** — each with a plain-English
  **FIX**. It only *reads* what a normal scan can see (open doors, WiFi encryption, risky
  devices, whether this computer's firewall is on); it changes nothing and it is **not** a
  "break-in test" — think of it as a checkup, not a stress test. A great place to start, and a
  good thing to re-run now and then. It also reminds you about devices that **may still have
  their factory password** (cameras, routers, printers, NAS boxes, server controllers — it
  never tries to log in, it just tells you to check), and warns about **network mix-ups**: the
  same device address showing up on two IPs (which can mean someone is eavesdropping, or a
  cabling/bridge mistake) and **two routers** on one network.
- **SERVER SCAN** — the deep version of the audit, aimed at your **servers**. It finds the
  servers on your network (anything with a service running), then gives each one a thorough
  going-over: every open door, the software and version behind it, known-vulnerable versions,
  databases left open with no password, and the state of its security certificates — and
  grades each server **A–F** with a fix for every problem. Leave the SERVERS box empty to do
  all of them, or type specific IPs to check just those. It only reads; it never breaks in.
- **VULN SCAN** — the "**just show me everything that's vulnerable**" button. It deep-scans
  every device and gives you one list, worst first, of everything out-of-date, exposed, or
  mis-configured, each with a fix. (It spots *known* problems by version and exposure — it's a
  checkup, not a hacking tool.)
- **⭐ FULL REPORT** — the "**give me one report I can send to the boss**" button. Press RUN and
  it does the Security Audit, the Server Scan *and* the Vulnerability Scan in one go, then builds
  a single good-looking **web page** with the NetScout reaper and logo on it, an overall **A–F**
  grade, a summary, and every issue with its fix. When it's done it asks where to save it and
  opens it in your browser — and you can **print it to PDF** (Ctrl/Cmd + P → Save as PDF) to
  email or attach to a ticket. It only reads — it never touches anything.
- **PORT SCAN** — checks which "doors" (ports) are open on a device. Open doors can be
  a security risk, so this shows what's exposed. It also reads **which software and version**
  is behind each door and warns about **outdated or known-vulnerable** versions (with what
  to do), and checks **security certificates** — expired, about to expire, or self-made.
- **WIFI PASSWORD** — shows the password of the WiFi you're currently connected to.
- **BLUETOOTH** — lists Bluetooth gadgets nearby, nearest first, with a rough distance
  and a **likely range** (e.g. *~3 m, likely 2 – 5 m*). It reads what each gadget
  announces about itself, so even nameless ones are recognised: **AirPods**, **Apple
  Watch**, iPhones, **beacons** (with the web address an Eddystone beacon points to), and
  the maker from its Bluetooth ID.
    - **Computers nearby:** Windows laptops and desktops broadcast a little "I'm here"
      Bluetooth beacon that even says *which* it is, so the scan shows a **COMPUTERS
      NEARBY** line at the top listing the laptops and PCs around you — handy for spotting
      every machine in a room, on or off your network.
    - **Item trackers are put at the top:** AirTags and other Find My items, **Tile**,
      **Samsung SmartTag**, **Chipolo** and **Google Find My Device** tags. A **red dot**
      means the tracker is **away from its owner**. A tracker near its owner is normal —
      but one marked *away from owner* that keeps turning up wherever you go (several
      scans, different places) is worth checking. Your phone's own tracker alerts
      (iPhone: Find My; Android: *Unknown tracker alerts*) can make it beep so you can
      find it.
    - It only **listens** — it never connects to or changes anything.

### Everyday network tools (new)

These three are classic IT utilities — handy day to day, and none of them touch other people's
devices.

- **SUBNET CALC** — the network-engineer's calculator. Type a network like `192.168.1.0/24`
  (or an IP with a mask, or a single address) and it instantly tells you the network and
  broadcast addresses, the usable host range, how many hosts fit, the netmask and wildcard —
  for IPv4 *and* IPv6. Put a number in **SPLIT /** to carve it into equal smaller subnets. It's
  pure maths — nothing is sent over the network.
- **DNS TOOLKIT** — looks up what DNS says about a name. Enter a hostname for its addresses, or
  an IP for the name behind it (reverse lookup). Set **TYPE** to a specific record (A, AAAA,
  **MX** for mail, **TXT**, **NS**, CNAME, SOA, PTR) or **ALL** for the common set, and
  optionally point it at a specific **RESOLVER**. It shows each record, its time-to-live, and
  how fast the resolver answered. **SPEED TEST** times your own DNS server against Cloudflare,
  Google, Quad9 and OpenDNS and tells you whether switching would make websites open faster.
- **WEBSITE HEALTH** — a quick check-up for a website. Enter an address and it reports whether
  it's up, how fast it responds, any redirects it goes through, its **security certificate**
  (and when it expires), and whether the recommended **security headers** are set — graded A–F.
  It just makes a normal web request; it doesn't attack the site.

### WiFi

- **NETWORK SCAN** — all the WiFi networks your computer can hear. On **Windows** it now
  makes Windows do a **fresh scan** every time (no admin needed), so what you see is what
  is in the air *right now* — Windows on its own often shows a list that is a minute or
  more old. *(On Windows 11, Location must be switched on for any app to see WiFi
  networks: Settings › Privacy & security › Location.)*
- **ACCESS POINTS** — the WiFi "base stations" near you, **nearest first**, with their
  details. Pick one and press **LOCATE SELECTED AP**, then walk around: it says
  **WARMER** when you're getting closer and **COLDER** when you're moving away — handy
  for finding where a WiFi box actually is.
- **WIFI AUDIT** — a safety check of the WiFi around you: it flags open (unprotected)
  networks, old weak ones, and **fake copies of a network** set up to trick people.
  It only looks — it changes nothing.

### WiFi safety and coverage (new)

- **THREAT MONITOR** — a **burglar alarm for your WiFi**. Press RUN and leave it open; it
    keeps watching and rings a bell if it notices an attack in progress:
    - someone repeatedly **kicking devices off your WiFi** (a "deauth attack" — NetScout spots
      it from your computer's own record of disconnections);
    - a **fake copy of your network** appearing (an "evil twin");
    - a network suddenly **switching to weaker security**;
    - **your network vanishing** while others are still there (possible jamming);
    - a sudden **flood of fake networks**;
    - someone on your network **pretending to be your router** to read everyone's traffic
      (a "man-in-the-middle" attack) — NetScout also remembers your router between
      sessions, so it notices if it's suddenly a different one.

    It only listens — it never sends anything. If it says **ATTACK**, the fix it suggests is
    turning on **PMF** ("Protected Management Frames" / 802.11w) or **WPA3** in your router's
    settings — that makes those attacks stop working. Press **STOP** to end.

- **SPECTRUM** — shows how **crowded each WiFi channel** is where you're standing (think of
    channels as lanes on a motorway — fewer cars, faster trip). It marks each one CLEAR,
    LIGHT, BUSY or CONGESTED and tells you **the best channel to set on your router**.
- **COVERAGE SURVEY** — finds the **weak WiFi spots** in your home or office:
    1. Walk to a room (say, the kitchen).
    2. Type **Kitchen** in **SPOT NAME** and press **ADD SPOT**. Stand still a few seconds.
    3. Repeat in every room.
    4. You get a table with a signal bar for each room — **EXCELLENT, GOOD, FAIR, POOR**.
       Rooms marked POOR are where a mesh WiFi point or extra access point would help.

    The survey is remembered between sessions. **CLEAR SURVEY** starts a fresh one.

### Turning devices on and off (new)

- **POWER CONTROL** — press RUN to list your devices and how each can be powered. Pick one
    in the list — or **several**: hold **Ctrl** (or **Shift**) and click — then:
    - **WAKE UP** — switches a computer **on** over the network ("Wake-on-LAN"). Works on most
      computers plugged in **by cable**, once Wake-on-LAN is switched on in their settings.
      NetScout then **waits until the computer really answers** and tells you (*"is AWAKE — it
      answered 41 s after the wake-up packet"*), or what to check if it doesn't come up.
    - **WAKE OFFLINE** — a computer that is **off** can't show up in a scan. This button adds the
      computers NetScout has seen before but that are off right now (red dot, already selected) —
      then press **WAKE UP**. Each one turns green when it's on.
    - **CHECK IN USE** — asks the computer whether **someone is using it right now**.
    - **POWER OFF** / **RESTART** — shuts it down (or restarts it) after a countdown
      (**DELAY**). NetScout always checks whether it's in use first and asks you to confirm.
      Anyone at that computer gets a warning message. Afterwards NetScout **watches until it
      has really gone off** (its dot turns red) or has restarted.
    - **DELAY** — type seconds (`30`), a duration (`10m`, `1h30`) or a **time** (`19:00`) —
      *"POWER OFF … at 19:00 (in 3 h 12 min)?"*. Up to 24 hours ahead.
    - **CANCEL OFF** — changed your mind? This stops a shutdown during the countdown.

    With **several selected**, NetScout asks **once** for all of them. Anyone **using** their
    computer right now is **left running**, and anything that can't be switched off (a phone, a
    TV) is skipped — the question tells you which.

    **Type the login once (v1.6.0).** The **WINDOWS LOGIN** field: enter an admin user name and
    password for your PCs and press **SAVE LOGIN**. NetScout stores it encrypted and signs in to
    each machine for you from then on — you never type it again, and nobody has to remember it.
    - On a company **domain**: leave it blank. NetScout uses the Windows account *you're* signed
      in with, so there's nothing to store.
    - On a **workgroup / home network**: use the **same** admin user name and password on every
      machine (the setup script below can create it), then save that one login here.

    **Set each machine up once.** Ask for the **NetScout-RemotePower-Setup** script. You run it a
    single time on each PC or server (right-click → Run as administrator). It permanently switches
    on remote power control, and can also make a machine **shut itself off** at a set time (e.g.
    20:00) or once it's been idle — no login, no command, great for servers that waste power after
    their job is done. It survives reboots, so you never repeat it.

    **Important:** this only works on computers **you're in charge of**:

    - **Windows PCs:** you need an administrator account on that PC (NetScout must be running
      on Windows too). Two routes: **WINDOWS** (classic) and **WINRM** — WINRM uses your current
      Windows login, so there's no password to type. **AUTO** picks the right one for you.
    - **Mac / Linux / servers:** pick **SSH**, type your user name on that machine in **SSH
      USER** (it needs SSH set up with a key — ask whoever manages it).
    - **Servers with a management controller (BMC):** pick **IPMI**. It talks to the server's
      *out-of-band* controller (a separate little computer on the motherboard), so it can power
      the server **off**, **restart** it, **power it on**, or **hard power-cycle** it even when the
      server itself is hung — the POWER ON and HARD POWER CYCLE options are on the right-click menu.
      It asks for the BMC's address and login when you use it — nothing is stored, and the password
      is passed straight to the controller, never shown or written to the command line. With IPMI,
      **CHECK IN USE** asks the controller whether the server is **on or off**.

    Phones, TVs, cameras and smart gadgets can't be switched off over the network — no app
    can do that, and NetScout tells you so. The computer (or the BMC) itself checks your
    permission, so nobody can use this to switch off machines that aren't theirs. There is **no**
    "switch off any device" button, and there never will be — a tool that forced devices off
    without their permission would be an attack, not a defence.

- **SHUT DOWN ALL IDLE / ALL MANAGED** — shut down every computer in the list **that you
  administer** at once (the "PCs left on overnight waste power" case). *ALL IDLE* skips anyone
  still working; *ALL MANAGED* doesn't. Only Windows / WinRM / SSH machines are ever touched —
  phones, TVs, gadgets and this PC are left alone.

### Saving power the lasting way — POWER POLICY (new in v1.4.0)

POWER CONTROL shuts a machine down *right now*. **POWER POLICY** sets a **rule that keeps saving
power on its own**, every day, without NetScout having to be there. Press RUN to list your devices,
pick one, fill in the small boxes at the top (**IDLE min**, **OFF at** a time like `22:00`, your
**IT subnet**, and an **SSH USER** for Mac/Linux), then use a button or right-click the device:

- **SLEEP WHEN IDLE** — the screen and the computer go to sleep after the minutes you set (on
  battery **and** plugged in).
- **SHUT DOWN NIGHTLY** — the computer shuts itself down every day at the time you chose. People
  still get the normal save-your-work warning, and you can undo it any time with **CANCEL NIGHTLY**.
- **ALLOW IT MGMT** — the **real fix** for the "lots of PCs stay on and we can't reach them" problem.
  Many laptops are set to the Windows **"Public"** network, which *blocks* the very channels IT needs
  (WinRM / Remote Desktop / file sharing). Rather than weaken the firewall, this adds **one narrow
  rule** that lets **only your IT network** reach those channels — nothing else changes. **REMOVE IT
  MGMT** takes it back out.

Every button **shows you the exact command first** and asks before anything happens, and every
"set" has a matching "clear", so nothing is a one-way door. It reaches a Windows PC over **WinRM**
and a Mac/Linux machine over **SSH** — the same permission check as a shutdown, so it only ever
changes a machine you're genuinely in charge of.

### Seeing (and rolling out) the savings — POWER SAVER (new in v1.4.0)

- **POWER SAVER** — press RUN and NetScout shows **exactly what the machines left on after hours cost**
  — **per hour, per night, per week, per month and per year**, per device and per type, worst
  offenders first. **New in v1.6.0:** pick **any currency** in **CURRENCY** (CHF, EUR, USD, GBP, JPY …
  160+ of them); switching converts your price at the European Central Bank's daily rate. Set **PRICE
  /kWh** to your own electricity price and leave **IDLE WATTS** on **auto** (typical figures per type:
  desktop 50 W, laptop 12 W) or type one number for all. Your choices are remembered, and the
  DASHBOARD uses them too. It's an estimate, not a meter reading.
- **SAVE DEPLOYMENT PACK** — writes a folder of ready-to-use files so your IT team can set the whole
  fleet at once instead of one PC at a time: a **Windows PowerShell script** (sleep + nightly shutdown
    + the IT-management fix, all reversible with `-Undo`), a **Linux** equivalent, a **Group Policy**
  how-to, and a plain-English **root-cause guide**. Start with `README.txt` in that folder.

### The weekly health report — HEALTH REPORT (new in v1.5.0)

A one-look summary of your whole network, the kind you'd send your boss or keep for the file. Press RUN
and NetScout scans, then shows:

- how many devices, and an overall **grade from A to F** (one serious problem pulls the grade down — the
  point is to surface the worst thing first);
- the **risks, worst first**, each with the reason; and
- **what changed since the last report** — devices that appeared or disappeared (matched by their hardware
  ID, so a device that merely got a new IP isn't counted as both gone and new).

Then:

- **EMAIL IT NOW** sends it to the address in your Guardian email settings (Settings → Guardian). The same
  SMTP settings that send Guardian alerts send this.
- **SAVE HTML** keeps a copy you can open in any browser or attach to a ticket.
- **SCHEDULE WEEKLY** shows you the single command to paste in (once, as an administrator) so this PC
  **emails the report every week on its own** — NetScout doesn't even need to be open. It works because the
  installed NetScout also runs from the command line: `NetScout wreport --email` does the whole thing
  headless.

### The action trail — ACTION LOG (new in v1.5.0)

Everything NetScout can *do* to your network — shut a machine down, push a power policy, block a host,
disable a switch port — is now written to a permanent log. **ACTION LOG** shows it newest-first: **who** ran
each action (the user and computer), **when**, the **exact command** that was sent, and whether it worked.

Nothing that only *reads* (a scan, a report) is logged — only real changes. It's the accountability trail a
team wants behind a tool this capable, and it pairs with the "here's the exact command" preview you already
see before any action runs.

- **EXPORT** saves the whole trail to a text file for your records.
- **CLEAR LOG** wipes it (it asks first, and suggests EXPORT — this can't be undone).

### Scanning several networks at once — SITES and PROFILES (new in v1.5.0)

A real company network is more than one subnet. On **DEVICE SCAN** you'll now find:

- a **SITES** box — type one or more networks (for example `10.0.1.0/24, 10.0.2.0/24`) and NetScout sweeps
  them all in one run, showing everything in a single table with a new **SITE** column that tells you which
  network each device is on. Leave it blank and DEVICE SCAN works exactly as before (just your own network).
- **PROFILE** buttons — **SAVE AS** stores the current SITES (and the SHOW filter) under a name like
  "Server VLAN" or "Guest WiFi"; **LOAD** picks a saved one instead of retyping the ranges; **DELETE**
  removes one.

As always, only scan networks you own or are responsible for.

### Watching and steering your own cameras (new)

- **IP CAMERA** — shows the **live picture** from a security camera and lets you **move it**:
  **W** up, **S** down, **A** left, **D** right, **E** zoom in, **Q** zoom out (hold the key to keep
  moving, let go to stop).
    1. Type the camera's address in **CAMERA**.
    2. Type **the camera's own login** in **USER** and **PASSWORD** — the one set in the camera's web
       page or app (often under *Network › ONVIF*). This is not your Windows password.
    3. Press **RUN**. The picture appears; click it once if the keys don't respond.

    Don't know the camera's address? Press **FIND CAMERAS** — NetScout lists the cameras on your
    network; click one and its address is filled in for you.

    **New in v1.6.0:** after logging in, NetScout shows what the camera is (**model, firmware,
    its clock** and its video streams) and runs a **security check** on it — for example whether
    its video can be watched **without a password**, or its clock is wrong. Problems also show in
    the line under the picture and on the **SECURITY** tile.
    - **1** to **9** — go to the camera's saved positions (**presets**). **Ctrl+1** to **Ctrl+9**
      saves where it's pointing now.
    - **P** or **SAVE PICTURE** — keeps the picture as a photo in your *Pictures › NetScout* folder.

    It works with any camera that supports **ONVIF** (most security cameras do). The camera checks
    the login itself on every picture and every move, so this only works on cameras you have the
    password for — running NetScout as administrator doesn't change that, and that's the point.
    For smooth full-quality video, the RTSP link shown under the picture opens in **VLC**.

### If an attack is happening — cut the attacker off (new)

You don't power the attacker's device off (you have no right to, and it may not even be a real
computer). You shut it **out**, two reversible ways:

- **Right-click the device → BLOCK … at THIS PC's firewall.** This adds a rule to **your own
  computer's** firewall so that machine can't reach it any more. It needs admin/root on *your*
  PC, works on Windows and Linux, affects **no other device**, and **UNBLOCK** removes it again.
  This is the one that always works — no special equipment needed.
- **Right-click the device → DISCONNECT (disable its switch port).** If you run a **managed
  switch**, this cuts that one device off the network entirely by switching off its port — the
  same thing a corporate "network access control" box does automatically. **RECONNECT** restores
  it. It needs the switch's SNMP password (see Step 7).

THREAT MONITOR and the ARP-spoofing check will point out a machine impersonating your router;
those are exactly the ones to block or disconnect.

### For bigger / office networks (need a special "managed" switch)
*A "switch" is a box that lots of network cables plug into. A "managed" one is a smarter,
usually business-grade version. If you don't have one, skip these three.*

- **SWITCH PORT** — tells you exactly which socket on the switch this computer is in.
- **⭐ SWITCH X-RAY** — the whole picture of a managed switch in one read. Type the switch's
  address into the **SWITCH** box (leave it empty to ask your router) and it shows you two
  things:
    1. **Cable health** — every port, flagging any faulty cable, including the sneaky kind that
     still works but is **secretly running ten times too slow** because a wire inside is broken.
    2. **A port map** — *which device is plugged into each port*, named from your last scan (so
     you see "Leon-ThinkPad on port 3", not just a number), along with its **VLAN**. Busy
     uplink ports (the ones leading to the rest of the network) are marked so they don't clutter
     the view. It's all **read-only** — NetScout only *asks* the switch, it never changes it.
- **DHCP CHECK** — makes sure only one box is handing out addresses on your network.
  Two is a problem and causes random connection failures.

### Protecting this computer

- **FIREWALL** — a firewall is like a **locked front door for your computer**. This tool
  shows whether yours is switched on, and **what doors are currently open to the
  outside**, with warnings about the risky ones. Buttons can turn the firewall on
  (needs admin — see Step 6).
- **MAC PRIVACY** — creates a random serial number for your computer so it's harder to
  track you by your device. (It changes how your computer appears on the network — it
  does **not** hide your internet address or make you invisible.)

---

### Your data is safe — even if the power goes out (new in v1.6.0)

Everything NetScout remembers (your notes and tags, approved devices, scan profiles, the Guardian
settings, the scan history, the action log, the asset inventory) is saved **all-or-nothing**: a crash,
a power cut or a full disk can't leave a half-written file behind. NetScout also keeps the **previous
good version** of each file in a hidden folder called **`.netscout_safe`** in your user folder. If a file
ever gets damaged, NetScout **repairs it automatically** from that copy and tells you in one line
("DATA SAFETY: … was damaged - restored from backup") — the damaged file is kept there too, never
deleted. Two NetScout windows saving at the same moment no longer overwrite each other.

The **email password** for Guardian alerts is stored **encrypted** on Windows (only your Windows account
on this PC can read it). If you'd rather not store it at all, set the environment variable
**`NETSCOUT_SMTP_PASS`** and NetScout uses that instead, without ever writing it to disk.

### ⭐ The Security Edition tools (new)

These live in the **SECURITY** group at the top of the left side, in this order: Security Overview, Threat
Intelligence, Incident Center, Vulnerability Management, Asset Security, Background Watch (Guardian), Network
Security, Threat Hunting, Posture & Compliance, Automation, Evidence & Audit, Security Settings. None of them changes anything on
your network — they look, judge, and tell you. Each problem shows **two things**: how **bad** it is
(CRITICAL → INFO) and how **sure** NetScout is:

- **confirmed** — NetScout saw it directly (for example, a port that answered);
- **suspected** — very likely, but worth checking (for example, *"this version has a known hole"* —
  the maker may have fixed it without changing the version number);
- **unverified** — a hint only.

**SECURITY OVERVIEW** — press **Run** and get your network's grade and every problem, worst first,
with how sure NetScout is. Problems don't pile up: running it again updates the same list.
It now also checks the software your devices announce against the official lists of known
security holes (**NVD**) and holes that are **actively being exploited** (**CISA KEV**). No internet?
It uses the copy it saved last time — and **IMPORT FEED** loads a list downloaded on another computer.

- **VERIFY FINDING** — you checked a problem yourself? Type its **#** number and say *confirmed*,
  *false positive*, *not applicable* (e.g. "the maker fixed it already") or *resolved*. Only then does
  NetScout call something *confirmed*. Your reason is kept.

**INCIDENT CENTER** — when something needs real follow-up, make it an **incident**: a case file with an
owner, notes, a timeline, saved evidence (with a fingerprint, so any later change to it is noticed),
and what was done to fix it. **CLOSE** only works when everything is really handled. If someone has to
**cut a device off** (containment), that needs an ADMIN, a written plan for how to **undo** it, and a
separate yes — and the undo has to be done before the case can close.

**NETWORK SECURITY** — the bigger-network checks:

- **switches and VLANs** — reads managed switches over **SNMPv3** (the version with a password; press
  **SNMPv3 LOGIN** once) and shows which "virtual networks" (VLANs) each port is in;
- **ZONES** — tell NetScout which networks must stay apart (e.g. *guests* must not reach *servers*),
  and it tests whether they really are;
- **firewall** — whether this computer's firewall rules leave risky doors open to everyone;
- **rogue DHCP** — a second box handing out internet settings (often a home router plugged in the wrong
  way round). **APPROVE DHCP** marks your real one;
- **rogue Wi-Fi** — an unknown radio using your Wi-Fi name, or a look-alike name (*Company_WiFi* vs
  *Company-WiFi*). **APPROVE WIFI** marks your real ones;
- **DNS** — whether your internet "phone book" is being tampered with.
It only **reports** these — it never attacks, blocks or kicks anyone off.

**THREAT HUNTING** — set **LISTEN** (e.g. 60 seconds) and press **Run**. NetScout listens quietly to *who
talks to whom* on your network — never to what they say — and looks back over the last 24 hours for
patterns worth a look: a device "checking in" with the same internet address every minute, one computer
trying to get into lots of others, someone scanning ports, old unencrypted logins (FTP, Telnet), odd DNS
lookups, or a very big upload. Each one explains **what it means** and the harmless reasons it could have
(update programs check in regularly too!). Run NetScout **as administrator** to see the whole network's
traffic; without that it looks at this computer's own connections — and then even tells you **which
program** made each one. **HISTORY** shows the busiest devices and new internet addresses; **APPROVE** tells
NetScout a server is fine so it stops mentioning it.

**POSTURE & COMPLIANCE** — your network's **security score from 0 to 100**, split into nine areas
(network, servers, devices, Wi-Fi, firewall, known security holes, passwords, monitoring, backups). Every
point you lost is listed with the reason, so you know exactly what to fix. Next to the score — but **not
mixed into it** — it shows **coverage** (how much was actually checked) and **confidence** (how much to trust
the score). If too little was checked, it shows **no score** rather than a misleading good one, and tells you
which tool to run. **ATTEST** asks the questions a scanner can't answer (*Do you have backups? Is one kept
off-site? Did you test restoring?*) — be honest, it's your own check-up. At the bottom is a check-list based on
the well-known **CIS Controls** (PASS / FAIL / not checked) — a self-check, not an official certificate.

**BACKGROUND WATCH got smarter (Advanced Guardian)** — it now **remembers your network for months**.
It tells you about a device that has **never** been here before, a service that suddenly appears or
disappears, a device online at an unusual hour, or the router's identity changing. Related changes are
grouped (*"port 23 opened on 4 devices at once — find the common cause"*). A problem that keeps going
gets **escalated** instead of messaging you every 5 minutes, and **Export → Guardian health check** tells
you if the watch itself has a problem (computer asleep, alerts not arriving). It never calls anything
an attack — unusual isn't the same as bad, and it always says what the harmless reason could be.

**THREAT INTELLIGENCE** — the lists of known security holes NetScout checks against: how fresh they are,
whether NetScout may download updates (**ONLINE ON/OFF**), and every match — the ones being **actively
exploited** right now first.

**VULN MANAGEMENT** — your to-do list of security holes, oldest and most urgent first, with a **fix-by date**
for each (a week for the dangerous ones) and **OVERDUE** in red when it's late. **VERIFY** and **OPEN
INCIDENT** work on the **#** numbers.

**ASSET SECURITY** — every device you own with its own **score out of 100** and its problems; **DETAILS**
shows everything about one device, with how to fix it.

**AUTOMATION** — have NetScout check your network **by itself**, every day or week, even when the app is
closed. **SCHEDULE** shows the one line to paste (as admin); you only get an e-mail when something **new and
serious** turns up. **RUN NOW** does it right away.

**EVIDENCE & AUDIT** — proof of who did what: the action log (checked for changes), every incident's
evidence (checked too), and your ATTEST answers. **EXPORT** saves it all for an auditor.

**SECURITY SETTINGS** — who may do what on this PC, which networks NetScout may look at (**SCOPE**),
whether your saved passwords are really protected, and **BACK UP DATA**: everything NetScout knows, saved
into one checked zip file. To restore it, unzip it into your home folder.

**ACTION LOG → VERIFY INTEGRITY** — every action NetScout takes is written down and chained together,
so if anyone edits or deletes a line, NetScout notices.

**Who may do what (VIEWER / OPERATOR / ADMIN)** — on the SECURITY OVERVIEW screen. A VIEWER only looks;
an OPERATOR can record verdicts, work incidents, approve servers and answer ATTEST; only an ADMIN can switch machines off or approve
containment. NetScout also only works inside the networks you've **allowed** (your own, by default).

### ⭐ NetScout 4.0 — Network Intelligence (new in 4.0)

4.0 adds nine new tools. Together they let NetScout look after a **whole** network: several subnets,
your switches, how fast things are, what's normal, and which security problems are really fixed. You can
use as many or as few of them as you like. None of them changes anything on your network by itself.

#### SUBNETS & SCOPE — tell NetScout which networks it may scan (RECON)

DEVICE SCAN looks at the network your computer is on. Offices often have more networks than that, for
example a server network or a camera network. **SUBNETS & SCOPE** is where you list them.

1. Press **ADD RANGE** and type the network, for example `10.0.20.0/24`, and give it a name. Only
   private networks are accepted, or the ones your company listed under SECURITY SETTINGS › SCOPE.
   NetScout refuses public internet ranges.
2. **EDIT** lets you change a range:
    - Pick the **interface** to use (if your computer has several network ports).
    - Turn on **polite** mode, which is slower and gentler on old equipment.
    - Set a **time limit** for how long one range may take.
3. Press **SCAN RANGES**, choose which ranges (or `all`), and **read the summary** before you say yes. It
   shows exactly how many addresses will be checked, through which interface, with which limits, and
   anything that will *not* be scanned and why.
4. **STOP** cancels cleanly. A stopped or failed range never counts a device as "gone".

Each range shows how many devices are on it and how its last scan went. A device keeps its history when
its IP changes, because NetScout recognises it by its MAC address. **Likely offline** only appears after
two complete scans missed it **and** it hasn't answered for 30 minutes. One missed scan says
**unconfirmed**.

#### DEVICE IDENTITY — what is each device, and how sure is NetScout? (HOME)

Every device gets a **type, vendor, model, operating system and name**, each with how sure NetScout is
about it:

- **high:** several independent signs agree
- **medium:** one good sign
- **low:** only a hint, such as a MAC prefix or a TTL
- **unknown:** NetScout found nothing, so it doesn't guess

- **EXPLAIN** shows the evidence **for and against**, with where it came from. For example: port 9100 is
  open (tcp-connect); the printer said its model over IPP; but its TTL looks like network gear. Below that
  is everything NetScout observed, and when.
- **CORRECT** fixes a wrong answer. You have to say why. Your correction is shown from then on, and the
  original evidence stays underneath. If a later scan strongly disagrees, NetScout points it out.
  **UNDO CORRECTION** takes it back.
- **HISTORY** shows every change. **MERGE** joins two records that are really the same device.
- **SHOW** filters the list: unknown / low / corrected / likely offline / one range / any text.

#### SWITCHES & PORTS — read your managed switches (DIAGNOSE)

If you have managed switches (the kind with a web page and SNMP), NetScout can **read** them. It never
changes anything on a switch.

1. **ADD SWITCH:** type its IP address and pick the SNMP version.
    - **Version 3** is the safe one: you type a user name and password, and every answer is checked for a
     signature.
    - **Version 2c / 1** work too, but NetScout warns you first. Those versions send their "community"
     (a kind of password) over the network unprotected. NetScout keeps it in your computer's secure
     storage and never shows it again.
2. **POLL** reads the switch.
3. **PORTS** shows each port:
    - whether it's up, its speed and duplex (**half** duplex is shown in red, because it usually means a
     problem)
    - its VLAN, traffic in and out, and new errors since the last poll
    - how many devices were seen behind it
    - what's plugged in (LLDP/CDP) and PoE power
    - **n/a** means the switch doesn't offer that information. It never means zero.
4. **FIND DEVICE:** type an IP or MAC and NetScout tells you where it's plugged in, **and how it knows**:
    - **confirmed:** the device announced itself.
    - **inferred:** its address was learned on a port with only one or two devices.
    - **behind an uplink:** it was seen on a port that leads to another switch, so NetScout won't claim it's
     plugged in there.
5. **LINKS** lists the connections between switches and devices, keeping confirmed and inferred apart.

#### PERFORMANCE — is the network fast and up? (MONITOR)

**ADD MONITOR** watches one thing at a time:

- **ping** a host
- your **gateway** (router)
- a **DNS** server
- a **TCP** port of a service (e.g. 443 on your intranet)
- a website over **HTTP(S)**
- a **switch port's** traffic

Each monitor has its own interval. Press **START / STOP** to run them; the Reaper says **WATCHING** while
they do. Monitors run while NetScout is open.

- The list shows each monitor's latest reading, 1-hour and 24-hour averages, the p95 and availability.
- **DETAILS** draws the last readings as a small graph (× marks a failed check).
- **unavailable** means NetScout couldn't measure, and **stale** means there's no recent data. Neither
  counts as an outage.
- **What might explain it** suggests causes as **hypotheses**, never as facts. For example: "outside
  targets are slow while the gateway is fine, which points upstream (your internet line)".

#### ANOMALIES — what's unusual compared with normal? (MONITOR)

NetScout learns what's normal for **your** network. Where it can, it compares the same hour on earlier
weeks, so a busy Monday morning isn't "unusual". Every anomaly shows its numbers, for example
*"latency 95 ms now, usually 11 ms (4 values over 28 days) — 85 spreads higher than normal"*.

- New monitors stay in **LEARNING** until there's a day of history.
- **EXPLAIN** shows the evidence. **INVESTIGATE** opens an incident with the numbers attached.
- **ACKNOWLEDGE** if you've seen it, **SUPPRESS** for a few hours with a reason (e.g. "nightly backup"),
  **RESOLVE** with a note.
- It also warns when your **gateway's MAC address changes**. That's normal if the router was replaced,
  and it's also what an ARP-spoofing attack looks like, so check. Only alerts like that make the Reaper
  show THREAT.

#### VULN REMEDIATION — follow a security hole until it's really fixed (SECURITY)

**ASSESS** checks the software each device was seen running against the official list of known holes
(the NVD). It marks how sure it is:

- **confirmed:** the version came from a trusted source, such as an SNMPv3 read or a version you typed
  in with **ADD VERSION**.
- **possible:** the version came from a "banner" a program shows to everyone. That's not proof, because
  Linux distributions often fix holes without changing the version number.
- **unverified:** the version is unknown.

Records marked **KEV** are being actively exploited (from the US agency CISA's list). Fix those first.
The list is already sorted by **priority**, and each row says why.

When you've fixed something, press **REMEDIATED** and say what you did. The record stays *"remediation
pending"* until the next **ASSESS** actually **sees** a fixed version. Only then does it say
**VERIFIED FIXED**. If the old version is still there, it says **STILL VULNERABLE**.

**DATA** imports the CVE lists for offline networks, and *end-of-life* data (NetScout only says something
is end-of-life when you've imported that information). It also exports the list as CSV or JSON.

#### PLAYBOOKS — a calm, step-by-step response (SECURITY)

Six ready-made responses: unknown device, gateway MAC changed, service down, slow network, an actively
exploited vulnerability, and switch-port errors. **START** one and NetScout does the **READ** steps,
gathering the facts. Then it waits for you:

- An **ACTION** step is something only **you** do, like unplugging a device, blocking it, or restarting a
  service. Press **APPROVE** and type the exact target (e.g. the IP) to confirm. Then do it, and press
  **DONE / FAILED** to record whether it worked. NetScout never does it for you.
- The **VERIFY** step checks with fresh data that it worked. If not, it says so. Fix it, then press
  **VERIFY AGAIN**.

**TIMELINE** shows who did what and when, failed attempts included.

#### REPORT CENTER — reports to hand out (HOME)

**GENERATE** makes one of eleven reports as **PDF, HTML, CSV or JSON**. Each report says when it was made,
what it covers, how fresh its data is, and what it can't show. Reports never contain passwords or SNMP
communities.

The eleven reports:

- asset inventory
- subnet coverage
- device identity
- switches and ports
- performance
- anomalies
- vulnerabilities
- remediation progress
- playbooks
- data health
- then and now (new in 4.1, see below)

#### DATA & BACKUPS — keep the 4.0 data safe (MANAGE)

- NetScout makes a **verified backup every day** by itself. **BACK UP NOW** makes one right away.
- **VERIFY** checks a backup is intact and unchanged.
- **RESTORE** puts a backup back. You have to type RESTORE, and NetScout first backs up what you have
  now, so nothing is ever lost.
- **CHECK & REPAIR** checks the database, joins duplicate devices and tidies up after a crash.
- **EXPORT / IMPORT** moves the data to a new computer. Passwords are never exported, so you type them
  again there.

### ⭐ NetScout 4.1 — the Reaper wakes up, Guardian keeps watch (new in 4.1)

The same tools as 4.0, with new buttons in the 4.0 workspaces and a Reaper who really works.

#### The Reaper

- The Reaper moves **properly** now: hood, skull, jaw, eyes, arm, hand, scythe and robe each have their
  own motion. Every tool has its own way of working. DEVICE SCAN sweeps the room, PORT SCAN taps one
  target after another, TRACEROUTE follows the real hops.
- He reacts only to **real** things NetScout finds: a new device, a risky port, an alert, a finished
  backup. He never makes something up.
- When you leave the computer, he slows down and later goes into a quiet watch. Touch the app and he
  wakes up.
- **View ▾ › Reaper: calm / normal / lively** sets how much he moves. **Reduce motion** still stops him
  completely, and the note under his header says why.

#### Seeing more devices at once (new in 4.1.1)

**New in 4.1.2:** SETTINGS opens the scan settings in a small **Scan settings** window beside the device list instead of above it, so the list keeps its full height while you change them. Drag the window wherever it is out of your way; it reopens there. DONE, Esc or Enter closes it. **View › Scan settings…** and **Ctrl+,** open it too, also with BIGGER TABLE on.

- In **DEVICE SCAN**, the settings you set once (how often LIVE MONITOR and BACKGROUND WATCH check, the alert
  webhook, extra sites, saved profiles) are folded behind **SETTINGS ▾**, so the device list has more room.
  Click it to see them again. The short line next to it tells you what they're set to.
- **BIGGER TABLE ▴**, at the top right of the list (or **Ctrl+B**), hides the four number tiles and the
  options, so the list fills the window. **NORMAL VIEW ▾** brings them back. NetScout remembers which one
  you like.
- **The mouse wheel** scrolls the list three rows at a time, wherever the mouse is over the list, and it
  works with laptop touchpads too. **Shift + wheel** scrolls sideways to the columns on the right.

#### Switches: encryption and history (SWITCHES & PORTS)

- **SNMPv3 can be encrypted now (AES).** When you add a switch or log in with SNMPv3, NetScout asks for
  the privacy (encryption) password. AES is the only choice. If the switch is set to DES, change it to AES
  on the switch, because DES is broken and NetScout won't use it.
- **MAC TABLE** shows which device is plugged in where: *confirmed* or *inferred*. Devices that keep
  jumping between ports are flagged.
- **HISTORY** shows what happened on a port: cable plugged or unplugged, port switched off, speed changes,
  new devices, devices moving.

#### Device identity: more clues (DEVICE IDENTITY)

- NetScout now also reads what a device says about itself in its **SSH greeting**, its **web page**, and
  its **TLS certificate**. These clues help, but on their own they never count as "sure".
- **DHCP LISTEN** listens for a few minutes while devices ask for an IP address. Windows, Android and
  macOS each ask in their own way, and that tells NetScout a bit more about devices it already knows.
    - It only **listens**. It never answers or sends anything.
    - It needs administrator rights.

#### Vulnerabilities: what to do (VULN REMEDIATION)

- **DETAILS** now has **WHAT TO DO**. Each step comes with where it comes from: the official CISA
  instruction, the first fixed version, the vendor's advisory page, or "this version gets no more
  security fixes".
- **DATA › lifecycle** downloads end-of-life dates from endoflife.date for the software NetScout has seen.

#### Guardian: it notices more (ANOMALIES)

- A monitor that fails **5 times in a row** is flagged right away, even a brand-new one.
- **DNS lookups that fail now and then** (more often than usual), **on-and-off failures** through the day,
  and **a slow, steady slowdown** over days are flagged too.
- **Configuration changes.**
    - Your computer's DNS servers changed while you stayed on the same router. That can happen after a
      router change, and it's also what DNS hijacking looks like.
    - A switch got new firmware, a new VLAN, or a port moved to another VLAN.
    - A risky port (Telnet, RDP, file sharing…) answered on a device for the first time.
- A change stays on the list until you **ACKNOWLEDGE** or **RESOLVE** it. **CHANGES** shows the whole
  history, with exactly what changed.
- **FALSE POSITIVE**: if something isn't a problem, say why. If it happens again in the next 30 days,
  NetScout still records it, but takes it less seriously.

#### PERFORMANCE: the long view and the background service

- **DETAILS** now shows a monitor's **trend** (is it slowly getting worse?) and **this week against last
  week**.
- **SERVICE** — keep NetScout watching when the window is closed:
    - **start** runs it now, until you log out. **stop** stops it.
    - **install** starts it every time you log in. NetScout shows you exactly what it will set up and asks
      first. **uninstall** removes it again.
    - It runs your monitors, the anomaly checks, switch polls, the daily backup and scheduled reports.
    - It **only reads**: it never switches anything off, never blocks, never changes a switch. It also
      opens no network connection for itself.
    - While it runs, the app shows its results and doesn't measure a second time.

#### INCIDENT CENTER: actions

- **ACTIONS** adds tasks to an incident: what has to be done, by whom, by when.
- If a task would **disrupt** something (switching off a port, a PC, a service), an **ADMIN** must
  approve it first.
- When it's done, say what happened. Someone then **verifies** it. If it doesn't work, it goes back to open.
- An incident can only be closed once every task is verified or cancelled.

#### REPORT CENTER: then and now, on a schedule

- **THEN AND NOW** compares this week (or any number of days) with the one before: devices, new devices,
  anomalies, vulnerabilities, fixes, configuration changes, and each monitor's speed and availability.
- **SCHEDULE** saves a report regularly into a folder, for example every Monday. Each time it makes a
  **new** file, so nothing is ever overwritten.

#### DATA & BACKUPS: restores are double-checked

After a **RESTORE**, NetScout checks that the database is intact and that every table holds exactly what
the backup had. If anything doesn't match, it **puts your previous data back** by itself and tells you why.

### ⭐ NetScout 5.0 — knowing exactly what answers (new in 5.0)

5.0 makes NetScout say exactly *what* answers on each device, and how sure it is.

#### PORT SCAN: two new columns

- **PRODUCT / VERSION** names the program that answered, for example *OpenSSH 9.6p1* or *Apache httpd
  2.4.58*. If the program doesn't say its version, NetScout doesn't make one up.
- **IDENTIFIED** says how sure NetScout is:
    - **confirmed**: the service proved what it is.
    - **probable**: the answer matches what NetScout knows, but the proof wasn't complete.
    - **assumed**: the port gave nothing to go on. NetScout only shows the port's usual name, at 20%.
    - **unknown**: something answered, but NetScout doesn't recognise it. It won't guess a name.

Click a row to see the evidence in the DETAIL line. A row marked **unexpected service** means something
other than the usual program answers on that port, for example SSH on 443. That's worth a look.

A port can show up twice, once as TCP and once as UDP (DNS on 53 does). Those are two different services.

#### The operating system: one verdict, with reasons

A device's detail now shows the operating system **and a status**: *identified*, *probable*, *conflicting*
(the clues disagree) or *unknown*. NetScout collects the clues (how the device answers network packets, what
its services say about themselves, Windows' own version number from file sharing, what smart TVs and
speakers report) and lists every clue for and against. On the command line, `python3 netscout.py identify
192.168.1.20` shows the whole reasoning.

If you see **conflicting**, two kinds of clues point to different systems. For example, a Linux machine might
be running a program that imitates Windows. NetScout tells you rather than picking one.

#### TOPOLOGY MAP: real links

Press **Links** in the map toolbar to show the connections NetScout can actually see:

- solid lines are **Confirmed**: your switches reported the neighbour;
- dashed lines are **Inferred**: a switch's address table, the router, a traceroute, or traffic NetScout
  recorded;
- **Unknown** lines are drawn too, with a note saying why.

Traffic between two devices means they talk to each other. It doesn't mean there is a cable between them.

#### Switches: type the community

NetScout no longer tries "public" and "private" by itself, because that's guessing a password. Type your
switch's community in **SWITCH X-RAY › COMMUNITY**. If your network really uses "public", you can allow it
once in **NETWORK SECURITY › SNMP 'PUBLIC'**.

#### What works on this computer?

**View › What works on this computer…** lists each feature for Windows, macOS and Linux, what it needs (for
example administrator rights or a tool that isn't installed), and whether it works on *this* computer right
now.

### Switching computers off from NetScout — the one-time setup (Company & GitHub versions)

Each version comes with a **NetScout-RemotePower-Setup** folder. Run the right part **once** on each
computer you want to be able to switch off:

- **Windows computers:** right-click **Setup-NetScout-RemotePower.bat** → *Run as administrator* →
  option **1**. *Company version* (office with a Windows domain): that's all — NetScout uses your own
  sign-in. *GitHub version* (home / small office): also option **4** (one shared admin account), then
  type that login into NetScout once and press **SAVE LOGIN**.
- **Linux computers and Macs:** first, on the computer running NetScout, make a key once by typing
  `ssh-keygen -t ed25519` in a terminal (press Enter at every question). Then on each Linux machine or
  Mac: `sudo bash netscout-remotepower-setup.sh` → option **1** → paste the key it asks for. In NetScout
  choose method **SSH** and user **netscout-power**. That account has no password, only your key opens it,
  and it can do exactly one thing: shut the computer down.
- Both setups also have **2** (switch off every day at a set time) and **3** (switch off after being idle) —
  great for servers that only work for an hour. **7** undoes everything.

---

## Step 5 — Right-clicking a device (handy extras)

In the DEVICE SCAN list, **right-click any device** for:

- **EDIT NOTE / TAG** — give it a nickname like *"Living room TV"* so you recognise it
  next time. The nickname sticks to the device even if its address changes.
- **MARK AS APPROVED** — tell BACKGROUND WATCH *"this one is fine, don't warn me about
  it."* Do this for all your own devices and the bell will only ring for genuine
  strangers.
- **DISCONNECT (disable its switch port)** — **kick a device off the network.** Use this
  if you spot something suspicious. **RECONNECT** puts it back. (This needs a managed
  switch and its password — see Step 7 — so not everyone can do it, which is the point.)
- **WAKE UP / CHECK IF IN USE / POWER OFF / RESTART / CANCEL** — the same power actions as
  the POWER CONTROL tool, right from the device list. With several devices selected, they act on
  all of them (the menu says *"(3 selected)"*).

---

## Step 6 — When something asks for "administrator rights"

A couple of actions (turning the firewall on, changing your MAC address) actually change
your computer's settings, so your computer asks for permission first. This is normal and
good — it stops random apps changing important settings.

- **Windows:** close NetScout, **right-click its icon, choose "Run as administrator,"**
  then try again.
- **Mac / Linux:** you'll need to start it with `sudo` (ask whoever set it up if you're
  unsure).

If you don't do this, NetScout won't break — it'll just tell you politely that it needs
more permission.

---

## Step 7 — About the "switch" tools

**SWITCH PORT, SWITCH X-RAY and DISCONNECT** only work if your network has a **managed
switch** (a business-grade box that cables plug into) with a setting called **SNMP**
turned on.

In plain terms: these are **office / IT tools**. On a normal home network you probably
don't have the right equipment for them, and that's completely fine — **everything else
in NetScout works without it.** If one of these says *"the switch did not answer,"* that's
all it means.

---

## Step 8 — If something doesn't work

- **"No WiFi networks found."** → Turn WiFi on. On Windows 11, also turn on Location
  (Settings → Privacy → Location). On a newer Mac, allow NetScout under Privacy →
  Location Services.
- **A switch tool says the switch didn't answer.** → See Step 7. You likely don't have
  a managed switch, or its SNMP setting is off. Nothing's broken.
- **The text is too small / window feels cramped.** → **View ▾ › Zoom in** (or Ctrl +), or
  **View ▾ › Fullscreen** (or the F11 key).
- **Can't find the DISCONNECT option.** → It's not a left-side button. **Right-click a
  device** in the DEVICE SCAN list.
- **A scrollbar won't move.** → That just means there's nothing to scroll in that
  direction — the list already fits. It'll work when there's more to show.
- **Windows says "Failed to load Python DLL", or asks for Python.** → Ask whoever gave you
  NetScout for the **NetScout-Folder** version (a .zip): unzip it and run **NetScout.exe**
  inside. That version works on PCs where antivirus or company settings block the
  single-file one. NetScout needs **64-bit Windows 10 or 11**.
- **POWER OFF / RESTART failed (and the Action Log says why).** → NetScout now shows the reason
  in the pop-up *and* in the ACTION LOG. The usual ones, on a home/office (workgroup) network:
    - *"Access denied"* → you need an **administrator** account on that PC (the same user name and
      password you use on your own, or a domain admin).
    - *"No usable reply / refuses remote shutdown"* → on **that** PC, allow **File and Printer
      Sharing** (and "Remote Shutdown") through its firewall, and — the piece people miss on a
      workgroup PC — set `LocalAccountTokenFilterPolicy = 1` under
      `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`, so your admin rights
      work *remotely*. (One command on the target, as admin:
      `reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f`.)
    - Or the PC was simply **off / asleep** — nothing to do.
- **WinRM power action failed.** → WinRM isn't set up on the target. On **that** PC, as
  administrator: `Enable-PSRemoting -Force`. Then on **your** PC, trust it:
  `Set-Item WSMan:\localhost\Client\TrustedHosts -Value <that PC's IP>`. You still need admin
  rights on the target. If you'd rather not set WinRM up, use the **WINDOWS** method instead.
- **WAKE UP did nothing.** → Wake-on-LAN must be switched on in that computer's BIOS/UEFI
  and network settings, and it usually needs to be plugged in by cable.
- **THREAT MONITOR says it can't read the logs (Linux).** → Start NetScout with `sudo`, or
  ask your administrator to add you to the "adm" group.
- **Scans or pings behave oddly on a heavily locked-down PC.** → NetScout pings through the
  operating system's own ping interface. If a security product gets in the way, set the environment
  variable **`NETSCOUT_ICMP=cmd`** and NetScout uses the classic `ping` program instead.
- **TRACE ROUTE says no traceroute program was found (Linux).** → Install it once:
  `sudo apt install traceroute` (Debian/Ubuntu) or `sudo dnf install traceroute` (Fedora).
- **SPEED TEST or INTERNET CHECK fails at work.** → Company firewalls sometimes block speed
  tests. Try from home, or ask IT.
- **ROUTER SCAN says "UPnP IS ON".** → Not an emergency — game consoles and some apps use
  it. But if you don't need it, switch UPnP off in your router's settings, and remove any
  port forward you don't recognise.

---

## Step 9 — Good to know (honesty bit)

NetScout is a **protective** tool. It watches your network and only ever acts through
equipment you control. On purpose, it will **not** do sneaky attacker tricks — it won't
secretly knock devices off WiFi, fake your identity, or make you "untraceable" (that's
not a real thing, and the app will tell you so honestly rather than pretend). It can only
switch off computers whose owner gave you the rights to — the computer itself checks.

The 4.0 tools follow the same rules. They only scan the networks you listed, they only **read** your
switches, and in a playbook every change is yours to make. When NetScout isn't sure, it says
*unknown*, *possible* or *unavailable* instead of guessing.

So: explore freely, it's safe. Only point it at networks that are yours to look after.

---

## The 30-second summary

1. **Double-click** NetScout to open it — it opens on the **DASHBOARD**, your network at a glance.
2. Press **SCAN NOW** (or click **DEVICE SCAN**, then **RUN**) — see everything on your network.
3. Turn on **BACKGROUND WATCH** to get warned about new devices.
4. **Right-click** any device for notes, approval, or to disconnect it.
5. Everything that only *looks* is 100% safe — the few things that *change* something
   will warn you first.
6. **ASSET INVENTORY** remembers every device you've ever seen — who owns it, every IP it's used.
7. *(4.0)* Bigger network? List your networks in **SUBNETS & SCOPE**, watch them in **PERFORMANCE**, and
   follow security holes to a **verified** fix in **VULN REMEDIATION**.

That's really all you need. Welcome aboard. 🖤

---

## Downloads

You **don't need any of these** to use the NetScout app (the skull icon) — and the installers from
Step 1 fetch Python and bleak for you. These links are for doing it by hand.

- **Python** (free) — <https://www.python.org/downloads/>
    - Windows: <https://www.python.org/downloads/windows/> — on the first installer screen,
    tick **"Add python.exe to PATH"**.
    - Mac: <https://www.python.org/downloads/macos/>
    - Linux: usually already installed; otherwise use your system's package manager.
- **bleak** (free, adds Bluetooth scanning) — <https://pypi.org/project/bleak/>
    - Install it by opening a terminal / Command Prompt and typing: `pip install bleak`
    - Its own documentation: <https://bleak.readthedocs.io/>

---

## License (the short version)

NetScout is **free and open-source** — © 2026 TheCodingExperiment, under the **GNU AGPL v3**
(the full text is in the `LICENSE` file). You're free to use it, read how it works, share it,
and change it. The only rule: if you give it to others or run a changed version as an online
service, you have to **keep it open** too — publish your version's source under the same
licence and leave the author's name in. That's what keeps NetScout open for everyone and stops
anyone locking it away and selling it as their own. It comes with **no warranty**.
