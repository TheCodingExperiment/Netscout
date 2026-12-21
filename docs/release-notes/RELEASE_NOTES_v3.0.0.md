# NetScout 3.0.0 — Reaper Evolution

**Released:** 15 December 2026 · **Platforms:** Windows, macOS, Linux · **Editions:** Company and GitHub

NetScout 3.0 redesigns the whole interface and gives the Reaper real work to do. Every one of the 49 tools,
their IDs and their sidebar sections are unchanged. Everything the 2.0 Security Edition does still works the
same way. What changed is how it looks, how you find your way around, and how the app tells you what is
happening.

---

## What's new

### A redesigned interface — RedPro, evolved

- **Top bar:** the white NET / red SCOUT wordmark stays. Next to it are the new 3.0 icon, a version pill, and
  a live pill that shows the Reaper's state (IDLE, SCAN, HUNT, THREAT …).
- **Tabs:** the open tab is lifted out of the strip and carries its tool's icon. A red dot shows a running
  tool, and a red badge counts alerts you haven't looked at yet.
- **Sidebar:** each of the 49 tools has its own line icon and a sentence-case name.
    - **Find a tool:** press **Ctrl+K** and type. Enter opens the first match and Esc clears the box. The
    search matches tool names, tool IDs and section names.
    - **Foldable sections:** each section shows how many tools it holds. Folded sections are remembered.
- **Workspace header:** shows the tool's icon, name and section, and what this tab is doing:
  **READY · RUNNING 00:12 · COMPLETE 4.2 s · STOPPED · FAILED**. Under it, a thin progress line sweeps while
  the tool runs.
- **Empty states:** a new or cleared tab shows the tool's icon and what to do next instead of a blank log.
- **Footer:** shows the status line, the engine version, which tasks are running (in any tab), and how many
  runs **failed** this session. A run counts as failed only when its worker actually crashed.
- **Typography:** **Inter** (interface) and **JetBrains Mono** (IPs, ports, logs) now ship with the app under
  the SIL Open Font License. NetScout loads them privately for its own process and installs nothing
  system-wide. How it does this depends on the OS:
    - Windows: GDI private fonts
    - macOS: CoreText process scope
    - Linux: fontconfig application fonts

  If the fonts can't be loaded, NetScout uses the system fonts instead.

### The Reaper evolves

The Reaper is now driven by what really happens in the app, and by nothing else. NetScout never invents a
threat or an event to make it move.

| State | What triggers it |
|---|---|
| **Idle** | Nothing is running. |
| **Watching** | A monitor (Live Monitor, Background Watch, Threat Monitor) is running. |
| **Scanning** | A discovery or measurement tool is running. |
| **Investigating** | An analysis, audit or Security-workspace tool is running. |
| **Threat detected** | A tool raised an alert (new device, vulnerable service, rogue access point, MITM sign…). It stays up while that alert is unseen. |
| **Threat neutralised** | An incident was actually marked contained or resolved, a containment step was recorded as applied, or an incident was closed. Only when that change succeeded. |
| **Success** | A run completed. |
| **Error** | A run failed (its worker crashed). |

- **Priorities and holds:** event states stay on screen for a few seconds and are ranked, so a threat is
  never hidden by a "done" that arrives a moment later. The order is threat › error › neutralised › success.
- **Smooth changes:** the glow, eyes, movement and the height of the scythe ease from one state to the next.
  Each state arrives with its own short move:
    - Threat: the Reaper rises.
    - Neutralised: one stroke of the scythe.
    - Success: a nod.
    - Error: the head drops.
- **Idle variations:** while idle, the Reaper now and then blinks, glances around or checks its blade.
- **Reduced motion:** NetScout follows the OS setting:
    - Windows: animations off
    - macOS: *Reduce motion*
    - GNOME: animations off

  **View › Reduce motion** sets it yourself, and your choice wins. With reduced motion, the Reaper stands
  still and shows its state through light, eyes and caption only.
- **Always visible:** on narrow windows the Reaper becomes a **compact head** with eyes in the state's colour
  and one state word. It is never hidden.
- **Reaper panel:** shows the current state as a chip, **Activity** (what's running, for how long) and
  **Recent events** (the last real events this session).
- **For developers:** `set_context_state(state, event=None)` is the new entry point. `set_mode()` still
  works as before.

### A new icon set

- **App icon:** the hooded reaper inside a crimson "scope" ring.
- **Small icon:** made for 16–40 px, zoomed onto the skull so it still reads at 16 px.
- **Other assets:** a compact head for the app's narrow-window mode and a splash/banner image.
- **Where it appears:** the window and taskbar (every size), the top bar, `netscout.ico` (10 sizes),
  `netscout.icns` (16–1024), the PNG set for Linux, and the installers.

### Dashboard 3.0

- **Security status:** open findings by severity, open incidents, vulnerabilities past their fix-by date,
  the **last recorded** posture score (with its date, coverage and trend), the Guardian's last monitoring
  pass, and the age of the threat-intel cache. Every item is read from local records. When nothing is on
  record, it says **"not assessed yet"** and shows no number. No value on the board is estimated or made
  up.
- **Monitoring calendar:** the last 28 days, one cell per day, shaded by how many scans ran. Days whose worst
  grade was D or F are outlined. You can see when the network was not being watched.
- **Recent actions** from the tamper-evident audit log, as a timeline.
- **Kept from 2.0, redrawn:** the trend chart (grade-coloured points), Needs Attention (with severity chips),
  On the Network and After-hours Power.
- **Reusable components:** the board is built from **DashPanel, MetricTile, MiniChart, StatusIndicator,
  EventTimeline, Heatmap and ActivityFeed**. Other screens can use them too.
- **Engine:** the new `dashboard_security()` function reads local stores only. It never scans and never
  raises.

### Topology 3.0

- **Data and drawing are separate:** the map's data comes from `topo_model()` / `topo_layout()`, which are
  plain functions of the scan and are tested on their own. The canvas only draws what they return.
- **Layouts and grouping:** three layouts — **Rings**, **Groups** (one sector per group) and **Grid** (one
  column per group). Group by **Type**, **Risk** or **Subnet**.
- **Zoom at the cursor:** Ctrl+wheel, or **− / Fit / +**.
- **Pan:** right- or middle-drag, the scrollbars, or the wheel.
- **Drag a node** to move it. It stays where you put it.
- **Search** highlights matching devices. **Enter** selects the first match and brings it into view.
  **Click** a node to see its details.
- **Expand** gives the map the whole window and the Reaper goes compact. Press **Esc**, or switch tool or
  tab, to restore.
- **Speed and readability:** the layout is cached, so zooming only rescales it. Labels hide when you zoom
  far out or when hundreds of devices share the map.
- **No invented links:** the only lines drawn are the ones a scan can justify — each device to the hub
  (gateway) it is reached through. The map says so on screen. NetScout does not draw cabling, switch ports
  or device-to-device links it cannot see.

### No new workspaces, on purpose

The 3.0 brief allowed new workspaces only where they were justified. None were added:

| Suggested workspace | Already covered by |
|---|---|
| Overview | Dashboard 3.0 |
| Network Observatory | Topology 3.0 + Live Monitor |
| Investigation Centre | Incident Center + Threat Hunting |

Adding them would have duplicated tools you already have.

---

## Compatibility

- **Unchanged:** all 49 tools, their IDs, `TOOL_GROUPS`, the engine API (3.0 only adds to it), the
  Tkinter/Canvas stack, standard library only, and Python 3.8 syntax.
- **New file `~/.netscout_ui.json`:** stores your folded sidebar sections and reduced-motion choice. It is
  private (0600), written atomically, and included in **BACK UP DATA**.
- **New `fonts/` folder:** ships with every build — the PyInstaller app, the `.deb`, the Linux and macOS
  installers, and both editions for all three OSes.

## Testing

- **193 pytest tests pass**, including every legacy check script.
- **Three new 3.0 test scripts:**
    - `test_v30_shell_gui.py`: 63 checks — fonts and fallbacks, icons, find and fold, the Reaper's state
    machine, event wiring, compact mode, reduced motion, header, footer and empty states.
    - `test_v30_dash_topo_gui.py`: 60 checks — honest dashboard data, the calendar, components, the map's
    pure model, layouts, search, drag, zoom, fit and expand.
    - `test_v30_reaper_realtk.py`: every Reaper state drawn with **real Tk** — full and compact, with and
    without motion — plus resizing to the minimum window width.
- **Screenshots:** taken under a virtual display at 1500 × 940 and at the minimum size of 1180 × 720.
- **CPU (idle):** about 6 % of one core with the Reaper animating at 25 fps, and about 3 % with reduced
  motion. Measured under software rendering.

## Not yet verified on real hardware

- **Fonts:** the Windows (GDI) and macOS (CoreText) font-loading code has not run on real machines yet. On
  Linux, the loading was verified at the fontconfig level. The test machine's Tk has no Xft font support, so
  the screenshots show a fallback font, not Inter.
- **Reduced motion:** detecting the OS setting on Windows and macOS is untested on hardware.
- **Carried over from 2.0:** the Windows PowerShell Python step and DPAPI, the macOS installer and Keychain
  access, and SNMPv3 on real switches.
