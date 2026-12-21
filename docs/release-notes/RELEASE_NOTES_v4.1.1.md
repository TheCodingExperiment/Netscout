# NetScout 4.1.1 — More devices on screen, a wheel that always scrolls

**Released:** 17 December 2026 · **Platforms:** Windows, macOS, Linux · **Editions:** Company and GitHub

A small update on top of 4.1.0. It brings the same 58 tools, the same data, and no database migration.

## What was wrong

On a 1920 × 1080 screen with Windows display scaling, DEVICE SCAN showed only **two** rows of a 206-device
list. Its settings rows took the space: live and watch intervals, alert webhook, sites and profiles. The
stat tiles and the DETAIL line took the rest.

The mouse wheel often did nothing in the list. Tk's built-in Treeview scrolling divides the wheel's delta
by 120 in whole numbers. Touchpads and smooth-scrolling mice send many small steps (8, 20, 60…), and each
of those rounded down to 0.

## What changed

![Left: the default view in 4.1.1 - DEVICE SCAN's settings folded behind SETTINGS. Right: BIGGER TABLE (Ctrl+B).](../../screenshots/table-4.1.1.png)

*Left: the default view in 4.1.1, with DEVICE SCAN's settings folded behind SETTINGS. Right: BIGGER TABLE
(Ctrl+B). Demo data.*

- **More rows by default.**
    - DEVICE SCAN's set-once settings (live and watch intervals, alert webhook, sites, profiles) fold away
      behind **SETTINGS ▾**. The SHOW filters and PORT PROBE / NAME + BRAND + MODEL / MAC VENDOR stay where
      they were.
    - A one-line summary next to the button says what the folded settings are set to, so nothing hides
      silently: *"+2 extra networks · webhook on · live every 2 s · watch every 5 min"*.
    - LIVE MONITOR still shows its interval, and BACKGROUND WATCH its interval and webhook, when they're
      the active tool.
- **BIGGER TABLE ▴** in the list's header (also *View ▾ › Bigger table* or **Ctrl+B**).
    - The stat tiles and the tool's options step aside, so the list gets the whole height. The Run and
      filter bar above it stays.
    - **NORMAL VIEW ▾** brings everything back, and NetScout remembers your choice.
    - It works for every tool's results, and the topology map's own Expand / Restore leaves it alone.
- **The mouse wheel scrolls the list three rows a notch, like Windows does.**
    - It works from anywhere over the list's panel: the rows, the header, the scrollbar, the DETAIL line.
    - Touchpads and smooth-scrolling mice add up their small steps instead of being ignored.
    - Linux wheels (Button-4/5) and the log view scroll the same way. Shift + wheel still scrolls sideways.

## Updating

Install 4.1.1 over 4.1.0 the same way as before: the installers, the `.deb`, or the source files. Your
data and settings aren't touched, and there's no migration.

## Tests

417 tests pass, and 1 is skipped (as in 4.1.0). New: `test_v410_table_gui.py`, a real-Tk test with 206
devices. It checks that:

- the settings fold and the summary names what's set;
- LIVE MONITOR and BACKGROUND WATCH still show their rows;
- BIGGER TABLE gains rows, is remembered across a restart, and survives the map's Expand / Restore;
- Ctrl+B switches back;
- a wheel notch moves 3 rows, six 20-unit touchpad steps add up to one notch, and the wheel over the DETAIL
  line scrolls the list;
- Shift + wheel still scrolls sideways.
