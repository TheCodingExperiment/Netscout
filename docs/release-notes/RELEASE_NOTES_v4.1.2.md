# NetScout 4.1.2 — settings that stay out of the way

**Released:** 17 December 2026 · **Platforms:** Windows, Linux and macOS · **Editions:** Company and GitHub

## What changed

- **SETTINGS opens its own window.** In 4.1.1, DEVICE SCAN's SETTINGS button unfolded four rows above the device list. On a laptop screen, or Windows at 150% scaling, that squeezed the list down to a couple of rows. SETTINGS now opens a small **Scan settings** window beside the list, and the device list keeps its full height.
  - It opens next to NetScout when the screen has room, otherwise over NetScout's right edge (the Reaper's panel), never over the device rows.
  - Drag it anywhere; it reopens there for the rest of the session. It stays above NetScout and minimises with it.
  - DONE, Esc, Enter, its close box or the SETTINGS button closes it. While it is open, SETTINGS is highlighted.
  - **View › Scan settings…** and **Ctrl+,** open it too. This also works with BIGGER TABLE on, which hides the SETTINGS button.
  - The settings and their values are the same as before (LIVE EVERY / WATCH EVERY, ALERT WEBHOOK, SITES, PROFILE LOAD / SAVE AS / DELETE). They are used the next time you press Run, and the line next to SETTINGS still says what is set.
  - LIVE MONITOR and BACKGROUND WATCH still show their interval (and the webhook) in their own options, as in 4.1.1.
- **Fixed: F11 renamed the wrong View-menu entry.** Since 4.1.0, going fullscreen relabelled the menu's last item, "Reaper: lively", as "Windowed", and the Fullscreen entry never changed. Fullscreen ⇄ Windowed now switches on its own entry and the Reaper levels stay put. The test stand-in for Tk that let this through now records every menu entry.

## Compatibility

No data, database or settings-file changes. Install over 4.1.1 as usual. The "settings open" state that 4.1.1 remembered is no longer used: the window never opens by itself at start-up.

## Tests

417 automated tests pass (1 is skipped where the optional `cryptography` package isn't installed). Under real Tk, the table test now checks:

- opening SETTINGS leaves the table's height and visible rows unchanged
- the window opens beside the rows and fully on screen
- its fields are the same settings the scan uses, and the summary names them
- it reopens where it was moved
- View › Scan settings… and Ctrl+, open it, also with BIGGER TABLE on
- F11 leaves the Reaper levels alone
