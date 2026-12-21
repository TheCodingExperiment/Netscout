# NetScout 4.0.1 — The Reaper says why it's still

**Released:** 16 December 2026 · **Platforms:** Windows, macOS, Linux · **Editions:** Company and GitHub

A small fix on top of 4.0.0. Everything else stays the same: the same 58 tools, the same data, and no
database migration.

## What was wrong

NetScout follows your computer's "reduce motion" setting. On Windows, that's the animations switch:
*Settings › Accessibility › Visual effects › Animation effects*. **Adjust for best performance** also turns
it off. On a Mac it's *Reduce motion*, and on Linux it's GNOME's animation setting.

With that setting on, the Reaper held perfectly still in every state, and nothing on screen said why. It
looked broken.

## What changed

![Left: Windows animations are off, so the Reaper stands still and the note says why. Right: one click later, the Reaper moves.](../../screenshots/reaper-motion-note-4.0.1.png)

*Left: Windows animations are off, so the Reaper stands still and the note says why. Right: one click on the note, and it moves.*

- **A note under the Reaper's header** now says when motion is off and why. Either *Windows animations
  are off* (or macOS *Reduce motion*, or your desktop's setting), or *You turned on Reduce motion*.
- **Click the note** to animate the Reaper in NetScout. Your choice is saved and overrides the computer's
  setting from then on. *View ▾ › Reduce motion* still switches it either way.
- **View ▾ › Reduce motion** adds "· Windows setting" (or macOS / desktop setting) when your computer
  made the choice.
- **No more silent freezes:**
    - If the Reaper can't draw, the same place shows **REAPER ERROR** with the reason.
    - While it's broken, the Reaper redraws itself from scratch about once a second, so it comes back on
      its own once the cause is gone.
    - Before, a failed redraw during a window resize could leave it half-drawn until the next resize.
- **Narrow windows:** the compact Reaper has no room for the note, but the View menu entry still shows it.

## Updating

Install 4.0.1 over 4.0.0 the same way as before: the installers, the `.deb`, or the source files. Your
data, your settings and the 4.0 store aren't touched, and there's no migration.

## Tests

308 tests pass: the 307 from 4.0.0, plus a new real-Tk test, `test_v401_motion_note.py`. It checks that:

- With the computer asking for reduced motion, the Reaper holds one pose and the note explains why.
- One real click on the note makes the Reaper move, and saves the choice.
- Your own *Reduce motion* choice survives a restart.
- Drawing errors are shown, then cleared once the Reaper redraws.
- A Reaper that can't be built at all says why.
- The compact Reaper hides the note.
