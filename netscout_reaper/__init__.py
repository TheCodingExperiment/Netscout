"""NetScout 4.1 - the Reaper's animation engine (standard library only, no Tk).

The Tk side (`SkullStage` in netscout_gui.py) only DRAWS. Everything that decides how the Reaper moves
lives here, so it can be tested without a display and grown without touching the drawing code:

  motion.py        easing curves, critically damped springs, smooth noise, the Rig (one spring per
                   body-part channel: head yaw/pitch/roll, gaze, eyes, jaw, hood, arm, hand, scythe,
                   robe, float, lean, light)
  behaviours.py    the timeline (keyframes per channel, eased or stepped, with effects on cue) and the
                   behaviour library: idle behaviours, reactions to real events, entries and exits
  choreography.py  procedural working motions (motifs) and one choreography per tool - entry, working
                   posture, secondary behaviour, reactions, exit - plus an automatic one for new tools
  particles.py     a bounded particle pool: embers, ash, sparks, signal rings, packet dashes, route
                   points, impact rings
  director.py      the Animation Director: state machine glue, priority manager, event reactions,
                   idle scheduler (weights, cooldowns, history), attention / inactivity, intensity,
                   reduced motion, and the performance manager (adaptive frame interval)

Nothing in here invents an event: the Director only reacts to what the app tells it happened.
"""
VERSION = "4.1.0"
