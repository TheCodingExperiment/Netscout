"""The timeline and the behaviour library.

A Behaviour is a short performance: keyframes that set channel TARGETS over time. A key either steps the
target (the spring then eases the part there) or, with an ease name, slides the target along an eased
curve from the previous key (for controlled paths such as a gaze reading a line). Keys may cue effects
(an ember puff, a glint along the blade). When a behaviour ends it simply stops overriding: the springs
carry the parts back to whatever the lower layers want - that is how every animation resumes gracefully.

Every factory takes `rng` (variation: direction, size, timing) and `amp` (the intensity setting: calm
0.65, normal 1.0, lively 1.25), so no two performances of the same behaviour are identical.
"""
import random
from typing import Callable, Dict, List, Optional, Tuple

from .motion import ease

Key = Tuple[float, Dict[str, float], Optional[str], Optional[Dict[str, float]], Optional[list]]


def K(t: float, ease_name: Optional[str] = None, speed: Optional[Dict[str, float]] = None,
      fx: Optional[list] = None, **chs: float) -> Key:
    return (float(t), chs, ease_name, speed, fx)


class Behaviour:
    """Keyframes per channel; `sample(now)` gives the targets and speeds this behaviour wants now."""

    def __init__(self, name: str, keys: List[Key], priority: int = 8, kind: str = "idle", hold: float = 0.0,
                 tag: str = ""):
        self.name, self.priority, self.kind, self.tag = name, priority, kind, tag
        self.keys = sorted(keys, key=lambda k: k[0])
        self.duration = (self.keys[-1][0] if self.keys else 0.0) + hold
        self.tracks: Dict[str, List[Tuple[float, float, Optional[str]]]] = {}
        for t, chs, ez, _sp, _fx in self.keys:
            for ch, v in chs.items():
                self.tracks.setdefault(ch, []).append((t, float(v), ez))
        self.t0 = 0.0
        self._fx_done = 0

    def start(self, now: float) -> "Behaviour":
        self.t0 = now
        self._fx_done = 0
        return self

    def elapsed(self, now: float) -> float:
        return now - self.t0

    def done(self, now: float) -> bool:
        return now - self.t0 >= self.duration

    def sample(self, now: float) -> Tuple[Dict[str, float], Dict[str, float]]:
        e = now - self.t0
        out: Dict[str, float] = {}
        for ch, pts in self.tracks.items():
            if e < pts[0][0]:
                continue                                   # not this behaviour's channel yet
            val = pts[-1][1]
            for i in range(len(pts) - 1):
                (ta, va, _ea), (tb, vb, eb) = pts[i], pts[i + 1]
                if ta <= e < tb:
                    val = va + (vb - va) * ease(eb, (e - ta) / (tb - ta)) if eb else va
                    break
            out[ch] = val
        speed: Dict[str, float] = {}
        for t, _chs, _ez, sp, _fx in self.keys:
            if t <= e and sp:
                speed.update(sp)
        return out, speed

    def due_fx(self, now: float) -> list:
        """Effect cues whose time has come since the last call (each fires once)."""
        e = now - self.t0
        cues = []
        while self._fx_done < len(self.keys) and self.keys[self._fx_done][0] <= e:
            fx = self.keys[self._fx_done][4]
            if fx:
                cues.extend(fx)
            self._fx_done += 1
        return cues


def _side(rng: random.Random) -> int:
    return -1 if rng.random() < 0.5 else 1


def _u(rng: random.Random, a: float, b: float) -> float:
    return rng.uniform(a, b)


# ---------------------------------------------------------------- idle behaviours (priority 8, or 7 in a tool)
def look_around(rng, amp):
    s = _side(rng)
    a, b = s * _u(rng, 0.45, 0.8) * amp, -s * _u(rng, 0.3, 0.7) * amp
    d1, d2 = _u(rng, 0.7, 1.5), _u(rng, 0.6, 1.3)
    return Behaviour("look_around", [K(0, gaze_x=a * 1.2), K(0.12, yaw=a, pitch=_u(rng, -0.12, 0.08)),
                                     K(0.3 + d1, gaze_x=b * 1.2), K(0.42 + d1, yaw=b),
                                     K(0.6 + d1 + d2, yaw=0, gaze_x=0, pitch=0)], hold=0.6)


def look_at_user(rng, amp):
    d = _u(rng, 1.3, 2.4)
    return Behaviour("look_at_user", [K(0, gaze_x=0, gaze_y=0, yaw=0, pitch=-0.06),
                                      K(0.25, eye=min(1.0, 0.82 + 0.1 * amp), lean=0.16 * amp, roll=_u(rng, -1, 1)),
                                      K(0.25 + d, lean=0, roll=0)], hold=0.8)


def look_away(rng, amp):
    s = 1 if rng.random() < 0.75 else -1                  # mostly away from the app (to his right)
    d = _u(rng, 1.4, 3.0)
    return Behaviour("look_away", [K(0, gaze_x=s * 0.8), K(0.2, yaw=s * _u(rng, 0.55, 0.9) * amp, pitch=-0.12,
                                                            eye=0.55, speed={"yaw": 0.7}),
                                   K(0.2 + d, yaw=0, gaze_x=0, pitch=0, speed={"yaw": 0.55}),
                                   K(0.9 + d, eye=0.7)], hold=0.6)


def adjust_hood(rng, amp):
    s = _side(rng)
    return Behaviour("adjust_hood", [K(0, pitch=0.18 * amp, float=-1.5 * amp),
                                     K(0.35, hood_y=-1.6 * amp, hood_x=s * 1.0 * amp, roll=s * 1.6),
                                     K(0.95, hood_y=0.7, hood_x=-s * 0.4, float=0.6),
                                     K(1.6, hood_y=0, hood_x=0, roll=0, pitch=0, float=0)], hold=0.7)


def posture_shift(rng, amp, rest: Optional[dict] = None):
    s = _side(rng)
    dr, ar = s * _u(rng, 1.2, 2.8) * amp, s * _u(rng, 1.0, 2.5) * amp
    fx = [("rest", {"drift": dr * 0.6, "arm": ar * 0.5})]
    return Behaviour("posture_shift", [K(0, float=-1.8 * amp), K(0.4, drift=dr, robe=-s * 0.5, arm=ar),
                                       K(1.3, float=0.4, fx=fx), K(2.1, robe=0)], hold=0.6)


def scythe_reposition(rng, amp, rest: Optional[dict] = None):
    new_rest = _u(rng, -2.5, 4.0)
    over = new_rest + _u(rng, 2.0, 4.0) * _side(rng) * amp
    return Behaviour("scythe_reposition", [K(0, scythe=over, hand=-3, speed={"scythe": 1.2}),
                                           K(0.7, scythe=new_rest, hand=0, fx=[("rest", {"scythe": new_rest})]),
                                           K(1.5, pitch=0)], hold=0.4)


def inspect_scythe(rng, amp):
    d = _u(rng, 1.4, 2.4)
    return Behaviour("inspect_scythe", [K(0, gaze_x=0.9, gaze_y=-0.7),
                                        K(0.15, yaw=0.5 * amp, pitch=-0.38 * amp, roll=2.5),
                                        K(0.45, scythe=-4.0 * amp, eye=0.86, speed={"scythe": 0.9}),
                                        K(0.5 + d * 0.5, fx=[("glint", {})]),
                                        K(0.5 + d, "sine", scythe=-1.8 * amp),
                                        K(0.8 + d, yaw=0, pitch=0, roll=0, gaze_x=0, gaze_y=0, eye=0.7)], hold=0.8)


def jaw_mutter(rng, amp):
    n = rng.randint(2, 4)
    keys = [K(0, pitch=0.08)]
    t = 0.1
    for _ in range(n):
        keys.append(K(t, jaw=_u(rng, 0.22, 0.45) * amp))
        keys.append(K(t + _u(rng, 0.16, 0.26), jaw=0.03))
        t += _u(rng, 0.36, 0.55)
    keys.append(K(t + 0.1, jaw=0, pitch=0))
    return Behaviour("jaw_mutter", keys, hold=0.3)


def lower_head(rng, amp):
    d = _u(rng, 1.8, 3.2)
    return Behaviour("lower_head", [K(0, pitch=0.55 * amp, gaze_y=0.6, eye=0.42, speed={"pitch": 0.55}),
                                    K(d, pitch=0, gaze_y=0, speed={"pitch": 0.6}), K(d + 0.6, eye=0.7)], hold=0.8)


def glance_app(rng, amp):
    d = _u(rng, 0.7, 1.5)
    return Behaviour("glance_app", [K(0, gaze_x=-1.0), K(0.1, yaw=-0.72 * amp, pitch=_u(rng, -0.05, 0.15)),
                                    K(0.1 + d, yaw=0, gaze_x=0, pitch=0)], hold=0.5)


def glance_topbar(rng, amp):
    d = _u(rng, 0.6, 1.2)
    return Behaviour("glance_topbar", [K(0, gaze_x=-0.8, gaze_y=-0.95), K(0.1, yaw=-0.48 * amp, pitch=-0.55 * amp),
                                       K(0.1 + d, yaw=0, pitch=0, gaze_x=0, gaze_y=0)], hold=0.5)


def glance_events(rng, amp):
    d = _u(rng, 0.9, 1.6)
    return Behaviour("glance_events", [K(0, gaze_y=1.0, gaze_x=-0.2), K(0.1, pitch=0.68 * amp, yaw=-0.12),
                                       K(0.1 + d, pitch=0, yaw=0, gaze_y=0, gaze_x=0)], hold=0.5)


def shoulder_turn(rng, amp):
    s = _side(rng)
    return Behaviour("shoulder_turn", [K(0, drift=s * 2.2 * amp, yaw=s * 0.32 * amp, arm=s * 2.6 * amp,
                                         robe=-s * 0.6, scythe=s * 1.8, speed={"drift": 0.8}),
                                       K(1.9, drift=0, yaw=0, arm=0, scythe=0, speed={"drift": 0.6}),
                                       K(2.8, robe=0)], hold=0.6)


def eye_flicker(rng, amp):
    return Behaviour("eye_flicker", [K(0, blink=1.0, eye=0.5), K(0.07, blink=0), K(0.16, blink=0.85),
                                     K(0.24, blink=0), K(0.5, eye=0.7)], hold=0.3)


def eye_breathe(rng, amp):
    up = min(1.0, 0.86 + 0.08 * amp)
    return Behaviour("eye_breathe", [K(0, eye=0.62), K(1.2, "sine", eye=up, glow=0.62),
                                     K(3.0, "sine", eye=0.66, glow=0.45)], hold=0.4)


def hand_flex(rng, amp):
    s = _side(rng)
    return Behaviour("hand_flex", [K(0, hand=s * 6.5 * amp, arm=s * 1.2), K(0.6, hand=-s * 4.5 * amp),
                                   K(1.2, hand=s * 2.0), K(1.8, hand=0, arm=0)], hold=0.5)


def lean_in(rng, amp):
    d = _u(rng, 1.2, 2.0)
    s = _side(rng)
    return Behaviour("lean_in", [K(0, lean=0.55 * amp, pitch=0.14, roll=s * 2.8 * amp, eye=0.86, gaze_x=-0.2),
                                 K(d, lean=0, pitch=0, roll=0, eye=0.7, gaze_x=0)], hold=0.8)


def head_tilt(rng, amp):
    s = _side(rng)
    d = _u(rng, 1.1, 2.1)
    return Behaviour("head_tilt", [K(0, roll=s * _u(rng, 3.0, 5.2) * amp, gaze_x=-s * 0.35),
                                   K(d, roll=0, gaze_x=0)], hold=0.6)


def deep_breath(rng, amp):
    return Behaviour("deep_breath", [K(0, float=-5.0 * amp, hood_y=-0.9, robe=0.3, speed={"float": 0.6}),
                                     K(1.6, float=1.2, hood_y=0.5, robe=-0.2, speed={"float": 0.5}),
                                     K(3.0, float=0, hood_y=0, robe=0)], hold=0.6)


def slow_blink(rng, amp):
    return Behaviour("slow_blink", [K(0, blink=1.0, speed={"blink": 0.25}), K(0.32, blink=0, speed={"blink": 0.3})],
                     hold=0.4)


# rare: occasional subtle surprises
def blade_glint(rng, amp):
    return Behaviour("blade_glint", [K(0, scythe=-1.2, gaze_x=0.7, gaze_y=-0.6, fx=[("glint", {})]),
                                     K(0.9, scythe=0, gaze_x=0, gaze_y=0)], hold=0.5)


def ember_sigh(rng, amp):
    return Behaviour("ember_sigh", [K(0, jaw=0.45, float=1.6, eye=0.45, fx=[("puff", {"n": 6})]),
                                    K(0.9, jaw=0.05, float=0, eye=0.9), K(1.6, eye=0.7)], hold=0.4)


def over_shoulder(rng, amp):
    return Behaviour("over_shoulder", [K(0, gaze_x=1.0), K(0.15, yaw=0.95, pitch=-0.08, drift=1.2),
                                       K(1.4, yaw=-0.25, gaze_x=-0.6, drift=0, speed={"yaw": 1.3}),
                                       K(2.1, yaw=0, gaze_x=0, pitch=0)], hold=0.5)


def eyes_out(rng, amp):
    return Behaviour("eyes_out", [K(0, eye=0.04, glow=0.22, speed={"eye": 0.5}),
                                  K(1.6, eye=1.0, glow=0.75, speed={"eye": 2.2}, fx=[("flare", {})]),
                                  K(2.2, eye=0.7, glow=0.45)], hold=0.4)


# name: (factory, base weight, cooldown seconds, tags)
IDLE: Dict[str, Tuple[Callable, float, float, Tuple[str, ...]]] = {
    "look_around": (look_around, 1.0, 9.0, ("scan", "alert")),
    "look_at_user": (look_at_user, 0.55, 26.0, ("calm",)),
    "look_away": (look_away, 0.45, 30.0, ("calm", "patient")),
    "adjust_hood": (adjust_hood, 0.45, 40.0, ("calm",)),
    "posture_shift": (posture_shift, 0.6, 20.0, ("calm", "patient")),
    "scythe_reposition": (scythe_reposition, 0.5, 30.0, ("calm",)),
    "inspect_scythe": (inspect_scythe, 0.4, 55.0, ("calm", "patient")),
    "jaw_mutter": (jaw_mutter, 0.4, 24.0, ("focus",)),
    "lower_head": (lower_head, 0.35, 45.0, ("patient",)),
    "glance_app": (glance_app, 0.9, 7.0, ("alert", "app")),
    "glance_topbar": (glance_topbar, 0.35, 30.0, ("alert", "app")),
    "glance_events": (glance_events, 0.45, 22.0, ("alert", "app")),
    "shoulder_turn": (shoulder_turn, 0.45, 28.0, ("calm",)),
    "eye_flicker": (eye_flicker, 0.45, 14.0, ("alert",)),
    "eye_breathe": (eye_breathe, 0.6, 16.0, ("calm", "patient")),
    "hand_flex": (hand_flex, 0.5, 18.0, ("calm", "focus")),
    "lean_in": (lean_in, 0.4, 24.0, ("focus", "alert")),
    "head_tilt": (head_tilt, 0.55, 15.0, ("focus",)),
    "deep_breath": (deep_breath, 0.5, 20.0, ("calm", "patient")),
    "slow_blink": (slow_blink, 0.7, 6.0, ("calm", "patient")),
    "blade_glint": (blade_glint, 0.08, 180.0, ("rare",)),
    "ember_sigh": (ember_sigh, 0.07, 240.0, ("rare",)),
    "over_shoulder": (over_shoulder, 0.06, 300.0, ("rare", "alert")),
    "eyes_out": (eyes_out, 0.05, 360.0, ("rare",)),
}


# ---------------------------------------------------------------- reactions to real events
def r_alert(rng, amp, sev="high"):
    hard = sev == "critical"
    s = 1.0 if hard else 0.8
    return Behaviour("alert", [
        K(0, gaze_x=-1.0, gaze_y=-0.2, eye=1.0, speed={"yaw": 2.4, "pitch": 2.0, "eye": 3.0},
          fx=[("ring", {"at": "head", "big": hard}), ("burst", {"n": 12 if hard else 8}), ("flare", {})]),
        K(0.06, yaw=-0.82, pitch=-0.12, lean=0.55 * s, jaw=0.32, roll=-1.5),
        K(0.18, scythe=-9.5 * s, arm=-4.0, hand=-6, speed={"scythe": 1.8, "arm": 1.6}),
        K(1.1, jaw=0.06),
        K(2.4, yaw=-0.4, lean=0.35, scythe=-6.0, roll=0, speed={"scythe": 0.7}),
        K(4.0, yaw=0, gaze_x=0, gaze_y=0, lean=0.2)], priority=1 if hard else 2, kind="reaction", hold=0.6)


def r_finding(rng, amp, sev="medium"):
    if sev in ("critical", "high"):
        b = r_alert(rng, amp, "high")
        b.name = "finding_high"
        return b
    return Behaviour("finding", [
        K(0, gaze_x=-0.8, eye=0.95, fx=[("spark", {"at": "head"})]),
        K(0.1, yaw=-0.5, pitch=-0.25, lean=0.35, speed={"pitch": 0.8}),
        K(1.6, yaw=-0.2, pitch=0, lean=0.15),
        K(2.4, yaw=0, gaze_x=0, eye=0.75, lean=0)], priority=4, kind="reaction", hold=0.4)


def r_incident_open(rng, amp, sev="high"):
    return Behaviour("investigate", [
        K(0, gaze_x=-0.6, gaze_y=0.8, fx=[("ring", {"at": "head"})]),
        K(0.1, yaw=-0.45, pitch=0.38, roll=3.4, lean=0.45, jaw=0.18, eye=0.9),
        K(1.4, jaw=0.03), K(2.6, roll=-1.6, gaze_x=-0.9),
        K(3.6, yaw=0, pitch=0, roll=0, lean=0.1, gaze_x=0, gaze_y=0, eye=0.75)],
        priority=2 if sev in ("critical", "high") else 3, kind="reaction", hold=0.5)


def r_incident_resolved(rng, amp, sev="info"):
    return Behaviour("resolve_strike", [
        K(0, scythe=-6.5, pitch=-0.15, eye=0.95, speed={"scythe": 1.4}),
        K(0.32, "out_back", scythe=11.0, arm=3.0, speed={"scythe": 3.2}, fx=[("trail_on", {}), ("burst", {"n": 6, "cool": True})]),
        K(0.75, pitch=0.3, fx=[("trail_off", {})]),
        K(1.3, scythe=2.0, arm=0, pitch=0, eye=0.75, jaw=0.12),
        K(2.0, jaw=0)], priority=5, kind="reaction", hold=0.4)


def r_failed(rng, amp, sev="medium"):
    return Behaviour("droop", [
        K(0, eye=0.3, grey=0.8, glow=0.3, fx=[("ash", {"n": 5})]),
        K(0.1, pitch=0.6, float=3.0, scythe=8.0, arm=3.0, lean=0.1, speed={"pitch": 0.8, "scythe": 0.7}),
        K(2.4, pitch=0.25, float=1.0, scythe=4.0),
        K(3.4, pitch=0, float=0, scythe=0.5, arm=0, eye=0.62, grey=0.0, glow=0.42)],
        priority=3, kind="reaction", hold=0.4)


def r_db_error(rng, amp, sev="high"):
    b = r_failed(rng, amp, sev)
    b.name = "db_error"
    b.keys.insert(1, K(0.05, blink=1.0))
    b.keys.insert(2, K(0.12, blink=0))
    b.keys.insert(3, K(0.22, blink=0.9))
    b.keys.insert(4, K(0.3, blink=0))
    return Behaviour(b.name, b.keys, priority=3, kind="reaction", hold=0.4)


def r_connection_lost(rng, amp, sev="medium"):
    return Behaviour("connection_lost", [
        K(0, gaze_x=-0.85, gaze_y=-1.0, blink=1.0),
        K(0.08, blink=0), K(0.15, yaw=-0.55, pitch=-0.6, roll=-4.0, eye=0.55),
        K(0.25, blink=0.8), K(0.33, blink=0),
        K(1.8, roll=2.0, yaw=0.3, gaze_x=0.4, gaze_y=0, pitch=-0.1),
        K(3.0, yaw=0, roll=0, pitch=0, gaze_x=0, eye=0.7)], priority=4, kind="reaction", hold=0.4)


def r_device_found(rng, amp, sev="info"):
    return Behaviour("device_found", [
        K(0, gaze_x=-0.9, eye=0.92, fx=[("spark", {"at": "blade"})]),
        K(0.06, yaw=-0.42, speed={"yaw": 1.8}),
        K(0.12, scythe=-2.5, speed={"scythe": 1.6}),
        K(0.9, yaw=0, gaze_x=0, scythe=0, eye=0.75)], priority=4, kind="reaction", hold=0.2)


def r_device_gone(rng, amp, sev="medium"):
    return Behaviour("device_gone", [
        K(0, gaze_x=-0.7, gaze_y=0.5, fx=[("ash", {"n": 2})]),
        K(0.15, yaw=-0.5, pitch=0.32, eye=0.42, speed={"yaw": 0.7}),
        K(1.9, yaw=0, pitch=0, gaze_x=0, gaze_y=0),
        K(2.5, eye=0.7)], priority=4, kind="reaction", hold=0.3)


def r_port_found(rng, amp, sev="medium"):
    hard = sev in ("high", "critical")
    return Behaviour("point_blade", [
        K(0, gaze_x=-1.0, eye=1.0 if hard else 0.9),
        K(0.05, yaw=-0.6, scythe=-5.5 if hard else -4.0, arm=-2.0, speed={"scythe": 2.4, "yaw": 2.0},
          fx=[("spark", {"at": "blade"})] + ([("ring", {"at": "blade"})] if hard else [])),
        K(1.2, yaw=-0.2, scythe=-1.0, arm=0),
        K(1.8, yaw=0, gaze_x=0, scythe=0, eye=0.78)], priority=2 if hard else 4, kind="reaction", hold=0.2)


def r_scan_started(rng, amp, sev="info"):
    return Behaviour("scan_start", [
        K(0, scythe=6.0, hand=-6, pitch=-0.2, eye=0.9, speed={"scythe": 1.8}, fx=[("rise", {"n": 4})]),
        K(0.35, scythe=-4.0, speed={"scythe": 2.0}),
        K(0.8, scythe=0.5, hand=0, pitch=0)], priority=5, kind="reaction", hold=0.2)


def r_progress(rng, amp, sev="info"):
    return Behaviour("progress_nod", [K(0, pitch=0.24, eye=0.9), K(0.35, pitch=0, eye=0.78)],
                     priority=6, kind="reaction", hold=0.2)


def r_completed(rng, amp, sev="info"):
    return Behaviour("complete_nod", [
        K(0, pitch=0.34, eye=0.88, jaw=0.12, fx=[("rise", {"n": 6, "cool": True})]),
        K(0.32, pitch=0.02), K(0.6, pitch=0.2), K(0.9, pitch=0, scythe=3.0, jaw=0),
        K(1.8, scythe=0.5, eye=0.7)], priority=5, kind="reaction", hold=0.3)


def r_tool_open(rng, amp, sev="info"):
    return Behaviour("tool_open", [K(0, gaze_x=-1.0), K(0.08, yaw=-0.6, pitch=0.05),
                                   K(0.9, yaw=0, gaze_x=0, pitch=0)], priority=6, kind="reaction", hold=0.2)


def r_tool_close(rng, amp, sev="info"):
    return Behaviour("tool_close", [K(0, gaze_x=-0.6, hood_y=0.6), K(0.1, yaw=-0.3),
                                    K(0.8, yaw=0, gaze_x=0, hood_y=0)], priority=6, kind="reaction", hold=0.2)


def r_backup_done(rng, amp, sev="info"):
    return Behaviour("backup_nod", [K(0, pitch=0.22, eye=0.86, glow=0.62, fx=[("ring", {"at": "head", "cool": True})]),
                                    K(0.4, pitch=0), K(1.4, eye=0.7, glow=0.45)], priority=5, kind="reaction", hold=0.2)


def r_report(rng, amp, sev="info"):
    return Behaviour("read_report", [
        K(0, pitch=0.42, gaze_y=0.7, gaze_x=-0.7, eye=0.85),
        K(0.7, "linear", gaze_x=0.6), K(0.8, gaze_x=-0.7, gaze_y=0.85), K(1.5, "linear", gaze_x=0.6),
        K(1.7, pitch=0.25), K(1.95, pitch=0, gaze_x=0, gaze_y=0, eye=0.72)], priority=5, kind="reaction", hold=0.2)


# event kind: (factory, base priority) - the factory may raise the priority with the severity
REACTIONS: Dict[str, Tuple[Callable, int]] = {
    "security_alert": (r_alert, 2),
    "vulnerability_identified": (r_finding, 4),
    "incident_opened": (r_incident_open, 3),
    "incident_resolved": (r_incident_resolved, 5),
    "operation_failed": (r_failed, 3),
    "database_error": (r_db_error, 3),
    "backup_failed": (r_failed, 3),
    "connection_lost": (r_connection_lost, 4),
    "device_discovered": (r_device_found, 4),
    "device_disappeared": (r_device_gone, 4),
    "important_port": (r_port_found, 4),
    "scan_started": (r_scan_started, 5),
    "scan_progress": (r_progress, 6),
    "operation_completed": (r_completed, 5),
    "tool_opened": (r_tool_open, 6),
    "tool_closed": (r_tool_close, 6),
    "backup_completed": (r_backup_done, 5),
    "report_generated": (r_report, 5),
}
EVENT_KINDS = tuple(REACTIONS)


# ---------------------------------------------------------------- state arrivals (one-shots, as in 3.0)
def s_rise(rng, amp):
    return r_alert(rng, amp, "high")


def s_strike(rng, amp):
    return r_incident_resolved(rng, amp)


def s_nod(rng, amp):
    return r_completed(rng, amp)


def s_droop(rng, amp):
    return r_failed(rng, amp)


STATE_ENTRY = {"threat": s_rise, "neutralised": s_strike, "success": s_nod, "error": s_droop}
