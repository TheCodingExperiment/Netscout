"""Motion primitives: easing, critically damped springs, smooth noise and the Rig.

Every body part is a channel driven by a critically damped spring. Behaviours never move a part
directly; they set TARGETS, and the spring carries the part there with natural acceleration and
deceleration - no abrupt jumps, no overshoot unless a keyframe asks for one. The spring is solved exactly
(not integrated), so it stays stable at any frame interval: 16 ms on a fast machine, 250 ms with reduced
motion or under load.
"""
import math
import random
from typing import Dict, Optional, Tuple


def clamp(v: float, lo: float, hi: float) -> float:
    return lo if v < lo else hi if v > hi else v


def lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


def _in_out(t: float) -> float:
    return 4 * t * t * t if t < 0.5 else 1 - (-2 * t + 2) ** 3 / 2


def _out_back(t: float) -> float:
    c1 = 1.25
    c3 = c1 + 1
    return 1 + c3 * (t - 1) ** 3 + c1 * (t - 1) ** 2


EASE = {
    "linear": lambda t: t,
    "in": lambda t: t * t * t,
    "out": lambda t: 1 - (1 - t) ** 3,
    "in_out": _in_out,
    "sine": lambda t: 0.5 - 0.5 * math.cos(math.pi * t),
    "out_back": _out_back,                    # a small, deliberate overshoot - for snaps and strikes
}


def ease(name: Optional[str], t: float) -> float:
    return EASE.get(name or "in_out", _in_out)(clamp(t, 0.0, 1.0))


def spring_step(x: float, v: float, target: float, w: float, dt: float) -> Tuple[float, float]:
    """Exact solution of a critically damped spring with natural frequency w (1/s) over dt seconds."""
    if w <= 0 or dt <= 0:
        return x, v
    d = x - target
    e = math.exp(-w * dt)
    c = v + w * d
    return target + (d + c * dt) * e, (v - w * c * dt) * e


class Noise1D:
    """Smooth value noise in [-1, 1]: random knots at whole numbers, cosine-interpolated. Deterministic
    for a seed, so tests can replay it."""

    def __init__(self, seed: int = 0):
        self._seed = seed
        self._cache: Dict[int, float] = {}

    def _knot(self, i: int) -> float:
        v = self._cache.get(i)
        if v is None:
            v = random.Random(self._seed * 1000003 + i * 7919).uniform(-1.0, 1.0)
            if len(self._cache) > 4096:
                self._cache.clear()
            self._cache[i] = v
        return v

    def at(self, t: float) -> float:
        i = math.floor(t)
        f = t - i
        u = 0.5 - 0.5 * math.cos(math.pi * f)
        a, b = self._knot(i), self._knot(i + 1)
        return a + (b - a) * u


# name: (rest value, min, max, natural speed w in 1/s). Units: px are figure pixels, angles degrees,
# everything else is a 0..1 or -1..1 amount. Light (glow, grey) is a channel too, so state changes fade.
CHANNELS: Dict[str, Tuple[float, float, float, float]] = {
    "float":  (0.0, -14.0, 8.0, 3.0),    # whole figure, up is negative
    "drift":  (0.0, -6.0, 6.0, 1.8),     # whole figure, sideways
    "lean":   (0.0, -0.4, 1.0, 3.0),     # forward lean (head lower, shoulders in)
    "yaw":    (0.0, -1.0, 1.0, 5.5),     # head turn, left (toward the app) is negative
    "pitch":  (0.0, -1.0, 1.0, 5.0),     # head nod, down is positive
    "roll":   (0.0, -6.0, 6.0, 3.6),     # head tilt in degrees
    "gaze_x": (0.0, -1.0, 1.0, 16.0),    # eyes in their sockets: quick, like real saccades
    "gaze_y": (0.0, -1.0, 1.0, 16.0),
    "eye":    (0.7, 0.0, 1.0, 5.0),      # eye glow intensity
    "blink":  (0.0, 0.0, 1.0, 34.0),     # 1 = eyes out (a blink, or a flicker)
    "jaw":    (0.0, 0.0, 1.0, 8.0),      # 1 = mouth open
    "hood_x": (0.0, -3.0, 3.0, 2.6),     # the hood lags the head: cloth is slow
    "hood_y": (0.0, -3.0, 3.0, 2.6),
    "arm":    (0.0, -6.0, 6.0, 3.2),     # left sleeve about the shoulder, degrees
    "hand":   (0.0, -10.0, 10.0, 4.6),   # left hand about the wrist, degrees
    "scythe": (0.0, -12.0, 14.0, 3.4),   # about the gripping hand; negative = blade drawn in over the head
    "robe":   (0.0, -1.0, 1.0, 2.0),     # hem sway
    "glow":   (0.30, 0.0, 1.2, 2.4),     # the light behind the head
    "grey":   (0.0, 0.0, 1.0, 2.4),      # cold, grey light (errors)
}

NEUTRAL: Dict[str, float] = {k: v[0] for k, v in CHANNELS.items()}


class Rig:
    """The Reaper's body: one critically damped spring per channel."""

    def __init__(self):
        self.x: Dict[str, float] = dict(NEUTRAL)
        self.v: Dict[str, float] = {k: 0.0 for k in CHANNELS}

    def step(self, targets: Dict[str, float], dt: float, speed: Optional[Dict[str, float]] = None,
             global_speed: float = 1.0) -> Dict[str, float]:
        """Move every channel toward its target. `speed` scales a channel's natural speed (a snap is
        faster than a drift); `global_speed` is the intensity / tempo of the whole figure."""
        dt = clamp(dt, 0.0, 0.5)
        sp = speed or {}
        for k, (rest, lo, hi, w) in CHANNELS.items():
            tgt = clamp(targets.get(k, rest), lo, hi)
            x, v = spring_step(self.x[k], self.v[k], tgt, w * sp.get(k, 1.0) * global_speed, dt)
            if x < lo or x > hi:
                x, v = clamp(x, lo, hi), 0.0
            self.x[k], self.v[k] = x, v
        return self.x

    def snap(self, values: Dict[str, float]) -> None:
        """Jump straight to a pose (reduced motion: nothing glides)."""
        for k, (rest, lo, hi, _w) in CHANNELS.items():
            self.x[k] = clamp(values.get(k, rest), lo, hi)
            self.v[k] = 0.0

    def speed_of(self, k: str) -> float:
        return abs(self.v.get(k, 0.0))

    def pose(self) -> Dict[str, float]:
        return dict(self.x)
