"""Tool choreography: procedural working motions (motifs) and one choreography per tool.

A choreography has five stages:
  1. entry      - a short performance from wherever he is into the tool's working posture
  2. stance     - the working posture itself (lean, head, blade, eyes)
  3. motif      - the working motion, procedural and endless (a sweep, a row-by-row read, a route...)
                  with per-run variation, so two scans never look identical; it slows and settles on
                  long runs
  4. secondary  - occasional variations drawn from the behaviour library, weighted per tool
  5. reactions  - per-tool versions of the event reactions (a port scanner marks a target; the firewall
                  snaps its blade to guard) - and the exit, back to rest
Primitives are shared; the resulting sequences are not. `signature()` proves every tool differs.
Tools that are added later get an automatic choreography derived from their motion family and id.
"""
import math
import random
import zlib
from typing import Dict, List, Optional, Tuple

from .behaviours import K, Behaviour, REACTIONS, r_port_found, r_device_found, r_alert, r_finding


def _pingpong(u: float, dwell: float) -> float:
    """-1 .. 1 and back over one period, resting `dwell` of the period at each end, eased in between."""
    u %= 1.0
    move = max(0.05, 0.5 - dwell)
    if u < move:
        x = u / move
        return -1 + 2 * (0.5 - 0.5 * math.cos(math.pi * x))
    if u < 0.5:
        return 1.0
    if u < 0.5 + move:
        x = (u - 0.5) / move
        return 1 - 2 * (0.5 - 0.5 * math.cos(math.pi * x))
    return -1.0


def _bump(x: float, width: float) -> float:
    """A smooth pulse at x = 0 (1 at the peak), zero outside +/-width."""
    if abs(x) >= width:
        return 0.0
    return 0.5 + 0.5 * math.cos(math.pi * x / width)


class Motif:
    """Working motion: `offsets(t)` adds to the stance; `cues(t0, t1)` are effects due in (t0, t1]."""
    name = "motif"

    def __init__(self, p: Dict, seed: int):
        self.p = dict(p)
        rng = random.Random(seed)
        self.dir = -1 if rng.random() < 0.5 else 1              # per-run variation
        self.var = rng.uniform(0.88, 1.12)
        self.phase = rng.uniform(0, 1)
        self.seed = seed
        self.step_hint = 0

    def offsets(self, t: float) -> Dict[str, float]:
        return {}

    def cues(self, t0: float, t1: float) -> List[Tuple[str, Dict]]:
        return []

    def cue(self, name: str, data: Optional[Dict] = None) -> None:
        """A real progress cue from the tool (a traceroute hop arrived)."""


def _every(t0: float, t1: float, period: float, offset: float = 0.0) -> int:
    if period <= 0:
        return 0
    return int(math.floor((t1 - offset) / period)) - int(math.floor((t0 - offset) / period))


class Sweep(Motif):
    name = "sweep"

    def offsets(self, t):
        p = self.p
        per = p["period"] * self.var
        u = t / per + self.phase
        v = self.dir * _pingpong(u, p.get("dwell", 0.2))
        lead = self.dir * _pingpong(u + p.get("lead", 0.08), p.get("dwell", 0.2))
        s = p["span"]
        return {"yaw": s * v, "gaze_x": min(1.0, s * 1.25) * lead,
                "pitch": p.get("pitch", 0.0) * math.sin(2 * math.pi * u * 2),
                "roll": p.get("roll", 0.0) * 3.0 * v, "scythe": p.get("scythe", 0.0) * 5.0 * v,
                "arm": p.get("arm", 0.0) * 2.0 * v}

    def cues(self, t0, t1):
        n = _every(t0, t1, self.p.get("ring_every", 0))
        return [("ring", {"at": "head", "signal": True})] * n


class Track(Motif):
    """Inspects discrete targets one after another: the eyes jump first, the head follows, the blade
    points; a short dwell on each."""
    name = "track"

    def _pos(self, k: int) -> Tuple[float, float]:
        p = self.p
        n = max(2, int(p["steps"]))
        rows = max(1, int(p.get("rows", 1)))
        order = p.get("order", "ltr")
        i = k % n
        if order == "pingpong":
            m = 2 * n - 2
            j = k % m
            i = j if j < n else m - j
        elif order == "random":
            i = random.Random(self.seed * 31 + k).randrange(n)
        x = -1 + 2 * i / (n - 1)
        row = (k // n) % rows
        y = 0.0 if rows == 1 else -0.5 + row / (rows - 1)
        return x * self.dir, y

    def offsets(self, t):
        p = self.p
        st = (p["move"] + p["dwell"]) * self.var
        k = int(t / st)
        frac = (t - k * st) / st
        x, y = self._pos(k)
        self.step_hint = k
        arrive = _bump(frac - 0.12, 0.16)
        s = p["span"]
        return {"gaze_x": x * min(1.0, s * 1.3), "gaze_y": y * 0.7, "yaw": x * s, "pitch": y * 0.35,
                "scythe": p.get("scythe", 0.0) * 5.0 * x - p.get("lift", 0.0) * arrive,
                "eye": 0.08 * arrive}


class Skyward(Motif):
    """Looks up and around, after an invisible signal; rings go out now and then."""
    name = "skyward"

    def offsets(self, t):
        p = self.p
        per = p["period"] * self.var
        a = 2 * math.pi * (t / per + self.phase)
        return {"pitch": p["pitch"] + 0.12 * math.sin(a * 0.6), "yaw": self.dir * p["span"] * math.sin(a),
                "roll": p.get("roll", 0.0) * math.sin(a * 1.25), "gaze_y": -0.6 + 0.3 * math.sin(a * 1.7),
                "gaze_x": self.dir * p["span"] * 1.2 * math.sin(a + p.get("wander", 0.3)),
                "eye": 0.06 * math.sin(a * 2)}

    def cues(self, t0, t1):
        n = _every(t0, t1, self.p.get("ring_every", 0), 0.4)
        return [("ring", {"at": "head", "signal": True})] * n


class Stream(Motif):
    """Follows streams of packets: the eyes ride a stream across, snap back, take the next one."""
    name = "stream"

    def offsets(self, t):
        p = self.p
        r = p["rate"] * self.var
        u = (t * r + self.phase) % 1.0
        saw = -0.9 + 1.8 * min(1.0, u / 0.85)
        return {"gaze_x": saw * self.dir, "yaw": 0.22 * saw * self.dir, "pitch": p.get("pitch", 0.15),
                "gaze_y": 0.25 + 0.1 * math.sin(t * 1.3), "jaw": 0.0}

    def cues(self, t0, t1):
        n = _every(t0, t1, 1.0 / max(0.5, self.p.get("dashes", 4.0)))
        return [("dash", {"dir": self.dir})] * n


class Route(Motif):
    """Follows a route point by point; driven by real hops when the tool sends them, otherwise paced."""
    name = "route"

    def __init__(self, p, seed):
        super().__init__(p, seed)
        self.hop = 0
        self.bad = 0.0
        self.driven = False
        self._last_hop_t = 0.0

    def cue(self, name, data=None):
        if name == "hop":
            self.driven = True
            self.hop += 1
            self.bad = 1.0 if (data or {}).get("timeout") else 0.0

    def _point(self, i: int) -> Tuple[float, float]:
        n = max(2, int(self.p["hops"]))
        i %= n
        x = -0.9 + 1.8 * i / (n - 1)
        y = 0.55 - self.p.get("rise", 0.9) * i / (n - 1)
        return x, y

    def offsets(self, t):
        p = self.p
        k = self.hop if self.driven else int(t / (p["hop_time"] * self.var))
        x, y = self._point(k)
        self.step_hint = k
        out = {"gaze_x": x, "gaze_y": y * 0.8, "yaw": 0.7 * x, "pitch": 0.4 * y,
               "scythe": p.get("scythe", 0.0) * 6.0 * x}
        if self.bad > 0:                                           # a hop that never answered
            out.update(roll=-3.5 * self.bad, eye=-0.25 * self.bad, lean=0.25 * self.bad)
        return out

    def cues(self, t0, t1):
        if self.driven:
            return []
        n = _every(t0, t1, self.p["hop_time"] * self.var)
        return [("dot", {})] * n


class Guard(Motif):
    """Blade held across, guarding; slow vigilant turns; braces now and then."""
    name = "guard"

    def offsets(self, t):
        p = self.p
        per = p["period"] * self.var
        u = t / per + self.phase
        v = self.dir * _pingpong(u, 0.3)
        brace = _bump(((t / 9.0) % 1.0) - 0.5, 0.08)
        return {"yaw": p["span"] * v, "gaze_x": p["span"] * 1.3 * v,
                "scythe": 1.2 * math.sin(2 * math.pi * u * 1.4) - 1.5 * brace, "lean": 0.2 * brace,
                "pitch": p.get("pitch", 0.0)}


class Watch(Motif):
    """Watches one target, nearly still; glances at it and away now and then."""
    name = "watch"

    def offsets(self, t):
        p = self.p
        ge = p["glance_every"] * self.var
        k = int(t / ge)
        g = _bump(t - k * ge - ge * 0.5, 0.9)
        side = 1 if k % 2 else -1
        still = p.get("stillness", 0.12)
        n = math.sin(t * 0.37 + self.phase * 6) * 0.6 + math.sin(t * 0.13) * 0.4
        return {"yaw": still * n + g * side * p["glance_span"], "gaze_x": 1.3 * (still * n + g * side * p["glance_span"])}


class Read(Motif):
    """Reads: the eyes run along a line, jump back, drop a line; a page turns now and then."""
    name = "read"

    def offsets(self, t):
        p = self.p
        lt = p["line_time"] * self.var
        k = int(t / lt)
        frac = (t - k * lt) / lt
        lines = max(2, int(p["lines"]))
        line = k % lines
        x = -1 + 2 * min(1.0, frac / 0.88)
        gy = -0.45 + 0.9 * line / (lines - 1)
        page = _bump(frac - 0.95, 0.12) if line == lines - 1 else 0.0
        s = p["span"]
        return {"gaze_x": x * s, "gaze_y": gy, "pitch": p["pitch"] + 0.12 * gy, "yaw": 0.25 * x * s,
                "hand": -6.0 * page, "arm": -1.2 * page}


class Survey(Motif):
    """Wide, slow surveys of the whole network; tilts and leans in on a region now and then."""
    name = "survey"

    def offsets(self, t):
        p = self.p
        per = p["period"] * self.var
        a = 2 * math.pi * (t / per + self.phase)
        lean = _bump(((t / p.get("lean_every", 12.0)) % 1.0) - 0.5, 0.12)
        return {"yaw": self.dir * p["span"] * math.sin(a), "gaze_x": self.dir * min(1.0, p["span"] * 1.2) * math.sin(a + 0.3),
                "pitch": 0.15 * math.sin(a * 2), "roll": p.get("roll", 0.0) * math.sin(a + 1.0),
                "scythe": p.get("scythe", 0.0) * math.sin(a - 0.6), "lean": 0.4 * lean}

    def cues(self, t0, t1):
        n = _every(t0, t1, self.p.get("ring_every", 0))
        return [("ring", {"at": "head", "signal": True})] * n


class Listen(Motif):
    """Listens: head tilted, eyes half-lidded, a slow drift - for passive, quiet work."""
    name = "listen"

    def offsets(self, t):
        p = self.p
        per = p["period"] * self.var
        a = 2 * math.pi * (t / per + self.phase)
        return {"roll": self.dir * (p["roll"] + 1.0 * math.sin(a)), "gaze_x": 0.3 * math.sin(a * 0.7),
                "yaw": -0.12 + 0.1 * math.sin(a * 0.5), "eye": p.get("eye", -0.1) + 0.05 * math.sin(a * 1.3),
                "jaw": 0.07, "drift": p.get("drift", 0.0) * math.sin(a * 0.4)}

    def cues(self, t0, t1):
        n = _every(t0, t1, self.p.get("ring_every", 0))
        return [("ring", {"at": "head", "signal": True, "small": True})] * n


class Vigil(Motif):
    """Vigilant stillness; the eyes smoulder, and a sharp glance every so often."""
    name = "vigil"

    def offsets(self, t):
        p = self.p
        a = 2 * math.pi * t / (p["pulse"] * self.var)
        ge = p["glance_every"] * self.var
        k = int(t / ge)
        g = _bump(t - k * ge - ge * 0.5, 0.55)
        side = -1 if k % 3 else 1
        return {"eye": 0.12 * math.sin(a), "glow": 0.1 * math.sin(a), "yaw": side * p["glance_span"] * g,
                "gaze_x": side * min(1.0, p["glance_span"] * 1.5) * g}


class Interrogate(Motif):
    """Compares two things: the gaze goes from one to the other, the head tilts, the jaw mutters."""
    name = "interrogate"

    def offsets(self, t):
        p = self.p
        sw = p["switch"] * self.var
        k = int(t / sw)
        (ay, ap), (by, bp) = p["a"], p["b"]
        y, pt = (ay, ap) if k % 2 == 0 else (by, bp)
        mut = _bump(t - k * sw - 0.3, 0.25) if p.get("mutter") else 0.0
        return {"yaw": y, "pitch": pt, "gaze_x": max(-1.0, y * 1.4), "gaze_y": pt * 1.2,
                "roll": p.get("roll", 0.0) * (1 if k % 2 == 0 else -0.6), "jaw": 0.3 * mut}


class Measure(Motif):
    """Takes a pulse: a small nod and an eye pulse on every beat."""
    name = "measure"

    def offsets(self, t):
        p = self.p
        b = p["beat"] * self.var
        frac = (t % b) / b
        pulse = math.exp(-frac * 7.0)
        return {"pitch": p["nod"] * pulse, "eye": p["eye_pulse"] * pulse, "yaw": p.get("yaw", -0.2),
                "gaze_x": p.get("yaw", -0.2) * 1.4}

    def cues(self, t0, t1):
        n = _every(t0, t1, self.p["beat"] * self.var)
        return [("ring", {"at": "eye", "small": True})] * n if self.p.get("rings") else []


class Work(Motif):
    """Hands busy: the free hand and sleeve work, the blade planted, the head down over the work."""
    name = "work"

    def offsets(self, t):
        p = self.p
        a = 2 * math.pi * t / (p["period"] * self.var)
        return {"arm": p["arm"] * math.sin(a), "hand": p["hand"] * math.sin(a * 2 + 1.0),
                "pitch": p.get("pitch", 0.2) + 0.05 * math.sin(a * 0.5), "gaze_y": 0.5, "gaze_x": -0.2 + 0.2 * math.sin(a)}


class Trace(Motif):
    """Traces a cable downward with the eyes, the blade pointing along it."""
    name = "trace"

    def offsets(self, t):
        p = self.p
        per = p["period"] * self.var
        u = (t / per + self.phase) % 1.0
        gy = -0.5 + 1.5 * min(1.0, u / 0.8)
        return {"gaze_y": min(1.0, gy), "pitch": 0.55 * min(1.0, gy), "scythe": 4.0 + 3.0 * min(1.0, gy),
                "yaw": self.dir * 0.15, "gaze_x": self.dir * 0.2 + p.get("roll", 0.0) * 0.1 * math.sin(t * 3)}

    def cues(self, t0, t1):
        n = _every(t0, t1, self.p["period"] * self.var * 0.25)
        return [("dot", {"low": True})] * n if self.p.get("dots") else []


class Count(Motif):
    """Goes down a list row by row - inventories, logs, interfaces."""
    name = "count"

    def offsets(self, t):
        p = self.p
        rt = p["row_time"] * self.var
        k = int(t / rt)
        rows = max(2, int(p["rows"]))
        row = k % rows
        frac = (t - k * rt) / rt
        gy = -0.6 + 1.2 * row / (rows - 1)
        tick = _bump(frac - 0.2, 0.2)
        return {"gaze_y": gy, "gaze_x": p["span"] * (-1 + 2 * frac), "pitch": 0.25 + 0.3 * gy,
                "hand": -3.0 * tick, "yaw": 0.2 * p["span"] * (-1 + 2 * frac)}


MOTIFS = {m.name: m for m in (Sweep, Track, Skyward, Stream, Route, Guard, Watch, Read, Survey, Listen, Vigil,
                              Interrogate, Measure, Work, Trace, Count)}


# ---------------------------------------------------------------- entries and exits
def _land(stance: Dict[str, float], **base: float) -> Dict[str, float]:
    """The last key of an entry: rest values first, the stance wins where it sets the same part."""
    out = dict(base)
    out.update(stance)
    return out


def entry(style: str, stance: Dict[str, float], rng: random.Random, amp: float) -> Behaviour:
    st = dict(stance)
    a = amp
    if style == "raise_blade":
        keys = [K(0, scythe=-7.5 * a, pitch=-0.2, eye=0.95, speed={"scythe": 1.6}, fx=[("rise", {"n": 3})]),
                K(0.55, scythe=st.get("scythe", 0.5) + 2.5), K(1.0, **_land(st))]
    elif style == "draw_in":
        keys = [K(0, scythe=-5.0 * a, lean=0.5, gaze_x=-0.6, speed={"scythe": 1.4}),
                K(0.45, yaw=-0.35, jaw=0.2), K(1.1, **_land(st, jaw=0))]
    elif style == "look_up":
        keys = [K(0, pitch=-0.55 * a, gaze_y=-1.0, eye=0.95, fx=[("ring", {"at": "head", "signal": True})]),
                K(0.9, **_land(st))]
    elif style == "guard_up":
        keys = [K(0, scythe=-10.0 * a, arm=-4.0, lean=0.3, speed={"scythe": 1.5, "arm": 1.4}),
                K(0.6, hood_y=0.8), K(1.0, **_land(st, hood_y=0))]
    elif style == "rise":
        keys = [K(0, float=-8.0 * a, eye=1.0, glow=0.8, fx=[("rise", {"n": 6}), ("flare", {})]),
                K(0.8, **_land(st, float=0, glow=0.5))]
    elif style == "kneel":
        keys = [K(0, pitch=0.5, float=2.5, lean=0.3, gaze_y=0.6), K(0.8, **_land(st, float=0))]
    elif style == "turn_to_app":
        keys = [K(0, gaze_x=-1.0), K(0.08, yaw=-0.65), K(0.8, **_land(st))]
    elif style == "focus_in":
        keys = [K(0, lean=0.6 * a, eye=0.95, pitch=0.12, blink=1.0), K(0.12, blink=0), K(0.9, **_land(st))]
    else:                                                          # settle
        keys = [K(0, float=-2.0, hood_y=-0.6), K(0.7, **_land(st, float=0, hood_y=0))]
    return Behaviour("entry_" + style, keys, priority=6, kind="entry", hold=0.3)


def exit_(style: str, rng: random.Random, amp: float) -> Behaviour:
    if style == "lower_blade":
        keys = [K(0, scythe=5.0, pitch=0.2), K(0.8, scythe=0.5, pitch=0, lean=0)]
    elif style == "nod_out":
        keys = [K(0, pitch=0.3), K(0.35, pitch=0), K(0.6, pitch=0.18), K(0.9, pitch=0, lean=0)]
    elif style == "exhale":
        keys = [K(0, jaw=0.35, float=1.5, fx=[("puff", {"n": 4})]), K(0.8, jaw=0, float=0, lean=0)]
    elif style == "stand_down":
        keys = [K(0, scythe=2.0, arm=0, lean=0, hood_y=0.6), K(0.9, scythe=0.5, hood_y=0)]
    else:                                                          # relax
        keys = [K(0, lean=0, pitch=0.12, float=1.0), K(0.8, pitch=0, float=0)]
    return Behaviour("exit_" + style, keys, priority=6, kind="exit", hold=0.3)


# ---------------------------------------------------------------- per-tool reaction variants
def x_mark_target(rng, amp, sev="medium"):
    """Port scanner: a double tap of the blade at the target."""
    b = r_port_found(rng, amp, sev)
    b.keys.append(K(0.45, scythe=-1.5))
    b.keys.append(K(0.7, scythe=-5.0, fx=[("spark", {"at": "blade"})]))
    return Behaviour("mark_target", b.keys, priority=b.priority, kind="reaction", hold=0.2)


def x_indicate(rng, amp, sev="info"):
    """Topology / switches: the blade indicates the new device, then the link it hangs off."""
    s = -1 if rng.random() < 0.5 else 1
    return Behaviour("indicate_link", [
        K(0, gaze_x=-0.8 * s, scythe=-4.5, yaw=-0.4 * s, speed={"scythe": 1.8}, fx=[("dot", {})]),
        K(0.55, gaze_x=-0.2 * s, scythe=-1.0, yaw=-0.1 * s, fx=[("dot", {})]),
        K(1.2, gaze_x=0, scythe=0, yaw=0)], priority=4, kind="reaction", hold=0.2)


def x_lift(rng, amp, sev="info"):
    """Discovery scans: a visible lift of the blade for every new device."""
    b = r_device_found(rng, amp, sev)
    b.keys.append(K(0.2, scythe=-4.5, arm=-1.5))
    return Behaviour("lift_blade", b.keys, priority=4, kind="reaction", hold=0.2)


def x_guard_block(rng, amp, sev="high"):
    """Firewall: the blade snaps to guard; an impact where it lands."""
    return Behaviour("guard_block", [
        K(0, scythe=-11.0, arm=-4.5, lean=0.45, eye=1.0, speed={"scythe": 3.0, "arm": 2.0},
          fx=[("ring", {"at": "blade", "big": True}), ("burst", {"n": 8})]),
        K(1.6, scythe=-8.0, lean=0.25), K(2.6, scythe=-6.0, arm=-2.5, lean=0.1)],
        priority=2 if sev in ("high", "critical") else 4, kind="reaction", hold=0.2)


def x_raise_head(rng, amp, sev="medium"):
    """Vulnerability scanner: slowly raises his head when a finding appears; stronger if it is verified."""
    if sev in ("high", "critical"):
        return r_alert(rng, amp, sev)
    return Behaviour("raise_head", [K(0, pitch=-0.35, eye=0.95, speed={"pitch": 0.45}, fx=[("spark", {"at": "head"})]),
                                    K(2.2, pitch=0, eye=0.8)], priority=4, kind="reaction", hold=0.3)


def x_watch_lost(rng, amp, sev="medium"):
    """Monitors: leans in and stares where the device was; the eyes dim."""
    return Behaviour("watch_lost", [K(0, lean=0.5, yaw=-0.55, gaze_x=-1.0, pitch=0.2, eye=0.4, fx=[("ash", {"n": 3})]),
                                    K(2.4, lean=0.2, yaw=-0.2, eye=0.6), K(3.2, lean=0, yaw=0, gaze_x=0, pitch=0, eye=0.7)],
                     priority=4, kind="reaction", hold=0.3)


def x_signal_snap(rng, amp, sev="info"):
    """Wireless tools: the head snaps up toward a new signal."""
    return Behaviour("signal_snap", [K(0, pitch=-0.6, gaze_y=-1.0, yaw=0.3, speed={"pitch": 2.0},
                                       fx=[("ring", {"at": "head", "signal": True})]),
                                     K(1.0, pitch=-0.3, yaw=0, gaze_y=-0.5)], priority=4, kind="reaction", hold=0.2)


VARIANTS = {"mark_target": x_mark_target, "indicate": x_indicate, "lift": x_lift, "guard_block": x_guard_block,
            "raise_head": x_raise_head, "watch_lost": x_watch_lost, "signal_snap": x_signal_snap}


# ---------------------------------------------------------------- the table
def C(motif, p, stance=None, entry="settle", exit="relax", secondary=None, fx=None, reacts=None, tempo=1.0,
      gap=(4.0, 9.0)):
    return {"motif": motif, "p": p, "stance": stance or {}, "entry": entry, "exit": exit,
            "secondary": secondary or {"glance_app": 1.0, "slow_blink": 0.6}, "fx": fx or {}, "reacts": reacts or {},
            "tempo": tempo, "gap": gap}


GL, EV, TB = "glance_app", "glance_events", "glance_topbar"

CHOREO: Dict[str, Dict] = {
    # ---- HOME
    "dashboard": C("watch", dict(glance_every=7.0, glance_span=0.35, stillness=0.12), dict(lean=0.05, yaw=-0.3, scythe=1.0),
                   "turn_to_app", "relax", {TB: 1.2, EV: 1.0, "look_at_user": 0.6, "eye_breathe": 0.8, "posture_shift": 0.5},
                   {"embers": 0.5}, {"device_disappeared": "watch_lost"}),
    "inventory": C("count", dict(rows=7, row_time=0.9, span=0.4), dict(pitch=0.2, lean=0.15), "focus_in", "nod_out",
                   {"hand_flex": 1.0, "jaw_mutter": 0.6, GL: 0.8}, {"ash": 0.2}),
    "identity": C("interrogate", dict(a=(-0.55, 0.1), b=(-0.15, 0.3), switch=2.2, roll=3.0, mutter=True),
                  dict(lean=0.4, eye=0.85), "focus_in", "relax", {"head_tilt": 1.0, "lean_in": 0.7, EV: 0.5}, {"embers": 0.4}),
    "reports": C("read", dict(lines=5, line_time=1.3, pitch=0.48, span=0.7), dict(lean=0.2), "kneel", "nod_out",
                 {"hand_flex": 1.0, GL: 0.6, "jaw_mutter": 0.4}),
    # ---- RECON
    "scan": C("track", dict(span=0.85, steps=7, dwell=0.45, move=0.3, order="ltr", scythe=0.5, lift=1.5),
              dict(lean=0.15, scythe=0.0, eye=0.85), "raise_blade", "lower_blade", {GL: 1.0, "eye_flicker": 0.4, "hand_flex": 0.4},
              {"embers": 0.8}, {"device_discovered": "lift"}),
    "subnets": C("survey", dict(span=0.75, period=7.5, roll=2.0, lean_every=11.0, scythe=3.0), dict(pitch=-0.05),
                 "look_up", "relax", {"head_tilt": 0.8, GL: 0.8, "inspect_scythe": 0.3}, {"embers": 0.4}),
    "nets": C("sweep", dict(span=0.9, period=4.2, dwell=0.18, pitch=0.1, scythe=0.7, roll=0.4, lead=0.08),
              dict(lean=0.1, eye=0.85), "raise_blade", "lower_blade", {GL: 0.8, "eye_flicker": 0.5}, {"embers": 0.9},
              {"device_discovered": "lift"}),
    "router": C("track", dict(span=0.5, steps=4, dwell=0.9, move=0.4, order="pingpong", scythe=0.8, rows=2),
                dict(lean=0.3, eye=0.85), "focus_in", "relax", {"lean_in": 0.8, "jaw_mutter": 0.5}, {"embers": 0.5}),
    "ports": C("track", dict(span=0.7, steps=10, dwell=0.22, move=0.18, order="ltr", scythe=0.9, lift=1.0),
               dict(lean=0.35, scythe=-1.5, eye=0.88), "draw_in", "lower_blade", {"eye_flicker": 0.6, "lean_in": 0.6},
               {"embers": 0.6}, {"important_port": "mark_target"}),
    "server": C("track", dict(span=0.6, steps=5, dwell=0.7, move=0.35, order="random", scythe=0.6, rows=2),
                dict(lean=0.25), "focus_in", "relax", {"head_tilt": 0.6, GL: 0.6}, {"embers": 0.5},
                {"important_port": "mark_target"}),
    "topo": C("survey", dict(span=0.85, period=9.0, roll=2.5, lean_every=13.0, scythe=5.5), dict(pitch=0.05),
              "rise", "relax", {"head_tilt": 0.7, "lean_in": 0.6, GL: 0.6}, {"embers": 0.4, "dots": 0.5},
              {"device_discovered": "indicate"}),
    "ifaces": C("count", dict(rows=4, row_time=1.4, span=0.25), dict(pitch=0.15), "settle", "relax",
                {"hand_flex": 0.6, "slow_blink": 0.8}),
    "info": C("watch", dict(glance_every=5.0, glance_span=0.25, stillness=0.18), dict(yaw=-0.2), "turn_to_app",
              "relax", {TB: 1.0, "look_at_user": 0.5}),
    "subnet": C("read", dict(lines=3, line_time=0.9, pitch=0.32, span=0.45), dict(roll=1.5), "settle", "nod_out",
                {"jaw_mutter": 1.0, "head_tilt": 0.8}),
    "dns": C("skyward", dict(pitch=-0.42, span=0.55, period=5.5, roll=2.5, wander=0.3, ring_every=2.4),
             dict(eye=0.85), "look_up", "relax", {"head_tilt": 0.8, "eye_breathe": 0.6}, {"ash": 0.3}),
    "web": C("measure", dict(beat=1.6, nod=0.18, eye_pulse=0.12, yaw=-0.25, rings=True), dict(lean=0.1),
             "turn_to_app", "nod_out", {GL: 0.8, "eye_flicker": 0.4}),
    "apscan": C("skyward", dict(pitch=-0.3, span=0.85, period=7.0, roll=3.5, wander=0.4, ring_every=3.2),
                dict(), "look_up", "relax", {"look_around": 1.0, "head_tilt": 0.6}, {}, {"device_discovered": "signal_snap"}),
    "wifi": C("listen", dict(roll=2.5, eye=-0.05, drift=0.8, period=4.0), dict(pitch=0.15, hand=-3.0, hood_y=0.8),
              "settle", "relax", {"slow_blink": 1.0, "hand_flex": 0.5}),
    "wifisec": C("sweep", dict(span=0.7, period=6.0, dwell=0.3, pitch=-0.2, scythe=0.4, roll=1.5, ring_every=3.8),
                 dict(lean=0.2, pitch=-0.1), "look_up", "relax", {"head_tilt": 0.7, "lean_in": 0.5}, {},
                 {"device_discovered": "signal_snap"}),
    "bt": C("listen", dict(roll=4.0, eye=-0.1, drift=1.4, period=5.2, ring_every=4.4), dict(), "settle", "relax",
            {"head_tilt": 0.8, "slow_blink": 0.6}, {}, {"device_discovered": "signal_snap"}),
    "spectrum": C("skyward", dict(pitch=-0.2, span=0.95, period=3.2, roll=1.5, wander=0.6, ring_every=1.8),
                  dict(eye=0.88), "look_up", "relax", {"eye_flicker": 0.6, "look_around": 0.5}, {"ash": 0.2}),
    "survey": C("survey", dict(span=1.0, period=11.0, roll=3.0, lean_every=15.0, scythe=4.0, ring_every=5.0),
                dict(), "rise", "relax", {"look_around": 0.8, "deep_breath": 0.6}, {}),
    "dhcp": C("measure", dict(beat=2.4, nod=0.12, eye_pulse=0.1, yaw=-0.3), dict(lean=0.15), "turn_to_app",
              "nod_out", {"head_tilt": 0.8, GL: 0.6}),
    "switch": C("trace", dict(period=3.8), dict(scythe=4.0), "kneel", "relax", {"lean_in": 0.6, GL: 0.5}),
    "cable": C("trace", dict(period=2.6, roll=1.0, dots=True), dict(lean=0.3, scythe=3.0), "focus_in", "relax",
               {"lean_in": 0.8, "head_tilt": 0.5}),
    "infra": C("track", dict(span=0.55, steps=8, dwell=0.3, move=0.2, order="pingpong", scythe=0.3, rows=3),
               dict(pitch=0.1, lean=0.2), "focus_in", "relax", {"head_tilt": 0.6, "hand_flex": 0.4}, {"embers": 0.3},
               {"device_discovered": "indicate"}),
    # ---- SECURITY
    "secops": C("vigil", dict(pulse=3.6, glance_every=6.0, glance_span=0.55), dict(lean=0.15, eye=0.82, scythe=-2.0),
                "rise", "stand_down", {EV: 1.0, TB: 0.6, "eye_breathe": 0.6}, {"embers": 0.7}),
    "incidents": C("interrogate", dict(a=(-0.6, 0.35), b=(-0.2, 0.55), switch=2.8, roll=3.5, mutter=True),
                   dict(lean=0.45, eye=0.86), "focus_in", "relax", {EV: 1.2, "lean_in": 0.6, "head_tilt": 0.6}, {"embers": 0.6}),
    "netsec": C("guard", dict(span=0.55, period=6.5, pitch=0.05), dict(scythe=-6.5, arm=-2.5, eye=0.85), "guard_up",
                "stand_down", {GL: 0.8, "eye_flicker": 0.4}, {"embers": 0.6}),
    "threathunt": C("sweep", dict(span=0.8, period=5.2, dwell=0.35, pitch=0.18, scythe=0.3, roll=1.8, lead=0.12),
                    dict(lean=0.45, eye=0.9, scythe=-2.5), "draw_in", "relax", {"lean_in": 0.8, "eye_flicker": 0.6},
                    {"embers": 0.8}),
    "posture": C("read", dict(lines=6, line_time=1.0, pitch=0.38, span=0.6), dict(roll=-1.5), "settle", "nod_out",
                 {"head_tilt": 0.7, "hand_flex": 0.5}),
    "threatintel": C("skyward", dict(pitch=-0.25, span=0.5, period=6.5, roll=2.0, wander=0.5, ring_every=3.6),
                     dict(lean=0.1), "look_up", "relax", {"head_tilt": 0.8, "jaw_mutter": 0.5}, {"ash": 0.3}),
    "vulnmgmt": C("interrogate", dict(a=(-0.5, 0.2), b=(-0.1, 0.45), switch=3.2, roll=2.0, mutter=False),
                  dict(lean=0.35), "focus_in", "relax", {"lean_in": 0.7, EV: 0.7}, {"embers": 0.5},
                  {"vulnerability_identified": "raise_head"}),
    "assetsec": C("count", dict(rows=5, row_time=1.1, span=0.5), dict(scythe=-3.0, pitch=0.1), "guard_up",
                  "stand_down", {"eye_flicker": 0.5, GL: 0.6}),
    "automation": C("work", dict(arm=2.5, hand=6.0, period=2.2, pitch=0.25), dict(scythe=1.5), "settle", "relax",
                    {"hand_flex": 0.8, GL: 0.6}),
    "evidence": C("read", dict(lines=7, line_time=1.5, pitch=0.5, span=0.8), dict(lean=0.25), "kneel", "nod_out",
                  {"jaw_mutter": 0.8, "hand_flex": 0.6}),
    "secsettings": C("work", dict(arm=1.5, hand=4.0, period=3.0, pitch=0.3), dict(scythe=0.5), "settle", "relax",
                     {"adjust_hood": 0.6, GL: 0.6}),
    "remediation": C("work", dict(arm=3.0, hand=7.0, period=1.8, pitch=0.2), dict(scythe=-2.0, lean=0.2), "draw_in",
                     "nod_out", {"inspect_scythe": 0.4, "jaw_mutter": 0.6}, {"embers": 0.4},
                     {"vulnerability_identified": "raise_head"}),
    "playbooks": C("read", dict(lines=4, line_time=1.6, pitch=0.35, span=0.6), dict(lean=0.3, eye=0.84), "focus_in",
                   "nod_out", {EV: 0.8, "head_tilt": 0.6}),
    "vuln": C("track", dict(span=0.65, steps=6, dwell=0.8, move=0.35, order="random", scythe=0.4, rows=2),
              dict(lean=0.4, eye=0.88), "focus_in", "relax", {"lean_in": 0.7, "jaw_mutter": 0.4}, {"embers": 0.6},
              {"vulnerability_identified": "raise_head", "important_port": "mark_target"}),
    "audit": C("read", dict(lines=5, line_time=1.1, pitch=0.3, span=0.7), dict(lean=0.25, eye=0.85), "settle",
               "nod_out", {"head_tilt": 0.8, EV: 0.6}, {"embers": 0.3}),
    "firewall": C("guard", dict(span=0.4, period=8.0, pitch=0.0), dict(scythe=-9.0, arm=-3.5, eye=0.86), "guard_up",
                  "stand_down", {"eye_flicker": 0.5, GL: 0.6}, {"embers": 0.5}, {"security_alert": "guard_block"}),
    "macpriv": C("listen", dict(roll=-2.5, eye=-0.08, drift=0.6, period=4.6), dict(hood_y=1.2, pitch=0.2), "kneel",
                 "relax", {"slow_blink": 1.0, "adjust_hood": 0.6}),
    "threats": C("vigil", dict(pulse=2.6, glance_every=4.5, glance_span=0.7), dict(lean=0.25, scythe=-4.0, eye=0.86),
                 "rise", "stand_down", {EV: 1.0, "eye_flicker": 0.6, "over_shoulder": 0.15}, {"embers": 1.0}),
    "packet": C("stream", dict(rate=0.9, pitch=0.2, dashes=4.0), dict(lean=0.55, eye=0.9), "focus_in", "relax",
                {"eye_flicker": 0.6, "lean_in": 0.4}),
    "power": C("work", dict(arm=2.0, hand=5.0, period=2.6, pitch=0.15), dict(scythe=3.0, eye=0.86), "raise_blade",
               "lower_blade", {"inspect_scythe": 0.6, GL: 0.6}, {"embers": 0.6}),
    "policy": C("work", dict(arm=1.2, hand=4.5, period=3.4, pitch=0.32), dict(scythe=2.0), "settle", "relax",
                {"jaw_mutter": 0.5, "hand_flex": 0.6}),
    "saver": C("listen", dict(roll=1.5, eye=-0.15, drift=0.4, period=6.5), dict(eye=0.55, glow=0.35), "settle",
               "exhale", {"deep_breath": 1.0, "slow_blink": 0.8}),
    "camera": C("watch", dict(glance_every=9.0, glance_span=0.2, stillness=0.06), dict(lean=0.2, yaw=-0.55),
                "turn_to_app", "relax", {"eye_flicker": 0.6, "lean_in": 0.5}),
    "health": C("measure", dict(beat=1.1, nod=0.1, eye_pulse=0.18, yaw=-0.15), dict(lean=0.15), "focus_in",
                "nod_out", {"eye_breathe": 0.7, EV: 0.6}),
    "report": C("read", dict(lines=8, line_time=0.85, pitch=0.42, span=0.75), dict(lean=0.15), "kneel", "nod_out",
                {"hand_flex": 1.0, "jaw_mutter": 0.4}),
    "actionlog": C("count", dict(rows=8, row_time=0.75, span=0.3), dict(pitch=0.3), "settle", "relax",
                   {"slow_blink": 0.8, EV: 0.6}),
    "live": C("watch", dict(glance_every=3.5, glance_span=0.45, stillness=0.15), dict(lean=0.15, yaw=-0.15),
              "turn_to_app", "relax", {"eye_flicker": 0.5, GL: 0.8}, {"embers": 0.5}, {"device_disappeared": "watch_lost"}),
    "monitor": C("vigil", dict(pulse=5.0, glance_every=12.0, glance_span=0.4), dict(scythe=1.0), "settle", "relax",
                 {"deep_breath": 0.8, "look_around": 0.6, "lower_head": 0.3}, {"embers": 0.3},
                 {"device_disappeared": "watch_lost"}),
    "observatory": C("measure", dict(beat=1.4, nod=0.08, eye_pulse=0.14, yaw=-0.35, rings=True), dict(lean=0.1),
                     "rise", "relax", {EV: 0.8, "eye_breathe": 0.6}, {"embers": 0.4}),
    "anomalies": C("interrogate", dict(a=(-0.7, -0.1), b=(-0.3, 0.4), switch=2.0, roll=4.0, mutter=False),
                   dict(lean=0.35, eye=0.86), "focus_in", "relax", {"head_tilt": 0.8, EV: 0.8}, {"embers": 0.6}),
    "ping": C("measure", dict(beat=1.0, nod=0.2, eye_pulse=0.2, yaw=-0.3, rings=True), dict(), "turn_to_app",
              "nod_out", {GL: 0.6, "slow_blink": 0.5}),
    "datahealth": C("work", dict(arm=1.0, hand=3.5, period=3.8, pitch=0.35), dict(scythe=0.0), "kneel", "nod_out",
                    {"inspect_scythe": 0.3, "hand_flex": 0.7}),
}

# activities inside a tool (a sub-mode with its own choreography)
ACTIVITIES: Dict[str, Dict] = {
    "trace": C("route", dict(hops=8, hop_time=1.2, rise=0.9, scythe=0.8), dict(lean=0.25, eye=0.88), "focus_in",
               "relax", {"head_tilt": 0.6}, {}, {}),
}

# old 2.0/3.0 motion family -> the motif an unknown (new) tool gets
FAMILY_MOTIF = {"hunt": "interrogate", "sweep": "sweep", "strike": "work", "signal": "skyward", "watch": "watch"}


def auto_choreography(tool: str, family: str = "") -> Dict:
    """A choreography for a tool nobody wrote one for: the motion family picks the motif, the tool id
    seeds every parameter - so even new tools differ from each other."""
    h = zlib.crc32(tool.encode("utf-8"))
    r = random.Random(h)
    motif = FAMILY_MOTIF.get(family, "sweep")
    u = r.uniform
    params = {
        "interrogate": dict(a=(u(-0.7, -0.4), u(0.0, 0.3)), b=(u(-0.3, 0.0), u(0.3, 0.6)), switch=u(2.0, 3.4),
                            roll=u(1.5, 4.0), mutter=r.random() < 0.5),
        "sweep": dict(span=u(0.5, 0.9), period=u(3.5, 7.0), dwell=u(0.1, 0.35), pitch=u(-0.1, 0.2), scythe=u(0.2, 0.8),
                      roll=u(0.2, 1.5), lead=u(0.04, 0.14)),
        "work": dict(arm=u(1.0, 3.0), hand=u(3.0, 7.0), period=u(1.8, 3.6), pitch=u(0.1, 0.35)),
        "skyward": dict(pitch=u(-0.45, -0.2), span=u(0.4, 0.9), period=u(3.5, 7.5), roll=u(1.0, 3.5), wander=u(0.2, 0.6),
                        ring_every=u(2.0, 4.5)),
        "watch": dict(glance_every=u(4.0, 10.0), glance_span=u(0.2, 0.5), stillness=u(0.06, 0.2)),
    }[motif]
    stance = {"lean": round(u(0.0, 0.4), 2), "eye": round(u(0.72, 0.88), 2), "scythe": round(u(-3.0, 3.0), 1)}
    entry_style = r.choice(["settle", "focus_in", "turn_to_app", "look_up", "rise"])
    c = C(motif, params, stance, entry_style, r.choice(["relax", "nod_out", "lower_blade"]),
          {GL: 0.8, r.choice(["head_tilt", "hand_flex", "eye_flicker", "lean_in"]): 0.7}, {"embers": round(u(0.2, 0.7), 2)})
    c["auto"] = True
    return c


def choreography(tool: Optional[str], family: str = "", activity: Optional[str] = None) -> Optional[Dict]:
    if activity and activity in ACTIVITIES:
        return ACTIVITIES[activity]
    if not tool:
        return None
    return CHOREO.get(tool) or auto_choreography(tool, family)


def make_motif(ch: Dict, seed: int) -> Motif:
    return MOTIFS[ch["motif"]](ch["p"], seed)


def signature(ch: Dict) -> Tuple:
    """What makes a choreography itself - used to prove that no two tools perform the same."""
    def rnd(v):
        if isinstance(v, float):
            return round(v, 3)
        if isinstance(v, tuple):
            return tuple(rnd(x) for x in v)
        return v
    return (ch["motif"], tuple(sorted((k, rnd(v)) for k, v in ch["p"].items())),
            tuple(sorted((k, rnd(v)) for k, v in ch["stance"].items())), ch["entry"], ch["exit"],
            tuple(sorted(ch["secondary"])), tuple(sorted(ch["fx"])), tuple(sorted(ch["reacts"].items())))


def reaction_for(ch: Optional[Dict], kind: str):
    """The reaction factory for an event, honouring the tool's own variant."""
    if ch:
        v = ch.get("reacts", {}).get(kind)
        if v in VARIANTS:
            return VARIANTS[v]
    f = REACTIONS.get(kind)
    return f[0] if f else None
