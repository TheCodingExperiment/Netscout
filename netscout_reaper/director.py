"""The Animation Director - decides, every frame, what the Reaper's body wants to do.

Layers, from the bottom up (a higher layer wins the parts it moves; the springs blend the rest):
  rest posture + breathing   always; varied by posture shifts so he never settles in the same pose
  state look                 idle / watching / scanning / investigating / threat / neutralised / success / error
  tool stance + motif        the choreography of the tool running on screen (or a light stance when the
                             tool is only open)
  idle / secondary           the idle scheduler's behaviour, or the tool's secondary behaviour
  entry / exit               the tool's way in and out
  reaction                   a real event - priority 1 (critical security) .. 6 (tool opened)

Priority manager: a reaction interrupts a playing reaction of the same or lower importance; a less
important one waits in a short queue (stale ones are dropped). Lower layers never stop - they are
evaluated underneath - so when a reaction ends the springs carry him back into the tool's work.

Nothing here invents an event. `react()` is called by the app when something really happened, and it
refuses unknown kinds.
"""
import collections
import math
import random
import time
from typing import Dict, List, Optional, Tuple

from . import behaviours as B
from . import choreography as CH
from .motion import CHANNELS, NEUTRAL, Noise1D, Rig, clamp
from .particles import ParticlePool

PRIORITY = {"critical_security": 1, "high_finding": 2, "operational_error": 3, "network_change": 4,
            "completion": 5, "active_operation": 6, "tool_idle": 7, "global_idle": 8}

INTENSITY = {"calm": dict(amp=0.65, gap=1.6, fx=0.55, tempo=0.85),
             "normal": dict(amp=1.0, gap=1.0, fx=1.0, tempo=1.0),
             "lively": dict(amp=1.25, gap=0.7, fx=1.35, tempo=1.12)}

STATE_LOOK = {                                     # light levels are the 3.0 RedPro ones (REAPER_LOOK)
    "idle": dict(glow=0.22, eye=0.64, posture={}),
    "watching": dict(glow=0.30, eye=0.72, posture={"lean": 0.08}),
    "scanning": dict(glow=0.42, eye=0.78, posture={}),
    "investigating": dict(glow=0.48, eye=0.82, posture={"lean": 0.2, "pitch": 0.08}),
    "threat": dict(glow=0.95, eye=1.0, set="hot", posture={"scythe": -7.0, "arm": -3.0, "lean": 0.35, "jaw": 0.08}),
    "neutralised": dict(glow=0.36, eye=0.86, posture={}),
    "success": dict(glow=0.34, eye=0.8, posture={}),
    "error": dict(glow=0.10, eye=0.35, grey=1.0, set="err", posture={"pitch": 0.4, "scythe": 7.0, "float": 2.0}),
}
STATE_ENTRY_PRIORITY = {"threat": 2, "error": 3, "neutralised": 5, "success": 5}

# minimum seconds between two reactions of the same kind (the rest are counted, not animated)
RATE = {"device_discovered": 1.2, "scan_progress": 4.0, "important_port": 1.4, "device_disappeared": 2.0,
        "vulnerability_identified": 1.5, "tool_opened": 0.6, "tool_closed": 0.6, "security_alert": 0.8,
        "operation_completed": 0.8, "operation_failed": 0.8, "report_generated": 1.0, "backup_completed": 1.0}

# idle behaviours that suit a dormant (unattended) app, and a threat
DORMANT_OK = {"slow_blink", "deep_breath", "lower_head", "eye_breathe", "look_at_user"}
THREAT_OK = {"glance_app", "glance_events", "eye_flicker", "lean_in"}

# where things are, in figure pixels (the renderer passes the real ones from the artwork)
DEFAULT_GEO = {"head": (144.8, 108.3), "eye_l": (130.3, 108.3), "eye_r": (159.3, 108.3), "mouth": (144.8, 153.1),
               "grip": (176.6, 231.7), "blade_tip": (-57.9, -187.6), "blade_heel": (64.8, -182.1),
               "ground": 383.4, "hem_x": 144.8, "fig_w": 290.0, "fig_h": 400.0}

EYE_SETS = ("normal", "hot", "err")


class Perf:
    """Performance manager: picks the frame interval from the activity, the intensity, whether the
    Reaper is visible at all, and how long frames really take (and how late they come) on this machine."""

    LEVELS = (1 / 60, 1 / 45, 1 / 30, 1 / 24, 1 / 15)

    def __init__(self):
        self.cost = 0.002
        self.late = 0.0
        self.penalty = 0                      # 0 = no load; each step slows the frame rate one level

    def note(self, cost: float, late: float) -> None:
        self.cost += (cost - self.cost) * 0.1
        self.late += (max(0.0, late) - self.late) * 0.1

    def interval(self, active: bool, intensity: str, visible: bool, reduced: bool, compact: bool) -> float:
        if reduced:
            return 0.25
        if not visible:
            return 0.5
        base = (0 if intensity == "lively" else 1 if intensity == "normal" else 2) if active else 2
        if compact:
            base = max(base, 3)
        iv = self.LEVELS[min(len(self.LEVELS) - 1, base + self.penalty)]
        if (self.cost > 0.45 * iv or self.late > 0.6 * iv) and self.penalty < 3:
            self.penalty += 1                          # too slow here: one level down
            self.cost = self.late = 0.0                # and measure afresh at the new rate
        elif self.cost < 0.15 * iv and self.late < 0.2 * iv and self.penalty > 0:
            self.penalty -= 1
        return self.LEVELS[min(len(self.LEVELS) - 1, base + self.penalty)]


class Director:
    def __init__(self, geometry: Optional[Dict] = None, seed: Optional[int] = None):
        self.geo = dict(DEFAULT_GEO)
        self.geo.update(geometry or {})
        self.seed = seed if seed is not None else random.randrange(1 << 30)
        self.rng = random.Random(self.seed)
        self.n_float = Noise1D(self.seed + 1)
        self.n_sway = Noise1D(self.seed + 2)
        self.n_look = Noise1D(self.seed + 3)
        self.rig = Rig()
        self.pool = ParticlePool(72, random.Random(self.seed + 4))
        self.perf = Perf()
        self.state = "idle"
        self.intensity = "normal"
        self.reduced = False
        self.compact = False
        self.visible = True
        self.tool: Optional[str] = None
        self.family = ""
        self.running = False
        self.activity: Optional[str] = None
        self.choreo: Optional[Dict] = None
        self.motif = None
        self.motif_t0 = 0.0
        self.run_t0: Optional[float] = None
        self.reaction: Optional[B.Behaviour] = None
        self.queue: List[Tuple[int, float, B.Behaviour]] = []
        self.tool_layer: Optional[B.Behaviour] = None
        self.idle_layer: Optional[B.Behaviour] = None
        self.history: collections.deque = collections.deque(maxlen=8)
        self.cooldown: Dict[str, float] = {}
        self.next_idle = 0.0
        self.rest = {"scythe": 0.5, "arm": 0.0, "drift": 0.0}
        self.focused = True
        self.user_idle = 0.0
        self.attention = "active"
        self.last_event_t = -1e9
        self.last_kind_t: Dict[str, float] = {}
        self.coalesced: collections.Counter = collections.Counter()
        self.log: collections.deque = collections.deque(maxlen=300)
        self.trail: collections.deque = collections.deque(maxlen=12)
        self.trail_until = 0.0
        self.now: Optional[float] = None
        self.t_start: Optional[float] = None
        self.last_state_entry_t = -1e9
        self.last_attend_t = -1e9
        self.fx_acc: Dict[str, float] = collections.defaultdict(float)
        self.eye_set = "normal"
        self.phase0 = self.rng.uniform(0.0, 5.5)              # breathing never starts from the same point

    # ------------------------------------------------------------------ inputs from the app
    def _t(self, now: Optional[float]) -> float:
        return time.monotonic() if now is None else now

    def _amp(self) -> float:
        return INTENSITY[self.intensity]["amp"]

    def set_intensity(self, level: str) -> None:
        if level in INTENSITY:
            self.intensity = level

    def set_reduced(self, flag: bool, now: Optional[float] = None) -> None:
        was = self.reduced
        self.reduced = bool(flag)
        if self.reduced:
            self.pool.clear()
            self.trail.clear()
            self.idle_layer = None
        elif was:                                              # motion back on: he visibly wakes
            now = self._t(now)
            self.idle_layer = self._wake().start(now)
            self.log.append((now, "attention", "wake", 7))

    def _wake(self) -> B.Behaviour:
        return B.Behaviour("wake", [B.K(0, eye=0.35, blink=1.0, float=1.5), B.K(0.15, blink=0),
                                    B.K(0.4, eye=1.0, glow=0.7, float=-4.0, pitch=-0.15, fx=[("flare", {})]),
                                    B.K(0.9, yaw=0, pitch=-0.05, gaze_x=0, gaze_y=0, scythe=-2.5),
                                    B.K(1.6, eye=0.72, glow=0.45, float=0, scythe=0.5)],
                           priority=7, kind="attention", hold=0.3)

    def set_view(self, visible: Optional[bool] = None, compact: Optional[bool] = None) -> None:
        if visible is not None:
            self.visible = bool(visible)
        if compact is not None:
            self.compact = bool(compact)

    def set_state(self, state: str, now: Optional[float] = None) -> None:
        """The 3.0 state machine's verdict (it lives in SkullStage). A state arrival plays its one-shot,
        unless a real event just played a reaction of its own for the same thing."""
        now = self._t(now)
        if state == self.state or state not in STATE_LOOK:
            return
        self.state = state
        self.eye_set = STATE_LOOK[state].get("set", "normal")
        f = B.STATE_ENTRY.get(state)
        if f is None or now - self.last_event_t < 0.6:
            return
        b = f(self.rng, self._amp())
        b.priority = STATE_ENTRY_PRIORITY.get(state, b.priority)
        self.last_state_entry_t = now
        self._play(b, now, "state:" + state)

    def set_tool(self, tool: Optional[str], running: bool, family: str = "", now: Optional[float] = None) -> None:
        """The tool on the tab on screen, and whether it is running."""
        now = self._t(now)
        running = bool(running and tool)
        if tool != self.tool:
            if self.running and self.choreo:
                self.tool_layer = CH.exit_(self.choreo["exit"], self.rng, self._amp()).start(now)
            self.tool, self.family, self.running, self.motif, self.run_t0 = tool, family, False, None, None
            self.activity = None
            self.choreo = CH.choreography(tool, family) if tool else None
            if self.choreo is not None:
                self.log.append((now, "tool", tool, 7))
        if running and not self.running:
            self._start_run(now)
        elif not running and self.running:
            self._stop_run(now)

    def set_activity(self, name: Optional[str], now: Optional[float] = None) -> None:
        """A sub-mode with its own choreography (the PING tool's TRACE ROUTE)."""
        now = self._t(now)
        if name == self.activity:
            return
        self.activity = name
        self.choreo = CH.choreography(self.tool, self.family, name)
        if self.running and self.choreo:
            self._start_run(now, restart=True)

    def cue(self, name: str, data: Optional[Dict] = None, now: Optional[float] = None) -> None:
        """Real progress from the tool (a traceroute hop arrived)."""
        now = self._t(now)
        if self.motif is not None:
            self.motif.cue(name, data)
        if name == "hop" and not self.reduced:
            self._emit_at("dot", now, {})
            if (data or {}).get("timeout"):
                self.log.append((now, "cue", "hop_timeout", 6))

    def attend(self, region: str, now: Optional[float] = None) -> Optional[str]:
        """Look at a part of the window that just changed (not an event - just attention)."""
        now = self._t(now)
        if self.reduced or now - self.last_attend_t < 1.5:
            return None
        if self.reaction is not None and self.reaction.priority <= 5:
            return None
        name = {"app": "glance_app", "topbar": "glance_topbar", "events": "glance_events", "user": "look_at_user"}.get(region)
        if not name:
            return None
        self.last_attend_t = now
        self.idle_layer = B.IDLE[name][0](self.rng, self._amp()).start(now)
        self.idle_layer.priority = 7
        self.log.append((now, "attend", name, 7))
        return name

    def set_attention(self, focused: bool, user_idle: float, now: Optional[float] = None) -> None:
        now = self._t(now)
        self.focused, self.user_idle = bool(focused), float(user_idle)
        before = self.attention
        if user_idle >= 600 or (not focused and user_idle >= 300):
            self.attention = "dormant"
        elif not focused or user_idle >= 90:
            self.attention = "inactive"
        else:
            self.attention = "active"
        if before == "dormant" and self.attention == "active" and not self.reduced:
            self.idle_layer = self._wake().start(now)
            self.log.append((now, "attention", "wake", 7))

    def react(self, kind: str, severity: str = "info", meta: Optional[Dict] = None,
              now: Optional[float] = None) -> Optional[str]:
        """Something really happened. Returns the reaction played, or None (unknown kind, rate-limited)."""
        now = self._t(now)
        if kind not in B.REACTIONS:
            return None
        if now - self.last_kind_t.get(kind, -1e9) < RATE.get(kind, 0.0):
            self.coalesced[kind] += 1
            return None
        self.last_kind_t[kind] = now
        self.last_event_t = now
        factory = CH.reaction_for(self.choreo, kind)
        b = factory(self.rng, self._amp(), severity)
        b.priority = self.priority_for(kind, severity, b.priority)
        self._play(b, now, kind)
        return b.name

    @staticmethod
    def priority_for(kind: str, severity: str, default: int) -> int:
        base = B.REACTIONS[kind][1]
        security = kind in ("security_alert", "vulnerability_identified", "incident_opened", "important_port")
        if security and severity == "critical":
            return 1
        if security and severity == "high":
            return 2
        if severity in ("low", "info") and base < 6 and kind not in ("operation_failed", "database_error", "backup_failed"):
            return min(6, max(base, default))
        return min(base, default) if default else base

    def _play(self, b: B.Behaviour, now: float, why: str) -> None:
        cur = self.reaction
        if cur is not None and not cur.done(now) and b.priority > cur.priority:
            self.queue.append((b.priority, now, b))
            self.queue.sort(key=lambda q: (q[0], q[1]))
            del self.queue[3:]
            self.log.append((now, "queued", b.name, b.priority))
            return
        if cur is not None and not cur.done(now):
            self.log.append((now, "interrupted", cur.name, cur.priority))
        self.reaction = b.start(now)
        if b.priority <= 5:
            self.idle_layer = None                           # an important reaction takes the stage
        self.log.append((now, "react", b.name, b.priority, why))

    # ------------------------------------------------------------------ tool runs
    def _start_run(self, now: float, restart: bool = False) -> None:
        ch = self.choreo
        if ch is None:
            return
        self.running = True
        if self.run_t0 is None or not restart:
            self.run_t0 = now
        if not restart:
            self.tool_layer = CH.entry(ch["entry"], ch["stance"], self.rng, self._amp()).start(now)
        self.motif = CH.make_motif(ch, self.rng.randrange(1 << 30))
        self.motif_t0 = now + (0.6 if not restart else 0.0)
        self._motif_last = 0.0
        self.next_idle = now + self._gap(now)

    def _stop_run(self, now: float) -> None:
        self.running = False
        self.motif = None
        self.run_t0 = None
        if self.choreo:
            self.tool_layer = CH.exit_(self.choreo["exit"], self.rng, self._amp()).start(now)

    # ------------------------------------------------------------------ idle scheduler
    def _gap(self, now: float) -> float:
        inten = INTENSITY[self.intensity]["gap"]
        att = {"active": 1.0, "inactive": 1.8, "dormant": 3.0}[self.attention]
        if self.running and self.choreo:
            lo, hi = self.choreo.get("gap", (4.0, 9.0))
        else:
            lo, hi = 3.2, 8.0
        return self.rng.uniform(lo, hi) * inten * att

    def _weights(self, now: float) -> Dict[str, float]:
        w: Dict[str, float] = {}
        recent = list(self.history)
        idle_for = now - max(self.last_event_t, self.t_start or now)
        session = now - (self.t_start or now)
        for name, (_f, base, _cd, tags) in B.IDLE.items():
            if now < self.cooldown.get(name, 0.0):
                continue
            if self.attention == "dormant" and name not in DORMANT_OK:
                continue
            if self.state == "threat" and name not in THREAT_OK:
                continue
            if "rare" in tags and session < 60:
                continue
            m = base
            if self.state == "watching" and ("alert" in tags or "scan" in tags):
                m *= 1.5
            if self.state == "investigating" and "focus" in tags:
                m *= 1.6
            if self.state == "idle" and "calm" in tags:
                m *= 1.2
            if self.state == "error" and name in ("lower_head", "eye_flicker"):
                m *= 2.0
            if now - self.last_event_t < 20 and "app" in tags:
                m *= 2.0
            if idle_for > 120 and "patient" in tags:
                m *= 1.6
            elif idle_for < 30 and "alert" in tags:
                m *= 1.3
            if self.attention == "inactive":
                m *= 1.5 if "patient" in tags else 0.6 if "alert" in tags else 1.0
            w[name] = m
        if self.running and self.choreo:
            for name, sw in self.choreo.get("secondary", {}).items():
                if name in B.IDLE and now >= self.cooldown.get(name, 0.0):
                    w[name] = w.get(name, 0.0) * 0.4 + sw * 1.6
            long_run = now - (self.run_t0 or now)
            if long_run > 180:                                 # a long vigil: patient behaviours
                for name in ("deep_breath", "eye_breathe", "lower_head"):
                    if name in w:
                        w[name] *= 1.8
        for i, name in enumerate(reversed(recent)):           # no immediate repeats; recent ones rarer
            if name in w:
                w[name] *= 0.0 if i < 2 else 0.35
        return {k: v for k, v in w.items() if v > 0}

    def _pick(self, now: float) -> Optional[B.Behaviour]:
        w = self._weights(now)
        if not w:
            return None
        total = sum(w.values())
        r = self.rng.uniform(0, total)
        for name, v in w.items():
            r -= v
            if r <= 0:
                break
        fac, _base, cd, _tags = B.IDLE[name]
        b = fac(self.rng, self._amp())
        b.priority = 7 if (self.running and self.choreo) else 8
        self.cooldown[name] = now + cd * (1.0 + self.rng.uniform(-0.15, 0.25))
        self.history.append(name)
        self.log.append((now, "idle", name, b.priority))
        return b.start(now)

    # ------------------------------------------------------------------ geometry helpers
    def _head(self, x: Dict[str, float]) -> Tuple[float, float]:
        hx, hy = self.geo["head"]
        return (hx + x["drift"] + x["yaw"] * 4.5, hy + x["float"] + x["pitch"] * 3.5 + x["lean"] * 4.0)

    def _rot(self, v: Tuple[float, float], deg: float) -> Tuple[float, float]:
        a = math.radians(deg)
        return (v[0] * math.cos(a) - v[1] * math.sin(a), v[0] * math.sin(a) + v[1] * math.cos(a))

    def blade_tip(self, x: Optional[Dict[str, float]] = None) -> Tuple[float, float]:
        x = x or self.rig.x
        gx, gy = self.geo["grip"]
        dx, dy = self._rot(self.geo["blade_tip"], x["scythe"])
        return gx + x["drift"] + dx, gy + x["float"] + x["lean"] * 2.0 + dy

    def _emit_at(self, kind: str, now: float, p: Dict) -> None:
        if self.reduced:
            return
        x = self.rig.x
        hx, hy = self._head(x)
        at = p.get("at", "head")
        if at == "blade":
            px, py = self.blade_tip(x)
        elif at == "eye":
            ex, ey = self.geo["eye_l" if self.rng.random() < 0.5 else "eye_r"]
            px, py = ex + (hx - self.geo["head"][0]), ey + (hy - self.geo["head"][1])
        else:
            px, py = hx, hy
        pool = self.pool
        cool = bool(p.get("cool"))
        if kind == "ring":
            if p.get("signal") or p.get("small"):
                pool.emit("ring", px, py, size=self.rng.uniform(16, 22) if p.get("small") else self.rng.uniform(30, 40),
                          color="#8E2030" if p.get("signal") else None, cool=cool)
            else:
                pool.ring(px, py, big=bool(p.get("big")), cool=cool)
        elif kind == "burst":
            pool.burst(px, py, int(p.get("n", 8)), cool=cool)
        elif kind == "spark":
            pool.burst(px, py, 4, cool=cool)
        elif kind == "rise":
            pool.rise(self.geo["hem_x"], self.geo["ground"] - 30, int(p.get("n", 4)), 70.0, cool=cool)
        elif kind == "ash":
            pool.ash(hx, hy - 20, int(p.get("n", 3)))
        elif kind == "puff":
            mx, my = self.geo["mouth"]
            pool.puff(mx + (hx - self.geo["head"][0]), my + (hy - self.geo["head"][1]) + x["jaw"] * 3, int(p.get("n", 5)))
        elif kind == "flare":
            for side in ("eye_l", "eye_r"):
                ex, ey = self.geo[side]
                pool.emit("ring", ex + (hx - self.geo["head"][0]), ey + (hy - self.geo["head"][1]), size=12.0, life=0.45)
        elif kind == "glint":
            tip = self.blade_tip(x)
            gx, gy = self.geo["grip"]
            hx2, hy2 = self._rot(self.geo["blade_heel"], x["scythe"])
            heel = (gx + x["drift"] + hx2, gy + x["float"] + hy2)
            life = 0.6
            pool.emit("glint", tip[0], tip[1], (heel[0] - tip[0]) / life, (heel[1] - tip[1]) / life, life=life)
        elif kind == "dot":
            dx = hx + self.rig.x["gaze_x"] * 95 - 20
            dy = hy - 30 + self.rig.x["gaze_y"] * 55 + (40 if p.get("low") else 0)
            pool.emit("dot", dx, dy)
        elif kind == "dash":
            d = int(p.get("dir", 1)) or 1
            for _ in range(self.rng.randint(1, 2)):
                y = hy + self.rng.uniform(-20, 90)
                x0 = -30.0 if d > 0 else self.geo["fig_w"] + 30
                pool.emit("dash", x0, y, d * self.rng.uniform(140, 230), 0.0, life=self.rng.uniform(1.2, 1.8))
        elif kind == "trail_on":
            self.trail_until = now + 0.6
        elif kind == "trail_off":
            self.trail_until = 0.0
        elif kind == "rest":
            for k, v in p.items():
                if k in self.rest:
                    self.rest[k] = clamp(float(v), CHANNELS[k][1] * 0.5, CHANNELS[k][2] * 0.5)

    def _ambient(self, dt: float) -> None:
        fxs = INTENSITY[self.intensity]["fx"]
        if self.attention == "dormant":
            fxs *= 0.4
        rates = {"embers": 0.35, "ash": 0.15}
        if self.choreo and self.running:
            for k, v in self.choreo.get("fx", {}).items():
                rates[k] = rates.get(k, 0.0) + v
        if self.state == "threat":
            rates["embers"] = rates.get("embers", 0.0) * 2.5 + 1.0
        elif self.state == "error":
            rates["embers"] = rates.get("embers", 0.0) * 0.3
            rates["ash"] = rates.get("ash", 0.0) + 0.6
        g = self.geo
        for k, rate in rates.items():
            self.fx_acc[k] += rate * fxs * dt
            while self.fx_acc[k] >= 1.0:
                self.fx_acc[k] -= 1.0
                if k == "embers":
                    self.pool.emit("ember", self.rng.uniform(-25, g["fig_w"] + 25), g["ground"] - self.rng.uniform(0, 90),
                                   self.rng.uniform(-5, 5), self.rng.uniform(-30, -16))
                elif k == "ash":
                    self.pool.emit("ash", self.rng.uniform(-20, g["fig_w"] + 20), self.rng.uniform(-10, g["fig_h"] * 0.4),
                                   self.rng.uniform(-4, 4), self.rng.uniform(3, 8))
                elif k == "dots":
                    self.pool.emit("dot", self.rng.uniform(10, g["fig_w"] - 10), self.rng.uniform(20, g["fig_h"] * 0.55),
                                   life=self.rng.uniform(1.4, 2.2))

    # ------------------------------------------------------------------ the frame
    def update(self, now: Optional[float] = None) -> Dict:
        now = self._t(now)
        if self.t_start is None:
            self.t_start = now
            self.next_idle = now + self.rng.uniform(1.5, 4.0)
        dt = 1 / 30 if self.now is None else clamp(now - self.now, 0.0, 0.25)
        self.now = now
        amp = self._amp()
        tempo = INTENSITY[self.intensity]["tempo"]

        # 1. expire finished layers; the queue plays what waited
        if self.reaction is not None and self.reaction.done(now):
            self.reaction = None
        if self.reaction is None and self.queue:
            # important ones may wait out a long alert; minor ones are only worth playing while fresh
            self.queue = [q for q in self.queue if now - q[1] < (8.0 if q[0] <= 4 else 6.0 if q[0] == 5 else 2.0)]
            if self.queue:
                _p, _t, b = self.queue.pop(0)
                self.reaction = b.start(now)
                self.log.append((now, "resumed", b.name, b.priority))
        if self.tool_layer is not None and self.tool_layer.done(now):
            self.tool_layer = None
        if self.idle_layer is not None and self.idle_layer.done(now):
            self.idle_layer = None

        # 2. the idle scheduler (never over an important reaction)
        if (not self.reduced and self.idle_layer is None and now >= self.next_idle
                and (self.reaction is None or self.reaction.priority >= 6)):
            self.idle_layer = self._pick(now)
            self.next_idle = now + self._gap(now) + (self.idle_layer.duration if self.idle_layer else 0.0)

        # 3. compose the targets
        look = STATE_LOOK[self.state]
        tg = dict(NEUTRAL)
        tg.update(self.rest)
        tg["eye"], tg["glow"], tg["grey"] = look["eye"], look["glow"], look.get("grey", 0.0)
        t = now - self.t_start + self.phase0
        breath_per = 5.5 if self.attention != "dormant" else 8.0
        breathing = 0.5 - 0.5 * math.cos(2 * math.pi * t / breath_per)
        m_amp = 0.0 if self.reduced else amp
        tg["float"] = -3.2 * breathing * m_amp + 0.9 * self.n_float.at(t * 0.21) * m_amp
        tg["robe"] = 0.35 * self.n_sway.at(t * 0.17) * m_amp
        tg["hood_y"] = -0.5 * breathing * m_amp
        # the blade never quite rests: a slow sway plus a little noise (about +/-2 degrees)
        tg["scythe"] += (1.3 * math.sin(2 * math.pi * t / 6.5) + 0.9 * self.n_sway.at(t * 0.12 + 7.0)) * m_amp
        tg["yaw"] = 0.06 * self.n_look.at(t * 0.09) * m_amp
        if self.attention == "dormant":
            tg["eye"] -= 0.14
            tg["glow"] -= 0.08
            tg["pitch"] += 0.12
        for k, v in look["posture"].items():
            tg[k] = tg.get(k, 0.0) + v
        if self.choreo is not None:
            stance = self.choreo.get("stance", {})
            w = 1.0 if self.running else 0.35                  # open but idle: a hint of the tool's stance
            for k, v in stance.items():
                if k in tg:
                    tg[k] = tg[k] + (v - NEUTRAL.get(k, 0.0) - (self.rest.get(k, 0.0) if k in self.rest else 0.0)) * w \
                        if k not in ("eye", "glow") else tg[k] + (v - tg[k]) * w
        motif_scale = 1.0
        if self.motif is not None and not self.reduced and now >= self.motif_t0:
            run_for = now - (self.run_t0 or now)
            settle = 1.0 if run_for < 45 else 0.85 if run_for < 180 else 0.7    # long runs settle down
            busy = self.idle_layer is not None
            motif_scale = settle * (0.3 if busy else 1.0) * amp
            tm = (now - self.motif_t0) * tempo * self.choreo.get("tempo", 1.0) * (1.0 if run_for < 45 else 0.85)
            for k, v in self.motif.offsets(tm).items():
                if k in tg:
                    tg[k] += v * motif_scale
            if not busy:
                for cue in self.motif.cues(getattr(self, "_motif_last", 0.0), tm):
                    self._emit_at(cue[0], now, cue[1])
            self._motif_last = tm
        speed: Dict[str, float] = {}
        for layer, delta in ((self.idle_layer, True), (self.tool_layer, False), (self.reaction, False)):
            if layer is None:
                continue
            vals, sp = layer.sample(now)
            for k, v in vals.items():
                if k not in tg:
                    continue
                if delta and k not in ("blink",):
                    tg[k] += (v - NEUTRAL[k]) * (1.0 if k in ("eye", "glow", "grey") else amp)
                else:
                    tg[k] = v
            speed.update(sp)
            if not self.reduced:
                for cue in layer.due_fx(now):
                    self._emit_at(cue[0], now, cue[1])

        # 4. move the body
        if self.reduced:                                       # still: the light changes, nothing moves
            still = {k: (tg[k] if k in ("eye", "glow", "grey") else NEUTRAL[k] + look["posture"].get(k, 0.0))
                     for k in CHANNELS}
            still["eye"] = clamp(look["eye"], 0, 1)
            still["blink"] = 0.0
            self.rig.snap(still)
        else:
            self.rig.step(tg, dt, speed, 1.0)
            self._ambient(dt)
            self.pool.update(dt)
            x = self.rig.x
            tip = self.blade_tip(x)
            if now < self.trail_until or self.rig.speed_of("scythe") > 28.0:
                self.trail.append(tip)
            elif self.trail:
                self.trail.popleft()

        active = bool(self.running or self.reaction or self.tool_layer or self.idle_layer)
        return {"pose": self.rig.pose(), "eye_set": self.eye_set, "state": self.state, "active": active,
                "particles": self.particles(), "trail": list(self.trail), "head": self._head(self.rig.x),
                "blade_tip": self.blade_tip(), "motif_scale": motif_scale,
                "interval": self.perf.interval(active, self.intensity, self.visible, self.reduced, self.compact),
                "layers": [l.name for l in (self.idle_layer, self.tool_layer, self.reaction) if l is not None]}

    def particles(self) -> List[Tuple]:
        """(kind, x, y, radius, alpha, colour, layer) - layer 'back' draws behind the figure."""
        out = []
        for p in self.pool.items:
            a = p.alpha()
            if a <= 0.02:
                continue
            layer = "back" if p.kind in ("ember", "ash", "dash", "smoke") else "front"
            out.append((p.kind, p.x, p.y, p.radius(), a, p.color, layer))
        return out
