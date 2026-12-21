"""A bounded particle pool - embers, ash, sparks, signal rings, packet dashes, route points, glints, smoke.

The pool never grows: it holds at most `capacity` particles. When it is full, a new ambient particle
(ember, ash) is simply not made, and an event particle replaces the oldest ambient one - so a burst for a
real alert always shows, and nothing piles up during a long session. Positions are figure pixels; the
renderer owns a matching fixed set of canvas items and only moves and recolours them.
"""
import math
import random
from typing import List, Optional

AMBIENT = ("ember", "ash")

# kind: (colour, life range s, size range px)
KINDS = {
    "ember": ("#FF5A3C", (1.8, 3.4), (1.2, 2.6)),
    "ash": ("#7A808C", (3.0, 5.2), (0.9, 1.8)),
    "spark": ("#FFD2D8", (0.25, 0.55), (1.0, 1.8)),
    "ring": ("#E01E37", (0.7, 1.1), (26.0, 46.0)),      # size = final radius
    "dash": ("#B0303F", (0.9, 1.5), (6.0, 14.0)),        # size = streak length
    "dot": ("#E01E37", (1.1, 1.9), (1.8, 2.6)),
    "glint": ("#FFFFFF", (0.45, 0.7), (1.6, 2.4)),
    "smoke": ("#3A3F4A", (1.4, 2.4), (3.0, 6.0)),
}


class Particle:
    __slots__ = ("kind", "x", "y", "vx", "vy", "ax", "ay", "age", "life", "size", "color", "seed", "cool")

    def __init__(self, kind, x, y, vx, vy, ax, ay, life, size, color, seed, cool=False):
        self.kind, self.x, self.y, self.vx, self.vy = kind, x, y, vx, vy
        self.ax, self.ay, self.age, self.life, self.size = ax, ay, 0.0, life, size
        self.color, self.seed, self.cool = color, seed, cool

    def alpha(self) -> float:
        """0..1 - fades in fast, out slowly; embers flicker."""
        u = self.age / self.life if self.life > 0 else 1.0
        a = min(1.0, u / 0.12) * (1.0 - u) ** 1.4
        if self.kind == "ember":
            a *= 0.72 + 0.28 * math.sin(self.seed + self.age * 23.0)
        if self.kind == "ring":
            a = (1.0 - u) ** 1.6
        return max(0.0, min(1.0, a))

    def radius(self) -> float:
        if self.kind == "ring":
            u = self.age / self.life
            return self.size * (1.0 - (1.0 - u) ** 2.2)
        if self.kind == "smoke":
            return self.size * (0.6 + 0.8 * self.age / self.life)
        return self.size


class ParticlePool:
    def __init__(self, capacity: int = 72, rng: Optional[random.Random] = None):
        self.capacity = capacity
        self.rng = rng or random.Random()
        self.items: List[Particle] = []
        self.dropped = 0                                   # ambient particles not made because the pool was full

    def emit(self, kind: str, x: float, y: float, vx: float = 0.0, vy: float = 0.0, ax: float = 0.0,
             ay: float = 0.0, life: Optional[float] = None, size: Optional[float] = None,
             color: Optional[str] = None, cool: bool = False) -> bool:
        col, lr, sr = KINDS.get(kind, KINDS["spark"])
        if len(self.items) >= self.capacity:
            if kind in AMBIENT:
                self.dropped += 1
                return False
            oldest = next((p for p in self.items if p.kind in AMBIENT), None)
            if oldest is None:
                self.dropped += 1
                return False
            self.items.remove(oldest)
        r = self.rng
        self.items.append(Particle(kind, x, y, vx, vy, ax, ay, life or r.uniform(*lr), size or r.uniform(*sr),
                                   color or ("#9AA0AC" if cool and kind in ("ember", "spark", "ring") else col),
                                   r.uniform(0, 6.28), cool))
        return True

    def update(self, dt: float) -> None:
        keep = []
        for p in self.items:
            p.age += dt
            if p.age >= p.life:
                continue
            if p.kind == "ember":                            # rises, wavers, slows
                p.vx += math.sin(p.seed + p.age * 2.2) * 6.0 * dt
                p.vx *= 0.985
            elif p.kind == "ash":
                p.vx += math.sin(p.seed + p.age * 1.3) * 3.0 * dt
            p.vx += p.ax * dt
            p.vy += p.ay * dt
            p.x += p.vx * dt
            p.y += p.vy * dt
            keep.append(p)
        self.items = keep

    def clear(self) -> None:
        self.items = []

    def __len__(self) -> int:
        return len(self.items)

    # ---- emitters (all positions in figure pixels)
    def burst(self, x: float, y: float, n: int = 8, cool: bool = False) -> None:
        r = self.rng
        for _ in range(n):
            a = r.uniform(0, 2 * math.pi)
            sp = r.uniform(55, 115)
            self.emit("spark", x, y, math.cos(a) * sp, math.sin(a) * sp - 20, ay=60, cool=cool)

    def rise(self, x: float, y: float, n: int = 4, spread: float = 40.0, cool: bool = False) -> None:
        r = self.rng
        for _ in range(n):
            self.emit("ember", x + r.uniform(-spread, spread), y + r.uniform(-6, 6), r.uniform(-6, 6),
                      r.uniform(-34, -20), cool=cool)

    def ash(self, x: float, y: float, n: int = 3) -> None:
        r = self.rng
        for _ in range(n):
            self.emit("ash", x + r.uniform(-30, 30), y + r.uniform(-10, 10), r.uniform(-5, 5), r.uniform(3, 9))

    def puff(self, x: float, y: float, n: int = 6) -> None:
        r = self.rng
        for _ in range(n):
            self.emit("smoke", x + r.uniform(-3, 3), y, r.uniform(-6, 6), r.uniform(-16, -8))
        for _ in range(max(1, n // 2)):
            self.emit("ember", x + r.uniform(-4, 4), y, r.uniform(-8, 8), r.uniform(-26, -14), life=r.uniform(0.9, 1.6))

    def ring(self, x: float, y: float, big: bool = False, cool: bool = False) -> None:
        self.emit("ring", x, y, size=(58.0 if big else 34.0) + self.rng.uniform(-4, 4), cool=cool)
