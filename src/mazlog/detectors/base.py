"""Building blocks shared by the detectors.

A detector is the Python logic behind one or more rules. It declares the parameters it reads; the rule
file (rules/<logsource>/<id>.toml) gives their values, and the user configuration may override them.

A detector sees the events once, block by block, and keeps only what its findings need: counters, time
windows and the first evidence lines per key. What it must know about the whole log beforehand (medians,
event rates) comes from the profile the Normalizer builds in the first round.
"""

from __future__ import annotations

import re
from collections import deque
from dataclasses import dataclass
from functools import cached_property
from typing import Any, Callable, Iterable, Iterator

from .. import governance as g
from ..events import Event
from ..profile import Profile

_CACHE_MAX = 50_000
_NUMBERED_REFERENCE = re.compile(r"\\[1-9]|\(\?\(")


@dataclass(frozen=True)
class Param:
    name: str
    type: str  # see config.TYPES
    label: str
    description: str = ""
    min: float | None = None
    max: float | None = None


class RuleRun:
    """The state of one rule during one analysis. Subclasses are the detectors.

    stream  which events the rule reads: "web" (requests in time order), "timed" (the events of the types
            in `kinds` that have a time, in time order) or "events" (every event the agent receives, in
            line order)

    `select` picks the events the rule uses and `feed` updates the state with them. `select` decides on each
    event by itself, so it can also run ahead of time, in the process that parses a block.
    """

    stream = "timed"
    kinds: frozenset[str] = frozenset()
    name = ""
    agent = "signatures"
    params: tuple[Param, ...] = ()
    check: Callable[[dict], str | None] | None = None  # cross-parameter validation: error text or None

    def __init__(self, ctx: "Context", rule: Any, p: dict):
        self.ctx, self.rule, self.p = ctx, rule, p
        self.start()

    @staticmethod
    def needs(p: dict, cfg: dict) -> dict:
        """What the rule needs from the profile, as ProfileSpec fields."""
        return {}

    def start(self) -> None:
        pass

    def select(self, events: list[Event]) -> list[Event]:
        return events

    def feed(self, events: list[Event]) -> None:
        """Take in events that `select` picked."""
        raise NotImplementedError

    def finish(self) -> list[dict]:
        """The findings, in the order that numbers them."""
        raise NotImplementedError


Detector = type[RuleRun]


def detector(*params: Param, agent: str = "signatures", check: Callable[[dict], str | None] | None = None):
    def wrap(cls: Detector) -> Detector:
        cls.name, cls.agent, cls.params = cls.__name__, agent, params
        cls.check = staticmethod(check) if check else None
        return cls
    return wrap


def fallback_page_needs(cfg: dict) -> dict:
    s = cfg["signatures"]
    return {"fallback_min_paths": s["fallback_min_paths"]} if s["ignore_fallback_page"] else {}


class Group:
    """What a finding needs from its events, without keeping them: the first ones, their number and their
    time range."""

    __slots__ = ("head", "n", "lo", "hi", "cap", "info")

    def __init__(self, cap: int, info: Any = None):
        self.head: list[Event] = []
        self.n = 0
        self.lo: tuple | None = None  # earliest and latest (epoch, timestamp)
        self.hi: tuple | None = None
        self.cap = cap
        self.info = info  # whatever else the rule tracks for this group

    def add(self, e: Event) -> None:
        self.n += 1
        if self.n <= self.cap:
            self.head.append(e)
        if e.epoch is not None:
            stamp = (e.epoch, e.timestamp)
            if self.lo is None:
                self.lo = self.hi = stamp
            elif stamp < self.lo:
                self.lo = stamp
            elif stamp > self.hi:
                self.hi = stamp

    def extend(self, other: "Group") -> None:
        """Append the events of a group that come after this group's own."""
        self.head += other.head[:max(0, self.cap - self.n)]
        self.n += other.n
        if other.lo is not None:
            self.lo = other.lo if self.lo is None else min(self.lo, other.lo)
            self.hi = other.hi if self.hi is None else max(self.hi, other.hi)


class Burst(Group):
    """A run of events of one key in which no gap exceeds the window."""

    __slots__ = ("start", "end", "recent", "peak")

    def __init__(self, cap: int, start: float):
        super().__init__(cap)
        self.start = self.end = start
        self.recent: deque[float] | None = deque()  # the epochs inside the sliding window
        self.peak = 0


class Bursts:
    """Bursts per key over events in time order. A burst qualifies when `threshold` of its events fall
    inside one window; only qualifying bursts and the open burst of each key are kept."""

    def __init__(self, cap: int, window: float, threshold: int):
        self.cap, self.window, self.threshold = cap, window, threshold
        self.keys: dict[Any, list] = {}  # key -> [open burst or None, qualifying closed bursts...]
        self.opened = 0
        self.next_sweep = 20_000

    def add(self, key: Any, e: Event) -> Burst:
        t = e.epoch
        state = self.keys.get(key)
        if state is None:
            state = self.keys[key] = [None]
        burst = state[0]
        if burst is None or t - burst.end > self.window:
            if burst is not None:
                self._close(state)
            burst = state[0] = Burst(self.cap, t)
            self.opened += 1
            if self.opened >= self.next_sweep:
                self._sweep(t)
        burst.add(e)
        burst.end = t
        recent = burst.recent
        recent.append(t)
        while t - recent[0] > self.window:
            recent.popleft()
        if len(recent) > burst.peak:
            burst.peak = len(recent)
        return burst

    def open(self, key: Any) -> Burst | None:
        state = self.keys.get(key)
        return state[0] if state else None

    def _close(self, state: list) -> None:
        burst, state[0] = state[0], None
        if burst.peak >= self.threshold:
            burst.recent = None
            state.append(burst)

    def _sweep(self, now: float) -> None:
        """Close the bursts no later event can join, so that keys seen once do not hold their events."""
        live = 0
        for state in self.keys.values():
            burst = state[0]
            if burst is not None:
                if now - burst.end > self.window and now > burst.end + self.window:
                    self._close(state)
                else:
                    live += 1
        self.next_sweep = self.opened + max(20_000, live)

    def qualifying(self) -> Iterator[tuple[Any, Burst]]:
        """(key, burst) by first appearance of the key, then by time."""
        for key, state in self.keys.items():
            for burst in state[1:]:
                yield key, burst
            if state[0] is not None and state[0].peak >= self.threshold:
                yield key, state[0]


class Matcher:
    """Whether any of the patterns matches a string. The patterns are tried as one alternation, and the
    answer for each distinct string is remembered."""

    def __init__(self, patterns: Iterable[str], flags: int = re.I):
        patterns = list(patterns)
        self.cache: dict[str, bool] = {}
        try:
            if not patterns or any(_NUMBERED_REFERENCE.search(p) for p in patterns):
                raise re.error("not combinable")
            combined = re.compile("|".join(f"(?:{p})" for p in patterns), flags)
            self.search = lambda s: combined.search(s) is not None
        except re.error:
            compiled = [re.compile(p, flags) for p in patterns]
            self.search = lambda s: any(r.search(s) for r in compiled)

    def __call__(self, s: str) -> bool:
        hit = self.cache.get(s)
        if hit is None:
            if len(self.cache) >= _CACHE_MAX:
                self.cache.clear()
            hit = self.cache[s] = self.search(s)
        return hit


class Context:
    """What the rules of one agent share during a run: the settings, the profile and the finding counter."""

    def __init__(self, cfg: dict, agent: str, profile: Profile):
        self.cfg = cfg
        self.agent = agent
        self.profile = profile
        self.max_evidence = cfg["signatures"]["max_evidence_lines"]
        self.n = 0

    @cached_property
    def fallback_sizes(self) -> set[int]:
        """Response sizes of a catch-all page (single-page app shell): 2xx for many distinct paths."""
        s = self.cfg["signatures"]
        if not s["ignore_fallback_page"]:
            return set()
        return {size for size, paths in self.profile.size_paths.items() if len(paths) >= s["fallback_min_paths"]}

    def group(self, info: Any = None) -> Group:
        return Group(self.max_evidence, info)

    def next_id(self, prefix: str) -> str:
        self.n += 1
        return f"{prefix}-{self.n:03d}"

    def finding(self, rule, *, category: str, domain: str, tier: str, mitre: list[str], evs: Group | list[Event],
                description: str, severity: str | None = None, total: int | None = None,
                extra_evidence: list[Event] | None = None, ips: Iterable[str | None] = (),
                users: Iterable[str | None] = ()) -> dict[str, Any]:
        """Build a finding. `evs` are cut to the evidence limit; `extra_evidence` lines are always kept."""
        extra_evidence = extra_evidence or []
        if isinstance(evs, list):
            group = self.group()
            for e in evs:
                group.add(e)
            evs = group
        head = evs.head[: max(1, self.max_evidence - len(extra_evidence))]
        ev_lines = sorted({e.line: e for e in head + extra_evidence}.values(), key=lambda e: e.line)
        stamps = [s for s in (evs.lo, evs.hi) if s is not None]
        stamps += [(e.epoch, e.timestamp) for e in extra_evidence if e.epoch is not None]
        first, last = (min(stamps), max(stamps)) if stamps else ((None, None), (None, None))
        return {
            "id": self.next_id("SIG"), "agent": self.agent, "rule": rule.id, "category": category,
            "domain": domain, "tier": tier,
            "severity": severity or g.TIER_SEVERITY[tier],
            "confidence": g.propose_confidence(tier, len(ev_lines)),
            "mitre": mitre, "tactics": rule.tactics,
            "entities": {"ips": sorted({i for i in ips if i}), "users": sorted({u for u in users if u})},
            "first_epoch": first[0], "last_epoch": last[0], "first_ts": first[1], "last_ts": last[1],
            "event_count": total if total is not None else evs.n + len(extra_evidence),
            "description": description,
            "evidence": [{"line": e.line, "text": e.raw} for e in ev_lines],
        }


def message_template(msg: str) -> str:
    """A message with its numbers masked, so repeated errors group together."""
    return re.sub(r"0x[0-9a-f]+|\d+", "#", msg, flags=re.I)[:120]
