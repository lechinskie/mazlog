"""Building blocks shared by the detectors.

A detector is the Python logic behind one or more rules. It sees the events once, block by block,
and keeps only what its findings need. What it must know about the whole log beforehand it asks from
the profile (`needs`).
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from functools import cached_property, lru_cache
from typing import Any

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

    stream  which events the rule reads: "web" (requests in time order), "timed" (the events of the
            types in `kinds` that have a time, in time order) or "events" (every event, in line order)
    check   cross-parameter validation: returns the error text, or None
    """

    stream = "timed"
    kinds: frozenset[str] = frozenset()
    name = ""
    agent = "signatures"
    params: tuple[Param, ...] = ()
    check: Callable[[dict], str | None] | None = None

    def __init__(self, ctx: Context, rule: Any, p: dict):
        self.ctx, self.rule, self.p = ctx, rule, p
        self.groups: dict[Any, Group] = {}
        self.start()

    @staticmethod
    def needs(p: dict, cfg: dict) -> dict:
        """What the rule needs from the profile, as ProfileSpec fields."""
        return {}

    def start(self) -> None:
        pass

    def new_info(self) -> Any:
        """What a new group of this rule tracks besides its events."""
        return None

    def group(self, key: Any) -> Group:
        """The group of `key`, created on first use."""
        group = self.groups.get(key)
        if group is None:
            group = self.groups[key] = self.ctx.group(self.new_info())

        return group

    def select(self, events: list[Event]) -> list[Event]:
        return events

    def feed(self, events: list[Event]) -> None:
        """Take in events that `select` picked."""
        raise NotImplementedError

    def finish(self) -> list[dict]:
        """The findings, in the order that numbers them."""
        raise NotImplementedError


Detector = type[RuleRun]


def detector(
    *params: Param, agent: str = "signatures", check: Callable[[dict], str | None] | None = None
):
    def wrap(cls: Detector) -> Detector:
        cls.name, cls.agent, cls.params = cls.__name__, agent, params
        cls.check = staticmethod(check) if check else None
        return cls

    return wrap


def fallback_page_needs(cfg: dict) -> dict:
    s = cfg["signatures"]
    return {"fallback_min_paths": s["fallback_min_paths"]} if s["ignore_fallback_page"] else {}


class Group:
    """What a finding needs from its events: the first ones, their number and their time range."""

    __slots__ = ("cap", "head", "hi", "info", "lo", "n")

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

    def extend(self, other: Group) -> None:
        """Append the events of a group that come after this group's own."""
        self.head += other.head[: max(0, self.cap - self.n)]
        self.n += other.n

        if other.lo is not None:
            self.lo = other.lo if self.lo is None else min(self.lo, other.lo)
            self.hi = other.hi if self.hi is None else max(self.hi, other.hi)


class Burst(Group):
    """A run of events of one key in which no gap exceeds the window."""

    __slots__ = ("end", "peak", "recent", "start")

    def __init__(self, cap: int, start: float):
        super().__init__(cap)
        self.start = self.end = start
        self.recent: deque[float] | None = deque()  # the epochs inside the sliding window
        self.peak = 0


class Bursts:
    """Bursts per key over events in time order.

    A burst qualifies when `threshold` of its events fall inside one window. Only qualifying bursts
    and the open burst of each key are kept.
    """

    SWEEP_EVERY = 20_000

    def __init__(self, cap: int, window: float, threshold: int):
        self.cap, self.window, self.threshold = cap, window, threshold
        self.current: dict[Any, Burst] = {}
        self.closed: dict[Any, list[Burst]] = {}  # every key seen, in order of first appearance
        self.opened = 0
        self.next_sweep = self.SWEEP_EVERY

    def add(self, key: Any, e: Event) -> Burst:
        t = e.epoch
        burst = self.current.get(key)

        if burst is None or t - burst.end > self.window:
            if burst is not None:
                self._close(key)

            burst = self.current[key] = Burst(self.cap, t)
            self.closed.setdefault(key, [])
            self.opened += 1

            if self.opened >= self.next_sweep:
                self._sweep(t)

        burst.add(e)
        burst.end = t
        burst.recent.append(t)

        while t - burst.recent[0] > self.window:
            burst.recent.popleft()

        burst.peak = max(burst.peak, len(burst.recent))
        return burst

    def open(self, key: Any) -> Burst | None:
        return self.current.get(key)

    def _close(self, key: Any) -> None:
        burst = self.current.pop(key)

        if burst.peak >= self.threshold:
            burst.recent = None
            self.closed[key].append(burst)

    def _sweep(self, now: float) -> None:
        """Close the bursts no later event can join, so that keys seen once do not hold their
        events."""
        ended = [key for key, burst in self.current.items() if now - burst.end > self.window]

        for key in ended:
            self._close(key)

        self.next_sweep = self.opened + max(self.SWEEP_EVERY, len(self.current))

    def qualifying(self) -> Iterator[tuple[Any, Burst]]:
        """(key, burst) by first appearance of the key, then by time."""
        for key, closed in self.closed.items():
            for burst in closed:
                yield key, burst

            burst = self.current.get(key)
            if burst is not None and burst.peak >= self.threshold:
                yield key, burst


def _alternation(patterns: list[str], flags: int) -> re.Pattern:
    if not patterns or any(_NUMBERED_REFERENCE.search(p) for p in patterns):
        raise re.error("not combinable")

    return re.compile("|".join(f"(?:{p})" for p in patterns), flags)


def matcher(patterns: Iterable[str], flags: int = re.IGNORECASE) -> Callable[[str], bool]:
    """A function that tells whether any of the patterns matches a string."""
    patterns = list(patterns)

    try:
        regexes = [_alternation(patterns, flags)]
    except re.error:
        regexes = [re.compile(p, flags) for p in patterns]

    @lru_cache(_CACHE_MAX)
    def matches(s: str) -> bool:
        for regex in regexes:
            if regex.search(s):
                return True

        return False

    return matches


class Context:
    """What the rules of one agent share during a run: settings, profile and finding counter."""

    def __init__(self, cfg: dict, agent: str, profile: Profile):
        self.cfg = cfg
        self.agent = agent
        self.profile = profile
        self.max_evidence = cfg["signatures"]["max_evidence_lines"]
        self.n = 0

    @cached_property
    def fallback_sizes(self) -> set[int]:
        """Response sizes of a catch-all page: 2xx for many distinct paths."""
        s = self.cfg["signatures"]
        if not s["ignore_fallback_page"]:
            return set()

        return {
            size
            for size, paths in self.profile.size_paths.items()
            if len(paths) >= s["fallback_min_paths"]
        }

    def group(self, info: Any = None) -> Group:
        return Group(self.max_evidence, info)

    def next_id(self, prefix: str) -> str:
        self.n += 1
        return f"{prefix}-{self.n:03d}"

    def finding(
        self,
        rule,
        *,
        category: str,
        domain: str,
        tier: str,
        mitre: list[str],
        evs: Group | list[Event],
        description: str,
        severity: str | None = None,
        total: int | None = None,
        extra_evidence: list[Event] | None = None,
        ips: Iterable[str | None] = (),
        users: Iterable[str | None] = (),
    ) -> dict[str, Any]:
        """Build a finding. `evs` are cut to the evidence limit; `extra_evidence` is always kept."""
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
            "id": self.next_id("SIG"),
            "agent": self.agent,
            "rule": rule.id,
            "category": category,
            "domain": domain,
            "tier": tier,
            "severity": severity or g.TIER_SEVERITY[tier],
            "confidence": g.propose_confidence(tier, len(ev_lines)),
            "mitre": mitre,
            "tactics": rule.tactics,
            "entities": {
                "ips": sorted({i for i in ips if i}),
                "users": sorted({u for u in users if u}),
            },
            "first_epoch": first[0],
            "last_epoch": last[0],
            "first_ts": first[1],
            "last_ts": last[1],
            "event_count": total if total is not None else evs.n + len(extra_evidence),
            "description": description,
            "evidence": [{"line": e.line, "text": e.raw} for e in ev_lines],
        }


def message_template(msg: str) -> str:
    """A message with its numbers masked, so repeated errors group together."""
    return re.sub(r"0x[0-9a-f]+|\d+", "#", msg, flags=re.IGNORECASE)[:120]
