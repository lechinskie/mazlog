"""Detection rules: one TOML file per rule, rules/<logsource>/<id>.toml.

A rule file holds the metadata (Sigma field names) and a [detection] table naming the detector that
implements the rule, with the default value of every parameter of that detector.
"""

from __future__ import annotations

import math
import re
import tomllib
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache
from operator import attrgetter
from pathlib import Path
from typing import Any

from ..detectors import DETECTORS, Context, RuleRun
from ..events import Event, WebEvent
from ..governance import TACTICS
from ..profile import Profile, ProfileSpec

RULES_DIR = Path(__file__).parent
LOGSOURCES = ("syslog", "web", "app", "any")
STATUSES = ("stable", "test", "experimental")
LEVELS = ("informational", "low", "medium", "high", "critical")
_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$")
_TAG_RE = re.compile(r"^attack\.[a-z0-9_.]+$")
_STRINGS = ("id", "title", "status", "description", "level", "logsource")
_STRING_LISTS = ("tags", "references", "falsepositives")
_TIME_ORDER = attrgetter("epoch", "line")
_EPOCH = attrgetter("epoch")


class RuleError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    status: str
    description: str
    level: str  # the highest severity the rule assigns
    tags: tuple[str, ...]
    references: tuple[str, ...]
    logsource: str
    falsepositives: tuple[str, ...]
    detector: str
    params: dict[str, Any]
    path: Path

    @property
    def techniques(self) -> list[str]:
        """ATT&CK technique ids named in the tags, e.g. attack.t1110.001 -> T1110.001."""
        return [t[7:].upper() for t in self.tags if re.match(r"attack\.t\d", t)]

    @property
    def tactics(self) -> list[str]:
        """ATT&CK tactic names from the tags, e.g. attack.initial_access -> Initial Access."""
        return [TACTICS[t[7:]][1] for t in self.tags if t[7:] in TACTICS]


def parse_rule(path: Path) -> Rule:
    def bad(why: str) -> RuleError:
        return RuleError(f"{path}: {why}")

    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as e:
        raise bad(f"invalid TOML ({e})") from None

    unknown = set(data) - set(_STRINGS) - set(_STRING_LISTS) - {"detection"}
    if unknown:
        word = "field" if len(unknown) == 1 else "fields"
        raise bad(f"unknown {word}: {', '.join(sorted(unknown))}")

    for key in _STRINGS:
        if not isinstance(data.get(key), str) or not data[key].strip():
            raise bad(f"'{key}' is required and must be a non-empty string")

    for key in _STRING_LISTS:
        data.setdefault(key, [])

        if not isinstance(data[key], list) or not all(isinstance(x, str) and x for x in data[key]):
            raise bad(f"'{key}' must be a list of strings")

    if not _ID_RE.match(data["id"]):
        raise bad(f"id '{data['id']}' must be lowercase words joined by underscores")
    if data["logsource"] not in LOGSOURCES:
        raise bad(f"logsource must be one of {', '.join(LOGSOURCES)}")
    if path.stem != data["id"] or not data["id"].startswith(data["logsource"] + "_"):
        raise bad("the file must be named <id>.toml and the id must start with '<logsource>_'")
    if data["status"] not in STATUSES:
        raise bad(f"status must be one of {', '.join(STATUSES)}")
    if data["level"] not in LEVELS:
        raise bad(f"level must be one of {', '.join(LEVELS)}")

    for tag in data["tags"]:
        if not _TAG_RE.match(tag) or not (re.match(r"attack\.t\d", tag) or tag[7:] in TACTICS):
            raise bad(
                f"tag '{tag}' must be an ATT&CK technique or tactic, like attack.t1110 or "
                "attack.credential_access"
            )

    detection = data.get("detection")
    if not isinstance(detection, dict) or not isinstance(detection.get("detector"), str):
        raise bad("a [detection] table with a 'detector' is required")

    params = {k: v for k, v in detection.items() if k != "detector"}
    det = DETECTORS.get(detection["detector"])
    if det is None:
        raise bad(f"unknown detector '{detection['detector']}' (available: {', '.join(DETECTORS)})")

    expected = {p.name for p in det.params}
    if set(params) != expected:
        missing, extra = sorted(expected - set(params)), sorted(set(params) - expected)
        raise bad(
            f"[detection] does not match detector '{det.name}'"
            + (f"; missing: {', '.join(missing)}" if missing else "")
            + (f"; unknown: {', '.join(extra)}" if extra else "")
        )

    return Rule(
        id=data["id"],
        title=data["title"],
        status=data["status"],
        description=data["description"],
        level=data["level"],
        tags=tuple(data["tags"]),
        references=tuple(data["references"]),
        logsource=data["logsource"],
        falsepositives=tuple(data["falsepositives"]),
        detector=det.name,
        params=params,
        path=path,
    )


def load_rules(user_dir: Path | None = None) -> dict[str, Rule]:
    """The builtin rules plus those of `user_dir`, which replace a builtin rule of the same id.

    They are in evaluation order: detector order, then id.
    """
    rules: dict[str, Rule] = {}

    for path in sorted(RULES_DIR.glob("*/*.toml")):
        rule = parse_rule(path)
        if path.parent.name != rule.logsource:
            raise RuleError(f"{path}: a builtin rule lives in <logsource>/<id>.toml")

        rules[rule.id] = rule

    if user_dir is not None:
        for path in sorted(user_dir.glob("*.toml")):
            rule = parse_rule(path)
            rules[rule.id] = rule

    order = list(DETECTORS)
    return dict(sorted(rules.items(), key=lambda kv: (order.index(kv[1].detector), kv[0])))


@cache
def builtin_rules() -> dict[str, Rule]:
    return load_rules()


def _enabled(agent: str | None, cfg: dict, rules: dict[str, Rule]) -> list[tuple[Rule, type, dict]]:
    """(rule, detector, parameters) of every rule that runs, in evaluation order."""
    out = []

    for rule in rules.values():
        det, params = DETECTORS[rule.detector], cfg["rules"][rule.id]
        if params["enabled"] and agent in (None, det.agent):
            out.append((rule, det, params))

    return out


def profile_spec(cfg: dict, rules: dict[str, Rule]) -> ProfileSpec:
    """What the rules that will run need to know about the whole log."""
    return ProfileSpec.combine(
        [det.needs(params, cfg) for _, det, params in _enabled(None, cfg, rules)]
    )


class RuleSet:
    """The rules one agent runs during an analysis.

    The events arrive in line order. Rules that work in time order get them sorted by (time, line):
    events wait in a buffer until no earlier one can follow, which the profile's `disorder_s` tells.
    """

    def __init__(self, agent: str, cfg: dict, rules: dict[str, Rule], profile: Profile):
        ctx = Context(cfg, agent, profile)
        self.runs = [det(ctx, rule, params) for rule, det, params in _enabled(agent, cfg, rules)]
        self.by_line = [r for r in self.runs if r.stream == "events"]
        self.by_time = [r for r in self.runs if r.stream == "timed"]
        self.web = [r for r in self.runs if r.stream == "web"]
        self.kinds = frozenset().union(
            *(r.kinds for r in self.by_time), ["http_request"] if self.web else []
        )
        self.slack = profile.disorder_s + 1 if profile.disorder_s else 0
        self.waiting: list[Event] = []
        self.latest = -math.inf
        self.earliest_waiting = math.inf

    def _timed(self, events: list[Event]) -> list[Event]:
        return [e for e in events if e.event_type in self.kinds and e.epoch is not None]

    def feed(self, events: list[Event]) -> None:
        for run in self.by_line:
            run.feed(run.select(events))

        if not (self.by_time or self.web):
            return

        timed = self._timed(events)

        if self.slack and timed:
            self.latest = max(self.latest, max(e.epoch for e in timed))
            self.earliest_waiting = min(self.earliest_waiting, min(e.epoch for e in timed))
            self.waiting += timed
            settled = self.latest - self.slack

            if self.earliest_waiting > settled:
                return

            self.waiting.sort(key=_TIME_ORDER)
            ready = bisect_right(self.waiting, settled, key=_EPOCH)
            timed, self.waiting = self.waiting[:ready], self.waiting[ready:]
            self.earliest_waiting = self.waiting[0].epoch if self.waiting else math.inf

        self._feed_in_time_order(timed)

    def _selections(self, timed: list[Event]) -> Iterator[tuple[RuleRun, list[Event]]]:
        """Each rule that works in time order, with the events it uses."""
        for run in self.by_time:
            yield run, run.select(timed)

        requests = [e for e in timed if type(e) is WebEvent] if self.web else []

        for run in self.web:
            yield run, run.select(requests)

    def _feed_in_time_order(self, timed: list[Event]) -> None:
        if not timed:
            return

        for run, selected in self._selections(timed):
            run.feed(selected)

    def select(self, events: list[Event]) -> list[Event]:
        """The events at least one rule uses, in line order. Feeding only these gives the same
        findings."""
        picked: dict[int, Event] = {}

        for run in self.by_line:
            picked.update((e.line, e) for e in run.select(events))

        for _, selected in self._selections(self._timed(events)):
            picked.update((e.line, e) for e in selected)

        return [picked[line] for line in sorted(picked)]

    def finish(self) -> list[dict]:
        """Findings of every rule, in evaluation order."""
        self._feed_in_time_order(sorted(self.waiting, key=_TIME_ORDER))
        self.waiting = []
        return [f for run in self.runs for f in run.finish()]
