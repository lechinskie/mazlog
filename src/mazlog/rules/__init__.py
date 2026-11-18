"""Detection rules: one TOML file per rule, rules/<logsource>/<id>.toml.

A rule file holds the metadata (Sigma field names) and a [detection] table naming the builtin detector
that implements the rule and the default value of every parameter of that detector. Users override
parameters in the configuration as rules.<id>.<parameter>; see config.py.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any

from ..detectors import DETECTORS, Context

RULES_DIR = Path(__file__).parent
LOGSOURCES = ("syslog", "web", "app", "any")  # the parser's log types, or "any"
STATUSES = ("stable", "test", "experimental")
LEVELS = ("informational", "low", "medium", "high", "critical")
_ID_RE = re.compile(r"^[a-z][a-z0-9]*(?:_[a-z0-9]+)*$")
_TAG_RE = re.compile(r"^attack\.[a-z0-9_.]+$")
_STRINGS = ("id", "title", "status", "description", "level", "logsource")
_STRING_LISTS = ("tags", "references", "falsepositives")


class RuleError(ValueError):
    pass


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    status: str
    description: str
    level: str  # the highest severity the rule assigns; the outcome of each finding decides the actual one
    tags: tuple[str, ...]
    references: tuple[str, ...]
    logsource: str
    falsepositives: tuple[str, ...]
    detector: str
    params: dict[str, Any]  # defaults from the [detection] table
    path: Path

    @property
    def techniques(self) -> list[str]:
        """ATT&CK technique ids named in the tags, e.g. attack.t1110.001 -> T1110.001."""
        return [t[7:].upper() for t in self.tags if re.match(r"attack\.t\d", t)]


def parse_rule(path: Path) -> Rule:
    def bad(why: str) -> RuleError:
        return RuleError(f"{path}: {why}")

    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as e:
        raise bad(f"invalid TOML ({e})") from None
    unknown = set(data) - set(_STRINGS) - set(_STRING_LISTS) - {"detection"}
    if unknown:
        raise bad(f"unknown field(s): {', '.join(sorted(unknown))}")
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
        if not _TAG_RE.match(tag):
            raise bad(f"tag '{tag}' must look like attack.t1110 or attack.credential_access")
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
        raise bad(f"[detection] does not match detector '{det.name}'"
                  + (f"; missing: {', '.join(missing)}" if missing else "")
                  + (f"; unknown: {', '.join(extra)}" if extra else ""))
    return Rule(id=data["id"], title=data["title"], status=data["status"], description=data["description"],
                level=data["level"], tags=tuple(data["tags"]), references=tuple(data["references"]),
                logsource=data["logsource"], falsepositives=tuple(data["falsepositives"]),
                detector=det.name, params=params, path=path)


def load_rules(user_dir: Path | None = None) -> dict[str, Rule]:
    """The builtin rules plus the rule files of `user_dir`, in evaluation order (detector order, then id).

    A user rule replaces the builtin rule that has the same id.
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


def run_rules(agent: str, events: list[dict], cfg: dict, rules: dict[str, Rule]) -> list[dict]:
    """Findings of every enabled rule run by `agent`, in evaluation order."""
    ctx = Context(events, cfg, agent)
    out: list[dict] = []
    for rule in rules.values():
        det, params = DETECTORS[rule.detector], cfg["rules"][rule.id]
        if det.agent == agent and params["enabled"]:
            out += det.run(ctx, rule, params)
    return out
