"""Building blocks shared by the detectors.

A detector is the Python logic behind one or more rules. It declares the parameters it reads; the rule
file (rules/<logsource>/<id>.toml) gives their values, and the user configuration may override them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cached_property
from typing import Any, Callable, Iterable
from urllib.parse import unquote_plus

from .. import governance as g


@dataclass(frozen=True)
class Param:
    name: str
    type: str  # see config.TYPES
    label: str
    description: str = ""
    min: float | None = None
    max: float | None = None
    source: str = "mazlog"


@dataclass(frozen=True)
class Detector:
    name: str
    agent: str  # the agent that runs it: "signatures" or "anomaly"
    run: Callable[["Context", Any, dict], list[dict]]  # (context, rule, parameters) -> findings
    params: tuple[Param, ...] = ()
    check: Callable[[dict], str | None] | None = None  # cross-parameter validation: error text or None


def detector(*params: Param, agent: str = "signatures", check: Callable[[dict], str | None] | None = None):
    def wrap(fn) -> Detector:
        return Detector(fn.__name__, agent, fn, params, check)
    return wrap


class Context:
    """The events of one run, the non-rule settings and the finding counter of one agent."""

    def __init__(self, events: list[dict], cfg: dict, agent: str):
        self.events = events
        self.cfg = cfg
        self.agent = agent
        self.max_evidence = cfg["signatures"]["max_evidence_lines"]
        self.n = 0

    @cached_property
    def timed(self) -> list[dict]:
        return sorted((e for e in self.events if e.get("epoch") is not None), key=lambda e: (e["epoch"], e["line"]))

    @cached_property
    def web(self) -> list[dict]:
        return [e for e in self.timed if e["event_type"] == "http_request"]

    @cached_property
    def fallback_sizes(self) -> set[int]:
        """Response sizes of a catch-all page (single-page app shell): 2xx for many distinct paths."""
        s = self.cfg["signatures"]
        if not s["ignore_fallback_page"]:
            return set()
        paths_by_size: dict[int, set[str]] = {}
        for e in self.web:
            if 200 <= e["extra"]["status"] < 300 and e["extra"].get("size", 0) > 0:
                paths_by_size.setdefault(e["extra"]["size"], set()).add(url_path(e))
        return {size for size, paths in paths_by_size.items() if len(paths) >= s["fallback_min_paths"]}

    def next_id(self, prefix: str) -> str:
        self.n += 1
        return f"{prefix}-{self.n:03d}"

    def finding(self, rule, *, category: str, domain: str, tier: str, mitre: list[str], evs: list[dict],
                description: str, severity: str | None = None, total: int | None = None,
                extra_evidence: list[dict] | None = None, ips: Iterable[str | None] = (),
                users: Iterable[str | None] = ()) -> dict[str, Any]:
        """Build a finding. `evs` are cut to the evidence limit; `extra_evidence` lines are always kept."""
        extra_evidence = extra_evidence or []
        head = evs[: max(1, self.max_evidence - len(extra_evidence))]
        ev_lines = sorted({e["line"]: e for e in head + extra_evidence}.values(), key=lambda e: e["line"])
        all_evs = evs + extra_evidence
        ips_l = sorted({i for i in ips if i})
        users_l = sorted({u for u in users if u})
        stamps = sorted((e["epoch"], e["timestamp"]) for e in all_evs if e.get("epoch") is not None)
        return {
            "id": self.next_id("SIG"), "agent": self.agent, "rule": rule.id, "category": category,
            "domain": domain, "tier": tier,
            "severity": severity or g.TIER_SEVERITY[tier],
            "confidence": g.propose_confidence(tier, len(ev_lines)),
            "mitre": mitre,
            "entities": {"ips": ips_l, "users": users_l},
            "first_epoch": stamps[0][0] if stamps else None, "last_epoch": stamps[-1][0] if stamps else None,
            "first_ts": stamps[0][1] if stamps else None, "last_ts": stamps[-1][1] if stamps else None,
            "event_count": total if total is not None else len(all_evs),
            "description": description,
            "evidence": [{"line": e["line"], "text": e["raw"]} for e in ev_lines],
            "recommendation": g.recommendation(rule.id, tier, ips_l, users_l),
        }


def url_path(e: dict) -> str:
    """Decoded URL path of an http_request event, without the query string."""
    return unquote_plus((e["extra"].get("path") or "").split("?")[0])


def clusters(events: list[dict], gap: float) -> Iterable[list[dict]]:
    """Split time-sorted events where the gap between consecutive events exceeds `gap`."""
    cur: list[dict] = []
    for ev in events:
        if cur and ev["epoch"] - cur[-1]["epoch"] > gap:
            yield cur
            cur = []
        cur.append(ev)
    if cur:
        yield cur


def max_in_window(events: list[dict], window: float) -> int:
    best, j = 0, 0
    for i, ev in enumerate(events):
        while ev["epoch"] - events[j]["epoch"] > window:
            j += 1
        best = max(best, i - j + 1)
    return best


def message_template(msg: str) -> str:
    """A message with its numbers masked, so repeated errors group together."""
    return re.sub(r"0x[0-9a-f]+|\d+", "#", msg, flags=re.I)[:120]
