"""Detectors for application log events (app_log, stack_frame)."""

from __future__ import annotations

import re
from collections import defaultdict

from .. import governance as g
from .base import Context, Param, detector, message_template


@detector(
    Param("explicit_pattern", "regex", "Explicit diagnostics", "Regular expression (case-insensitive) for an "
          "exception name or error code in the message. Errors matching it, or followed by a stack trace, are "
          "EXPLICIT; the others are PARTIAL.", source="Le2026 (hardware/app analysts)"),
)
def app_error_template(ctx: Context, rule, p: dict) -> list[dict]:
    """ERROR and CRITICAL messages grouped by template, with their stack traces."""
    explicit_re = re.compile(p["explicit_pattern"], re.I)
    frames: dict[int, list[dict]] = defaultdict(list)
    errs: dict[str, list[dict]] = defaultdict(list)
    for e in ctx.events:
        if e["event_type"] == "stack_frame":
            frames[e["extra"]["parent_line"]].append(e)
        elif e["event_type"] == "app_log" and e["severity"] in ("ERROR", "CRITICAL"):
            errs[message_template(e["message"])].append(e)
    out = []
    cap = ctx.max_evidence
    for evs in errs.values():
        stack = [f for e in evs for f in frames.get(e["line"], [])]
        explicit = bool(stack) or any(explicit_re.search(e["message"]) for e in evs)
        tier = g.EXPLICIT if explicit else g.PARTIAL
        critical = any(e["severity"] == "CRITICAL" for e in evs)
        ev_main = evs[: max(1, cap // 2)]
        out.append(ctx.finding(
            rule, category="Application Error", domain=g.APPLICATION, tier=tier, mitre=[],
            severity="CRITICAL" if critical else ("HIGH" if explicit else "MEDIUM"),
            evs=ev_main, extra_evidence=stack[: cap - len(ev_main)], total=len(evs),
            description=f"{len(evs)}x {evs[0]['severity']}: {evs[0]['message'][:140]}"
                        + (f" (stack trace, {len(stack)} frame lines)" if stack else ""),
            ips=[e["source_ip"] for e in evs], users=[e["user"] for e in evs]))
    return out
