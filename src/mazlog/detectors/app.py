"""Detectors for application log events (app_log, stack_frame)."""

from __future__ import annotations

import re

from .. import governance as g
from ..events import Event
from .base import Param, RuleRun, detector, message_template


class _Errors:
    """The errors that share one message template."""

    __slots__ = ("critical", "explicit", "first", "frames", "ips", "main", "n", "stack", "users")

    def __init__(self, first: Event):
        self.main: list[Event] = []
        self.n = 0
        self.first = first
        self.critical = self.explicit = False
        self.stack: list[Event] = []
        self.frames = 0
        self.ips: set = set()
        self.users: set = set()


@detector(
    Param(
        "explicit_pattern",
        "regex",
        "Explicit diagnostics",
        "Regular expression (case-insensitive) for an "
        "exception name or error code in the message. Errors matching it, or followed by a stack trace, are "
        "EXPLICIT; the others are PARTIAL.",
    ),
)
class app_error_template(RuleRun):
    """ERROR and CRITICAL messages grouped by template, with their stack traces."""

    stream = "events"

    def start(self) -> None:
        self.explicit_re = re.compile(self.p["explicit_pattern"], re.IGNORECASE)
        self.errors: dict[str, _Errors] = {}
        self.last: tuple[int, _Errors] | None = None  # the last error line and its group

    def select(self, events: list[Event]) -> list[Event]:
        return [
            e
            for e in events
            if e.event_type == "stack_frame"
            or (e.event_type == "app_log" and e.severity in ("ERROR", "CRITICAL"))
        ]

    def feed(self, events: list[Event]) -> None:
        cap = self.ctx.max_evidence

        for e in events:
            if e.event_type == "stack_frame":
                if self.last is not None and self.last[0] == e.parent_line:
                    errors = self.last[1]
                    errors.frames += 1

                    if len(errors.stack) < cap:
                        errors.stack.append(e)
            else:
                errors = self.errors.setdefault(message_template(e.message), _Errors(e))

                errors.n += 1

                if len(errors.main) < max(1, cap // 2):
                    errors.main.append(e)

                errors.critical = errors.critical or e.severity == "CRITICAL"
                errors.explicit = errors.explicit or bool(self.explicit_re.search(e.message))
                errors.ips.add(e.source_ip)
                errors.users.add(e.user)
                self.last = (e.line, errors)

    def finish(self) -> list[dict]:
        cap = self.ctx.max_evidence
        out = []

        for errors in self.errors.values():
            explicit = bool(errors.frames) or errors.explicit
            first = errors.first
            out.append(
                self.ctx.finding(
                    self.rule,
                    category="Application Error",
                    domain=g.APPLICATION,
                    tier=g.EXPLICIT if explicit else g.PARTIAL,
                    mitre=[],
                    severity="CRITICAL" if errors.critical else ("HIGH" if explicit else "MEDIUM"),
                    evs=errors.main,
                    extra_evidence=errors.stack[: cap - len(errors.main)],
                    total=errors.n,
                    description=f"{errors.n}x {first.severity}: {first.message[:140]}"
                    + (f" (stack trace, {errors.frames} frame lines)" if errors.frames else ""),
                    ips=errors.ips,
                    users=errors.users,
                )
            )

        return out
