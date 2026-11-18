"""Restrict an analysis to the events inside a time window (--from / --to).

A bound with a UTC offset is compared with the instant of each event; an event time without an offset is
read as UTC. A bound without an offset is compared with the event time as written in the log. Both bounds
are inclusive. A line without a time of its own, such as a stack-trace line, follows the last line before
it that has one.
"""

from __future__ import annotations

from datetime import datetime

from .parsers import parse_line


def parse_time(value: str) -> datetime:
    """An ISO 8601 time: 2026-11-17, 2026-11-17T14:00, 2026-11-17T14:00:00+01:00 or ...Z."""
    return datetime.fromisoformat(value.strip().replace("Z", "+00:00").replace(" ", "T", 1))


def _inside(ev: dict, start: datetime | None, end: datetime | None) -> bool:
    for bound, is_start in ((start, True), (end, False)):
        if bound is None:
            continue
        if bound.tzinfo:
            t, b = ev["epoch"], bound.timestamp()
        else:
            t, b = datetime.fromisoformat(ev["timestamp"]).replace(tzinfo=None), bound
        if t < b if is_start else t > b:
            return False
    return True


def restrict(text: str, cfg: dict, start: datetime | None, end: datetime | None) -> str:
    """The log with every line outside the window emptied, so the line numbers stay those of the file."""
    year = cfg["normalizer"]["default_year"] or datetime.now().year
    prev, keep, out = None, False, []
    for number, raw in enumerate(text.splitlines(), 1):
        ev = parse_line(number, raw, year, prev)
        if ev is not None:
            prev = ev
            if ev["timestamp"] is not None:
                keep = _inside(ev, start, end)
        out.append(raw if keep else "")
    return "".join(line + "\n" for line in out)
