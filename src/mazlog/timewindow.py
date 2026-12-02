"""Restrict an analysis to the events inside a time window (--from / --to), both bounds inclusive.

A line without a time of its own, such as a stack-trace line, follows the last line that has one.
"""

from __future__ import annotations

import tempfile
from datetime import datetime
from pathlib import Path

from .events import Event
from .parsers import parse_line, use_zone, zone
from .source import LogSource

BLOCK_LINES = 10_000


def parse_time(value: str, tz: str = "UTC") -> datetime:
    """An ISO 8601 time; without an offset it is a time of the zone `tz`."""
    dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00").replace(" ", "T", 1))
    return dt if dt.tzinfo else dt.replace(tzinfo=zone(tz))


def _epoch(bound: datetime | None, tz: str) -> float | None:
    if bound is None:
        return None

    return (bound if bound.tzinfo else bound.replace(tzinfo=zone(tz))).timestamp()


def _inside(ev: Event, start: float | None, end: float | None) -> bool:
    return (start is None or ev.epoch >= start) and (end is None or ev.epoch <= end)


def restrict(
    source: LogSource, cfg: dict, start: datetime | None, end: datetime | None
) -> LogSource:
    """A temporary copy of the log with the lines outside the window emptied, which keeps the line
    numbers. The caller deletes the copy (`path` of the returned source)."""
    year = cfg["normalizer"]["default_year"] or datetime.now().year
    tz = cfg["normalizer"]["timezone"]
    use_zone(tz)
    lo, hi = _epoch(start, tz), _epoch(end, tz)
    prev, keep, number = None, False, 0

    with tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", newline="", prefix="mazlog-window-", delete=False
    ) as tmp:
        try:
            for block in source.blocks(BLOCK_LINES):
                out = []

                for raw in block:
                    number += 1
                    ev = parse_line(number, raw, year, prev)
                    if ev is not None:
                        prev = ev

                        if ev.timestamp is not None:
                            keep = _inside(ev, lo, hi)

                    out.append(raw if keep else "")

                tmp.write("\n".join(out) + "\n")
        except BaseException:
            Path(tmp.name).unlink(missing_ok=True)
            raise

    copy = LogSource(Path(tmp.name))
    copy.scan()
    return copy
