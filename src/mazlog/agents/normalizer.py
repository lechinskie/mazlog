"""2. Normalizer: parses the lines of each block into events and sends them to both detectors."""

from __future__ import annotations

import asyncio
from datetime import datetime

from ..bus import INFORM, Message
from ..events import Event, WebEvent
from ..parsers import parse_line
from .base import ANOMALY, NORMALIZER, SIGNATURES, Agent


class Normalizer(Agent):
    name = NORMALIZER

    def __init__(self, bus, cfg):
        super().__init__(bus, cfg)
        y = cfg["normalizer"]["default_year"]
        self.year = y or datetime.now().year
        self.prev = None
        self.last_epoch = None
        self.counts = {"events": 0, "empty": 0, "debug_dropped": 0, "unparsed": 0}
        self.first: tuple[float, str] | None = None  # (epoch, timestamp) of the earliest and latest event
        self.last: tuple[float, str] | None = None

    def _normalize(self, start: int, lines: list[str], log_type: str) -> list[Event]:
        out = []
        drop_debug = self.cfg["normalizer"]["drop_debug"]
        for i, raw in enumerate(lines):
            if not raw.strip():
                self.counts["empty"] += 1
                continue
            ev = parse_line(start + i, raw, self.year, self.prev, log_type)
            if ev is None:
                self.counts["unparsed"] += 1
                continue
            if ev.timestamp is not None:
                stamp = (ev.epoch, ev.timestamp)
                self.first = min(self.first or stamp, stamp)
                self.last = max(self.last or stamp, stamp)
            if ev.epoch is None and self.last_epoch is not None:
                ev = ev._replace(epoch=self.last_epoch)
            if ev.epoch is not None:
                self.last_epoch = ev.epoch
            self.prev = ev
            if drop_debug and type(ev) is not WebEvent and ev.severity == "DEBUG":
                self.counts["debug_dropped"] += 1
                continue
            out.append(ev)
        self.counts["events"] += len(out)
        return out

    async def handle(self, msg: Message) -> None:
        c = msg.content
        if c["type"] == "chunk":
            await self.set_state("working", f"block {c['chunk_id'] + 1}/{c.get('of', '?')}")
            events = await asyncio.to_thread(self._normalize, c["start_line"], c["lines"], c["log_type"])
            payload = {"type": "events", "chunk_id": c["chunk_id"], "events": events}
            # The two detectors work in parallel on the same events.
            await self.send(SIGNATURES, INFORM, payload)
            await self.send(ANOMALY, INFORM, payload)
        elif c["type"] == "end":
            done = {"type": "end", **self.counts}
            await self.send(SIGNATURES, INFORM, done)
            await self.send(ANOMALY, INFORM, done)
            await self.stage_done(in_reply_to=msg.reply_with, **self.counts,
                                  first_ts=self.first and self.first[1], last_ts=self.last and self.last[1])
