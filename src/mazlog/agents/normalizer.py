"""2. Normalizer: parses the lines of each block into events and sends them to both detectors.

In the profile round it only measures the events: it builds the profile of the log and sends it to the
detectors. In the detection round it sends the events themselves. A small log is parsed once and its
events are kept for the second round; a large one is parsed again, so that its events never have to be
in memory together.
"""

from __future__ import annotations

import asyncio
from datetime import datetime

from .. import config
from ..bus import INFORM, Message
from ..events import Event
from ..parsers import Block, Stitcher, parse_block
from ..profile import Profile
from ..rules import profile_spec
from .base import ANOMALY, COORDINATOR, NORMALIZER, SIGNATURES, Agent

SMALL_LOG_LINES = 100_000  # up to this size the events of the profile round are kept for the detection round


class Normalizer(Agent):
    name = NORMALIZER
    inbox_size = 2

    def __init__(self, bus, cfg):
        super().__init__(bus, cfg)
        n = cfg["normalizer"]
        self.year = n["default_year"] or datetime.now().year
        self.drop_debug = n["drop_debug"]
        self.spec = profile_spec(cfg, config.RULES)
        self.profile = Profile(self.spec)
        self.stitcher = Stitcher(self.drop_debug)
        self.kept: list | None = None  # the blocks of a small log: (events, how many have no time)

    async def _parse(self, c: dict, profiling: bool, keep: bool) -> tuple[Block, list[Event], int]:
        """Parse a block and join it to the ones before. Returns (block, its events, how many have no time)."""
        block = parse_block(c["start_line"], c["lines"], self.year, c["log_type"], self.drop_debug,
                            self.spec if profiling else None, keep)
        frames, events = self.stitcher.add(block)
        head = frames + events[:block.leading]  # the only events whose time depends on earlier blocks
        if profiling:
            self.profile.add(head)
            self.profile.merge(block.profile)
        return block, (frames + events if frames else events), sum(1 for e in head if e.epoch is None)

    async def handle(self, msg: Message) -> None:
        c = msg.content
        profiling = c["phase"] == "profile"
        if c["type"] == "chunk":
            await self.set_state("working", f"{c['phase']} round, block {c['chunk_id'] + 1}/{c['of']}")
            if profiling:
                small = c["total_lines"] <= SMALL_LOG_LINES
                _, events, untimed = await self._parse(c, True, small)
                if small:
                    self.kept = (self.kept or []) + [(events, untimed)]
                return
            if self.kept is not None:
                events, untimed = self.kept[c["chunk_id"]]
                self.kept[c["chunk_id"]] = None
            else:
                _, events, untimed = await self._parse(c, False, True)
            payload = {"type": "events", "chunk_id": c["chunk_id"], "untimed": untimed, "events": events}
            # The two detectors work in parallel on the same events.
            await self.send(SIGNATURES, INFORM, payload)
            await self.send(ANOMALY, INFORM, payload)
        elif c["type"] == "end" and profiling:
            self.profile.disorder_s = self.stitcher.disorder
            self.totals = self.stitcher
            self.stitcher = Stitcher(self.drop_debug)
            note = {"type": "profile", "profile": self.profile, "disorder_s": self.profile.disorder_s,
                    "windows": len(self.profile.windows), "sources": len(self.profile.sources)}
            await self.send(SIGNATURES, INFORM, note)
            await self.send(ANOMALY, INFORM, note)
            await self.send(COORDINATOR, INFORM, {"type": "profiled", "events": self.totals.counts["events"]},
                            in_reply_to=msg.reply_with)
        elif c["type"] == "end":
            t = self.totals
            done = {"type": "end", **t.counts}
            await self.send(SIGNATURES, INFORM, done)
            await self.send(ANOMALY, INFORM, done)
            await self.stage_done(in_reply_to=msg.reply_with, **t.counts,
                                  first_ts=t.first and t.first[1], last_ts=t.last and t.last[1])
