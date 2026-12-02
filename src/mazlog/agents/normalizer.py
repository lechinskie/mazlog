"""2. Normalizer: parses the lines of each block into events and sends them to both detectors.

In the profile round it only builds the profile of the log. A small log is parsed once and its
events are kept for the detection round; a large one is parsed in both rounds by worker processes,
which pass on only the events the rules of each detector select.
"""

from __future__ import annotations

import asyncio
import multiprocessing
import os
import sys
import types
from collections import deque
from concurrent.futures import ProcessPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from contextlib import contextmanager
from datetime import datetime

from .. import config
from ..bus import INFORM, Message
from ..events import Event
from ..parsers import Block, Stitcher, parse_block
from ..profile import Profile
from ..rules import RuleSet, profile_spec
from .base import ANOMALY, COORDINATOR, NORMALIZER, SIGNATURES, Agent

SMALL_LOG_LINES = 100_000
MAX_AUTO_WORKERS = 8


def worker_count(cfg: dict) -> int:
    n = cfg["normalizer"]["workers"]
    if not n:
        cpus = (
            len(os.sched_getaffinity(0))
            if hasattr(os, "sched_getaffinity")
            else os.cpu_count() or 1
        )
        n = min(cpus, MAX_AUTO_WORKERS)

    daemon = multiprocessing.current_process().daemon  # a daemon process may not have children
    return 1 if daemon else n


@contextmanager
def _no_main_module():
    """Keep new worker processes from importing, and so running, the caller's script."""
    main = sys.modules.get("__main__")
    sys.modules["__main__"] = types.ModuleType("__main__")

    try:
        yield
    finally:
        if main is not None:
            sys.modules["__main__"] = main


_selectors: dict[str, RuleSet] = {}


def _init_selectors(cfg: dict, rules: dict, profile: Profile) -> None:
    _selectors.update(
        {agent: RuleSet(agent, cfg, rules, profile) for agent in (SIGNATURES, ANOMALY)}
    )


def parse_selected(
    start: int, lines: list[str], year: int, log_type: str, drop_debug: bool, tz: str
) -> tuple:
    """Parse a block in a worker and keep only the events each detector's rules select."""
    block = parse_block(start, lines, year, log_type, drop_debug, None, True, tz)
    rest = block.events[block.leading :]
    picked = {agent: rules.select(rest) for agent, rules in _selectors.items()}

    if rest and rest[0] not in picked[SIGNATURES][:1]:
        picked[SIGNATURES].insert(0, rest[0])

    return block._replace(events=block.events[: block.leading]), picked


class Normalizer(Agent):
    name = NORMALIZER
    inbox_size = 2

    def __init__(self, bus, cfg):
        super().__init__(bus, cfg)
        n = cfg["normalizer"]
        self.year = n["default_year"] or datetime.now().year
        self.tz = n["timezone"]
        self.drop_debug = n["drop_debug"]
        self.spec = profile_spec(cfg, config.RULES)
        self.profile = Profile(self.spec)
        self.stitcher = Stitcher(self.drop_debug)
        self.kept: list | None = None  # small log: per block (events, how many have no time)
        self.workers = worker_count(cfg)
        self.pool: ProcessPoolExecutor | None = None
        self.parsing: deque[tuple] = deque()  # in order: (request, its reply_with, future)

    async def run(self) -> None:
        try:
            await super().run()
        finally:
            for _, _, parsed in self.parsing:
                parsed.cancel()

            self._stop_pool()

    def _start_pool(self, initializer=None, initargs=()) -> None:
        methods = multiprocessing.get_all_start_methods()
        context = multiprocessing.get_context("forkserver" if "forkserver" in methods else "spawn")

        if context.get_start_method() == "forkserver":
            context.set_forkserver_preload([__name__])

        self.pool = ProcessPoolExecutor(self.workers, context, initializer, initargs)

    def _stop_pool(self) -> None:
        if self.pool is not None:
            self.pool.shutdown(wait=False, cancel_futures=True)
            self.pool = None

    def _parse_here(self, c: dict) -> Block:
        profiling = c["phase"] == "profile"
        return parse_block(
            c["start_line"],
            c["lines"],
            self.year,
            c["log_type"],
            self.drop_debug,
            self.spec if profiling else None,
            not profiling or c["total_lines"] <= SMALL_LOG_LINES,
            self.tz,
        )

    async def _parse(self, c: dict, reply_with: str | None) -> None:
        if c["total_lines"] <= SMALL_LOG_LINES or self.workers == 1:
            await self._join(c, self._parse_here(c))
            return

        args = (c["start_line"], c["lines"], self.year, c["log_type"], self.drop_debug)

        if c["phase"] == "profile":
            task = (parse_block, *args, self.spec, False, self.tz)
            pool_setup = ()
        else:
            task = (parse_selected, *args, self.tz)
            pool_setup = (_init_selectors, (self.cfg, config.RULES, self.profile))

        try:
            if self.pool is None:
                self._start_pool(*pool_setup)

            with _no_main_module():
                parsed = asyncio.get_running_loop().run_in_executor(self.pool, *task)
        except (OSError, RuntimeError, ValueError):  # no worker processes on this system
            self.workers = 1

            while self.parsing:
                await self._next_parsed()

            await self._join(c, self._parse_here(c))
            return

        self.parsing.append((c, reply_with, parsed))

        while len(self.parsing) > self.workers + 1:
            await self._next_parsed()

    async def _next_parsed(self) -> None:
        c, reply_with, parsed = self.parsing.popleft()

        try:
            result = await parsed
        except BrokenProcessPool:
            self.workers = 1
            result = self._parse_here(c)
        except Exception as e:
            e.reply_with = reply_with  # the request that failed, not the one being handled
            raise

        if isinstance(result, Block):
            await self._join(c, result)
        else:
            await self._join(c, *result)

    async def _join(
        self, c: dict, block: Block, picked: dict[str, list[Event]] | None = None
    ) -> None:
        frames, events = self.stitcher.add(block)
        head = frames + events[: block.leading]  # the events whose time depends on earlier blocks
        events = frames + events if frames else events
        untimed = sum(1 for e in head if e.epoch is None)

        if c["phase"] == "profile":
            self.profile.add(head)
            self.profile.merge(block.profile)

            if c["total_lines"] <= SMALL_LOG_LINES:
                self.kept = self.kept or []
                self.kept.append((events, untimed))
        elif picked is None:
            await self._send_events(c["chunk_id"], block.count, untimed, events, events)
        else:
            await self._send_events(
                c["chunk_id"],
                block.count,
                untimed,
                head + picked[SIGNATURES],
                head + picked[ANOMALY],
            )

    async def _send_events(
        self,
        chunk_id: int,
        parsed: int,
        untimed: int,
        for_signatures: list[Event],
        for_anomaly: list[Event],
    ) -> None:
        note = {"type": "events", "chunk_id": chunk_id, "parsed": parsed, "untimed": untimed}
        await self.send(SIGNATURES, INFORM, {**note, "events": for_signatures})
        await self.send(ANOMALY, INFORM, {**note, "events": for_anomaly})

    async def handle(self, msg: Message) -> None:
        c = msg.content
        profiling = c["phase"] == "profile"

        if c["type"] == "chunk":
            await self.set_state(
                "working", f"{c['phase']} round, block {c['chunk_id'] + 1}/{c['of']}"
            )

            if profiling or self.kept is None:
                await self._parse(c, msg.reply_with)
            else:
                events, untimed = self.kept[c["chunk_id"]]
                self.kept[c["chunk_id"]] = None
                await self._send_events(c["chunk_id"], len(events), untimed, events, events)

            return

        while self.parsing:
            await self._next_parsed()

        self._stop_pool()

        if profiling:
            self.profile.disorder_s = self.stitcher.disorder
            self.totals = self.stitcher
            self.stitcher = Stitcher(self.drop_debug)
            note = {
                "type": "profile",
                "profile": self.profile,
                "disorder_s": self.profile.disorder_s,
                "windows": len(self.profile.windows),
                "sources": len(self.profile.sources),
            }
            await self.send(SIGNATURES, INFORM, note)
            await self.send(ANOMALY, INFORM, note)
            await self.send(
                COORDINATOR,
                INFORM,
                {"type": "profiled", "events": self.totals.counts["events"]},
                in_reply_to=msg.reply_with,
            )
        else:
            t = self.totals
            done = {"type": "end", **t.counts}
            await self.send(SIGNATURES, INFORM, done)
            await self.send(ANOMALY, INFORM, done)
            await self.stage_done(
                in_reply_to=msg.reply_with,
                **t.counts,
                first_ts=t.first and t.first[1],
                last_ts=t.last and t.last[1],
            )
