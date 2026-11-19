"""2. Normalizer: parses the lines of each block into events and sends them to both detectors.

In the profile round it only measures the events: it builds the profile of the log and sends it to the
detectors. In the detection round it sends the events themselves. A small log is parsed once, in this
process, and its events are kept for the second round. A large one is parsed in both rounds, so that its
events never have to be in memory together, and by worker processes: several blocks are parsed at the
same time and joined in order. In the detection round a worker passes on only the events that a rule of
the receiving detector uses (each rule's `select`), which is most of the saving: few events cross the
process boundary.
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

SMALL_LOG_LINES = 100_000  # up to this size a log is parsed once, without worker processes
MAX_AUTO_WORKERS = 8


def worker_count(cfg: dict) -> int:
    """Worker processes for a large log: the setting, or one per CPU up to MAX_AUTO_WORKERS."""
    n = cfg["normalizer"]["workers"]
    if not n:
        cpus = len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count() or 1
        n = min(cpus, MAX_AUTO_WORKERS)
    return 1 if multiprocessing.current_process().daemon else n  # a daemon process may not have children


@contextmanager
def _no_main_module():
    """While worker processes are started: keep them from running the caller's script again.

    A new process normally imports the main module of its parent. The workers only need this module,
    which they import by name, so the main module is hidden for the moment they are created.
    """
    main = sys.modules.get("__main__")
    sys.modules["__main__"] = types.ModuleType("__main__")
    try:
        yield
    finally:
        if main is not None:
            sys.modules["__main__"] = main


_selectors: dict[str, RuleSet] = {}  # in a worker process of the detection round: the rules of each detector


def _init_selectors(cfg: dict, rules: dict, profile: Profile) -> None:
    _selectors.update({agent: RuleSet(agent, cfg, rules, profile) for agent in (SIGNATURES, ANOMALY)})


def parse_selected(start: int, lines: list[str], year: int, log_type: str, drop_debug: bool, tz: str) -> tuple:
    """Parse a block in a worker process. Returns the block with only its `leading` events, whose time is
    not known here, and the remaining events each detector uses. The first event is always passed on."""
    block = parse_block(start, lines, year, log_type, drop_debug, None, True, tz)
    rest = block.events[block.leading:]
    picked = {agent: rules.select(rest) for agent, rules in _selectors.items()}
    if rest and rest[0] not in picked[SIGNATURES][:1]:
        picked[SIGNATURES].insert(0, rest[0])
    return block._replace(events=block.events[:block.leading]), picked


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
        self.kept: list | None = None  # the blocks of a small log: (events, how many have no time)
        self.workers = worker_count(cfg)
        self.pool: ProcessPoolExecutor | None = None
        self.parsing: deque[tuple] = deque()  # blocks being parsed, in order: (request, its id, result)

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
            context.set_forkserver_preload([__name__])  # workers then start with this module loaded
        self.pool = ProcessPoolExecutor(self.workers, context, initializer, initargs)

    def _stop_pool(self) -> None:
        if self.pool is not None:
            self.pool.shutdown(wait=False, cancel_futures=True)
            self.pool = None

    def _parse_here(self, c: dict) -> Block:
        profiling = c["phase"] == "profile"
        return parse_block(c["start_line"], c["lines"], self.year, c["log_type"], self.drop_debug,
                           self.spec if profiling else None, not profiling or c["total_lines"] <= SMALL_LOG_LINES,
                           self.tz)

    async def _parse(self, c: dict, reply_with: str | None) -> None:
        """Parse a block, here or in a worker process, and pass on the blocks that are ready, in order."""
        profiling = c["phase"] == "profile"
        if c["total_lines"] <= SMALL_LOG_LINES or self.workers == 1:
            await self._join(c, self._parse_here(c))
            return
        args = (c["start_line"], c["lines"], self.year, c["log_type"], self.drop_debug)
        task = (parse_block, *args, self.spec, False, self.tz) if profiling else (parse_selected, *args, self.tz)
        try:
            if self.pool is None:
                # the workers of the detection round know the rules and the profile, to select events
                self._start_pool(*(() if profiling else (_init_selectors, (self.cfg, config.RULES, self.profile))))
            with _no_main_module():
                parsed = asyncio.get_running_loop().run_in_executor(self.pool, *task)
        except (OSError, RuntimeError, ValueError):  # no worker processes here: parse in this process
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
        except BrokenProcessPool:  # the workers died: this block and the later ones are parsed here
            self.workers = 1
            result = self._parse_here(c)
        except Exception as e:
            e.reply_with = reply_with  # the request that failed, not the one being handled
            raise
        await self._join(c, *(result if type(result) is tuple else (result,)))

    async def _join(self, c: dict, block: Block, picked: dict[str, list[Event]] | None = None) -> None:
        """Join a parsed block to the ones before it, then count it (profile round) or send its events.

        `picked` are the events a worker selected for each detector, when it did.
        """
        frames, events = self.stitcher.add(block)
        head = frames + events[:block.leading]  # the only events whose time depends on earlier blocks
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
            await self._send_events(c["chunk_id"], block.count, untimed, head + picked[SIGNATURES],
                                    head + picked[ANOMALY])

    async def _send_events(self, chunk_id: int, parsed: int, untimed: int, for_signatures: list[Event],
                           for_anomaly: list[Event]) -> None:
        """Send the events of a block to the detectors: all of them, or what each one's rules use."""
        note = {"type": "events", "chunk_id": chunk_id, "parsed": parsed, "untimed": untimed}
        await self.send(SIGNATURES, INFORM, {**note, "events": for_signatures})
        await self.send(ANOMALY, INFORM, {**note, "events": for_anomaly})

    async def handle(self, msg: Message) -> None:
        c = msg.content
        profiling = c["phase"] == "profile"
        if c["type"] == "chunk":
            await self.set_state("working", f"{c['phase']} round, block {c['chunk_id'] + 1}/{c['of']}")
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
            note = {"type": "profile", "profile": self.profile, "disorder_s": self.profile.disorder_s,
                    "windows": len(self.profile.windows), "sources": len(self.profile.sources)}
            await self.send(SIGNATURES, INFORM, note)
            await self.send(ANOMALY, INFORM, note)
            await self.send(COORDINATOR, INFORM, {"type": "profiled", "events": self.totals.counts["events"]},
                            in_reply_to=msg.reply_with)
        else:
            t = self.totals
            done = {"type": "end", **t.counts}
            await self.send(SIGNATURES, INFORM, done)
            await self.send(ANOMALY, INFORM, done)
            await self.stage_done(in_reply_to=msg.reply_with, **t.counts,
                                  first_ts=t.first and t.first[1], last_ts=t.last and t.last[1])
