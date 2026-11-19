"""1. Coordinator: validates the input, detects the log type and sends the log in blocks to the Normalizer.

The blocks are sent twice. In the profile round the Normalizer measures the log as a whole (event rates,
sources, response sizes); in the detection round it sends the events to the detectors.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import PurePath
from typing import Any

from ..bus import FAILURE, REQUEST, INFORM, Message
from ..parsers import detect_file_type
from ..source import LogSource
from ..text import plural
from .base import AGENT_ORDER, COORDINATOR, NORMALIZER, VERIFIER, Agent

PHASES = ("profile", "detect")
MAX_BLOCK_LINES = 50_000  # keeps the memory of a run independent of the size of the log


class InputError(ValueError):
    pass


def accepted_name(filename: str, cfg: dict) -> bool:
    """Whether a file of this name may be analyzed, by the allowed extensions."""
    exts = [e.lower() for e in cfg["coordinator"]["allowed_extensions"]]
    if not exts:
        return True
    suffixes = [s.lower() for s in PurePath(filename).suffixes]
    # Many system logs have no extension (access_log, ssl_access_log, secure, messages) or only a
    # rotation number (access_log.1); those are accepted and judged by content (binary check below).
    return all(s[1:].isdigit() for s in suffixes) or any(s in exts for s in suffixes)


def validate_input(data: bytes | str | os.PathLike, filename: str, cfg: dict) -> LogSource:
    """Check the input and return it as a scanned LogSource. `data` is the log itself, or the path of a file."""
    c = cfg["coordinator"]
    source = LogSource(data)
    if source.size == 0:
        raise InputError("the log is empty")
    if source.size > c["max_file_mb"] * 1024 * 1024:
        raise InputError(f"the file is larger than {c['max_file_mb']:g} MB")
    if filename and not accepted_name(filename, cfg):
        exts = ", ".join(e.lower() for e in c["allowed_extensions"])
        raise InputError(f"unsupported extension for '{filename}' (accepted: {exts})")
    if b"\x00" in source.start(8192):
        raise InputError("the file looks binary, not a text log")
    source.scan()
    return source


def block_size(lines: int, cfg: dict) -> int:
    """Lines per block: the configured size, more for a large log so that it has at most `max_chunks`
    blocks, but never more than MAX_BLOCK_LINES unless the configured size says so."""
    c = cfg["coordinator"]
    return max(c["chunk_size"], min(-(-lines // c["max_chunks"]), MAX_BLOCK_LINES))


class Coordinator(Agent):
    name = COORDINATOR

    def __init__(self, bus, cfg):
        super().__init__(bus, cfg)
        self.result: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self.stages_done: dict[str, Any] = {}
        self.meta: dict[str, Any] = {}

    async def start(self, source: LogSource, filename: str, log_type: str | None = None) -> None:
        await self.set_state("working", "validating input")
        lines = len(source)
        log_type = log_type or detect_file_type(source.head(200))
        size = block_size(lines, self.cfg)
        chunks = -(-lines // size)
        self.meta = {"filename": filename, "lines": lines, "log_type": log_type, "chunks": chunks, "chunk_size": size}
        await self.bus.emit({"type": "run_meta", **self.meta})
        # The Verifier checks evidence against the original lines, which it reads from the source.
        await self.send(VERIFIER, INFORM, {"type": "original_lines", "lines": source})
        for phase in PHASES:
            i = 0
            for block in source.blocks(size):
                await self.send(NORMALIZER, REQUEST, {
                    "type": "chunk", "phase": phase, "chunk_id": i, "of": chunks, "start_line": i * size + 1,
                    "log_type": log_type, "total_lines": lines, "lines": block}, reply_with=f"{phase}-{i}")
                i += 1
            await self.send(NORMALIZER, REQUEST, {"type": "end", "phase": phase, "chunks": chunks},
                            reply_with=f"{phase}-end")
            await self.set_state("waiting", f"{plural(chunks, 'block')} dispatched, {phase} round")

    async def handle(self, msg: Message) -> None:
        c = msg.content
        if msg.performative == FAILURE:
            if not self.result.done():
                self.result.set_exception(RuntimeError(f"{c.get('agent')}: {c.get('error')}"))
            await self.set_state("error", c.get("error", ""))
            return
        if c.get("type") == "stage_done":
            self.stages_done[c["stage"]] = {k: v for k, v in c.items() if k not in ("type", "stage")}
            await self.set_state("waiting", f"{len(self.stages_done)}/{len(AGENT_ORDER) - 1} stages done")
        elif c.get("type") == "report":
            report = c["report"]
            report["run"] = {**self.meta, "stages": self.stages_done}
            if not self.result.done():
                self.result.set_result(report)
            await self.set_state("done", "report delivered")
