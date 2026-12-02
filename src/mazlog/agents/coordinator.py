"""1. Coordinator: validates the input and sends the log in blocks to the Normalizer, twice.

In the profile round the Normalizer measures the log; in the detection round it feeds the detectors.
"""

from __future__ import annotations

import asyncio
import math
import os
from pathlib import PurePath
from typing import Any

from ..bus import FAILURE, INFORM, REQUEST, Message
from ..parsers import detect_file_type
from ..source import LogSource
from ..text import plural
from .base import AGENT_ORDER, COORDINATOR, NORMALIZER, VERIFIER, Agent

PHASES = ("profile", "detect")
MAX_BLOCK_LINES = 50_000


class InputError(ValueError):
    pass


def accepted_name(filename: str, cfg: dict) -> bool:
    exts = [e.lower() for e in cfg["coordinator"]["allowed_extensions"]]
    if not exts:
        return True

    suffixes = [s.lower() for s in PurePath(filename).suffixes]
    # no extension (access_log) or only a rotation number (access_log.1) is accepted
    return all(s[1:].isdigit() for s in suffixes) or any(s in exts for s in suffixes)


def validate_input(data: bytes | str | os.PathLike, filename: str, cfg: dict) -> LogSource:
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
    c = cfg["coordinator"]
    for_max_chunks = math.ceil(lines / c["max_chunks"])
    return max(c["chunk_size"], min(for_max_chunks, MAX_BLOCK_LINES))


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
        chunks = math.ceil(lines / size)
        self.meta = {
            "filename": filename,
            "lines": lines,
            "log_type": log_type,
            "chunks": chunks,
            "chunk_size": size,
        }
        await self.bus.emit({"type": "run_meta", **self.meta})
        await self.send(VERIFIER, INFORM, {"type": "original_lines", "lines": source})

        for phase in PHASES:
            for i, block in enumerate(source.blocks(size)):
                await self.send(
                    NORMALIZER,
                    REQUEST,
                    {
                        "type": "chunk",
                        "phase": phase,
                        "chunk_id": i,
                        "of": chunks,
                        "start_line": i * size + 1,
                        "log_type": log_type,
                        "total_lines": lines,
                        "lines": block,
                    },
                    reply_with=f"{phase}-{i}",
                )

            await self.send(
                NORMALIZER,
                REQUEST,
                {"type": "end", "phase": phase, "chunks": chunks},
                reply_with=f"{phase}-end",
            )
            await self.set_state("waiting", f"{plural(chunks, 'block')} dispatched, {phase} round")

    async def handle(self, msg: Message) -> None:
        c = msg.content

        if msg.performative == FAILURE:
            if not self.result.done():
                self.result.set_exception(RuntimeError(f"{c.get('agent')}: {c.get('error')}"))

            await self.set_state("error", c.get("error", ""))
            return

        if c.get("type") == "stage_done":
            self.stages_done[c["stage"]] = {
                k: v for k, v in c.items() if k not in ("type", "stage")
            }
            await self.set_state(
                "waiting", f"{len(self.stages_done)}/{len(AGENT_ORDER) - 1} stages done"
            )
        elif c.get("type") == "report":
            report = c["report"]
            report["run"] = {**self.meta, "stages": self.stages_done}

            if not self.result.done():
                self.result.set_result(report)

            await self.set_state("done", "report delivered")
