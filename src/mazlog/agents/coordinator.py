"""1. Coordinator: validates the input, detects the log type and sends the log in blocks to the Normalizer."""

from __future__ import annotations

import asyncio
from pathlib import PurePath
from typing import Any

from ..bus import FAILURE, INFORM, REQUEST, Message
from ..parsers import detect_file_type
from .base import AGENT_ORDER, COORDINATOR, NORMALIZER, VERIFIER, Agent


class InputError(ValueError):
    pass


def validate_input(data: bytes | str, filename: str, cfg: dict) -> str:
    c = cfg["coordinator"]
    raw = data.encode() if isinstance(data, str) else data
    if len(raw) == 0:
        raise InputError("The log is empty.")
    if len(raw) > c["max_file_mb"] * 1024 * 1024:
        raise InputError(f"File is larger than {c['max_file_mb']} MB.")
    exts = [e.lower() for e in c["allowed_extensions"]]
    if exts and filename:
        suffixes = [s.lower() for s in PurePath(filename).suffixes]
        # Many system logs have no extension (access_log, ssl_access_log, secure, messages) or only a
        # rotation number (access_log.1); those are accepted and judged by content (binary check below).
        named_by_content = all(s[1:].isdigit() for s in suffixes)
        if not named_by_content and not any(s in exts for s in suffixes):
            raise InputError(f"Unsupported extension for '{filename}'. Accepted: {', '.join(exts)}")
    if b"\x00" in raw[:8192]:
        raise InputError("The file looks binary, not a text log.")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


class Coordinator(Agent):
    name = COORDINATOR

    def __init__(self, bus, cfg):
        super().__init__(bus, cfg)
        self.result: asyncio.Future[dict[str, Any]] = asyncio.get_running_loop().create_future()
        self.stages_done: dict[str, Any] = {}
        self.meta: dict[str, Any] = {}

    async def start(self, text: str, filename: str) -> None:
        await self.set_state("working", "validating input")
        lines = text.splitlines()
        log_type = detect_file_type(lines)
        c = self.cfg["coordinator"]
        # Large files: grow the block so the conversation stays at most `max_chunks` blocks long.
        size = max(c["chunk_size"], -(-len(lines) // c["max_chunks"]))
        chunks = [lines[i:i + size] for i in range(0, len(lines), size)]
        self.meta = {"filename": filename, "lines": len(lines), "log_type": log_type, "chunks": len(chunks),
                     "chunk_size": size}
        await self.bus.emit({"type": "run_meta", **self.meta})
        # Keep the original lines for the Verifier (verbatim check).
        await self.send(VERIFIER, INFORM, {"type": "original_lines", "lines": lines})
        for i, chunk in enumerate(chunks):
            await self.send(NORMALIZER, REQUEST, {
                "type": "chunk", "chunk_id": i, "of": len(chunks), "start_line": i * size + 1,
                "log_type": log_type, "lines": chunk}, reply_with=f"chunk-{i}")
        await self.send(NORMALIZER, REQUEST, {"type": "end", "chunks": len(chunks)}, reply_with="end")
        await self.set_state("waiting", f"{len(chunks)} block(s) dispatched")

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
