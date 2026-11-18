"""3. Signature detector: runs every enabled rule whose detector belongs to this agent."""

from __future__ import annotations

import asyncio

from .. import config
from ..bus import INFORM, Message
from ..rules import run_rules
from .base import SIGNATURES, VERIFIER, Agent


class SignatureDetector(Agent):
    name = SIGNATURES

    def __init__(self, bus, cfg, extra_findings=None):
        super().__init__(bus, cfg)
        self.extra_findings = extra_findings  # callable(events) -> findings, see pipeline.analyze
        self.events: list[dict] = []

    async def handle(self, msg: Message) -> None:
        c = msg.content
        if c["type"] == "events":
            self.events.extend(c["events"])
            await self.set_state("working", f"{len(self.events)} events buffered")
        elif c["type"] == "end":
            await self.set_state("working", f"matching rules on {len(self.events)} events")
            findings = await asyncio.to_thread(run_rules, self.name, self.events, self.cfg, config.RULES)
            if self.extra_findings:
                findings += self.extra_findings([e.as_dict() for e in self.events[:1]])
            if findings:
                await self.send(VERIFIER, INFORM, {"type": "findings", "findings": findings})
            await self.send(VERIFIER, INFORM, {"type": "detector_done", "agent": self.name, "count": len(findings)})
            await self.stage_done(findings=len(findings))
