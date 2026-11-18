"""3. Signature detector: runs every enabled rule whose detector belongs to this agent."""

from __future__ import annotations

import asyncio

from .. import config
from ..bus import INFORM, Message
from ..rules import RuleSet
from .base import SIGNATURES, VERIFIER, Agent


class SignatureDetector(Agent):
    name = SIGNATURES
    inbox_size = 2

    def __init__(self, bus, cfg, extra_findings=None):
        super().__init__(bus, cfg)
        self.extra_findings = extra_findings  # callable(events) -> findings, see pipeline.analyze
        self.rules: RuleSet | None = None
        self.first_event: list[dict] = []
        self.seen = 0

    async def handle(self, msg: Message) -> None:
        c = msg.content
        if c["type"] == "profile":
            self.rules = RuleSet(self.name, self.cfg, config.RULES, c["profile"])
        elif c["type"] == "events":
            if c["events"] and not self.first_event:
                self.first_event = [c["events"][0].as_dict()]
            self.seen += len(c["events"])
            await self.set_state("working", f"matching rules, {self.seen} events so far")
            self.rules.feed(c["events"])
        elif c["type"] == "end":
            findings = self.rules.finish()
            if self.extra_findings:
                findings += self.extra_findings(self.first_event)
            if findings:
                await self.send(VERIFIER, INFORM, {"type": "findings", "findings": findings})
            await self.send(VERIFIER, INFORM, {"type": "detector_done", "agent": self.name, "count": len(findings)})
            await self.stage_done(findings=len(findings))
