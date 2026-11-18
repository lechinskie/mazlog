"""3. Signature detector: replaces the Suricata/RegEx stage of Hmimou2025 with mazlog's rules.

Runs every enabled rule whose detector belongs to this agent (see mazlog/rules/ and mazlog/detectors/).
The rules follow Hmimou2025 Fig. 4 (repeated failures, unknown IPs, out-of-hours access, system errors,
known signatures, sudo after failed authentications) and Le2026 Fig. 9-b (confidence tiers, categories,
MITRE ATT&CK mapping); each rule file names its own sources.
"""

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
                findings += self.extra_findings(self.events)
            if findings:
                await self.send(VERIFIER, INFORM, {"type": "findings", "findings": findings})
            await self.send(VERIFIER, INFORM, {"type": "detector_done", "agent": self.name, "count": len(findings)})
            await self.stage_done(findings=len(findings))
