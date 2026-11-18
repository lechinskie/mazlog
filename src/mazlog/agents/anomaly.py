"""4. Anomaly detector: simple statistics for behaviour no signature covers.

Hmimou2025 Fig. 4: "detects unusual patterns over time (high frequency of events in a short space of
time...)". Runs the rules whose detector belongs to this agent (mazlog/detectors/anomaly.py) on the events
that have a timestamp.
"""

from __future__ import annotations

import asyncio

from .. import config
from ..bus import INFORM, Message
from ..rules import run_rules
from .base import ANOMALY, VERIFIER, Agent


class AnomalyDetector(Agent):
    name = ANOMALY

    def __init__(self, bus, cfg):
        super().__init__(bus, cfg)
        self.events: list[dict] = []

    async def handle(self, msg: Message) -> None:
        c = msg.content
        if c["type"] == "events":
            self.events.extend(e for e in c["events"] if e.get("epoch") is not None)
            await self.set_state("working", f"{len(self.events)} events in windows")
        elif c["type"] == "end":
            await self.set_state("working", f"z-scores over {len(self.events)} events")
            findings = []
            if self.cfg["anomaly"]["enabled"]:
                findings = await asyncio.to_thread(run_rules, self.name, self.events, self.cfg, config.RULES)
            if findings:
                await self.send(VERIFIER, INFORM, {"type": "findings", "findings": findings})
            await self.send(VERIFIER, INFORM, {"type": "detector_done", "agent": self.name, "count": len(findings)})
            await self.stage_done(findings=len(findings))
