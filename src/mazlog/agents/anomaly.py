"""4. Anomaly detector: runs the statistical rules on the events that have a timestamp."""

from __future__ import annotations

from .. import config
from ..bus import INFORM, Message
from ..rules import RuleSet
from .base import ANOMALY, VERIFIER, Agent


class AnomalyDetector(Agent):
    name = ANOMALY
    inbox_size = 2

    def __init__(self, bus, cfg):
        super().__init__(bus, cfg)
        self.rules: RuleSet | None = None
        self.seen = 0

    async def handle(self, msg: Message) -> None:
        c = msg.content
        if c["type"] == "profile":
            self.rules = RuleSet(self.name, self.cfg, config.RULES, c["profile"])
        elif c["type"] == "events":
            events = c["events"]

            if c["untimed"]:
                events = [e for e in events if e.epoch is not None]

            self.seen += len(events)
            await self.set_state("working", f"{self.seen} events in windows")
            self.rules.feed(events)
        elif c["type"] == "end":
            findings = self.rules.finish()
            if findings:
                await self.send(VERIFIER, INFORM, {"type": "findings", "findings": findings})

            await self.send(
                VERIFIER,
                INFORM,
                {"type": "detector_done", "agent": self.name, "count": len(findings)},
            )
            await self.stage_done(findings=len(findings))
