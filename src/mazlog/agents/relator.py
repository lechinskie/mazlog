"""6. Relator: correlates the verified findings into incidents and builds the report (see correlation.py)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from ..bus import INFORM, Message
from ..correlation import correlate, summary
from .base import COORDINATOR, RELATOR, Agent


class Relator(Agent):
    name = RELATOR

    async def handle(self, msg: Message) -> None:
        c = msg.content
        if c["type"] != "verified":
            return
        findings, audit = c["findings"], c["audit"]
        await self.set_state("working", f"correlating {len(findings)} findings")
        incidents, other = await asyncio.to_thread(correlate, findings, self.cfg)
        report = {
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "summary": summary(audit, incidents, other),
            "incidents": incidents,
            "other_activity": other,
            "audit": audit,
        }
        await self.stage_done(incidents=len(incidents), other_activity=len(other))
        await self.send(COORDINATOR, INFORM, {"type": "report", "report": report})
