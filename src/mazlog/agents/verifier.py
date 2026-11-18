"""5. Verifier: audits every finding (the Hallucination Guard of Le et al. 2026, Fig. 13).

Rejects findings whose evidence is missing or not verbatim, or that leave the agent's domain;
lowers overconfident scores and misaligned severities instead of rejecting them.
"""

from __future__ import annotations

from ..bus import INFORM, Message
from ..governance import audit_finding
from ..source import LogSource
from .base import ANOMALY, RELATOR, SIGNATURES, VERIFIER, Agent


class Verifier(Agent):
    name = VERIFIER
    detectors = (SIGNATURES, ANOMALY)

    def __init__(self, bus, cfg):
        super().__init__(bus, cfg)
        self.originals: LogSource | list[str] = []  # original line i is originals[i - 1]
        self.done: set[str] = set()
        # per detector, in the order it sent them: (finding, audit record)
        self.audited: dict[str, list[tuple[dict, dict]]] = {d: [] for d in self.detectors}

    async def handle(self, msg: Message) -> None:
        c = msg.content
        if c["type"] == "original_lines":
            self.originals = c["lines"]
        elif c["type"] == "findings":
            for f in c["findings"]:
                rec = audit_finding(f, self.originals, self.cfg)
                f["audit"] = {"status": rec["status"], "reasons": rec["reasons"]}
                self.audited[msg.sender].append((f, rec))
                await self.set_state("working", f"{f['id']}: {rec['status']}")
        elif c["type"] == "detector_done":
            self.done.add(c["agent"])
            if self.done >= set(self.detectors):
                audited = [pair for d in self.detectors for pair in self.audited[d]]
                audit = [rec for _, rec in audited]
                accepted = [f for f, rec in audited if rec["status"] != "FAIL"]
                counts = {s: sum(1 for r in audit if r["status"] == s) for s in ("PASS", "CORRECTED", "FAIL")}
                await self.send(RELATOR, INFORM, {"type": "verified", "findings": accepted, "audit": audit})
                await self.stage_done(**{k.lower(): v for k, v in counts.items()})
