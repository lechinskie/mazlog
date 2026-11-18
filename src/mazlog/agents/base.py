from __future__ import annotations

import asyncio
import traceback
from typing import Any

from ..bus import FAILURE, INFORM, Bus, Message

COORDINATOR = "coordinator"
NORMALIZER = "normalizer"
SIGNATURES = "signatures"
ANOMALY = "anomaly"
VERIFIER = "verifier"
RELATOR = "relator"
AGENT_ORDER = [COORDINATOR, NORMALIZER, SIGNATURES, ANOMALY, VERIFIER, RELATOR]


class Agent:
    """An autonomous agent: owns a mailbox, reacts to messages, talks only through the bus."""

    name = "agent"

    def __init__(self, bus: Bus, cfg: dict):
        self.bus = bus
        self.cfg = cfg
        self.inbox = bus.register(self.name)
        self.state = "idle"
        self.stats: dict[str, Any] = {"received": 0, "sent": 0}

    async def set_state(self, state: str, detail: str = "") -> None:
        self.state = state
        await self.bus.emit({"type": "agent_state", "agent": self.name, "state": state,
                             "detail": detail, "stats": dict(self.stats)})

    async def send(self, receiver: str, performative: str, content: dict[str, Any]) -> None:
        self.stats["sent"] += 1
        await self.bus.send(self.name, receiver, performative, content)

    async def run(self) -> None:
        await self.set_state("idle")
        while True:
            msg = await self.inbox.get()
            self.stats["received"] += 1
            await self.set_state("working", f"{msg.performative} from {msg.sender}")
            try:
                await self.handle(msg)
            except asyncio.CancelledError:
                raise
            except Exception as e:  # report and keep the system alive
                await self.set_state("error", str(e))
                if self.name != COORDINATOR:
                    await self.send(COORDINATOR, FAILURE, {
                        "type": "error", "agent": self.name, "error": f"{type(e).__name__}: {e}",
                        "trace": traceback.format_exc(limit=3)})
                continue
            if self.state == "working":
                await self.set_state("idle")

    async def stage_done(self, **info: Any) -> None:
        await self.set_state("done", ", ".join(f"{k}={v}" for k, v in info.items()))
        await self.send(COORDINATOR, INFORM, {"type": "stage_done", "stage": self.name, **info})

    async def handle(self, msg: Message) -> None:  # pragma: no cover - abstract
        raise NotImplementedError
