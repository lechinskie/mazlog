from __future__ import annotations

import asyncio
import traceback
from typing import Any

from ..bus import FAILURE, FIPA_REQUEST, INFORM, Bus, Message

COORDINATOR = "coordinator"
NORMALIZER = "normalizer"
SIGNATURES = "signatures"
ANOMALY = "anomaly"
VERIFIER = "verifier"
RELATOR = "relator"
AGENT_ORDER = [COORDINATOR, NORMALIZER, SIGNATURES, ANOMALY, VERIFIER, RELATOR]


class Agent:
    """Owns a mailbox, reacts to messages, talks only through the bus."""

    name = "agent"
    inbox_size = 0  # 0 = unbounded

    def __init__(self, bus: Bus, cfg: dict):
        self.bus = bus
        self.cfg = cfg
        self.inbox = bus.register(self.name, self.inbox_size)
        self.state = "idle"
        self.stats: dict[str, Any] = {"received": 0, "sent": 0}

    async def set_state(self, state: str, detail: str = "") -> None:
        self.state = state
        await self.bus.emit(
            {
                "type": "agent_state",
                "agent": self.name,
                "state": state,
                "detail": detail,
                "stats": dict(self.stats),
            }
        )

    async def send(
        self,
        receiver: str,
        performative: str,
        content: dict[str, Any],
        *,
        reply_with: str | None = None,
        in_reply_to: str | None = None,
    ) -> None:
        self.stats["sent"] += 1
        protocol = FIPA_REQUEST if reply_with or in_reply_to else None
        await self.bus.send(
            self.name,
            receiver,
            performative,
            content,
            protocol=protocol,
            reply_with=reply_with,
            in_reply_to=in_reply_to,
        )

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
            except Exception as e:
                await self.set_state("error", str(e))

                if self.name != COORDINATOR:
                    await self.send(
                        COORDINATOR,
                        FAILURE,
                        {
                            "type": "error",
                            "agent": self.name,
                            "error": f"{type(e).__name__}: {e}",
                            "trace": traceback.format_exc(limit=3),
                        },
                        in_reply_to=getattr(e, "reply_with", msg.reply_with),
                    )

                continue

            if self.state == "working":
                await self.set_state("idle")

    async def stage_done(self, in_reply_to: str | None = None, **info: Any) -> None:
        await self.set_state("done", ", ".join(f"{k}={v}" for k, v in info.items()))
        await self.send(
            COORDINATOR,
            INFORM,
            {"type": "stage_done", "stage": self.name, **info},
            in_reply_to=in_reply_to,
        )

    async def handle(self, msg: Message) -> None:
        raise NotImplementedError
