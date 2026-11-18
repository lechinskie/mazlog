"""FIPA-ACL style messages and an asyncio message bus.

Performatives used (FIPA-ACL subset): REQUEST, INFORM, FAILURE.
Every message is observable, so the UI can draw the conversation live.
"""

from __future__ import annotations

import asyncio
import itertools
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

REQUEST = "REQUEST"
INFORM = "INFORM"
FAILURE = "FAILURE"
PERFORMATIVES = {REQUEST, INFORM, FAILURE}

_ids = itertools.count(1)


@dataclass
class Message:
    sender: str
    receiver: str
    performative: str
    content: dict[str, Any]
    conversation_id: str
    id: int = field(default_factory=lambda: next(_ids))
    ts: float = field(default_factory=time.time)

    def brief(self) -> dict[str, Any]:
        """Message header plus a size-bounded view of the content (for tracing)."""
        return {
            "id": self.id,
            "ts": self.ts,
            "sender": self.sender,
            "receiver": self.receiver,
            "performative": self.performative,
            "conversation_id": self.conversation_id,
            "content": _summarize(self.content),
        }


def _summarize(v: Any, depth: int = 0) -> Any:
    if isinstance(v, dict):
        if depth >= 2:
            return f"{{{len(v)} keys}}"
        return {k: _summarize(x, depth + 1) for k, x in v.items()}
    if isinstance(v, list):
        return f"[{len(v)} items]" if len(v) > 3 or depth >= 1 else [_summarize(x, depth + 1) for x in v]
    if isinstance(v, str) and len(v) > 160:
        return v[:157] + "..."
    return v


Observer = Callable[[dict[str, Any]], Awaitable[None] | None]


class Bus:
    """Point-to-point mailboxes, one asyncio.Queue per agent."""

    def __init__(self, conversation_id: str, observer: Observer | None = None, delay_ms: int = 0):
        self.conversation_id = conversation_id
        self.mailboxes: dict[str, asyncio.Queue[Message]] = {}
        self.observer = observer
        self.delay = max(0, delay_ms) / 1000.0
        self.trace: list[dict[str, Any]] = []

    def register(self, name: str) -> asyncio.Queue[Message]:
        q: asyncio.Queue[Message] = asyncio.Queue()
        self.mailboxes[name] = q
        return q

    async def emit(self, event: dict[str, Any]) -> None:
        if self.observer is None:
            return
        r = self.observer(event)
        if asyncio.iscoroutine(r):
            await r

    async def send(self, sender: str, receiver: str, performative: str, content: dict[str, Any]) -> Message:
        if performative not in PERFORMATIVES:
            raise ValueError(f"unknown performative {performative}")
        if receiver not in self.mailboxes:
            raise KeyError(f"unknown agent {receiver}")
        msg = Message(sender, receiver, performative, content, self.conversation_id)
        brief = msg.brief()
        self.trace.append(brief)
        await self.emit({"type": "message", "message": brief})
        if self.delay:
            await asyncio.sleep(self.delay)
        await self.mailboxes[receiver].put(msg)
        return msg
