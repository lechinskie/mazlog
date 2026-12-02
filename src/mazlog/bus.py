"""FIPA-ACL messages and an asyncio message bus.

One analysis is one conversation. The Coordinator's REQUESTs to the Normalizer follow the FIPA
Request protocol (reply_with / in_reply_to); the other messages are plain INFORMs.
"""

from __future__ import annotations

import asyncio
import itertools
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any

REQUEST = "REQUEST"
INFORM = "INFORM"
FAILURE = "FAILURE"
PERFORMATIVES = {REQUEST, INFORM, FAILURE}
LANGUAGE = "json"
ONTOLOGY = "mazlog-log-analysis"
FIPA_REQUEST = "fipa-request"

_ids = itertools.count(1)


@dataclass
class Message:
    sender: str
    receiver: str
    performative: str
    content: dict[str, Any]
    conversation_id: str
    protocol: str | None = None
    reply_with: str | None = None
    in_reply_to: str | None = None
    language: str = LANGUAGE
    ontology: str = ONTOLOGY
    id: int = field(default_factory=lambda: next(_ids))
    ts: float = field(default_factory=time.time)

    def brief(self) -> dict[str, Any]:
        """The message parameters plus a size-bounded view of the content (for tracing)."""
        return {
            "id": self.id,
            "ts": self.ts,
            "performative": self.performative,
            "sender": self.sender,
            "receiver": self.receiver,
            "language": self.language,
            "ontology": self.ontology,
            "protocol": self.protocol,
            "conversation_id": self.conversation_id,
            "reply_with": self.reply_with,
            "in_reply_to": self.in_reply_to,
            "content": _summarize(self.content),
        }


def _summarize(v: Any, depth: int = 0) -> Any:
    if isinstance(v, dict):
        if depth >= 2:
            return f"{{{len(v)} keys}}"

        return {k: _summarize(x, depth + 1) for k, x in v.items()}

    if isinstance(v, list):
        return (
            f"[{len(v)} items]"
            if len(v) > 3 or depth >= 1
            else [_summarize(x, depth + 1) for x in v]
        )

    if isinstance(v, str):
        return v[:157] + "..." if len(v) > 160 else v
    if v is None or isinstance(v, (bool, int, float)):
        return v

    return f"[{len(v)} items]" if hasattr(v, "__len__") else type(v).__name__


Observer = Callable[[dict[str, Any]], Awaitable[None] | None]


class Bus:
    """Point-to-point mailboxes, one asyncio.Queue per agent. Sending to a full mailbox waits."""

    def __init__(self, conversation_id: str, observer: Observer | None = None, delay_ms: int = 0):
        self.conversation_id = conversation_id
        self.mailboxes: dict[str, asyncio.Queue[Message]] = {}
        self.observer = observer
        self.delay = max(0, delay_ms) / 1000.0
        self.trace: list[dict[str, Any]] = []

    def register(self, name: str, maxsize: int = 0) -> asyncio.Queue[Message]:
        q: asyncio.Queue[Message] = asyncio.Queue(maxsize)
        self.mailboxes[name] = q
        return q

    async def emit(self, event: dict[str, Any]) -> None:
        if self.observer is None:
            return

        r = self.observer(event)
        if asyncio.iscoroutine(r):
            await r

    async def send(
        self,
        sender: str,
        receiver: str,
        performative: str,
        content: dict[str, Any],
        *,
        protocol: str | None = None,
        reply_with: str | None = None,
        in_reply_to: str | None = None,
    ) -> Message:
        if performative not in PERFORMATIVES:
            raise ValueError(f"unknown performative {performative}")
        if receiver not in self.mailboxes:
            raise KeyError(f"unknown agent {receiver}")

        msg = Message(
            sender,
            receiver,
            performative,
            content,
            self.conversation_id,
            protocol,
            reply_with,
            in_reply_to,
        )
        brief = msg.brief()
        self.trace.append(brief)
        await self.emit({"type": "message", "message": brief})

        if self.delay:
            await asyncio.sleep(self.delay)

        await self.mailboxes[receiver].put(msg)
        return msg
