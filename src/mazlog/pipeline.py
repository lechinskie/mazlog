"""Wire the six agents on a bus and run one analysis."""

from __future__ import annotations

import asyncio
import time
import uuid
from typing import Any

from . import config as config_mod
from .agents import (AGENT_ORDER, AnomalyDetector, Coordinator, Normalizer, Relator, SignatureDetector,
                     Verifier, validate_input)
from .bus import Bus, Observer
from .report import to_markdown

AGENT_INFO = {
    "coordinator": {"title": "1. Coordinator", "role": "Validates input, detects log type, splits into blocks, "
                    "keeps original lines, tracks stages.", "papers": "Hmimou2025 Task Dispatcher; Le2026 Log Segmenter"},
    "normalizer": {"title": "2. Normalizer", "role": "Regex parsing into events: ISO 8601 time, severity, IP, "
                   "user, message, line.", "papers": "Le2026 Header/Body/Tail Formatters; Hmimou2025 ELK stage"},
    "signatures": {"title": "3. Signature Detector", "role": "Known attack and error patterns, mapped to MITRE ATT&CK.",
                   "papers": "Hmimou2025 Suricata/RegEx stage; Le2026 Forensic Security Analysis"},
    "anomaly": {"title": "4. Anomaly Detector", "role": "z-score over time windows and sources.",
                "papers": "Hmimou2025 'unusual patterns over time'"},
    "verifier": {"title": "5. Verifier", "role": "Verbatim evidence, confidence caps, domain isolation, severity alignment.",
                 "papers": "Le2026 Hallucination Guard"},
    "relator": {"title": "6. Relator", "role": "Correlates by entity and time, Incident_Detected, report.",
                "papers": "Hmimou2025 Contextual Recommendation System; Le2026 Aggregator + Reporting"},
}


async def analyze(data: bytes | str, filename: str = "input.log", cfg: dict | None = None,
                  observer: Observer | None = None, delay_ms: int = 0,
                  timeout: float = 600, extra_findings=None) -> dict[str, Any]:
    """Run one analysis.

    observer        async/sync callable receiving every bus event (messages, agent states, report)
    delay_ms        artificial pause per message, for live visualisation
    extra_findings  callable(events) -> findings appended to the Signature agent's output; lets tests and
                    demos feed deliberately wrong findings to the Verifier
    """
    cfg = config_mod.validate(cfg or {})
    text = validate_input(data, filename, cfg)
    run_id = uuid.uuid4().hex[:8]
    bus = Bus(run_id, observer, delay_ms)
    coordinator = Coordinator(bus, cfg)
    agents = [coordinator, Normalizer(bus, cfg), SignatureDetector(bus, cfg, extra_findings), AnomalyDetector(bus, cfg),
              Verifier(bus, cfg), Relator(bus, cfg)]
    assert [a.name for a in agents] == AGENT_ORDER
    t0 = time.perf_counter()
    await bus.emit({"type": "run_start", "run_id": run_id, "agents": AGENT_ORDER})
    tasks = [asyncio.create_task(a.run(), name=a.name) for a in agents]
    try:
        await asyncio.sleep(0)  # let agents publish their initial state
        await coordinator.start(text, filename)
        report = await asyncio.wait_for(coordinator.result, timeout)
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    elapsed = time.perf_counter() - t0
    norm = report["run"]["stages"].get("normalizer", {})
    report["run"].update(run_id=run_id, elapsed_s=round(elapsed, 4), messages=len(bus.trace),
                         start_ts=norm.get("first_ts"), end_ts=norm.get("last_ts"))
    report["summary"].update(lines=report["run"]["lines"], events=norm.get("events", 0))
    report["config"] = cfg
    report["trace"] = bus.trace
    report["markdown"] = to_markdown(report)
    await bus.emit({"type": "report", "report": report})
    return report


def analyze_sync(data: bytes | str, filename: str = "input.log", cfg: dict | None = None, **kw) -> dict[str, Any]:
    return asyncio.run(analyze(data, filename, cfg, **kw))
