"""Wire the six agents on a bus and run one analysis."""

from __future__ import annotations

import asyncio
import time
import uuid
from datetime import datetime
from typing import Any

from . import config as config_mod
from .agents import (AGENT_ORDER, AnomalyDetector, Coordinator, Normalizer, Relator, SignatureDetector,
                     Verifier, validate_input)
from .bus import Bus, Observer
from .report import to_json
from .timewindow import restrict

AGENT_INFO = {
    "coordinator": {"title": "1. Coordinator", "role": "Validates input, detects log type, splits into blocks, "
                    "keeps original lines, tracks stages.", "papers": "Hmimou et al. 2025, Task Dispatcher; Le et al. 2026, Log Segmenter"},
    "normalizer": {"title": "2. Normalizer", "role": "Regex parsing into events: ISO 8601 time, severity, IP, "
                   "user, message, line.", "papers": "Le et al. 2026, Header/Body/Tail Formatters; Hmimou et al. 2025, ELK stage"},
    "signatures": {"title": "3. Signature Detector", "role": "Known attack and error patterns, mapped to MITRE ATT&CK.",
                   "papers": "Hmimou et al. 2025, Suricata/RegEx stage; Le et al. 2026, Forensic Security Analysis"},
    "anomaly": {"title": "4. Anomaly Detector", "role": "z-score over time windows and sources.",
                "papers": "Hmimou et al. 2025, Fig. 4"},
    "verifier": {"title": "5. Verifier", "role": "Verbatim evidence, confidence caps, domain isolation, severity alignment.",
                 "papers": "Le et al. 2026, Hallucination Guard"},
    "relator": {"title": "6. Relator", "role": "Correlates findings by entity and time into incidents, decides which are detected, builds the report.",
                "papers": "Hmimou et al. 2025, Contextual Recommendation System; Le et al. 2026, Aggregator and Reporting"},
}


async def analyze(data: bytes | str, filename: str = "input.log", cfg: dict | None = None,
                  observer: Observer | None = None, delay_ms: int = 0,
                  timeout: float = 600, extra_findings=None, time_from: datetime | None = None,
                  time_to: datetime | None = None) -> dict[str, Any]:
    """Run one analysis and return the report as the agents built it.

    The returned report also holds what only mazlog itself needs (epoch times, per-stage counters, the
    settings and the message trace); report.to_json() gives the report that is written to a file.

    observer        async/sync callable receiving every bus event (messages, agent states, report)
    delay_ms        artificial pause per message, for live visualisation
    extra_findings  callable(events) -> findings appended to the Signature agent's output; lets tests and
                    demos feed deliberately wrong findings to the Verifier
    time_from, time_to  analyze only the events inside this window; see timewindow.py
    """
    cfg = config_mod.validate(cfg or {})
    text = validate_input(data, filename, cfg)
    if time_from or time_to:
        text = restrict(text, cfg, time_from, time_to)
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
    report["run"].update(run_id=run_id, elapsed_s=round(elapsed, 4),
                         start_ts=norm.get("first_ts"), end_ts=norm.get("last_ts"))
    report["summary"]["events"] = norm.get("events", 0)
    for key, bound in (("from", time_from), ("to", time_to)):
        if bound:
            report["run"][key] = bound.isoformat()
    report["config"] = cfg
    report["trace"] = bus.trace
    await bus.emit({"type": "report", "report": to_json(report)})
    return report


def analyze_sync(data: bytes | str, filename: str = "input.log", cfg: dict | None = None, **kw) -> dict[str, Any]:
    return asyncio.run(analyze(data, filename, cfg, **kw))
