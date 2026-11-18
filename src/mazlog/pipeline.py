"""Wire the six agents on a bus and run one analysis."""

from __future__ import annotations

import asyncio
import os
import time
import uuid
from typing import Any

from . import config as config_mod
from .agents import (AGENT_ORDER, AnomalyDetector, Coordinator, Normalizer, Relator, SignatureDetector,
                     Verifier, validate_input)
from .bus import Bus, Observer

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


async def analyze(data: bytes | str | os.PathLike, filename: str | None = None, cfg: dict | None = None,
                  observer: Observer | None = None, delay_ms: int = 0,
                  timeout: float = 600, extra_findings=None) -> dict[str, Any]:
    """Run one analysis.

    data            the log: the path of a file (a pathlib.Path), or its content as bytes or str. A file is
                    read piece by piece, so it may be larger than memory
    filename        the name to report and to check the extension of; by default the name of the file
    observer        async/sync callable receiving every bus event (messages, agent states, report)
    delay_ms        artificial pause per message, for live visualisation
    extra_findings  callable(events) -> findings appended to the Signature agent's output, where events
                    holds the first event of the log as a dict; lets tests and demos feed deliberately
                    wrong findings to the Verifier
    """
    cfg = config_mod.validate(cfg or {})
    if filename is None:
        filename = "input.log" if isinstance(data, (bytes, str)) else os.path.basename(data)
    source = await asyncio.to_thread(validate_input, data, filename, cfg)
    run_id = uuid.uuid4().hex[:8]
    bus = Bus(run_id, observer, delay_ms)
    coordinator = Coordinator(bus, cfg)
    agents = [coordinator, Normalizer(bus, cfg), SignatureDetector(bus, cfg, extra_findings), AnomalyDetector(bus, cfg),
              Verifier(bus, cfg), Relator(bus, cfg)]
    assert [a.name for a in agents] == AGENT_ORDER
    t0 = time.perf_counter()
    await bus.emit({"type": "run_start", "run_id": run_id, "agents": AGENT_ORDER})
    tasks = [asyncio.create_task(a.run(), name=a.name) for a in agents]

    async def dispatch() -> None:
        try:
            await coordinator.start(source, filename)
        except Exception as e:  # e.g. the file became unreadable
            if not coordinator.result.done():
                coordinator.result.set_exception(e)

    try:
        await asyncio.sleep(0)  # let agents publish their initial state
        tasks.append(asyncio.create_task(dispatch(), name="dispatch"))
        report = await asyncio.wait_for(coordinator.result, timeout)
    finally:
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        source.close()
    elapsed = time.perf_counter() - t0
    norm = report["run"]["stages"].get("normalizer", {})
    report["run"].update(run_id=run_id, elapsed_s=round(elapsed, 4), messages=len(bus.trace),
                         start_ts=norm.get("first_ts"), end_ts=norm.get("last_ts"))
    report["summary"].update(lines=report["run"]["lines"], events=norm.get("events", 0))
    report["config"] = cfg
    report["trace"] = bus.trace
    await bus.emit({"type": "report", "report": report})
    return report


def analyze_sync(data: bytes | str | os.PathLike, filename: str | None = None, cfg: dict | None = None,
                 **kw) -> dict[str, Any]:
    return asyncio.run(analyze(data, filename, cfg, **kw))
