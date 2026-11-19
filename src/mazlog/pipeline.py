"""Wire the six agents on a bus and run one analysis; correlate the analyses of several logs."""

from __future__ import annotations

import asyncio
import os
import time
import uuid
from datetime import datetime
from typing import Any

from . import config as config_mod
from .agents import (AGENT_ORDER, AnomalyDetector, Coordinator, Normalizer, Relator, SignatureDetector,
                     Verifier, validate_input)
from .bus import Bus, Observer
from .correlation import combine
from .report import to_json
from .parsers import detect_file_type, written_year
from .source import LogSource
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


async def analyze(data: bytes | str | os.PathLike, filename: str | None = None, cfg: dict | None = None,
                  observer: Observer | None = None, delay_ms: int = 0,
                  timeout: float = 600, extra_findings=None, time_from: datetime | None = None,
                  time_to: datetime | None = None) -> dict[str, Any]:
    """Run one analysis and return the report as the agents built it.

    The returned report also holds what only mazlog itself needs (epoch times, per-stage counters, the
    settings and the message trace); report.to_json() gives the report that is written to a file.

    data            the log: the path of a file (a pathlib.Path), or its content as bytes or str. A file is
                    read piece by piece, so it may be larger than memory
    filename        the name to report and to check the extension of; by default the name of the file
    observer        async/sync callable receiving every bus event (messages, agent states, report)
    delay_ms        artificial pause per message, for live visualisation
    extra_findings  callable(events) -> findings appended to the Signature agent's output, where events
                    holds the first event of the log as a dict; lets tests and demos feed deliberately
                    wrong findings to the Verifier
    time_from, time_to  analyze only the events inside this window; see timewindow.py
    """
    cfg = config_mod.validate(cfg or {})
    if filename is None:
        filename = "input.log" if isinstance(data, (bytes, str)) else os.path.basename(data)
    source = await asyncio.to_thread(validate_input, data, filename, cfg)
    windowed = bool(time_from or time_to)
    log_type = None
    if windowed:
        # the type is detected on the whole log: the window may start far into it
        log_type = detect_file_type(source.head(200))
        original = source
        try:
            source = await asyncio.to_thread(restrict, original, cfg, time_from, time_to)
        finally:
            original.close()
    try:
        return await _run(source, filename, cfg, observer, delay_ms, timeout, extra_findings, time_from, time_to,
                          log_type)
    finally:
        source.close()
        if windowed:
            source.path.unlink(missing_ok=True)


async def _run(source: LogSource, filename: str, cfg: dict, observer: Observer | None, delay_ms: int,
               timeout: float, extra_findings, time_from: datetime | None, time_to: datetime | None,
               log_type: str | None) -> dict[str, Any]:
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
            await coordinator.start(source, filename, log_type)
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


def analyze_sync(data: bytes | str | os.PathLike, filename: str | None = None, cfg: dict | None = None,
                 **kw) -> dict[str, Any]:
    return asyncio.run(analyze(data, filename, cfg, **kw))


def with_common_year(cfg: dict, paths: list[os.PathLike]) -> dict:
    """The settings for logs that are analyzed together. Classic syslog times have no year: unless
    normalizer.default_year gives one, it is the year the other logs write."""
    if cfg["normalizer"]["default_year"]:
        return cfg
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as f:
            year = written_year([line.rstrip("\r\n") for _, line in zip(range(200), f)])
        if year:
            return {**cfg, "normalizer": {**cfg["normalizer"], "default_year": year}}
    return cfg


def correlate_sync(paths: list[os.PathLike], cfg: dict | None = None, **kw) -> dict[str, Any]:
    """Analyze several logs of the same server and return one report, in which an incident holds the
    findings of every log that belong to it. `kw` as for analyze()."""
    cfg = with_common_year(config_mod.validate(cfg or {}), paths)
    return combine([analyze_sync(path, cfg=cfg, **kw) for path in paths], cfg)
