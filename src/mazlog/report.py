"""The terminal report and the JSON report."""

from __future__ import annotations

from typing import Any

from .agents.relator import incident_of
from .governance import SEVERITY_ORDER

_RUN_INTERNAL = ("chunks", "chunk_size", "stages")
_INCIDENT_INTERNAL = ("start", "end")
_FINDING_INTERNAL = ("first_epoch", "last_epoch")


def _without(d: dict, keys: tuple[str, ...]) -> dict:
    return {k: v for k, v in d.items() if k not in keys}


def to_json(rep: dict, trace: bool = False) -> dict[str, Any]:
    """The report as it is written to a file: run basics, incidents, findings, evidence and the Verifier
    audit. With `trace`, also the settings in effect and the messages the agents exchanged."""
    out = _without(rep, ("config", "trace"))
    out["run"] = _without(rep["run"], _RUN_INTERNAL)
    out["incidents"] = [{**_without(inc, _INCIDENT_INTERNAL),
                         "findings": [_without(f, _FINDING_INTERNAL) for f in inc["findings"]]}
                        for inc in rep["incidents"]]
    if trace:
        out["config"], out["trace"] = rep["config"], rep["trace"]
    return out


def with_min_level(rep: dict, level: str) -> dict[str, Any]:
    """The report without the findings below `level` and without the incidents left with no finding.

    An incident that loses findings is rebuilt from the ones that remain and keeps its id. The Verifier
    audit and its counts in the summary still cover every finding.
    """
    floor = SEVERITY_ORDER.index(level)
    incidents = []
    for inc in rep["incidents"]:
        kept = [f for f in inc["findings"] if SEVERITY_ORDER.index(f["severity"]) >= floor]
        if kept:
            incidents.append(inc if len(kept) == len(inc["findings"]) else {**incident_of(kept), "id": inc["id"]})
    summary = {**rep["summary"], "incidents": len(incidents),
               "incidents_detected": sum(1 for i in incidents if i["incident_detected"])}
    return {**rep, "summary": summary, "incidents": incidents, "run": {**rep["run"], "min_level": level}}


def _filters(run: dict) -> str:
    parts = [f"{name} {run[key]}" for key, name in (("from", "events from"), ("to", "events to"),
                                                     ("min_level", "findings at or above")) if run.get(key)]
    return "; ".join(parts)


def _window(start: str | None, end: str | None) -> str:
    if not start:
        return "-"
    return start if not end or end == start else f"{start} .. {end}"


def to_text(rep: dict, show_all: bool = False) -> str:
    """Detected incidents (every incident with `show_all`), one line per finding. Evidence is in the JSON report."""
    s = rep["summary"]
    hidden = 0 if show_all else s["incidents"] - s["incidents_detected"]
    out = [f"{rep['run']['filename']}: {s['incidents_detected']} incident(s) detected"
           + (f", {hidden} not detected (--all lists them)" if hidden else "")]
    if _filters(rep["run"]):
        out.append(f"Filters: {_filters(rep['run'])}")
    for inc in rep["incidents"]:
        if not (show_all or inc["incident_detected"]):
            continue
        who = ", ".join(inc["entities"]["ips"] + inc["entities"]["users"]) or "-"
        state = "" if inc["incident_detected"] else "  not detected"
        out += ["", f"{inc['id']}  {inc['severity']}  {_window(inc['start_ts'], inc['end_ts'])}  {who}{state}"]
        out += [f"  {f['rule']}: {f['description']}" for f in inc["findings"]]
    rejected = [a["finding_id"] for a in rep["audit"] if a["status"] == "FAIL"]
    if rejected:
        out += ["", f"Verifier rejected {len(rejected)} finding(s): {', '.join(rejected)}"]
    return "\n".join(out) + "\n"
