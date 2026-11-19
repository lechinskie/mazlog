"""The terminal report and the JSON report."""

from __future__ import annotations

from typing import Any

from datetime import datetime

from .correlation import regroup
from .governance import SEVERITY_ORDER
from .text import plural

SEVERITY_COLOR = {"LOW": "36", "MEDIUM": "33", "HIGH": "31", "CRITICAL": "1;31"}


def paint(text: str, code: str, color: bool) -> str:
    """`text` in an ANSI colour (e.g. "31" red, "1" bold, "2" dim) when `color` is true."""
    return f"\033[{code}m{text}\033[0m" if color and code else text

_RUN_INTERNAL = ("chunks", "chunk_size", "stages")
_GROUP_INTERNAL = ("start", "end")
_FINDING_INTERNAL = ("first_epoch", "last_epoch")
GROUPS = ("incidents", "other_activity")


def _without(d: dict, keys: tuple[str, ...]) -> dict:
    return {k: v for k, v in d.items() if k not in keys}


def to_json(rep: dict, trace: bool = False) -> dict[str, Any]:
    """The report as it is written to a file: run basics, incidents, other activity, findings, evidence
    and the Verifier audit. With `trace`, also the settings in effect and the messages the agents exchanged."""
    out = _without(rep, ("config", "trace"))
    out["run"] = _without(rep["run"], _RUN_INTERNAL)
    for key in GROUPS:
        out[key] = [{**_without(grp, _GROUP_INTERNAL),
                     "findings": [_without(f, _FINDING_INTERNAL) for f in grp["findings"]]} for grp in rep[key]]
    if trace:
        out["config"], out["trace"] = rep["config"], rep["trace"]
    return out


def with_min_level(rep: dict, level: str) -> dict[str, Any]:
    """The report without the findings below `level` and without the groups left with no finding.

    A group that loses findings is rebuilt from the ones that remain and keeps its id. The Verifier audit
    and its counts in the summary still cover every finding.
    """
    floor = SEVERITY_ORDER.index(level)
    kept = {key: [grp for grp in (regroup(grp, [f for f in grp["findings"]
                                                if SEVERITY_ORDER.index(f["severity"]) >= floor])
                                  for grp in rep[key]) if grp] for key in GROUPS}
    summary = {**rep["summary"], **{key: len(groups) for key, groups in kept.items()}}
    return {**rep, **kept, "summary": summary, "run": {**rep["run"], "min_level": level}}


def groups(rep: dict) -> list[dict]:
    """The incidents of a report, then its other activity."""
    return [grp for key in GROUPS for grp in rep[key]]


def findings(rep: dict) -> list[dict]:
    return [f for grp in groups(rep) for f in grp["findings"]]


def log_names(run: dict) -> list[str]:
    """The logs of a report: one, or the logs that were correlated."""
    return [log["filename"] for log in run["logs"]] if "logs" in run else [run["filename"]]


def _filters(run: dict) -> str:
    parts = [f"{name} {run[key]}" for key, name in (("from", "events from"), ("to", "events to"),
                                                     ("min_level", "findings at or above")) if run.get(key)]
    return "; ".join(parts)


def _window(start: str | None, end: str | None) -> str:
    """The time span of a group, in UTC: the date is written once when both ends are on the same day."""
    if not start:
        return "-"
    a, b = (datetime.fromisoformat(t).strftime("%Y-%m-%d %H:%M:%S") for t in (start, end or start))
    if a == b:
        return f"{a} UTC"
    return f"{a} .. {b[11:] if a[:10] == b[:10] else b} UTC"


def _group_text(grp: dict, correlated: bool, color: bool) -> list[str]:
    """A group as a timeline: for each finding its time, its log (when several were correlated) and the
    stage of the attack (its ATT&CK tactic, else its category), then the rule and what happened."""
    sev = paint(grp["severity"], SEVERITY_COLOR.get(grp["severity"], ""), color)
    out = ["", f"{paint(grp['id'], '1', color)}  {sev}  {_window(grp['start_ts'], grp['end_ts'])}"]
    who = grp["entities"]["ips"] + grp["entities"]["users"]
    if who:
        out.append(f"  who:  {', '.join(who)}")
    if correlated:
        out.append(f"  logs: {', '.join(grp.get('logs', []))}")
    out.append("")
    one_day = (grp["start_ts"] or "")[:10] == (grp["end_ts"] or "")[:10]
    width = max(len(f.get("log", "")) for f in grp["findings"])
    for f in grp["findings"]:
        when = "-"
        if f["first_ts"]:
            when = datetime.fromisoformat(f["first_ts"]).strftime("%H:%M:%S" if one_day else "%m-%d %H:%M:%S")
        stage = (f.get("tactics") or [f["category"]])[0]
        log = f"{f.get('log', ''):<{width}}  " if correlated else ""
        out += [paint(f"  {when:<{8 if one_day else 14}}  {log}{stage}", "2", color),
                f"    {f['rule']}: {f['description']}"]
    return out


def to_text(rep: dict, show_all: bool = False, color: bool = False) -> str:
    """The incidents, each as a timeline of its findings; with `show_all`, the other activity too.
    Times are in UTC. Evidence is in the JSON report. With `color`, severities and ids carry ANSI colours."""
    s, run = rep["summary"], rep["run"]
    correlated = "logs" in run
    names = log_names(run)
    name = f"{len(names)} logs ({', '.join(names)})" if correlated else names[0]
    other = s["other_activity"]
    out = [f"{paint(name, '1', color)}: {plural(s['incidents'], 'incident')}"
           + (f", other activity in {plural(other, 'group')}" + ("" if show_all else " (--all lists them)")
              if other else "")]
    if _filters(run):
        out.append(f"Filters: {_filters(run)}")
    for grp in rep["incidents"]:
        out += _group_text(grp, correlated, color)
    if show_all and rep["other_activity"]:
        out += ["", "Other activity (below the incident criteria):"]
        for grp in rep["other_activity"]:
            out += _group_text(grp, correlated, color)
    rejected = [a["finding_id"] for a in rep["audit"] if a["status"] == "FAIL"]
    if rejected:
        out += ["", f"Verifier rejected {plural(len(rejected), 'finding')}: {', '.join(rejected)}"]
    return "\n".join(out) + "\n"


def total_text(reports: list[dict]) -> str:
    """The closing line of a run over several files."""
    incidents = sum(r["summary"]["incidents"] for r in reports)
    return f"Total: {plural(incidents, 'incident')} in {plural(len(reports), 'file')}\n"


def combined_json(reports: list[dict]) -> dict[str, Any]:
    """The JSON report of a run over several files: totals, then each file's report (see to_json)."""
    keys = ("findings_total", "verified", "corrected", "rejected", "incidents", "other_activity")
    summary = {"files": len(reports), **{k: sum(r["summary"].get(k, 0) for r in reports) for k in keys}}
    return {"summary": summary, "reports": reports}
