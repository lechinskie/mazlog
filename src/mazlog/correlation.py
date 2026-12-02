"""Correlation: from verified findings to groups of related findings, and from those to incidents.

A group is an incident when its severity is HIGH or CRITICAL and the Verifier rejected none of its
findings (NIST SP 800-61r3, DE.AE-08; Le et al. 2026, Aggregator). The other groups are reported as
other activity. Findings are related as an attack thread or an attack session (Valeur et al., IEEE
TDSC 2004).
"""

from __future__ import annotations

import math
from collections.abc import Iterable, Iterator
from itertools import chain
from typing import Any

from . import governance as g

INCIDENT_SEVERITIES = ("HIGH", "CRITICAL")
CODE_EXECUTION = {
    "Execution",
    "Persistence",
}  # tactics of a web finding that put code on the server


def _thread_links(findings: list[dict], window: float) -> Iterator[tuple[int, int]]:
    """Attack thread: two findings share an IP or a user and are close in time."""
    timed = [i for i, f in enumerate(findings) if f["first_epoch"] is not None]
    entities = {
        i: {("ip", x) for x in findings[i]["entities"]["ips"]}
        | {("user", x) for x in findings[i]["entities"]["users"]}
        for i in timed
    }

    for n, i in enumerate(timed):
        if not entities[i]:
            continue

        for j in timed[n + 1 :]:
            a, b = findings[i], findings[j]
            gap = max(a["first_epoch"], b["first_epoch"]) - min(a["last_epoch"], b["last_epoch"])

            if gap <= window and not entities[i].isdisjoint(entities[j]):
                yield i, j


def _continued(web: list[dict], host: dict, timeout: float) -> list[dict]:
    """The web findings the host finding continues: those whose requests came last before it
    started. Several when their requests were still going on at that time."""
    start = host["first_epoch"]
    near = [w for w in web if w["first_epoch"] <= start <= w["last_epoch"] + timeout]
    latest = max((min(w["last_epoch"], start) for w in near), default=None)
    return [w for w in near if min(w["last_epoch"], start) == latest]


def _session_links(
    findings: list[dict], log_types: dict[str, str], relator: dict
) -> Iterator[tuple[int, int]]:
    """Attack session: code runs on the server through a web request and soon after an account of
    the web server acts in a system log."""
    accounts = set(relator["web_accounts"])
    web, host = {}, {}

    for i, f in enumerate(findings):
        if f["first_epoch"] is None:
            continue

        log_type = log_types.get(f.get("log"))
        runs_code = f["tier"] == g.CONFIRMED and CODE_EXECUTION.intersection(f.get("tactics", ()))

        if log_type == "web" and runs_code:
            web[id(f)] = i
        elif log_type == "syslog" and accounts.intersection(f["entities"]["users"]):
            host[id(f)] = i

    web_findings = [findings[i] for i in web.values()]

    for j in host.values():
        for w in _continued(web_findings, findings[j], relator["session_timeout_s"]):
            yield web[id(w)], j


def _connected(items: list, links: Iterable[tuple[int, int]]) -> list[list]:
    """The items in groups of those that the links connect, directly or through others."""
    parent = list(range(len(items)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]

        return i

    for i, j in links:
        parent[find(i)] = find(j)

    groups: dict[int, list] = {}

    for i, item in enumerate(items):
        groups.setdefault(find(i), []).append(item)

    return list(groups.values())


def related(
    findings: list[dict], cfg: dict, log_types: dict[str, str] | None = None
) -> list[list[dict]]:
    """The findings in groups of related ones. `log_types` gives the type of each log when the
    findings come from several logs."""
    relator = cfg["relator"]
    links = _thread_links(findings, relator["correlation_window_s"])

    if log_types:
        links = chain(links, _session_links(findings, log_types, relator))

    return _connected(findings, links)


def group_of(findings: list[dict]) -> dict[str, Any]:
    """One group from the findings that belong together, in time order."""

    def in_time(f: dict) -> tuple:
        start = f["first_epoch"] if f["first_epoch"] is not None else math.inf
        return start, f.get("log", ""), f["id"]

    grp = sorted(findings, key=in_time)
    severity = max((f["severity"] for f in grp), key=g.SEVERITY_ORDER.index)
    rejected = any(f.get("audit", {}).get("status") == "FAIL" for f in grp)
    first = [(f["first_epoch"], f["first_ts"]) for f in grp if f["first_epoch"] is not None]
    last = [(f["last_epoch"], f["last_ts"]) for f in grp if f["last_epoch"] is not None]
    start, end = min(first, default=(None, None)), max(last, default=(None, None))
    group = {
        "severity": severity,
        "confidence": max(f["confidence"] for f in grp),
        "incident": severity in INCIDENT_SEVERITIES and not rejected,
        "rules": sorted({f["rule"] for f in grp}),
        "entities": {
            "ips": sorted({x for f in grp for x in f["entities"]["ips"]}),
            "users": sorted({x for f in grp for x in f["entities"]["users"]}),
        },
        "mitre": [
            {"id": t, "name": g.MITRE.get(t, "")}
            for t in sorted({t for f in grp for t in f["mitre"]})
        ],
        "start": start[0],
        "end": end[0],
        "start_ts": start[1],
        "end_ts": end[1],
        "findings": grp,
    }
    logs = list(dict.fromkeys(f["log"] for f in grp if "log" in f))

    if logs:
        group["logs"] = logs

    return group


def _ranked(groups: list[dict], prefix: str) -> list[dict]:
    """Most severe first, then the groups where more rules agree, then confidence, then time."""
    groups.sort(
        key=lambda i: (
            -g.SEVERITY_ORDER.index(i["severity"]),
            -len(i["rules"]),
            -i["confidence"],
            i["start"] or 0,
        )
    )
    return [
        {"id": f"{prefix}-{n:03d}", **{k: v for k, v in grp.items() if k != "incident"}}
        for n, grp in enumerate(groups, 1)
    ]


def split(groups: list[dict]) -> tuple[list[dict], list[dict]]:
    """(incidents, other activity) of the groups, each ranked and numbered."""
    return (
        _ranked([grp for grp in groups if grp["incident"]], "INC"),
        _ranked([grp for grp in groups if not grp["incident"]], "ACT"),
    )


def correlate(
    findings: list[dict], cfg: dict, log_types: dict[str, str] | None = None
) -> tuple[list[dict], list[dict]]:
    """(incidents, other activity) of the verified findings."""
    return split([group_of(grp) for grp in related(findings, cfg, log_types)])


def regroup(group: dict, findings: list[dict]) -> dict | None:
    """The group with only these of its findings."""
    if not findings:
        return None
    if len(findings) == len(group["findings"]):
        return group

    return {"id": group["id"], **{k: v for k, v in group_of(findings).items() if k != "incident"}}


def summary(audit: list[dict], incidents: list[dict], other: list[dict]) -> dict[str, int]:
    counts = {s: sum(1 for a in audit if a["status"] == s) for s in ("PASS", "CORRECTED", "FAIL")}
    return {
        "findings_total": len(audit),
        "verified": counts["PASS"],
        "corrected": counts["CORRECTED"],
        "rejected": counts["FAIL"],
        "incidents": len(incidents),
        "other_activity": len(other),
    }


def combine(reports: list[dict], cfg: dict) -> dict[str, Any]:
    """One report from the reports of several logs of the same server."""
    findings, audit, logs, counters = [], [], [], {}

    for rep in reports:
        run = rep["run"]
        name = run["filename"]
        logs.append(
            {k: run.get(k) for k in ("filename", "log_type", "lines", "start_ts", "end_ts")}
            | {"events": rep["summary"].get("events", 0)}
        )
        new_id = {}

        for rec in rep["audit"]:
            prefix = (rec["finding_id"] or "F").split("-")[0]
            counters[prefix] = counters.get(prefix, 0) + 1
            new_id[rec["finding_id"]] = f"{prefix}-{counters[prefix]:03d}"
            audit.append({**rec, "finding_id": new_id[rec["finding_id"]], "log": name})

        for grp in rep["incidents"] + rep["other_activity"]:
            findings += [
                {**f, "id": new_id.get(f["id"], f["id"]), "log": name} for f in grp["findings"]
            ]

    incidents, other = correlate(findings, cfg, {log["filename"]: log["log_type"] for log in logs})
    first = reports[0]
    run = {
        "logs": logs,
        "elapsed_s": round(sum(r["run"].get("elapsed_s", 0) for r in reports), 4),
        "start_ts": min((log["start_ts"] for log in logs if log["start_ts"]), default=None),
        "end_ts": max((log["end_ts"] for log in logs if log["end_ts"]), default=None),
        **{k: first["run"][k] for k in ("from", "to") if k in first["run"]},
    }
    return {
        "generated_at": max(r["generated_at"] for r in reports),
        "summary": {
            **summary(audit, incidents, other),
            "events": sum(log["events"] for log in logs),
        },
        "incidents": incidents,
        "other_activity": other,
        "audit": audit,
        "run": run,
        "config": cfg,
        "trace": [m for r in reports for m in r.get("trace", [])],
    }
