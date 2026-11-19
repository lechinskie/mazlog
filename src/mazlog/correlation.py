"""Correlation: from verified findings to groups of related findings, and from those to incidents.

A finding is an adverse event. Related findings form a group, and a group is an incident when it meets
the incident criteria (NIST SP 800-61r3, DE.AE-08): its severity is HIGH or CRITICAL and the Verifier
rejected none of its findings (Le et al. 2026, Aggregator). The other groups are reported as other
activity.

Two findings are related in one of two ways (Valeur et al., IEEE TDSC 2004):
  attack thread   they share an IP or a user and are close in time;
  attack session  a web finding and, soon after, what the request caused in another log of the same
                  server. The request and its effect share no IP and no user, so only the service links
                  them. Two effects are known:
                    code running on the server (a web shell, an injected command), then an account of
                    the web server acting in a system log;
                    SQL injection, then SQL errors in a database or application log.
                  When several clients sent such requests in that time, the effect goes to the one whose
                  requests came last before it.
"""

from __future__ import annotations

from typing import Any

from . import governance as g

INCIDENT_SEVERITIES = ("HIGH", "CRITICAL")
CODE_EXECUTION = {"Execution", "Persistence"}  # tactics of a web finding that put code on the server
SQL_INJECTION, SQL_ERROR = "SQL Injection", "SQL Error"  # finding categories


def _thread(a: dict, b: dict, window: float) -> bool:
    gap = max(a["first_epoch"], b["first_epoch"]) - min(a["last_epoch"], b["last_epoch"])
    return gap <= window


def _sessions(web: list[dict], effect: dict, timeout: float) -> list[dict]:
    """The web findings the effect continues: those whose requests came last before it started."""
    start = effect["first_epoch"]
    near = [w for w in web if w["first_epoch"] <= start <= w["last_epoch"] + timeout]
    latest = max((min(w["last_epoch"], start) for w in near), default=None)
    return [w for w in near if min(w["last_epoch"], start) == latest]


def related(findings: list[dict], cfg: dict, log_types: dict[str, str] | None = None) -> list[list[dict]]:
    """The findings in groups of related ones. `log_types` gives the type of each log when the findings
    come from several logs (their "log"); the attack session link needs it."""
    r = cfg["relator"]
    window, timeout, accounts = r["correlation_window_s"], r["session_timeout_s"], set(r["web_accounts"])
    parent = list(range(len(findings)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    timed = [i for i, f in enumerate(findings) if f["first_epoch"] is not None]
    keys = {i: {("ip", x) for x in findings[i]["entities"]["ips"]}
            | {("user", x) for x in findings[i]["entities"]["users"]} for i in timed}
    for n, i in enumerate(timed):
        if not keys[i]:
            continue
        for j in timed[n + 1:]:
            if not keys[i].isdisjoint(keys[j]) and _thread(findings[i], findings[j], window):
                parent[find(i)] = find(j)
    if log_types:
        kind = {i: log_types.get(findings[i].get("log")) for i in timed}
        web = [i for i in timed if kind[i] == "web"]
        sessions = (
            ([i for i in web if findings[i]["tier"] == g.CONFIRMED
              and CODE_EXECUTION.intersection(findings[i].get("tactics", ()))],
             [i for i in timed if kind[i] == "syslog" and accounts.intersection(findings[i]["entities"]["users"])]),
            ([i for i in web if findings[i]["category"] == SQL_INJECTION],
             [i for i in timed if kind[i] in ("db", "app") and findings[i]["category"] == SQL_ERROR]),
        )
        for requests, effects in sessions:
            at = {id(findings[i]): i for i in requests}
            for j in effects:
                for w in _sessions([findings[i] for i in requests], findings[j], timeout):
                    parent[find(at[id(w)])] = find(j)
    groups: dict[int, list[dict]] = {}
    for i, f in enumerate(findings):
        groups.setdefault(find(i), []).append(f)
    return list(groups.values())


def group_of(findings: list[dict]) -> dict[str, Any]:
    """One group from the findings that belong together, in time order. The caller gives it an id."""
    grp = sorted(findings, key=lambda f: (f["first_epoch"] if f["first_epoch"] is not None else float("inf"),
                                          f.get("log", ""), f["id"]))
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
        "entities": {"ips": sorted({x for f in grp for x in f["entities"]["ips"]}),
                     "users": sorted({x for f in grp for x in f["entities"]["users"]})},
        "mitre": [{"id": t, "name": g.MITRE.get(t, "")} for t in sorted({t for f in grp for t in f["mitre"]})],
        "start": start[0], "end": end[0], "start_ts": start[1], "end_ts": end[1],
        "findings": grp,
    }
    logs = list(dict.fromkeys(f["log"] for f in grp if "log" in f))
    if logs:
        group["logs"] = logs
    return group


def _ranked(groups: list[dict], prefix: str) -> list[dict]:
    """Most severe first, then the groups where more rules agree, then confidence, then time."""
    groups.sort(key=lambda i: (-g.SEVERITY_ORDER.index(i["severity"]), -len(i["rules"]), -i["confidence"],
                               i["start"] or 0))
    return [{"id": f"{prefix}-{n:03d}", **{k: v for k, v in grp.items() if k != "incident"}}
            for n, grp in enumerate(groups, 1)]


def split(groups: list[dict]) -> tuple[list[dict], list[dict]]:
    """(incidents, other activity) of the groups, each ranked and numbered: INC-001 ..., ACT-001 ..."""
    return (_ranked([grp for grp in groups if grp["incident"]], "INC"),
            _ranked([grp for grp in groups if not grp["incident"]], "ACT"))


def correlate(findings: list[dict], cfg: dict, log_types: dict[str, str] | None = None) -> tuple[list[dict], list[dict]]:
    """(incidents, other activity) of the verified findings."""
    return split([group_of(grp) for grp in related(findings, cfg, log_types)])


def regroup(group: dict, findings: list[dict]) -> dict | None:
    """The group with only these of its findings: it keeps its id, or is None when none is left."""
    if not findings:
        return None
    if len(findings) == len(group["findings"]):
        return group
    return {"id": group["id"], **{k: v for k, v in group_of(findings).items() if k != "incident"}}


def summary(audit: list[dict], incidents: list[dict], other: list[dict]) -> dict[str, int]:
    counts = {s: sum(1 for a in audit if a["status"] == s) for s in ("PASS", "CORRECTED", "FAIL")}
    return {"findings_total": len(audit), "verified": counts["PASS"], "corrected": counts["CORRECTED"],
            "rejected": counts["FAIL"], "incidents": len(incidents), "other_activity": len(other)}


def combine(reports: list[dict], cfg: dict) -> dict[str, Any]:
    """One report from the reports of several logs of the same server: their findings are correlated
    again, together, so that an incident holds what every log shows of it.

    Each finding and audit record says which log it comes from ("log"), and the findings are numbered
    anew, because every log numbers its own from 1.
    """
    findings, audit, logs, counters = [], [], [], {}
    for rep in reports:
        run = rep["run"]
        name = run["filename"]
        logs.append({k: run.get(k) for k in ("filename", "log_type", "lines", "start_ts", "end_ts")}
                    | {"events": rep["summary"].get("events", 0)})
        new_id = {}
        for rec in rep["audit"]:
            prefix = (rec["finding_id"] or "F").split("-")[0]
            counters[prefix] = counters.get(prefix, 0) + 1
            new_id[rec["finding_id"]] = f"{prefix}-{counters[prefix]:03d}"
            audit.append({**rec, "finding_id": new_id[rec["finding_id"]], "log": name})
        for grp in rep["incidents"] + rep["other_activity"]:
            findings += [{**f, "id": new_id.get(f["id"], f["id"]), "log": name} for f in grp["findings"]]
    incidents, other = correlate(findings, cfg, {log["filename"]: log["log_type"] for log in logs})
    first = reports[0]
    run = {"logs": logs, "elapsed_s": round(sum(r["run"].get("elapsed_s", 0) for r in reports), 4),
           "start_ts": min((log["start_ts"] for log in logs if log["start_ts"]), default=None),
           "end_ts": max((log["end_ts"] for log in logs if log["end_ts"]), default=None),
           **{k: first["run"][k] for k in ("from", "to") if k in first["run"]}}
    return {
        "generated_at": max(r["generated_at"] for r in reports),
        "summary": {**summary(audit, incidents, other), "events": sum(log["events"] for log in logs)},
        "incidents": incidents, "other_activity": other, "audit": audit, "run": run,
        "config": cfg, "trace": [m for r in reports for m in r.get("trace", [])],
    }
