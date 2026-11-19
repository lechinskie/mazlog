"""Report formats read by other systems: Elastic Common Schema lines and a MITRE ATT&CK Navigator layer."""

from __future__ import annotations

from typing import Any

from . import governance as g
from .parsers import parse_web
from .report import GROUPS, findings, log_names

ECS_VERSION = "8.11.0"
NAVIGATOR_VERSIONS = {"layer": "4.5", "navigator": "5.1.0"}
SEVERITY_NUMBER = {level: n for n, level in enumerate(g.SEVERITY_ORDER, 1)}  # LOW 1 ... CRITICAL 4


def _technique_name(technique: str) -> str | None:
    """The name of a technique. A parent technique missing from the table is named after its sub-techniques."""
    if technique in g.MITRE:
        return g.MITRE[technique]
    return next((name.split(":")[0] for tid, name in g.MITRE.items() if tid.startswith(technique + ".")), None)


def _threat(techniques: list[str], tactics: list[str]) -> dict[str, Any]:
    """ECS keeps a technique (T1110) and its sub-technique (T1110.001) in separate fields."""
    def fields(ids: list[str]) -> dict[str, Any]:
        out: dict[str, Any] = {"id": ids, "reference": [g.technique_url(t) for t in ids]}
        names = [_technique_name(t) for t in ids]
        if all(names):
            out["name"] = names
        return out

    technique = fields(list(dict.fromkeys(t.split(".")[0] for t in techniques)))
    subs = [t for t in techniques if "." in t]
    if subs:
        technique["subtechnique"] = fields(subs)
    threat = {"framework": "MITRE ATT&CK", "technique": technique}
    if tactics:
        threat["tactic"] = {"id": [g.TACTIC_ID[t] for t in tactics], "name": tactics}
    return threat


def _categories(finding: dict, logsource: str) -> list[str]:
    """ECS event categories. `logsource` is the rule's: a rule for any log type says nothing about the source."""
    if finding["domain"] == g.SECURITY:
        return {"web": ["web"], "syslog": ["authentication"], "db": ["database"]}.get(logsource, []) \
            + ["intrusion_detection"]
    return ["web"] if logsource == "web" else ["process"]


def _url_path(finding: dict) -> str | None:
    """The request path, when every evidence line of the finding is a request for the same path."""
    paths = set()
    for e in finding["evidence"]:
        ev = parse_web(e["line"], e["text"])
        if ev is None:
            return None
        paths.add(ev.path.split("?")[0])
    return paths.pop() if len(paths) == 1 else None


def to_ecs(rep: dict, rules: dict) -> list[dict[str, Any]]:
    """One ECS alert document per finding. `rules` gives the rule titles (config.RULES)."""
    run, docs = rep["run"], []
    log_types = {log["filename"]: log["log_type"] for log in run.get("logs", [run])}
    for key, grp in ((key, grp) for key in GROUPS for grp in rep[key]):
        for f in grp["findings"]:
            rule = rules.get(f["rule"])
            log = f.get("log", run.get("filename"))
            logsource = rule.logsource if rule else log_types[log]
            event = {"kind": "alert", "category": _categories(f, logsource), "provider": "mazlog",
                     "severity": SEVERITY_NUMBER[f["severity"]]}
            if f["first_ts"]:
                event.update(start=f["first_ts"], end=f["last_ts"])
            doc: dict[str, Any] = {
                "@timestamp": f["first_ts"] or rep["generated_at"],
                "ecs": {"version": ECS_VERSION},
                "event": event,
                "message": f["description"],
                "rule": {"id": f["rule"], "name": rule.title if rule else f["rule"]},
            }
            if f["mitre"]:
                doc["threat"] = _threat(f["mitre"], f.get("tactics", []))
            ips, users = f["entities"]["ips"], f["entities"]["users"]
            if len(ips) == 1:
                doc["source"] = {"ip": ips[0]}
            if len(users) == 1:
                doc["user"] = {"name": users[0]}
            if ips or users:
                doc["related"] = {k: v for k, v in (("ip", ips), ("user", users)) if v}
            path = _url_path(f)
            if path:
                doc["url"] = {"path": path}
            doc["log"] = {"file": {"path": log}}
            doc["mazlog"] = {"incident_id" if key == "incidents" else "activity_id": grp["id"],
                             "finding_id": f["id"], "tier": f["tier"], "confidence": f["confidence"]}
            docs.append(doc)
    return docs


def to_navigator(rep: dict | list[dict]) -> dict[str, Any]:
    """An ATT&CK Navigator layer: each technique found, scored by the highest severity of its findings.
    Given several reports (one per file), one layer covers them all."""
    reps = rep if isinstance(rep, list) else [rep]
    score: dict[str, int] = {}
    rule_ids: dict[str, set[str]] = {}
    for f in (f for r in reps for f in findings(r)):
        for t in f["mitre"]:
            score[t] = max(score.get(t, 0), SEVERITY_NUMBER[f["severity"]])
            rule_ids.setdefault(t, set()).add(f["rule"])
    parents = {t.split(".")[0] for t in score if "." in t}
    techniques = []
    for t in sorted(set(score) | parents):
        entry: dict[str, Any] = {"techniqueID": t}
        if t in score:
            entry.update(score=score[t], comment="rules: " + ", ".join(sorted(rule_ids[t])))
        if t in parents:
            entry["showSubtechniques"] = True
        techniques.append(entry)
    starts = [r["run"]["start_ts"] for r in reps if r["run"].get("start_ts")]
    ends = [r["run"]["end_ts"] for r in reps if r["run"].get("end_ts")]
    period = f", {min(starts)} to {max(ends)}" if starts and ends else ""
    names = [name for r in reps for name in log_names(r["run"])]
    files = ", ".join(names)
    return {
        "name": f"mazlog: {files if len(names) == 1 else f'{len(names)} files'}",
        "versions": NAVIGATOR_VERSIONS,
        "domain": "enterprise-attack",
        "description": f"Techniques found by mazlog in {files}{period}. "
                       "Score: highest severity of the findings, 1 = LOW, 2 = MEDIUM, 3 = HIGH, 4 = CRITICAL.",
        "techniques": techniques,
        "gradient": {"colors": ["#ffe766", "#ff6666"], "minValue": 1, "maxValue": 4},
    }
