"""Human-readable renderings of a report: plain text for the terminal and Markdown."""

from __future__ import annotations

import re


def _window(start: str | None, end: str | None) -> str:
    if not start:
        return "-"
    return start if not end or end == start else f"{start} .. {end}"


def _entities(inc: dict, limit: int | None = None) -> str:
    ips, users = inc["entities"]["ips"], inc["entities"]["users"]
    names = ips[:limit] + users[:limit]
    more = len(ips) + len(users) - len(names)
    return (", ".join(names) + (f" (+{more})" if more else "")) or "-"


def _counts(rep: dict) -> tuple[str, str]:
    s = rep["summary"]
    return (f"{s['findings_total']} ({s['corrected']} corrected, {s['rejected']} rejected by the Verifier)",
            f"{s['incidents']} ({s['incidents_detected']} detected)")


def _llm_lines(rep: dict) -> list[str]:
    """The narrative, only when the LLM wrote it; a note when it was enabled and failed."""
    if rep.get("narrative_source", "").startswith("llm:"):
        return [rep["narrative"]]
    if rep.get("llm_error"):
        return [f"LLM narrative unavailable: {rep['llm_error']}"]
    return []


def _rejected(rep: dict) -> list[str]:
    return [f"{a['finding_id']} {a['rule']}: {' '.join(a['reasons'])}" for a in rep["audit"] if a["status"] == "FAIL"]


def to_text(rep: dict, show_all: bool = False) -> str:
    """Terminal report: detected incidents (every incident with `show_all`) and their findings."""
    run = rep["run"]
    findings, incidents = _counts(rep)
    out = [f"{run['filename']}  {run['log_type']}  {run['lines']} lines  {_window(run.get('start_ts'), run.get('end_ts'))}",
           f"findings {findings}  incidents {incidents}", ""]
    shown = [i for i in rep["incidents"] if show_all or i["incident_detected"]]
    for inc in shown:
        flag = "DETECTED" if inc["incident_detected"] else "-"
        out.append(f"{inc['id']}  {inc['severity']:<8} {inc['confidence']:>3}%  {flag:<8}  "
                   f"{_window(inc['start_ts'], inc['end_ts'])}  {_entities(inc, 4)}")
        width = max(len(f["rule"]) for f in inc["findings"])
        for f in inc["findings"]:
            out.append(f"  {f['id']:<8} {f['rule']:<{width}}  {f['tier']:<10} {f['confidence']:>3}%  {f['description']}")
            if f["audit"]["status"] == "CORRECTED":
                out += [f"           Verifier: {r}" for r in f["audit"]["reasons"]]
        out.append("")
    hidden = len(rep["incidents"]) - len(shown)
    if hidden:
        out += [f"{hidden} incident(s) not detected and not shown (--all lists them)", ""]
    rejected = _rejected(rep)
    if rejected:
        out += ["Rejected by the Verifier:"] + [f"  {r}" for r in rejected] + [""]
    out += [line for text in _llm_lines(rep) for line in (text, "")]
    return "\n".join(out).rstrip("\n") + "\n"


def _cell(text: str) -> str:
    return text.replace("|", "\\|")


def _fence(lines: list[str]) -> str:
    """A code fence longer than any run of backticks in `lines`."""
    longest = max((len(m) for line in lines for m in re.findall(r"`+", line)), default=0)
    return "`" * max(3, longest + 1)


def to_markdown(rep: dict) -> str:
    run = rep["run"]
    findings, incidents = _counts(rep)
    out = [f"# mazlog report: {run['filename']}", "",
           f"- Log type: {run['log_type']}",
           f"- Lines: {run['lines']}",
           f"- Time range: {_window(run.get('start_ts'), run.get('end_ts'))}",
           f"- Findings: {findings}",
           f"- Incidents: {incidents}",
           f"- Generated: {rep['generated_at']}", ""]
    out += [line for text in _llm_lines(rep) for line in (text, "")]
    if rep["incidents"]:
        out += ["## Incidents", "",
                "| Incident | Severity | Confidence | Detected | Time window | Entities | Rules |",
                "|---|---|---|---|---|---|---|"]
        out += [f"| {inc['id']} | {inc['severity']} | {inc['confidence']}% | {'yes' if inc['incident_detected'] else 'no'} "
                f"| {_window(inc['start_ts'], inc['end_ts'])} | {_cell(_entities(inc))} | {', '.join(inc['rules'])} |"
                for inc in rep["incidents"]]
        out.append("")
    for inc in rep["incidents"]:
        out += [f"## {inc['id']}", "",
                f"{inc['severity']}, {inc['confidence']}%, {'detected' if inc['incident_detected'] else 'not detected'}. "
                f"{_window(inc['start_ts'], inc['end_ts'])}. Entities: {_entities(inc)}."]
        if inc["mitre"]:
            out.append("ATT&CK: " + ", ".join(f"{m['id']} {m['name']}".strip() for m in inc["mitre"]) + ".")
        out.append("")
        for f in inc["findings"]:
            out += [f"### {f['id']} {f['rule']}", "",
                    f"{f['category']}, {f['tier']}, {f['severity']}, {f['confidence']}%. {f['description']}", ""]
            if f["audit"]["status"] == "CORRECTED":
                out += [f"Verifier: {r}" for r in f["audit"]["reasons"]] + [""]
            texts = [e["text"] for e in f["evidence"]]
            fence = _fence(texts)
            shown = len(f["evidence"])
            total = f.get("event_count", shown)
            out += [f"Evidence ({shown} of {total} lines):" if total > shown else "Evidence:", "", fence]
            out += [f"{e['line']:>6}: {e['text']}" for e in f["evidence"]]
            out += [fence, ""]
    rejected = _rejected(rep)
    if rejected:
        out += ["## Rejected by the Verifier", ""] + [f"- {r}" for r in rejected] + [""]
    return "\n".join(out)
