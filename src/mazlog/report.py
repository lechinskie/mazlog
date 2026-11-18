"""The terminal report: one block per incident, with what happened and where in the log."""

from __future__ import annotations

EVIDENCE_SHOWN = 3  # verbatim lines printed per finding; the JSON report has all of them


def _window(start: str | None, end: str | None) -> str:
    if not start:
        return "-"
    return start if not end or end == start else f"{start} .. {end}"


def _ranges(numbers: list[int]) -> str:
    """Line numbers with consecutive runs collapsed: [29, 32, 33, 34, 37] -> "29, 32-34, 37"."""
    runs: list[list[int]] = []
    for n in sorted(numbers):
        if runs and n == runs[-1][1] + 1:
            runs[-1][1] = n
        else:
            runs.append([n, n])
    return ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in runs)


def _finding(f: dict) -> list[str]:
    evidence = f["evidence"]
    more = f.get("event_count", len(evidence)) - len(evidence)
    shown = evidence if len(evidence) <= EVIDENCE_SHOWN else evidence[:EVIDENCE_SHOWN - 1] + evidence[-1:]
    out = [f"  {f['rule']}: {f['description']}"]
    if len(shown) < len(evidence) or more > 0:
        out.append(f"    lines {_ranges([e['line'] for e in evidence])}" + (f" (+{more} more events)" if more > 0 else ""))
    return out + [f"    {e['line']}: {e['text']}" for e in shown]


def to_text(rep: dict, show_all: bool = False) -> str:
    """Detected incidents (every incident with `show_all`) and their findings."""
    s = rep["summary"]
    hidden = 0 if show_all else s["incidents"] - s["incidents_detected"]
    out = [f"{rep['run']['filename']}: {s['incidents_detected']} incident(s) detected"
           + (f", {hidden} not detected (--all lists them)" if hidden else "")]
    for inc in rep["incidents"]:
        if not (show_all or inc["incident_detected"]):
            continue
        who = ", ".join(inc["entities"]["ips"] + inc["entities"]["users"]) or "-"
        state = "" if inc["incident_detected"] else "  not detected"
        out += ["", f"{inc['id']}  {inc['severity']}  {_window(inc['start_ts'], inc['end_ts'])}  {who}{state}"]
        for f in inc["findings"]:
            out += _finding(f)
    rejected = [a["finding_id"] for a in rep["audit"] if a["status"] == "FAIL"]
    if rejected:
        out += ["", f"Verifier rejected {len(rejected)} finding(s): {', '.join(rejected)}"]
    if rep.get("narrative_source", "").startswith("llm:"):
        out += ["", rep["narrative"]]
    elif rep.get("llm_error"):
        out += ["", f"LLM narrative unavailable: {rep['llm_error']}"]
    return "\n".join(out) + "\n"
