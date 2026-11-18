"""6. Relator: Hmimou2025 Contextual Recommendation System + Le2026 Aggregator & Reporting.

Correlates verified findings by shared entity (IP or user) and time proximity into incidents,
decides Incident_Detected (severity HIGH/CRITICAL and audit not FAIL - Le2026), and writes
the report. An optional local LLM only rewrites the narrative from already-verified facts.
"""

from __future__ import annotations

import asyncio
import json
import urllib.request
from datetime import datetime, timezone

from .. import governance as g
from ..bus import INFORM, Message
from .base import COORDINATOR, RELATOR, Agent


def correlate(findings: list[dict], window: float) -> list[list[dict]]:
    """Union-find: two findings belong together when they share an IP or user and their
    time ranges are at most `window` seconds apart."""
    parent = list(range(len(findings)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def close(a: dict, b: dict) -> bool:
        if a["first_epoch"] is None or b["first_epoch"] is None:
            return False
        gap = max(a["first_epoch"], b["first_epoch"]) - min(a["last_epoch"], b["last_epoch"])
        return gap <= window

    for i, a in enumerate(findings):
        ka = {("ip", x) for x in a["entities"]["ips"]} | {("user", x) for x in a["entities"]["users"]}
        for j in range(i + 1, len(findings)):
            b = findings[j]
            kb = {("ip", x) for x in b["entities"]["ips"]} | {("user", x) for x in b["entities"]["users"]}
            if ka & kb and close(a, b):
                parent[find(i)] = find(j)
    groups: dict[int, list[dict]] = {}
    for i, f in enumerate(findings):
        groups.setdefault(find(i), []).append(f)
    return list(groups.values())


def _sev_max(fs: list[dict]) -> str:
    return max((f["severity"] for f in fs), key=g.SEVERITY_ORDER.index)


def build_incidents(findings: list[dict], cfg: dict) -> list[dict]:
    incidents = []
    for grp in correlate(findings, cfg["relator"]["correlation_window_s"]):
        grp.sort(key=lambda f: (f["first_epoch"] if f["first_epoch"] is not None else float("inf"), f["id"]))
        sev = _sev_max(grp)
        rules = sorted({f["rule"] for f in grp})
        agents = sorted({f["agent"] for f in grp})
        audit_ok = all(f.get("audit", {}).get("status") != "FAIL" for f in grp)
        epochs = [f["first_epoch"] for f in grp if f["first_epoch"] is not None] + \
                 [f["last_epoch"] for f in grp if f["last_epoch"] is not None]
        incidents.append({
            "severity": sev,
            "confidence": max(f["confidence"] for f in grp),
            "incident_detected": sev in ("HIGH", "CRITICAL") and audit_ok,
            "correlated": len(rules) > 1,
            "indicators": len(grp),
            "rules": rules,
            "agents": agents,
            "categories": sorted({f["category"] for f in grp}),
            "domains": sorted({f["domain"] for f in grp}),
            "entities": {"ips": sorted({x for f in grp for x in f["entities"]["ips"]}),
                         "users": sorted({x for f in grp for x in f["entities"]["users"]})},
            "mitre": [{"id": t, "name": g.MITRE.get(t, "")} for t in sorted({t for f in grp for t in f["mitre"]})],
            "start": min(epochs) if epochs else None,
            "end": max(epochs) if epochs else None,
            "start_ts": next((f["first_ts"] for f in grp if f["first_ts"]), None),
            "end_ts": max((f["last_ts"] for f in grp if f["last_ts"]), default=None,
                          key=lambda s: s or ""),
            "findings": grp,
            "recommendations": list(dict.fromkeys(f["recommendation"] for f in sorted(
                grp, key=lambda f: (-g.SEVERITY_ORDER.index(f["severity"]), -f["confidence"])))),
        })
    # detected first, then severity, then how many different rules agree (correlation), then confidence
    incidents.sort(key=lambda i: (not i["incident_detected"], -g.SEVERITY_ORDER.index(i["severity"]),
                                  -len(i["rules"]), -i["confidence"], i["start"] or 0))
    for n, inc in enumerate(incidents, 1):
        inc["id"] = f"INC-{n:03d}"
    return incidents


def narrative(incidents: list[dict]) -> str:
    detected = [i for i in incidents if i["incident_detected"]]
    if not incidents:
        return "No suspicious activity survived verification."
    parts = [f"{len(incidents)} incident(s) after correlation, {len(detected)} flagged as Incident_Detected "
             f"(severity HIGH/CRITICAL with a clean audit)."]
    for inc in incidents[:5]:
        who = ", ".join(inc["entities"]["ips"] + inc["entities"]["users"]) or "no shared entity"
        # one entry per category, in order of first appearance, with count and strongest tier
        cats: dict[str, list[dict]] = {}
        for f in inc["findings"]:
            cats.setdefault(f["category"], []).append(f)
        chain = " -> ".join(
            f"{c}{f' x{len(fs)}' if len(fs) > 1 else ''} ({max(fs, key=lambda f: f['confidence'])['tier']}, "
            f"{max(f['confidence'] for f in fs)}%)" for c, fs in cats.items())
        parts.append(f"{inc['id']} [{inc['severity']}] {who}: {chain}.")
    return " ".join(parts)


def llm_narrative(incidents: list[dict], cfg: dict) -> str:
    llm = cfg["relator"]["llm"]
    facts = [{"id": i["id"], "severity": i["severity"], "detected": i["incident_detected"],
              "entities": i["entities"], "start": i["start_ts"], "end": i["end_ts"],
              "mitre": [m["id"] for m in i["mitre"]],
              "findings": [{"category": f["category"], "tier": f["tier"], "confidence": f["confidence"],
                            "description": f["description"]} for f in i["findings"]]} for i in incidents]
    prompt = ("You are a SOC analyst. Write a short incident summary (max 6 sentences) for a human operator. "
              "Use ONLY the verified facts below; do not invent IPs, users, times or techniques. "
              "Start with the most severe incident.\n\nVERIFIED FACTS (JSON):\n" + json.dumps(facts, indent=1))
    body = json.dumps({"model": llm["model"], "prompt": prompt, "stream": False}).encode()
    req = urllib.request.Request(llm["endpoint"], data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=llm["timeout_s"]) as r:
        return json.loads(r.read())["response"].strip()


def to_markdown(rep: dict) -> str:
    s = rep["summary"]
    L = [f"# mazlog report - {rep['run'].get('filename', '')}" if "run" in rep else "# mazlog report", "",
         f"Generated {rep['generated_at']}", "", "## Summary", "", rep["narrative"], "",
         f"| Lines | Events | Findings | Verified | Corrected | Rejected | Incidents | Detected |",
         "|---|---|---|---|---|---|---|---|",
         f"| {s['lines']} | {s['events']} | {s['findings_total']} | {s['verified']} | {s['corrected']} | "
         f"{s['rejected']} | {s['incidents']} | {s['incidents_detected']} |", ""]
    for inc in rep["incidents"]:
        flag = "INCIDENT DETECTED" if inc["incident_detected"] else "not escalated"
        L += [f"## {inc['id']} - {inc['severity']} - {flag}", "",
              f"- Window: {inc['start_ts']} -> {inc['end_ts']}",
              f"- Entities: IPs {', '.join(inc['entities']['ips']) or '-'}; users {', '.join(inc['entities']['users']) or '-'}",
              f"- MITRE ATT&CK: {', '.join(m['id'] + ' ' + m['name'] for m in inc['mitre']) or '-'}",
              f"- Max confidence: {inc['confidence']}%", "", "### Findings", ""]
        for f in inc["findings"]:
            L.append(f"- **{f['id']} {f['category']}** ({f['rule']}, {f['tier']}, {f['severity']}, "
                     f"{f['confidence']}%, audit {f['audit']['status']}): {f['description']}")
            for r in f["audit"]["reasons"]:
                L.append(f"  - guard: {r}")
            L.append("")
            L.append("  ```")
            L += [f"  {e['line']:>6}: {e['text']}" for e in f["evidence"]]
            L.append("  ```")
        L += ["", "### Recommended actions", ""] + [f"- {r}" for r in inc["recommendations"]] + [""]
    rej = [a for a in rep["audit"] if a["status"] == "FAIL"]
    if rej:
        L += ["## Rejected by the Verifier", ""] + [f"- {a['finding_id']} ({a['rule']}): {'; '.join(a['reasons'])}" for a in rej] + [""]
    return "\n".join(L)


class Relator(Agent):
    name = RELATOR

    async def handle(self, msg: Message) -> None:
        c = msg.content
        if c["type"] != "verified":
            return
        findings, audit = c["findings"], c["audit"]
        await self.set_state("working", f"correlating {len(findings)} findings")
        incidents = await asyncio.to_thread(build_incidents, findings, self.cfg)
        text = narrative(incidents)
        source = "deterministic"
        llm_error = None
        if self.cfg["relator"]["llm"]["enabled"] and incidents:
            await self.set_state("working", "asking local LLM for the narrative")
            try:
                text = await asyncio.to_thread(llm_narrative, incidents, self.cfg)
                source = "llm:" + self.cfg["relator"]["llm"]["model"]
            except Exception as e:  # LLM is optional; keep the deterministic text
                llm_error = f"{type(e).__name__}: {e}"
        counts = {s: sum(1 for a in audit if a["status"] == s) for s in ("PASS", "CORRECTED", "FAIL")}
        report = {
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "narrative": text, "narrative_source": source, "llm_error": llm_error,
            "summary": {
                "findings_total": len(audit), "verified": counts["PASS"], "corrected": counts["CORRECTED"],
                "rejected": counts["FAIL"], "incidents": len(incidents),
                "incidents_detected": sum(1 for i in incidents if i["incident_detected"]),
                "anomaly_detected": any(i["incident_detected"] for i in incidents),
            },
            "incidents": incidents,
            "audit": audit,
        }
        await self.stage_done(incidents=len(incidents))
        await self.send(COORDINATOR, INFORM, {"type": "report", "report": report})
