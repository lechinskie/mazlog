"""Confidence tiers, severities and the Verifier's audit.

Confidence tiers (Le et al. 2026, Fig. 9-b):
    CONFIRMED  (>95%)    successful breach, e.g. "200 OK" after SQLi
    CONTAINED  (cap 92%) high-fidelity attacks BLOCKED/DROPPED
    SUSPICIOUS (60-84%)  scanning, 404s without clear payload
    LOW        (<60%)    noise / inconclusive
Application tiers (Le et al. 2026, Fig. 10): EXPLICIT with an error code, PARTIAL without diagnostics.
The audit is the Hallucination Guard of Le et al. 2026, Fig. 13.
"""

from __future__ import annotations

from typing import Any

SECURITY = "SECURITY"
APPLICATION = "APPLICATION"
NETWORK = "NETWORK"
HARDWARE = "HARDWARE"

CONFIRMED = "CONFIRMED"
CONTAINED = "CONTAINED"
SUSPICIOUS = "SUSPICIOUS"
LOW = "LOW"
EXPLICIT = "EXPLICIT"
PARTIAL = "PARTIAL"

SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
TIER_SEVERITY = {
    CONFIRMED: "HIGH",
    CONTAINED: "MEDIUM",
    SUSPICIOUS: "MEDIUM",
    LOW: "LOW",
    EXPLICIT: "HIGH",
    PARTIAL: "MEDIUM",
}

# which domains each analysing agent may diagnose
AGENT_DOMAINS = {
    "signatures": {SECURITY, APPLICATION},
    "anomaly": {SECURITY},
}

MITRE = {
    "T1110": "Brute Force",
    "T1110.001": "Brute Force: Password Guessing",
    "T1078": "Valid Accounts",
    "T1548.003": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
    "T1595.002": "Active Scanning: Vulnerability Scanning",
    "T1595.003": "Active Scanning: Wordlist Scanning",
    "T1190": "Exploit Public-Facing Application",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1110.003": "Brute Force: Password Spraying",
    "T1110.004": "Brute Force: Credential Stuffing",
    "T1136.001": "Create Account: Local Account",
    "T1098": "Account Manipulation",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1213": "Data from Information Repositories",
    "T1505.003": "Server Software Component: Web Shell",
    "T1059": "Command and Scripting Interpreter",
}


# in the order of the ATT&CK matrix, by the name used in rule tags (attack.<tactic>)
TACTICS = {
    "reconnaissance": ("TA0043", "Reconnaissance"),
    "resource_development": ("TA0042", "Resource Development"),
    "initial_access": ("TA0001", "Initial Access"),
    "execution": ("TA0002", "Execution"),
    "persistence": ("TA0003", "Persistence"),
    "privilege_escalation": ("TA0004", "Privilege Escalation"),
    "defense_evasion": ("TA0005", "Defense Evasion"),
    "credential_access": ("TA0006", "Credential Access"),
    "discovery": ("TA0007", "Discovery"),
    "lateral_movement": ("TA0008", "Lateral Movement"),
    "collection": ("TA0009", "Collection"),
    "command_and_control": ("TA0011", "Command and Control"),
    "exfiltration": ("TA0010", "Exfiltration"),
    "impact": ("TA0040", "Impact"),
}
TACTIC_ID = {name: tid for tid, name in TACTICS.values()}


def technique_url(technique: str) -> str:
    return f"https://attack.mitre.org/techniques/{technique.replace('.', '/')}/"


def propose_confidence(tier: str, evidence_count: int, strength: float = 0.0) -> int:
    """The confidence a detector proposes; the Verifier enforces the caps afterwards."""
    n = max(1, evidence_count)

    if tier == CONFIRMED:
        return min(99, 96 + (n - 1))
    if tier == CONTAINED:
        return min(99, 70 + 3 * n)
    if tier == SUSPICIOUS:
        return int(min(99, 60 + 2 * n + strength))
    if tier == EXPLICIT:
        return min(99, 91 + n)
    if tier == PARTIAL:
        return min(99, 60 + 3 * n)

    return 40


REJECTING_CHECKS = ("evidence", "verbatim", "domain")
CONFIDENCE_CAPS = {
    CONTAINED: ("contained_cap", "CONTAINED (blocked) attack"),
    SUSPICIOUS: ("suspicious_max", "SUSPICIOUS finding"),
    LOW: ("low_max", "LOW finding"),
    PARTIAL: ("app_partial_cap", "Error without explicit diagnostics"),
}


def _rejection(f: dict[str, Any], originals: list[str]) -> tuple[str, str] | None:
    """(check, reason) of the first of REJECTING_CHECKS the finding fails."""
    evidence = f.get("evidence") or []
    if not evidence:
        return "evidence", "No evidence lines (evidence gap)."

    for e in evidence:
        ln = e.get("line")
        if not isinstance(ln, int) or ln < 1 or ln > len(originals):
            return "verbatim", f"Evidence cites line {ln}, which does not exist."
        if originals[ln - 1] != e.get("text"):
            return "verbatim", f"Evidence for line {ln} does not match the original log verbatim."

    if f.get("domain") not in AGENT_DOMAINS.get(f.get("agent"), set()):
        return "domain", f"Agent '{f.get('agent')}' may not diagnose domain {f.get('domain')}."

    return None


def _governed_confidence(f: dict[str, Any], v: dict, reasons: list[str]) -> tuple[int, str]:
    """(confidence, tier) after the caps of the tier and of the evidence."""
    conf = int(f.get("confidence") or 0)
    tier = f.get("tier")

    if tier in CONFIDENCE_CAPS:
        setting, what = CONFIDENCE_CAPS[tier]
        if conf > v[setting]:
            reasons.append(f"{what} capped at {v[setting]}% (was {conf}%).")
            conf = v[setting]

    weak = tier in (SUSPICIOUS, CONTAINED) and conf < v["suspicious_min"]

    if f.get("domain") == SECURITY and weak:
        reasons.append(f"Confidence {conf}% is below {v['suspicious_min']}%: reclassified as LOW.")
        tier = LOW

    if len(f["evidence"]) == 1 and conf > v["single_source_cap"]:
        reasons.append(f"Single-source evidence capped at {v['single_source_cap']}% (was {conf}%).")
        conf = v["single_source_cap"]

    if conf > v["max_confidence"]:
        reasons.append(f"Confidence never reaches 100%: capped at {v['max_confidence']}%.")
        conf = v["max_confidence"]

    return conf, tier


def _aligned_severity(f: dict[str, Any], tier: str, v: dict, reasons: list[str]) -> str:
    """CRITICAL needs evidence of a crash, corruption or outage, and a security finding is never
    more severe than its outcome tier."""
    sev = f.get("severity") or TIER_SEVERITY.get(tier, "LOW")

    if tier != f.get("tier") and sev != "CRITICAL":
        sev = TIER_SEVERITY.get(tier, sev)

    if sev == "CRITICAL":
        text = " ".join(e["text"].lower() for e in f["evidence"])

        if not any(keyword.lower() in text for keyword in v["critical_keywords"]):
            reasons.append(
                "CRITICAL requires evidence of a crash, data corruption or outage: downgraded to HIGH."
            )
            sev = "HIGH"

    tier_sev = TIER_SEVERITY.get(tier)
    too_severe = tier_sev and SEVERITY_ORDER.index(sev) > SEVERITY_ORDER.index(tier_sev)

    if f.get("domain") == SECURITY and too_severe:
        reasons.append(f"Severity {sev} does not match a {tier} outcome: aligned to {tier_sev}.")
        sev = tier_sev

    return sev


def audit_finding(f: dict[str, Any], originals: list[str], cfg: dict) -> dict[str, Any]:
    """Audit one finding: reject it, or correct its confidence, tier and severity in place.

    Returns the audit record.
    """
    rec = {
        "finding_id": f.get("id"),
        "rule": f.get("rule"),
        "agent": f.get("agent"),
        "original_confidence": f.get("confidence"),
        "original_severity": f.get("severity"),
        "original_tier": f.get("tier"),
    }
    rejection = _rejection(f, originals)

    if rejection:
        failed, why = rejection
        passed = REJECTING_CHECKS[: REJECTING_CHECKS.index(failed)]
        return {
            **rec,
            "status": "FAIL",
            "checks": {**dict.fromkeys(passed, "PASS"), failed: "FAIL"},
            "reasons": [why],
            "final_confidence": None,
            "final_severity": None,
            "final_tier": None,
        }

    reasons: list[str] = []
    conf, tier = _governed_confidence(f, cfg["verifier"], reasons)
    sev = _aligned_severity(f, tier, cfg["verifier"], reasons)
    checks = {
        **dict.fromkeys(REJECTING_CHECKS, "PASS"),
        "confidence": "PASS"
        if (conf, tier) == (f.get("confidence"), f.get("tier"))
        else "CORRECTED",
        "severity": "PASS" if sev == f.get("severity") else "CORRECTED",
    }
    f["confidence"], f["tier"], f["severity"] = conf, tier, sev
    return {
        **rec,
        "status": "CORRECTED" if "CORRECTED" in checks.values() else "PASS",
        "checks": checks,
        "reasons": reasons,
        "final_confidence": conf,
        "final_severity": sev,
        "final_tier": tier,
    }
