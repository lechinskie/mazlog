"""Security definitions taken from the reference papers and the Verifier's audit logic.

Confidence governance (Le2026, Fig. 9-b "Senior SOC Forensic Analyst"):
    CONFIRMED  (>95%)    successful breach, e.g. "200 OK" after SQLi
    CONTAINED  (cap 92%) high-fidelity attacks BLOCKED/DROPPED
    SUSPICIOUS (60-84%)  scanning, 404s without clear payload
    LOW        (<60%)    noise / inconclusive
Hallucination Guard (Le2026, Fig. 13): verbatim evidence, no evidence gap,
not >92 for BLOCKED, not >95 for single-source, never 100, domain isolation,
CRITICAL only for crashes / data corruption / outages with evidence.
Aggregator (Le2026): Incident_Detected only when severity is HIGH or CRITICAL
and the forensic audit did not FAIL.
"""

from __future__ import annotations

from typing import Any

# Domains (Le2026 Body Formatter: Hardware, Network, Security, Application)
SECURITY = "SECURITY"
APPLICATION = "APPLICATION"
NETWORK = "NETWORK"
HARDWARE = "HARDWARE"

# Security confidence tiers (Le2026 Fig. 9-b)
CONFIRMED = "CONFIRMED"
CONTAINED = "CONTAINED"
SUSPICIOUS = "SUSPICIOUS"
LOW = "LOW"
# Application tiers (Le2026 hardware/app analysts: >90 only for explicit error codes,
# <75 when diagnostic data is missing)
EXPLICIT = "EXPLICIT"
PARTIAL = "PARTIAL"

SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
TIER_SEVERITY = {CONFIRMED: "HIGH", CONTAINED: "MEDIUM", SUSPICIOUS: "MEDIUM", LOW: "LOW",
                 EXPLICIT: "HIGH", PARTIAL: "MEDIUM"}

# Domain isolation: which domains each analysing agent may diagnose.
AGENT_DOMAINS = {
    "signatures": {SECURITY, APPLICATION},
    "anomaly": {SECURITY},
}

# MITRE ATT&CK techniques used by the rules (Le2026 requires ATT&CK mapping).
MITRE = {
    "T1110": "Brute Force",
    "T1110.001": "Brute Force: Password Guessing",
    "T1078": "Valid Accounts",
    "T1548.003": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
    "T1595.002": "Active Scanning: Vulnerability Scanning",
    "T1595.003": "Active Scanning: Wordlist Scanning",
    "T1190": "Exploit Public-Facing Application",
    "T1059.004": "Command and Scripting Interpreter: Unix Shell",
    "T1110.004": "Brute Force: Credential Stuffing",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1213": "Data from Information Repositories",
    "T1505.003": "Server Software Component: Web Shell",
    "T1059": "Command and Scripting Interpreter",
}


def propose_confidence(tier: str, evidence_count: int, strength: float = 0.0) -> int:
    """Detector-side confidence proposal. The Verifier enforces the caps afterwards,
    exactly like the analyst -> guard -> aggregator chain of Le2026."""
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


RECOMMENDATIONS = {
    ("ssh_brute_force", CONTAINED): "Block {ips} at the firewall (fail2ban), disable SSH password authentication "
                                    "and keep monitoring targeted accounts: {users}.",
    ("ssh_brute_force", CONFIRMED): "Treat account(s) {users} as compromised: lock/reset credentials, kill active "
                                    "sessions, block {ips} and review everything executed after the login.",
    ("privilege_escalation", CONFIRMED): "Review the sudo commands run by {users}, audit /etc/sudoers, rotate "
                                         "credentials and check for persistence (cron, authorized_keys, new users).",
    ("web_scan", SUSPICIOUS): "Rate-limit or block {ips}; verify no hidden/admin endpoint answered 200 during the scan.",
    ("scanner_user_agent", SUSPICIOUS): "Block {ips} at the WAF/reverse proxy and review the scanned endpoints "
                                        "for known vulnerabilities.",
    ("web_attack", CONFIRMED): "Request with attack payload returned success: isolate the endpoint, review "
                               "application/DB logs for data access, patch input handling (parameterized "
                               "queries / output encoding) and block {ips}.",
    ("web_attack", CONTAINED): "Attack was blocked; keep the WAF rule, block {ips} and confirm the endpoint "
                               "is not reachable through other paths.",
    ("web_attack", SUSPICIOUS): "Attack payload without clear success; verify input validation on the targeted "
                                "endpoint and monitor {ips}.",
    ("sensitive_file", CONFIRMED): "Secrets/internal files were served to {ips}: block public access to these "
                                   "paths, rotate every credential they contain (app key, JWT secret, DB, "
                                   "SMTP, API tokens) and invalidate sessions/tokens issued with them.",
    ("webshell", CONFIRMED): "A script planted in an upload/static directory was executed by {ips}: take the "
                             "site offline or block the path, preserve and remove the file, find the upload "
                             "request that created it, and assume the web server account is compromised.",
    ("service_account_escalation", CONFIRMED): "Service account {users} opened a session as another user / root: "
                                               "the host is compromised. Isolate it, reset the target accounts' "
                                               "passwords and sudo rights, and look for persistence (cron, keys).",
    ("large_response", SUSPICIOUS): "Unusually large download by {ips}: check whether the endpoint requires "
                                    "authentication and what data it returned; treat as possible data leak.",
    ("web_login_attack", CONTAINED): "Repeated failed web logins from {ips}: rate-limit/lock the login "
                                     "endpoint, add MFA/CAPTCHA and check for leaked credentials.",
    ("web_login_attack", CONFIRMED): "Failed logins from {ips} were followed by a successful one: identify the "
                                     "accounts used (application log), reset their passwords and review "
                                     "their sessions.",
    ("error_burst", SUSPICIOUS): "{ips} triggered many server errors on one endpoint: likely injection "
                                 "probing with the payload in the request body; review that code path "
                                 "(parameterized queries) and the database log for the period.",
    ("off_hours_login", SUSPICIOUS): "Confirm with the owner of {users} that the out-of-hours login from {ips} "
                                     "was legitimate.",
    ("unknown_ip_login", SUSPICIOUS): "Confirm that {users} logging in from {ips} (outside the allowlist) is "
                                      "legitimate; add the IP to the allowlist or block it.",
    ("app_crash", EXPLICIT): "Process crashed: collect the core dump, check for memory corruption/exploitation "
                             "attempts and restart the service.",
    ("app_exception", EXPLICIT): "Open a ticket for the development team with the stack trace; check whether "
                                 "the error is triggered by external input.",
    ("app_exception", PARTIAL): "Collect more diagnostics (stack trace, error code) before escalating.",
    ("http_5xx", PARTIAL): "Correlate the 5xx responses with application logs; if triggered by attack payloads, "
                           "treat as possible exploitation.",
    ("rate_spike", SUSPICIOUS): "Unusual event volume: check whether {ips} is automated (bot, scanner, DoS) "
                                "and apply rate limiting.",
    ("source_outlier", SUSPICIOUS): "Source {ips} produces far more events than its peers; review its activity.",
}


def recommendation(rule: str, tier: str, ips: list[str], users: list[str]) -> str:
    tpl = RECOMMENDATIONS.get((rule, tier)) or RECOMMENDATIONS.get((rule, CONFIRMED)) \
        or "Review the evidence and decide on containment."
    return tpl.format(ips=", ".join(ips) or "the source", users=", ".join(users) or "the affected account")


# ------------------------------------------------------------------ Verifier audit
def audit_finding(f: dict[str, Any], originals: list[str], cfg: dict) -> dict[str, Any]:
    """Run the Hallucination Guard checks on one finding.

    Returns an audit record. status: PASS | CORRECTED | FAIL. On PASS/CORRECTED the
    finding's confidence/severity/tier are updated in place.
    """
    v = cfg["verifier"]
    reasons: list[str] = []
    checks: dict[str, str] = {}
    rec = {
        "finding_id": f.get("id"), "rule": f.get("rule"), "agent": f.get("agent"),
        "original_confidence": f.get("confidence"), "original_severity": f.get("severity"),
        "original_tier": f.get("tier"),
    }

    def fail(check: str, why: str) -> dict[str, Any]:
        checks[check] = "FAIL"
        reasons.append(why)
        return {**rec, "status": "FAIL", "checks": checks, "reasons": reasons,
                "final_confidence": None, "final_severity": None, "final_tier": None}

    # 1. Evidence present (no evidence gap)
    evidence = f.get("evidence") or []
    if not evidence:
        return fail("evidence", "No evidence lines (evidence gap).")
    checks["evidence"] = "PASS"

    # 2. Verbatim check: character-for-character match with the original log
    for e in evidence:
        ln = e.get("line")
        if not isinstance(ln, int) or ln < 1 or ln > len(originals):
            return fail("verbatim", f"Evidence cites line {ln}, which does not exist.")
        if originals[ln - 1] != e.get("text"):
            return fail("verbatim", f"Evidence for line {ln} does not match the original log verbatim.")
    checks["verbatim"] = "PASS"

    # 3. Domain isolation
    allowed = AGENT_DOMAINS.get(f.get("agent"), set())
    if f.get("domain") not in allowed:
        return fail("domain", f"Agent '{f.get('agent')}' may not diagnose domain {f.get('domain')}.")
    checks["domain"] = "PASS"

    corrected = False
    conf = int(f.get("confidence") or 0)
    tier = f.get("tier")

    # 4. Confidence governance (domain-specific caps)
    if tier == CONTAINED and conf > v["contained_cap"]:
        reasons.append(f"CONTAINED (blocked) attack capped at {v['contained_cap']}% (was {conf}%).")
        conf = v["contained_cap"]
    elif tier == SUSPICIOUS and conf > v["suspicious_max"]:
        reasons.append(f"SUSPICIOUS finding capped at {v['suspicious_max']}% (was {conf}%).")
        conf = v["suspicious_max"]
    elif tier == LOW and conf > v["low_max"]:
        reasons.append(f"LOW finding capped at {v['low_max']}% (was {conf}%).")
        conf = v["low_max"]
    elif tier == PARTIAL and conf > v["app_partial_cap"]:
        reasons.append(f"Error without explicit diagnostics capped at {v['app_partial_cap']}% (was {conf}%).")
        conf = v["app_partial_cap"]
    if f.get("domain") == SECURITY and tier in (SUSPICIOUS, CONTAINED) and conf < v["suspicious_min"]:
        reasons.append(f"Confidence {conf}% is below {v['suspicious_min']}%: reclassified as LOW.")
        tier = LOW
    if len(evidence) == 1 and conf > v["single_source_cap"]:
        reasons.append(f"Single-source evidence capped at {v['single_source_cap']}% (was {conf}%).")
        conf = v["single_source_cap"]
    if conf > v["max_confidence"]:
        reasons.append(f"Confidence never reaches 100%: capped at {v['max_confidence']}%.")
        conf = v["max_confidence"]
    checks["confidence"] = "CORRECTED" if conf != f.get("confidence") or tier != f.get("tier") else "PASS"
    corrected |= checks["confidence"] == "CORRECTED"

    # 5. Severity alignment: CRITICAL only for crashes / corruption / outages with evidence
    sev = f.get("severity") or TIER_SEVERITY.get(tier, "LOW")
    if tier != f.get("tier"):
        sev = TIER_SEVERITY.get(tier, sev) if sev != "CRITICAL" else sev
    if sev == "CRITICAL":
        kws = [k.lower() for k in v["critical_keywords"]]
        text = " ".join(e["text"].lower() for e in evidence)
        if not any(k in text for k in kws):
            reasons.append("CRITICAL requires evidence of a crash, data corruption or outage: downgraded to HIGH.")
            sev = "HIGH"
    # a security finding cannot be more severe than its outcome tier (e.g. a blocked attack is not HIGH)
    tier_sev = TIER_SEVERITY.get(tier)
    if f.get("domain") == SECURITY and tier_sev and SEVERITY_ORDER.index(sev) > SEVERITY_ORDER.index(tier_sev):
        reasons.append(f"Severity {sev} does not match a {tier} outcome: aligned to {tier_sev}.")
        sev = tier_sev
    checks["severity"] = "CORRECTED" if sev != f.get("severity") else "PASS"
    corrected |= checks["severity"] == "CORRECTED"

    f["confidence"], f["tier"], f["severity"] = conf, tier, sev
    return {**rec, "status": "CORRECTED" if corrected else "PASS", "checks": checks, "reasons": reasons,
            "final_confidence": conf, "final_severity": sev, "final_tier": tier}
