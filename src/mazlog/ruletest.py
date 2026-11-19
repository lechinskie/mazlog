"""Rule fixtures: logs with the findings a rule must produce on them (mazlog rules test).

The fixtures of a rule are in a directory named after its id, one pair of files per case:
    <rule-id>/<case>.log    the log to analyze
    <rule-id>/<case>.json   {"config": {settings for this case}, "findings": [the rule's expected findings]}
The log is analyzed with the default settings plus the case's "config"; the user's config file is not
used, so a case gives the same result everywhere. An expected finding holds the fields of expected() below.
A case passes when the rule's findings equal "findings" and the Verifier rejected nothing.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .pipeline import analyze_sync
from .text import plural

REPO_FIXTURES = Path("tests") / "rules"


def expected(report: dict, rule_id: str) -> list[dict[str, Any]]:
    """The findings of one rule in a report, reduced to the fields a fixture states."""
    findings = sorted((f for inc in report["incidents"] for f in inc["findings"] if f["rule"] == rule_id),
                      key=lambda f: f["id"])
    return [{"category": f["category"], "tier": f["tier"], "severity": f["severity"], "confidence": f["confidence"],
             "mitre": f["mitre"], "entities": f["entities"], "evidence_lines": [e["line"] for e in f["evidence"]]}
            for f in findings]


def fixture_dir(rule_id: str, roots: list[Path]) -> Path | None:
    """The first <root>/<rule-id>/ that holds at least one .log file."""
    for root in roots:
        if any((root / rule_id).glob("*.log")):
            return root / rule_id
    return None


def run_case(rule_id: str, log: Path) -> dict[str, Any]:
    """Analyze one fixture log. Returns the case name, whether it passed, and what to show when it did not."""
    case = {"name": log.stem, "passed": False}
    spec_path = log.with_suffix(".json")
    if not spec_path.is_file():
        return {**case, "error": f"{spec_path.name} is missing"}
    try:
        spec = json.loads(spec_path.read_text())
        want, cfg = spec["findings"], spec.get("config", {})
    except (json.JSONDecodeError, KeyError, TypeError) as err:
        return {**case, "error": f"{spec_path.name}: {type(err).__name__}: {err}"}
    report = analyze_sync(log.read_bytes(), log.name, cfg)
    got = expected(report, rule_id)
    if report["summary"]["rejected"]:
        return {**case, "error": f"the Verifier rejected {plural(report['summary']['rejected'], 'finding')}"}
    return {**case, "passed": got == want, "expected": want, "got": got}
