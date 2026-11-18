"""Rule files: loading, validation and one fixture directory per rule."""

import json
import os
import re
from pathlib import Path

import pytest

from mazlog import config as C
from mazlog import governance as g
from mazlog.detectors import DETECTORS
from mazlog.cli import main as cli
from mazlog.pipeline import analyze_sync
from mazlog.rules import RULES_DIR, RuleError, builtin_rules, parse_rule

RULES = builtin_rules()
VALID = (RULES_DIR / "web" / "web_scan_404.toml").read_text()


def test_builtin_rules_are_consistent():
    assert len(RULES) == len(list(RULES_DIR.glob("*/*.toml"))) >= 18
    for rule in RULES.values():
        assert set(rule.techniques) <= set(g.MITRE), rule.id
        assert {g.technique_url(t) for t in rule.techniques} <= set(rule.references), rule.id
        assert f"rules.{rule.id}.enabled" in C.FIELDS
        for p in DETECTORS[rule.detector].params:
            assert p.type in C.TYPES
            assert C.FIELDS[f"rules.{rule.id}.{p.name}"].default == rule.params[p.name]


def write(tmp_path, text, logsource="web", name="web_scan_404"):
    path = tmp_path / logsource / f"{name}.toml"
    path.parent.mkdir(exist_ok=True)
    path.write_text(text)
    return path


def test_valid_rule_file(tmp_path):
    rule = parse_rule(write(tmp_path, VALID))
    assert rule.id == "web_scan_404" and rule.detector == "http_404_burst"
    assert rule.params == {"threshold": 20, "window_s": 60} and rule.techniques == ["T1595.003"]


@pytest.mark.parametrize("change, message", [
    (lambda s: s.replace('status = "stable"', 'status = "done"'), "status must be one of"),
    (lambda s: s.replace('level = "medium"', 'level = "urgent"'), "level must be one of"),
    (lambda s: s.replace('title = "Web scanning (404 burst)"\n', ""), "'title' is required"),
    (lambda s: s.replace('id = "web_scan_404"', 'id = "Web-Scan"'), "lowercase words"),
    (lambda s: s.replace('id = "web_scan_404"', 'id = "web_other"'), "must be named <id>.toml"),
    (lambda s: s.replace('id = "web_scan_404"', 'id = "syslog_scan_404"'), "must start with '<logsource>_'"),
    (lambda s: s.replace('logsource = "web"', 'logsource = "dns"'), "logsource must be one of"),
    (lambda s: s.replace('"attack.t1595.003"', '"T1595.003"'), "tag 'T1595.003'"),
    (lambda s: re.sub(r"references = \[.*?\]", 'references = "Le"', s, flags=re.S), "'references' must be a list of strings"),
    (lambda s: 'owner = "me"\n' + s, "unknown field(s): owner"),
    (lambda s: s.replace('detector = "http_404_burst"', 'detector = "nope"'), "unknown detector 'nope'"),
    (lambda s: s.replace("window_s = 60\n", ""), "missing: window_s"),
    (lambda s: s + "burst = 3\n", "unknown: burst"),
    (lambda s: s.replace("threshold = 20", "threshold = "), "invalid TOML"),
])
def test_invalid_rule_file(tmp_path, change, message):
    with pytest.raises(RuleError) as err:
        parse_rule(write(tmp_path, change(VALID)))
    assert message in str(err.value) and "web_scan_404.toml" in str(err.value)


@pytest.mark.parametrize("change, message", [
    (lambda s: s.replace("threshold = 20", "threshold = 1"), "threshold: must be >= 2"),
    (lambda s: s.replace("threshold = 20", 'threshold = "20"'), "threshold: expected int"),
    (lambda s: s.replace("threshold = 20", "threshold = true"), "threshold: expected integer"),
])
def test_invalid_parameter_default(tmp_path, change, message):
    rule = parse_rule(write(tmp_path, change(VALID)))
    with pytest.raises(RuleError) as err:
        C._rule_fields(rule)
    assert message in str(err.value) and "web_scan_404.toml" in str(err.value)


# ------------------------------------------------------------------ user rule directory
SSTI = """id = "web_template_injection"
title = "Web template injection"
status = "experimental"
description = "Template expressions in the request target."
level = "high"
tags = ["attack.initial_access", "attack.t1190"]
logsource = "web"

[detection]
detector = "url_payload"
category = "Template Injection"
blocked_statuses = [403]
patterns = ['\\{\\{.*\\}\\}']
"""
SSTI_LOG = '192.0.2.9 - - [17/Nov/2026:14:00:00 +0000] "GET /hello?name={{7*7}} HTTP/1.1" 200 120 "-" "curl/8.4.0"\n'


@pytest.fixture
def rules_d(tmp_path):
    d = tmp_path / "rules.d"
    d.mkdir()
    yield d
    C.use_rules()


def test_user_rule_is_added(rules_d):
    (rules_d / "web_template_injection.toml").write_text(SSTI)
    C.use_rules(rules_d)
    assert set(C.RULES) == set(RULES) | {"web_template_injection"}
    assert C.defaults()["rules"]["web_template_injection"]["blocked_statuses"] == [403]
    report = analyze_sync(SSTI_LOG, "access.log")
    (finding,) = [f for inc in report["incidents"] for f in inc["findings"]]
    assert finding["rule"] == "web_template_injection" and finding["tier"] == g.CONFIRMED
    off = analyze_sync(SSTI_LOG, "access.log", {"rules": {"web_template_injection": {"enabled": False}}})
    assert off["incidents"] == []
    C.use_rules()
    assert "web_template_injection" not in C.RULES and analyze_sync(SSTI_LOG, "access.log")["incidents"] == []


def test_user_rule_overrides_builtin_rule(rules_d):
    (rules_d / "web_scan_404.toml").write_text(VALID.replace("threshold = 20", "threshold = 3"))
    C.use_rules(rules_d)
    assert len(C.RULES) == len(RULES) and C.RULES["web_scan_404"].path.parent == rules_d
    assert C.defaults()["rules"]["web_scan_404"]["threshold"] == 3


@pytest.mark.parametrize("text, message", [
    (VALID.replace('level = "medium"', 'level = "urgent"'), "level must be one of"),
    (VALID.replace("threshold = 20", "threshold = 1"), "threshold: must be >= 2"),
])
def test_invalid_user_rule_names_the_file(rules_d, capsys, text, message):
    (rules_d / "web_scan_404.toml").write_text(text)
    with pytest.raises(RuleError) as err:
        C.use_rules(rules_d)
    assert message in str(err.value) and str(rules_d / "web_scan_404.toml") in str(err.value)
    assert C.RULES == RULES
    assert cli(["--config", str(rules_d.parent / "c.json"), "config", "show"]) == 2
    assert str(rules_d / "web_scan_404.toml") in capsys.readouterr().err


def test_cli_reads_rules_d_next_to_the_config(rules_d, capsys):
    (rules_d / "web_template_injection.toml").write_text(SSTI)
    cfg = rules_d.parent / "c.json"
    assert cli(["--config", str(cfg), "config", "set", "rules.web_template_injection.blocked_statuses=[403, 406]"]) == 0
    assert json.loads(cfg.read_text()) == {"rules": {"web_template_injection": {"blocked_statuses": [403, 406]}}}
    log = rules_d.parent / "access.log"
    log.write_text(SSTI_LOG)
    assert cli(["--config", str(cfg), "analyze", str(log), "--fail-on-incident"]) == 1
    assert "web_template_injection: 1 request(s) from 192.0.2.9 carrying Template Injection payloads" in capsys.readouterr().out


# ------------------------------------------------------------------ one fixture directory per rule
# tests/rules/<rule-id>/<case>.log is analyzed with the "config" of <case>.json; the findings of that rule
# must equal its "findings". Regenerate with MAZLOG_UPDATE_GOLDEN=1 after reviewing the change.
FIXTURES = Path(__file__).parent / "rules"
CASES = sorted(p.relative_to(FIXTURES).with_suffix("").as_posix() for p in FIXTURES.glob("*/*.log"))


def rule_findings(report: dict, rule_id: str) -> list[dict]:
    findings = sorted((f for inc in report["incidents"] for f in inc["findings"] if f["rule"] == rule_id),
                      key=lambda f: f["id"])
    return [{"category": f["category"], "tier": f["tier"], "severity": f["severity"], "confidence": f["confidence"],
             "mitre": f["mitre"], "entities": f["entities"], "evidence_lines": [e["line"] for e in f["evidence"]]}
            for f in findings]


@pytest.mark.parametrize("case", CASES)
def test_rule_fixture(case):
    rule = RULES[case.split("/")[0]]
    log, expected_path = FIXTURES / f"{case}.log", FIXTURES / f"{case}.json"
    expected = json.loads(expected_path.read_text())
    report = analyze_sync(log.read_bytes(), log.name, expected["config"])
    assert report["summary"]["rejected"] == 0
    got = rule_findings(report, rule.id)
    if os.environ.get("MAZLOG_UPDATE_GOLDEN"):
        expected["findings"] = got
        expected_path.write_text(json.dumps(expected, indent=1) + "\n")
    assert got == expected["findings"]
    for f in got:
        assert set(f["mitre"]) <= set(rule.techniques)
        assert g.SEVERITY_ORDER.index(f["severity"]) <= g.SEVERITY_ORDER.index(rule.level.upper())


@pytest.mark.parametrize("rule_id", sorted(RULES))
def test_every_rule_has_a_positive_and_a_negative_fixture(rule_id):
    counts = [len(json.loads(p.read_text())["findings"]) for p in (FIXTURES / rule_id).glob("*.json")]
    assert any(counts), f"no fixture in tests/rules/{rule_id}/ makes the rule fire"
    assert 0 in counts, f"no fixture in tests/rules/{rule_id}/ shows the rule staying silent"


def test_fixture_directories_match_rules():
    assert {p.name for p in FIXTURES.iterdir() if p.is_dir()} == set(RULES)
