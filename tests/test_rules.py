"""Rule files: loading and validation."""

import re

import pytest

from mazlog import config as C
from mazlog import governance as g
from mazlog.detectors import DETECTORS
from mazlog.rules import RULES_DIR, RuleError, builtin_rules, parse_rule

RULES = builtin_rules()
VALID = (RULES_DIR / "web" / "web_scan_404.toml").read_text()


def test_builtin_rules_are_consistent():
    assert len(RULES) == len(list(RULES_DIR.glob("*/*.toml"))) >= 18
    known = {(rule, tier) for rule, tier in g.RECOMMENDATIONS}
    for rule in RULES.values():
        assert set(rule.techniques) <= set(g.MITRE), rule.id
        assert any(r == rule.id for r, _ in known), f"{rule.id} has no recommendation"
        assert f"rules.{rule.id}.enabled" in C.FIELDS
        for p in DETECTORS[rule.detector].params:
            assert p.type in C.TYPES
            assert C.FIELDS[f"rules.{rule.id}.{p.name}"].default == rule.params[p.name]
    assert {r for r, _ in known} <= set(RULES)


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
    (lambda s: s.replace('id = "web_scan_404"', 'id = "web_other"'), "<logsource>/<id>.toml"),
    (lambda s: s.replace('logsource = "web"', 'logsource = "dns"'), "logsource must be one of"),
    (lambda s: s.replace('"attack.t1595.003"', '"T1595.003"'), "tag 'T1595.003'"),
    (lambda s: re.sub(r"references = .*", "references = []", s), "at least one source"),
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
