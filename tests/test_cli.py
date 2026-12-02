"""The analyze filters and output formats, and the explain and rules commands."""

import json
import re
import shutil
from pathlib import Path

import pytest

from mazlog import config as C
from mazlog import governance as g
from mazlog.cli import main as cli
from mazlog.detectors import DETECTORS
from mazlog.explain import NEEDS_MORE_EVENTS
from mazlog.formats import to_ecs, to_navigator
from mazlog.pipeline import analyze_sync
from mazlog.report import findings as findings_of
from mazlog.source import LogSource
from mazlog.timewindow import parse_time, restrict
from scenarios import generate


@pytest.fixture(scope="module")
def samples(tmp_path_factory):
    d = tmp_path_factory.mktemp("cli-samples")
    generate(d)
    return d


def run_json(capsys, *argv) -> dict:
    assert cli(["analyze", *map(str, argv), "--json"]) == 0
    return json.loads(capsys.readouterr().out)


def test_min_level_filters_findings_and_incidents(samples, capsys):
    log = samples / "web_attack.log"
    full = run_json(capsys, log)
    high = run_json(capsys, log, "--min-level", "high")
    assert {f["severity"] for f in findings_of(full)} == {"MEDIUM", "HIGH"}
    assert [f["id"] for f in findings_of(high)] == [
        f["id"] for f in findings_of(full) if f["severity"] == "HIGH"
    ]
    (inc,) = high["incidents"]
    assert inc["id"] == full["incidents"][0]["id"] and inc["severity"] == "HIGH"
    assert (
        inc["rules"] == sorted({f["rule"] for f in inc["findings"]})
        and "web_error_burst" not in inc["rules"]
    )
    assert (
        high["summary"] | {"other_activity": 5} == full["summary"]
        and full["summary"]["incidents"] == 1
    )
    assert high["other_activity"] == [] and len(full["other_activity"]) == 5
    assert high["run"]["min_level"] == "HIGH" and "min_level" not in full["run"]
    assert {a["finding_id"] for a in high["audit"]} == {a["finding_id"] for a in full["audit"]}
    assert high["summary"]["findings_total"] == full["summary"]["findings_total"]

    assert cli(["analyze", str(log), "--all", "--min-level", "HIGH"]) == 0
    text = capsys.readouterr().out
    assert text.startswith("web_attack.log: 1 incident\nFilters: findings at or above HIGH\n")
    assert "web_sql_injection" in text and "web_error_burst" not in text and "ACT-" not in text

    assert cli(["analyze", str(log), "-q", "--min-level", "CRITICAL", "--fail-on-incident"]) == 0
    assert cli(["analyze", str(log), "-q", "--min-level", "HIGH", "--fail-on-incident"]) == 1
    assert cli(["analyze", str(log), "-q", "--min-level", "HIGH", "--fail-on", "critical"]) == 0
    assert cli(["analyze", str(log), "-q", "--fail-on", "high"]) == 1
    assert cli(["analyze", str(log), "--min-level", "urgent"]) == 2
    assert "invalid choice: 'URGENT'" in capsys.readouterr().err


def test_from_and_to_restrict_the_events_analyzed(samples, capsys):
    log = samples / "web_attack.log"
    full = run_json(capsys, log)
    late = run_json(capsys, log, "--from", "2026-11-17T14:03", "--to", "2026-11-17T14:19:59")
    rules = {f["rule"] for f in findings_of(late)}
    assert "web_login_brute_force" in {f["rule"] for f in findings_of(full)}
    assert (
        "web_login_brute_force" not in rules
        and "web_scan_404" not in rules
        and "web_sensitive_file" in rules
    )
    assert (
        late["run"]["from"] == "2026-11-17T14:03:00+00:00"
        and late["run"]["to"] == "2026-11-17T14:19:59+00:00"
    )
    assert (
        late["run"]["lines"] == full["run"]["lines"]
        and late["summary"]["events"] < full["summary"]["events"]
    )
    assert (
        "2026-11-17T14:03" <= late["run"]["start_ts"] and late["run"]["end_ts"] < "2026-11-17T14:20"
    )
    assert late["summary"]["rejected"] == 0
    lines = log.read_text().splitlines()

    for f in findings_of(late):
        assert all(lines[e["line"] - 1] == e["text"] for e in f["evidence"])

    offset = run_json(
        capsys, log, "--from", "2026-11-17T15:03:00+01:00", "--to", "2026-11-17T14:19:59Z"
    )
    assert [f["evidence"] for f in findings_of(offset)] == [
        f["evidence"] for f in findings_of(late)
    ]

    nothing = run_json(capsys, log, "--from", "2027-01-01")
    assert nothing["incidents"] == [] and nothing["summary"]["events"] == 0

    assert cli(["analyze", str(log), "--from", "yesterday"]) == 2
    assert "--from: 'yesterday' is not an ISO time" in capsys.readouterr().err
    assert cli(["analyze", str(log), "--from", "2026-11-18", "--to", "2026-11-17"]) == 2
    capsys.readouterr()

    local = run_json(
        capsys,
        log,
        "--from",
        "2026-11-17T11:03",
        "--to",
        "2026-11-17T14:19:59Z",
        "--set",
        "normalizer.timezone=America/Sao_Paulo",
    )
    assert [f["evidence"] for f in findings_of(local)] == [f["evidence"] for f in findings_of(late)]


def test_time_window_keeps_line_numbers_and_stack_traces():
    lines = [
        "2026-11-17 10:00:00,000 ERROR early failure",
        "Traceback (most recent call last):",
        "2026-11-17 11:00:00,000 ERROR late failure",
        "Traceback (most recent call last):",
        '  File "app.py", line 3, in handler',
        "2026-11-17 12:00:00,000 INFO done",
    ]
    text = "\n".join(lines)
    source = LogSource(text)
    source.scan()
    kept = restrict(
        source, C.defaults(), parse_time("2026-11-17T10:30"), parse_time("2026-11-17 11:30")
    )

    try:
        assert list(kept) == ["", ""] + text.splitlines()[2:5] + [""]
    finally:
        kept.close()
        kept.path.unlink()

    report = analyze_sync(text, "app.log", time_from=parse_time("2026-11-17T10:30"))
    (finding,) = findings_of(report)
    assert [e["line"] for e in finding["evidence"]] == [3, 4, 5]


def test_window_keeps_the_log_type_of_the_whole_log():
    line = '192.0.2.1 - - [17/Nov/2026:{h:02d}:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "x"\n'
    text = line.format(h=1) * 300 + line.format(h=9) * 10
    report = analyze_sync(text, "access.log", time_from=parse_time("2026-11-17T08:00+00:00"))
    assert report["run"]["log_type"] == "web"
    assert report["summary"]["events"] == 10


def test_ecs_lines(samples, tmp_path, capsys):
    out = tmp_path / "findings.ndjson"
    assert cli(["analyze", str(samples / "web_attack.log"), "--ecs", "-o", str(out)]) == 0
    docs = [json.loads(line) for line in out.read_text().splitlines()]
    report = analyze_sync((samples / "web_attack.log").read_bytes(), "web_attack.log")
    assert len(docs) == len(findings_of(report)) == report["summary"]["findings_total"]
    (sqli,) = [
        d
        for d in docs
        if d["rule"]["id"] == "web_sql_injection" and d["mazlog"]["tier"] == "CONFIRMED"
    ]
    assert sqli == {
        "@timestamp": sqli["event"]["start"],
        "ecs": {"version": "8.11.0"},
        "event": {
            "kind": "alert",
            "category": ["web", "intrusion_detection"],
            "provider": "mazlog",
            "severity": 3,
            "start": sqli["event"]["start"],
            "end": sqli["event"]["end"],
        },
        "message": "2 requests from 192.0.2.77 carrying SQL Injection payloads; HTTP [200]: server answered "
        "with success.",
        "rule": {"id": "web_sql_injection", "name": "Web SQL injection"},
        "threat": {
            "framework": "MITRE ATT&CK",
            "technique": {
                "id": ["T1190"],
                "reference": ["https://attack.mitre.org/techniques/T1190/"],
                "name": ["Exploit Public-Facing Application"],
            },
            "tactic": {"id": ["TA0001"], "name": ["Initial Access"]},
        },
        "source": {"ip": "192.0.2.77"},
        "related": {"ip": ["192.0.2.77"]},
        "url": {"path": "/products"},
        "log": {"file": {"path": "web_attack.log"}},
        "mazlog": {
            "incident_id": "INC-001",
            "finding_id": sqli["mazlog"]["finding_id"],
            "tier": "CONFIRMED",
            "confidence": sqli["mazlog"]["confidence"],
        },
    }
    assert sqli["event"]["start"].startswith("2026-11-17T14:")

    for d in docs:
        assert d["event"]["kind"] == "alert" and d["event"]["severity"] in (1, 2, 3, 4)
        assert d["log"]["file"]["path"] == "web_attack.log"
        assert ("incident_id" in d["mazlog"]) != ("activity_id" in d["mazlog"])
        assert ("threat" in d) == (not d["rule"]["id"].startswith(("any_", "web_server_error")))

    assert (
        cli(
            [
                "analyze",
                str(samples / "benign_auth.log"),
                "--ecs",
                "--set",
                "normalizer.default_year=2026",
            ]
        )
        == 0
    )
    assert capsys.readouterr().out == ""
    assert cli(["analyze", str(samples / "web_attack.log"), "--ecs", "--json"]) == 2
    assert "not allowed with argument" in capsys.readouterr().err


def test_ecs_separates_techniques_and_sub_techniques(samples):
    report = analyze_sync(
        (samples / "ssh_compromise.log").read_bytes(),
        "ssh_compromise.log",
        {"normalizer": {"default_year": 2026}},
    )
    docs = {d["mazlog"]["finding_id"]: d for d in to_ecs(report, C.RULES)}
    (finding,) = [
        f
        for f in findings_of(report)
        if f["rule"] == "syslog_ssh_brute_force" and f["tier"] == "CONFIRMED"
    ]
    doc = docs[finding["id"]]
    assert doc["event"]["category"] == ["authentication", "intrusion_detection"]
    assert doc["threat"]["technique"] == {
        "id": ["T1110", "T1078"],
        "reference": [
            "https://attack.mitre.org/techniques/T1110/",
            "https://attack.mitre.org/techniques/T1078/",
        ],
        "name": ["Brute Force", "Valid Accounts"],
        "subtechnique": {
            "id": ["T1110.001"],
            "reference": ["https://attack.mitre.org/techniques/T1110/001/"],
            "name": ["Brute Force: Password Guessing"],
        },
    }
    assert doc["source"] == {"ip": finding["entities"]["ips"][0]} and "url" not in doc
    assert doc["related"]["user"] == finding["entities"]["users"]
    assert ("user" in doc) == (len(finding["entities"]["users"]) == 1)


def test_navigator_layer(samples, tmp_path, capsys):
    out = tmp_path / "layer.json"
    assert (
        cli(
            [
                "analyze",
                str(samples / "ssh_compromise.log"),
                "--set",
                "normalizer.default_year=2026",
                "-q",
                "--navigator",
                "-o",
                str(out),
            ]
        )
        == 0
    )
    layer = json.loads(out.read_text())
    assert set(layer) == {"name", "versions", "domain", "description", "techniques", "gradient"}
    assert layer["domain"] == "enterprise-attack" and layer["name"] == "mazlog: ssh_compromise.log"
    assert layer["versions"] == {"layer": "4.5", "navigator": "5.1.0"}
    assert layer["gradient"] == {"colors": ["#ffe766", "#ff6666"], "minValue": 1, "maxValue": 4}
    by_id = {t["techniqueID"]: t for t in layer["techniques"]}
    assert len(by_id) == len(layer["techniques"])
    assert by_id["T1110.001"] == {
        "techniqueID": "T1110.001",
        "score": 3,
        "comment": "rules: syslog_ssh_brute_force",
    }
    assert by_id["T1110"] == {"techniqueID": "T1110", "showSubtechniques": True}
    assert by_id["T1078"]["score"] == 3 and "syslog_off_hours_login" in by_id["T1078"]["comment"]

    for t in layer["techniques"]:
        assert set(t) <= {"techniqueID", "score", "comment", "showSubtechniques"}
        assert t["techniqueID"].split(".")[0] in {x.split(".")[0] for x in g.MITRE}

    report = analyze_sync(
        (samples / "ssh_compromise.log").read_bytes(),
        "ssh_compromise.log",
        {"normalizer": {"default_year": 2026}},
    )
    found = {t for f in findings_of(report) for t in f["mitre"]}
    assert {t["techniqueID"] for t in to_navigator(report)["techniques"] if "score" in t} == found

    assert (
        cli(["analyze", str(samples / "web_attack.log"), "--navigator", "--min-level", "HIGH"]) == 0
    )
    high = json.loads(capsys.readouterr().out)
    assert {t["techniqueID"] for t in high["techniques"]} == {
        "T1078",
        "T1110",
        "T1190",
        "T1552",
        "T1552.001",
    }


SSH_FAILURE = "Nov 17 02:10:05 web01 sshd[4242]: Failed password for invalid user admin from 203.0.113.45 port 4022 ssh2"
SQLI = (
    '192.0.2.77 - - [17/Nov/2026:14:10:00 +0000] "GET /products?id=1%27%20OR%201=1-- HTTP/1.1" 200 5120 "-" '
    '"sqlmap/1.7.2"'
)


def explained(capsys, *argv) -> str:
    assert cli(["explain", *argv]) == 0
    return capsys.readouterr().out


def test_explain_ssh_failure_line(capsys):
    out = explained(capsys, SSH_FAILURE, "--set", "normalizer.default_year=2026")
    assert (
        out
        == f"""line 1: {SSH_FAILURE}
  log type: syslog
  event: auth_failure
  time: 2026-11-17T02:10:05+00:00
  severity: WARN
  source_ip: 203.0.113.45
  user: admin
  rules:
    syslog_ssh_brute_force: needs more events: a failed SSH login; the rule needs 5 failed SSH logins from one IP within 60s
    syslog_sudo_after_failures: needs more events: a failed authentication; the rule needs 3 by one user, then a successful sudo within 300s
    any_rate_spike: needs more events: the rule compares the number of events per 60s window across the log
    any_source_outlier: needs more events: the rule compares the number of events per source IP across the log
    no match: syslog_service_brute_force, syslog_service_account_escalation, syslog_account_created, syslog_privileged_group_add, syslog_password_change, syslog_off_hours_login, syslog_unknown_ip_login, syslog_process_crash
"""
    )


def test_explain_web_sqli_line(capsys):
    out = explained(capsys, SQLI, "--set", "rules.web_xss.enabled=false")
    assert out.startswith(
        f"line 1: {SQLI}\n  log type: web\n  event: http_request\n"
        "  time: 2026-11-17T14:10:00+00:00\n  source_ip: 192.0.2.77\n"
        "  method: GET\n  path: /products?id=1%27%20OR%201=1--\n  status: 200\n  size: 5120\n"
        "  user_agent: sqlmap/1.7.2\n  rules:\n"
    )
    assert (
        "    web_sql_injection: match, CONFIRMED, HIGH: 1 request from 192.0.2.77 carrying SQL Injection "
        "payloads; HTTP [200]: server answered with success.\n"
    ) in out
    assert (
        "    web_scanner_user_agent: match, SUSPICIOUS, MEDIUM: 1 request from 192.0.2.77 with scanner"
        in out
    )
    assert (
        "    web_large_response: needs more events: a 2xx response; the rule compares its size"
        in out
    )
    (silent,) = [line for line in out.splitlines() if line.startswith("    no match: ")]
    assert (
        "web_path_traversal" in silent
        and "web_scan_404" in silent
        and "web_sql_injection" not in silent
    )
    assert out.endswith("    disabled: web_xss\n") and "syslog_" not in out


def test_explain_several_lines_from_a_file_or_stdin(tmp_path, capsys, monkeypatch):
    lines = [
        "2026-11-17 10:00:00,000 ERROR payment failed: java.lang.IllegalStateException",
        "    at com.shop.Pay.run(Pay.java:42)",
        "",
        "2026-11-17 10:00:01,000 DEBUG cache hit",
        "Nov 17 03:00:00 web01 sshd[1]: Accepted password for deploy from 203.0.113.45 port 4022 ssh2",
        "not a log line",
    ]
    path = tmp_path / "few.log"
    path.write_text("\n".join(lines) + "\n")
    out = explained(capsys, "--input", str(path), "--set", "normalizer.default_year=2026")
    blocks = out.split("\n\n")
    assert [b.splitlines()[0] for b in blocks] == [
        f"line {n}: {raw}" for n, raw in enumerate([x for x in lines if x], 1)
    ]
    assert "    app_exception: match, EXPLICIT, HIGH: 1x ERROR: payment failed" in blocks[0]
    assert blocks[1].endswith("  rules: none of its own; it is reported with the error on line 1")
    assert blocks[2].endswith("  not analyzed: DEBUG lines are dropped (normalizer.drop_debug)")
    assert (
        "    syslog_off_hours_login: match, SUSPICIOUS, MEDIUM: 1 successful login as 'deploy'"
        in blocks[3]
    )
    assert (
        "    syslog_ssh_brute_force: needs more events: a successful login; the rule needs 5 failed"
        in blocks[3]
    )
    assert (
        blocks[4]
        == "line 5: not a log line\n  log type: unknown\n  not parsed: no rule sees this line\n"
    )

    monkeypatch.setattr("sys.stdin", __import__("io").StringIO(SSH_FAILURE + "\n"))
    assert explained(capsys).startswith(f"line 1: {SSH_FAILURE}\n  log type: syslog\n")
    monkeypatch.setattr("sys.stdin", __import__("io").StringIO(""))
    assert cli(["explain"]) == 2
    assert cli(["explain", "--input", str(tmp_path / "missing.log")]) == 2
    capsys.readouterr()


def test_explain_never_reports_a_match_for_a_rule_that_needs_several_events(capsys):
    assert set(NEEDS_MORE_EVENTS) < set(DETECTORS)
    several = {r.id for r in C.RULES.values() if r.detector in NEEDS_MORE_EVENTS}
    out = explained(capsys, *[SSH_FAILURE] * 8, "--set", "normalizer.default_year=2026")
    assert out.count("syslog_ssh_brute_force: needs more events") == 8
    assert not any(f"{rule_id}: match" in out for rule_id in several)


FIXTURES = Path(__file__).parent / "rules"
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
SSTI_FINDING = {
    "category": "Template Injection",
    "tier": "CONFIRMED",
    "severity": "HIGH",
    "confidence": 95,
    "mitre": ["T1190"],
    "entities": {"ips": ["192.0.2.9"], "users": []},
    "evidence_lines": [1],
}


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    """An empty working directory."""
    monkeypatch.chdir(tmp_path)
    yield tmp_path
    C.use_rules()


def test_rules_list(workdir, capsys):
    assert cli(["rules", "list"]) == 0
    rows = capsys.readouterr().out.splitlines()
    assert rows[0].split() == ["ID", "TITLE", "LEVEL", "ENABLED", "ATT&CK"]
    assert [r.split()[0] for r in rows[1:]] == sorted(C.RULES)
    (row,) = [r for r in rows if r.startswith("syslog_ssh_brute_force ")]
    assert re.split(r"\s{2,}", row) == [
        "syslog_ssh_brute_force",
        "SSH brute force",
        "HIGH",
        "yes",
        "credential_access, T1110.001, T1110.003, initial_access, T1078",
    ]

    (workdir / "mazlog.config.json").write_text('{"rules": {"web_scan_404": {"enabled": false}}}')
    assert cli(["rules", "list", "t1595"]) == 0
    rows = capsys.readouterr().out.splitlines()
    assert [r.split()[0] for r in rows] == ["ID", "web_scan_404", "web_scanner_user_agent"]
    assert (
        re.split(r"\s{2,}", rows[1])[2:4] == ["MEDIUM", "no"]
        and re.split(r"\s{2,}", rows[2])[3] == "yes"
    )


def test_rules_show(workdir, capsys):
    (workdir / "mazlog.config.json").write_text('{"rules": {"web_scan_404": {"threshold": 40}}}')
    assert cli(["rules", "show", "web_scan_404"]) == 0
    out = capsys.readouterr().out
    path = C.RULES["web_scan_404"].path
    assert out == (
        f"# {path}\n{path.read_text().rstrip()}\n\n# settings in effect\n"
        "rules.web_scan_404.enabled = true\n"
        "rules.web_scan_404.threshold = 40   (default 20)\n"
        "rules.web_scan_404.window_s = 60\n"
    )
    assert "https://attack.mitre.org/techniques/T1595/003/" in out
    assert cli(["rules", "show", "web_nothing"]) == 2
    assert "unknown rule 'web_nothing'" in capsys.readouterr().err


def test_rules_test_runs_the_repository_fixtures(monkeypatch, capsys):
    monkeypatch.chdir(FIXTURES.parent.parent)
    assert cli(["rules", "test", "web_sql_injection"]) == 0
    assert capsys.readouterr().out == (
        "web_sql_injection  (tests/rules/web_sql_injection)\n"
        "  pass  benign_queries\n  pass  outcomes\n"
        "2 cases for 1 rule: 2 passed, 0 failed\n"
    )
    assert cli(["rules", "test"]) == 0
    out = capsys.readouterr().out
    cases = len(list(FIXTURES.glob("*/*.log")))
    assert out.endswith(f"{cases} cases for {len(C.RULES)} rules: {cases} passed, 0 failed\n")
    assert "FAIL" not in out and out.count("  pass  ") == cases


def test_rules_test_reports_a_failing_case(workdir, capsys):
    shutil.copytree(FIXTURES / "web_scan_404", workdir / "fx" / "web_scan_404")
    spec = workdir / "fx" / "web_scan_404" / "burst.json"
    data = json.loads(spec.read_text())
    data["findings"][0]["severity"] = "HIGH"
    spec.write_text(json.dumps(data))
    (workdir / "fx" / "web_scan_404" / "orphan.log").write_text(SSTI_LOG)
    assert cli(["rules", "test", "--fixtures", "fx"]) == 1
    out = capsys.readouterr().out
    assert (
        "  FAIL  burst\n        expected: [{" in out
        and '"severity": "MEDIUM"' in out.split("got:")[1]
    )
    assert (
        "  FAIL  orphan\n        orphan.json is missing\n" in out and "  pass  slow_or_few\n" in out
    )
    assert out.endswith(
        f"3 cases for 1 rule: 1 passed, 2 failed; {len(C.RULES) - 1} rules without fixtures\n"
    )

    assert cli(["rules", "test", "web_xss", "--fixtures", "fx"]) == 2
    assert "no fixtures found in fx/<rule-id>/" in capsys.readouterr().err
    assert cli(["rules", "test"]) == 2
    assert (
        "no fixtures found in rules.d/<rule-id>/ or tests/rules/<rule-id>/"
        in capsys.readouterr().err
    )
    assert cli(["rules", "test", "web_nothing"]) == 2
    capsys.readouterr()


def test_rules_test_finds_the_fixtures_of_a_user_rule_next_to_it(workdir, capsys):
    rules_d = workdir / "etc" / "rules.d"
    (rules_d / "web_template_injection").mkdir(parents=True)
    (rules_d / "web_template_injection.toml").write_text(SSTI)
    (rules_d / "web_template_injection" / "expression.log").write_text(SSTI_LOG)
    (rules_d / "web_template_injection" / "expression.json").write_text(
        json.dumps({"findings": [SSTI_FINDING]})
    )
    (workdir / "etc" / "mazlog.config.json").write_text("{}")
    config = str(workdir / "etc" / "mazlog.config.json")
    assert cli(["--config", config, "rules", "test", "web_template_injection"]) == 0
    assert "  pass  expression\n1 case for 1 rule: 1 passed, 0 failed\n" in capsys.readouterr().out
    assert cli(["--config", config, "rules", "list", "template"]) == 0
    assert "web_template_injection  Web template injection  HIGH" in capsys.readouterr().out
    assert cli(["--config", config, "rules", "show", "web_template_injection"]) == 0
    assert capsys.readouterr().out.startswith(f"# {rules_d / 'web_template_injection.toml'}\nid = ")


def test_analyze_several_files_a_directory_and_gzip(samples, tmp_path, capsys):
    import gzip

    logs = tmp_path / "logs"
    (logs / "web").mkdir(parents=True)
    shutil.copy(samples / "web_attack.log", logs / "web" / "access.log")
    (logs / "auth.log.2.gz").write_bytes(
        gzip.compress((samples / "ssh_compromise.log").read_bytes())
    )
    (logs / "notes.pdf").write_text("not a log")
    (logs / ".hidden.log").write_text("skipped")
    year = ["--set", "normalizer.default_year=2026"]

    assert cli(["analyze", str(logs / "auth.log.2.gz"), *year]) == 0
    assert capsys.readouterr().out.startswith("auth.log.2: ")

    assert cli(["analyze", str(logs), *year, "--json"]) == 0
    combined = json.loads(capsys.readouterr().out)
    names = [r["run"]["filename"] for r in combined["reports"]]
    assert names == [str(logs / "auth.log.2"), str(logs / "web" / "access.log")]
    assert combined["summary"]["files"] == 2
    assert combined["summary"]["incidents"] == sum(
        r["summary"]["incidents"] for r in combined["reports"]
    )

    out = tmp_path / "out.txt"
    assert cli(["analyze", str(logs), *year, "-o", str(out)]) == 0
    assert capsys.readouterr().out == ""
    assert out.read_text().endswith(
        f"Total: {combined['summary']['incidents']} incidents in 2 files\n"
    )
    assert cli(["analyze", str(logs), *year, "--navigator", "-o", str(tmp_path / "l.json")]) == 0
    assert json.loads((tmp_path / "l.json").read_text())["name"] == "mazlog: 2 files"

    assert cli(["analyze", str(logs / "web" / "access.log"), str(tmp_path / "missing.log")]) == 2
    assert "no such file or directory" in capsys.readouterr().err
    assert cli(["analyze", str(logs), "--name", "x.log"]) == 2
    (logs / "broken.log.gz").write_bytes(b"\x1f\x8bnot gzip")
    assert cli(["analyze", str(logs / "broken.log.gz")]) == 2
    assert "not a valid gzip file" in capsys.readouterr().err


def test_errors_suggest_a_fix(workdir, capsys):
    assert cli(["analize", "x.log"]) == 2
    assert (
        capsys.readouterr().err
        == "mazlog: error: unknown command 'analize'\nhint: did you mean 'analyze'?\n"
    )
    assert cli(["rules", "show", "web_sqli_injection"]) == 2
    assert "hint: did you mean 'web_sql_injection'?" in capsys.readouterr().err
    assert cli(["config", "get", "rules.web_scan_404.treshold"]) == 2
    assert "did you mean rules.web_scan_404.threshold" in capsys.readouterr().err
    assert cli(["config", "get"]) == 2
    assert "hint: see 'mazlog config get --help'" in capsys.readouterr().err


def test_help_without_arguments(workdir, capsys):
    assert cli([]) == 0
    assert "examples:" in capsys.readouterr().out
    assert cli(["rules"]) == 0
    assert "mazlog rules list" in capsys.readouterr().out
    assert cli(["analyze"]) == 2
    assert "usage: mazlog analyze" in capsys.readouterr().err


def test_config_before_or_after_the_command(workdir, capsys):
    (workdir / "c.json").write_text('{"rules": {"web_scan_404": {"threshold": 40}}}')

    for argv in (
        ["--config", "c.json", "config", "get", "rules.web_scan_404.threshold"],
        ["config", "get", "rules.web_scan_404.threshold", "--config", "c.json"],
    ):
        assert cli(argv) == 0
        assert capsys.readouterr().out == "40\n"

    assert (
        cli(
            [
                "config",
                "get",
                "rules.web_scan_404.threshold",
                "--set",
                "rules.web_scan_404.threshold=7",
            ]
        )
        == 0
    )
    assert capsys.readouterr().out == "7\n"


def test_lists_as_json(workdir, capsys):
    assert cli(["rules", "list", "--json", "--min-level", "critical"]) == 0
    rules = json.loads(capsys.readouterr().out)
    assert rules and {r["level"] for r in rules} == {"CRITICAL"}
    assert cli(["config", "list", "web_scan_404", "--json"]) == 0
    fields = json.loads(capsys.readouterr().out)
    assert {f["path"] for f in fields} == {f.path for f in C.SCHEMA if "web_scan_404" in f.path}
    assert all(f["value"] == f["default"] for f in fields)


def test_color(samples, capsys, monkeypatch):
    log = str(samples / "ssh_compromise.log")
    assert cli(["analyze", log, "--color", "always", "--set", "normalizer.default_year=2026"]) == 0
    assert "\033[" in capsys.readouterr().out
    assert cli(["--color", "never", "analyze", log, "--set", "normalizer.default_year=2026"]) == 0
    assert "\033[" not in capsys.readouterr().out


SHELL = "/wp-content/uploads/2026/11/x.php"


def web_line(ip, clock, request, status=200, offset="+0000"):
    return (
        f'{ip} - - [17/Nov/2026:{clock} {offset}] "{request} HTTP/1.1" {status} 512 "-" "curl/8.5"'
    )


def server_logs(tmp_path, su_at="14:06:00", offset="+0000", second_client=None):
    """An access log with a web shell used until 14:05:20 (by a second client too, until the given
    time) and an auth.log where www-data switches to deploy and reads /etc/shadow."""
    web = [web_line("198.51.100.9", f"14:0{m}:00", "GET /index.php") for m in range(5)]
    web += [web_line("203.0.113.5", f"14:05:{s:02d}", f"GET {SHELL}?cmd=id") for s in (0, 10, 20)]

    if second_client:
        web += [web_line("203.0.113.66", second_client, f"GET {SHELL}?cmd=whoami")] * 2

    if offset != "+0000":
        web = [line.replace("+0000", offset) for line in web]

    auth = [
        f"Nov 17 {su_at} web1 su[77]: Successful su for deploy by www-data",
        f"Nov 17 {su_at} web1 su[77]: pam_unix(su:session): session opened for user deploy by (uid=33)",
        f"Nov 17 {su_at[:6]}30 web1 sudo:   deploy : TTY=pts/1 ; PWD=/tmp ; USER=root ; COMMAND=/bin/cat /etc/shadow",
    ]
    (tmp_path / "access.log").write_text("\n".join(web) + "\n")
    (tmp_path / "auth.log").write_text("\n".join(auth) + "\n")
    return str(tmp_path / "access.log"), str(tmp_path / "auth.log")


def test_correlate_joins_the_web_shell_and_the_privilege_escalation(tmp_path, capsys):
    access, auth = server_logs(tmp_path)
    assert cli(["analyze", access, auth, "--json"]) == 0
    apart = json.loads(capsys.readouterr().out)
    assert [r["summary"]["incidents"] for r in apart["reports"]] == [1, 1]

    rep = run_json(capsys, access, "--correlate", auth)
    assert set(rep) == {"generated_at", "summary", "run", "incidents", "other_activity", "audit"}
    assert [(log["filename"], log["log_type"]) for log in rep["run"]["logs"]] == [
        ("access.log", "web"),
        ("auth.log", "syslog"),
    ]
    assert "filename" not in rep["run"] and rep["summary"]["events"] == sum(
        log["events"] for log in rep["run"]["logs"]
    )
    (inc,) = rep["incidents"]
    assert inc["logs"] == ["access.log", "auth.log"] and inc["severity"] == "HIGH"
    assert inc["entities"] == {"ips": ["203.0.113.5"], "users": ["deploy", "www-data"]}
    assert [(f["log"], f["rule"]) for f in inc["findings"]] == [
        ("access.log", "web_shell"),
        ("auth.log", "syslog_service_account_escalation"),
    ]
    assert (inc["start_ts"], inc["end_ts"]) == (
        "2026-11-17T14:05:00+00:00",
        "2026-11-17T14:06:30+00:00",
    )
    ids = [f["id"] for f in findings_of(rep)]
    assert len(set(ids)) == len(ids) == len(rep["audit"])
    assert {(a["finding_id"], a["log"]) for a in rep["audit"]} == {
        (f["id"], f["log"]) for f in findings_of(rep)
    }
    originals = {
        name: Path(path).read_text().splitlines()
        for name, path in (("access.log", access), ("auth.log", auth))
    }

    for f in findings_of(rep):
        assert all(originals[f["log"]][e["line"] - 1] == e["text"] for e in f["evidence"])

    assert cli(["analyze", access, "--correlate", auth, "--color", "never"]) == 0
    text = capsys.readouterr().out
    assert text.startswith(
        "2 logs (access.log, auth.log): 1 incident\n\n"
        "INC-001  HIGH  2026-11-17 14:05:00 .. 14:06:30 UTC\n"
        "  who:  203.0.113.5, deploy, www-data\n  logs: access.log, auth.log\n\n"
        "  14:05:00  access.log  Persistence\n    web_shell: "
    )
    assert (
        "\n  14:06:00  auth.log    Privilege Escalation\n    syslog_service_account_escalation: "
        in text
    )

    assert cli(["analyze", access, "--correlate", auth, "--ecs"]) == 0
    docs = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert {d["log"]["file"]["path"]: d["mazlog"]["incident_id"] for d in docs} == {
        "access.log": "INC-001",
        "auth.log": "INC-001",
    }
    assert cli(["analyze", access, "--correlate", auth, "--navigator"]) == 0
    layer = json.loads(capsys.readouterr().out)
    assert layer["name"] == "mazlog: 2 files" and {"T1505.003", "T1548.003"} <= {
        t["techniqueID"] for t in layer["techniques"]
    }
    assert cli(["analyze", access, "--correlate", auth, "-q", "--fail-on", "HIGH"]) == 1
    assert (
        cli(
            [
                "analyze",
                access,
                "--correlate",
                auth,
                "--min-level",
                "CRITICAL",
                "-q",
                "--fail-on-incident",
            ]
        )
        == 0
    )


def test_correlate_links_only_what_follows_the_requests_closely(tmp_path, capsys):
    access, auth = server_logs(tmp_path, su_at="14:09:00")
    assert [i["logs"] for i in run_json(capsys, access, "--correlate", auth)["incidents"]] == [
        ["access.log"],
        ["auth.log"],
    ]
    joined = run_json(capsys, access, "--correlate", auth, "--set", "relator.session_timeout_s=300")
    assert [i["logs"] for i in joined["incidents"]] == [["access.log", "auth.log"]]
    other = run_json(
        capsys,
        access,
        "--correlate",
        auth,
        "--set",
        "relator.session_timeout_s=300",
        "--set",
        "relator.web_accounts=nginx",
    )
    assert len(other["incidents"]) == 2

    access, auth = server_logs(tmp_path, su_at="14:06:00", second_client="14:05:50")
    by_ip = {
        i["entities"]["ips"][0]: i["logs"]
        for i in run_json(capsys, access, "--correlate", auth)["incidents"]
    }
    assert by_ip == {"203.0.113.66": ["access.log", "auth.log"], "203.0.113.5": ["access.log"]}


def test_correlate_needs_the_time_zone_of_logs_that_write_none(tmp_path, capsys):
    access, auth = server_logs(tmp_path, offset="-0300")
    assert cli(["analyze", access, "--correlate", auth, "--json"]) == 0
    captured = capsys.readouterr()
    assert len(json.loads(captured.out)["incidents"]) == 2
    assert (
        "mazlog: warning: the logs do not cover the same period" in captured.err
        and "normalizer.timezone" in captured.err
    )
    assert (
        cli(
            [
                "analyze",
                access,
                "--correlate",
                auth,
                "--json",
                "--set",
                "normalizer.timezone=America/Sao_Paulo",
            ]
        )
        == 0
    )
    captured = capsys.readouterr()
    (inc,) = json.loads(captured.out)["incidents"]
    assert captured.err == "" and (inc["start_ts"], inc["end_ts"]) == (
        "2026-11-17T17:05:00+00:00",
        "2026-11-17T17:06:30+00:00",
    )
    assert cli(["analyze", access, "--set", "normalizer.timezone=Mars/Phobos"]) == 2
    assert "unknown time zone 'Mars/Phobos'" in capsys.readouterr().err


def test_a_log_that_is_not_understood_is_named(tmp_path, capsys):
    access, _ = server_logs(tmp_path)
    export = tmp_path / "dml.csv"
    export.write_text(
        '"ID","DATA_HORA","COMANDO_SQL"\n15,2026-11-17 14:05:10.000,"insert into ""T""(""A"") values (1);"\n'
    )
    assert cli(["analyze", access, "--correlate", str(export), "--color", "never"]) == 0
    captured = capsys.readouterr()
    assert captured.out.startswith("2 logs (access.log, dml.csv): 1 incident")
    assert f"mazlog: warning: {export} was not understood" in captured.err
    assert cli(["analyze", access, "--from", "2030-01-01"]) == 0
    assert "has no event inside the time window" in capsys.readouterr().err
    assert cli(["analyze", str(export), "-q"]) == 0
    assert capsys.readouterr().err == ""
    debug = tmp_path / "app.log"
    debug.write_text("2026-11-17 14:00:00 DEBUG started\n2026-11-17 14:00:01 DEBUG tick\n")
    assert cli(["analyze", str(debug)]) == 0
    err = capsys.readouterr().err
    assert "has no event to analyze: DEBUG lines are dropped" in err and "not understood" not in err


def test_correlate_arguments(tmp_path, capsys):
    access, auth = server_logs(tmp_path)
    assert cli(["analyze", "--correlate", access, auth, "-q"]) == 0
    assert cli(["analyze", access, "--correlate", "--json"]) == 2
    assert cli(["analyze", "--correlate", access]) == 2
    assert "--correlate needs at least two logs" in capsys.readouterr().err
    assert cli(["analyze", access, "--correlate", access]) == 2
    assert "--correlate needs at least two logs" in capsys.readouterr().err
    assert cli(["analyze", access, "--correlate", str(tmp_path / "missing.log")]) == 2
    capsys.readouterr()
    (tmp_path / "old").mkdir()
    shutil.copy(access, tmp_path / "old" / "access.log")
    rep = run_json(capsys, access, "--correlate", str(tmp_path / "old" / "access.log"))
    assert [log["filename"] for log in rep["run"]["logs"]] == [
        access,
        str(tmp_path / "old" / "access.log"),
    ]


def test_cli_analyze(samples, tmp_path, capsys):
    log = samples / "ssh_compromise.log"
    out = tmp_path / "r.json"
    assert (
        cli(
            ["analyze", str(log), "--set", "normalizer.default_year=2026", "--json", "-o", str(out)]
        )
        == 0
    )
    rep = json.loads(out.read_text())
    assert rep["summary"]["incidents"] >= 1 and "trace" not in rep and "config" not in rep
    assert "stages" not in rep["run"] and "first_epoch" not in rep["incidents"][0]["findings"][0]
    assert (
        cli(
            [
                "analyze",
                str(log),
                "--set",
                "normalizer.default_year=2026",
                "--json",
                "-o",
                str(out),
                "--trace",
            ]
        )
        == 0
    )
    rep = json.loads(out.read_text())
    assert (
        rep["config"]["normalizer"]["default_year"] == 2026
        and rep["trace"][0]["sender"] == "coordinator"
    )
    assert (
        cli(
            [
                "analyze",
                str(log),
                "--set",
                "normalizer.default_year=2026",
                "-q",
                "--fail-on-incident",
            ]
        )
        == 1
    )
    benign = samples / "benign_auth.log"
    assert (
        cli(
            [
                "analyze",
                str(benign),
                "--set",
                "normalizer.default_year=2026",
                "-q",
                "--fail-on-incident",
            ]
        )
        == 0
    )
    assert cli(["analyze", str(log), "--set", "no.such=1"]) == 2
    assert cli(["analyze", str(tmp_path / "missing.log")]) == 2
    capsys.readouterr()


def test_cli_config(tmp_path, capsys):
    cfg = tmp_path / "c.json"
    assert (
        cli(
            [
                "--config",
                str(cfg),
                "config",
                "set",
                "rules.web_login_brute_force.threshold=10",
                'rules.web_login_brute_force.paths=["/login"]',
                "rules.web_scan_404.enabled=false",
            ]
        )
        == 0
    )
    assert json.loads(cfg.read_text()) == {
        "rules": {
            "web_login_brute_force": {"threshold": 10, "paths": ["/login"]},
            "web_scan_404": {"enabled": False},
        }
    }
    assert cli(["--config", str(cfg), "config", "set", "rules.web_scan_404.enabled=true"]) == 0
    assert "web_scan_404" not in json.loads(cfg.read_text())["rules"]
    fresh = tmp_path / "new.json"
    assert (
        cli(["--config", str(fresh), "config", "init"]) == 0 and json.loads(fresh.read_text()) == {}
    )
    assert (
        cli(["--config", str(cfg), "config", "set", "rules.web_login_brute_force.threshold=0"]) == 2
    )
    assert (
        cli(["--config", str(cfg), "config", "set", 'rules.web_login_brute_force.paths=["("]']) == 2
    )
    assert cli(["--config", str(cfg), "config", "init"]) == 2
    capsys.readouterr()
    assert cli(["--config", str(cfg), "config", "list", "web_login_brute_force.threshold"]) == 0
    out = capsys.readouterr().out
    assert "rules.web_login_brute_force.threshold = 10" in out and "(default 5)" in out
    assert "mazlog" not in out and "source" not in out
    assert cli(["--config", str(cfg), "config", "list"]) == 0
    out = capsys.readouterr().out
    assert (
        "[Le et al. 2026, Fig. 13]" in out
        and "[Le et al., iCMR 2026, arXiv:2611.10612, Fig. 9-b]" in out
    )
    assert not re.search(r"mazlog|user decision|project default|Le2026|Hmimou2025", out)
