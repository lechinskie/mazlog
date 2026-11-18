"""The analyze filters and output formats, and the explain and rules commands."""

import json

import pytest

from mazlog import config as C
from mazlog import governance as g
from mazlog.cli import main as cli
from mazlog.formats import to_ecs, to_navigator
from mazlog.pipeline import analyze_sync
from mazlog.timewindow import parse_time, restrict
from scenarios import generate


@pytest.fixture(scope="module")
def samples(tmp_path_factory):
    d = tmp_path_factory.mktemp("cli-samples")
    generate(d)
    return d


def findings_of(report: dict) -> list[dict]:
    return [f for inc in report["incidents"] for f in inc["findings"]]


def run_json(capsys, *argv) -> dict:
    """Run `mazlog analyze ... --json -` and return the report it prints."""
    assert cli(["analyze", *map(str, argv), "--json", "-"]) == 0
    return json.loads(capsys.readouterr().out)


# ------------------------------------------------------------------ filters
def test_min_level_filters_findings_and_incidents(samples, capsys):
    log = samples / "web_attack.log"
    full = run_json(capsys, log)
    high = run_json(capsys, log, "--min-level", "high")
    assert {f["severity"] for f in findings_of(full)} == {"MEDIUM", "HIGH"}
    assert [f["id"] for f in findings_of(high)] == [f["id"] for f in findings_of(full) if f["severity"] == "HIGH"]
    (inc,) = high["incidents"]
    assert inc["id"] == full["incidents"][0]["id"] and inc["severity"] == "HIGH" and inc["incident_detected"]
    assert inc["rules"] == sorted({f["rule"] for f in inc["findings"]}) and "web_error_burst" not in inc["rules"]
    assert high["summary"]["incidents"] == 1 and full["summary"]["incidents"] == 6
    assert high["run"]["min_level"] == "HIGH" and "min_level" not in full["run"]
    assert {a["finding_id"] for a in high["audit"]} == {a["finding_id"] for a in full["audit"]}
    assert high["summary"]["findings_total"] == full["summary"]["findings_total"]

    assert cli(["analyze", str(log), "--all", "--min-level", "HIGH"]) == 0
    text = capsys.readouterr().out
    assert text.startswith("web_attack.log: 1 incident(s) detected\nFilters: findings at or above HIGH\n")
    assert "web_sql_injection" in text and "web_error_burst" not in text and "INC-002" not in text

    assert cli(["analyze", str(log), "-q", "--min-level", "CRITICAL", "--fail-on-incident"]) == 0
    assert cli(["analyze", str(log), "-q", "--min-level", "HIGH", "--fail-on-incident"]) == 1
    with pytest.raises(SystemExit) as err:
        cli(["analyze", str(log), "--min-level", "urgent"])
    assert err.value.code == 2
    capsys.readouterr()


def test_from_and_to_restrict_the_events_analyzed(samples, capsys):
    log = samples / "web_attack.log"
    full = run_json(capsys, log)
    late = run_json(capsys, log, "--from", "2026-11-17T14:03", "--to", "2026-11-17T14:19:59")
    rules = {f["rule"] for f in findings_of(late)}
    assert "web_login_brute_force" in {f["rule"] for f in findings_of(full)}
    assert "web_login_brute_force" not in rules and "web_scan_404" not in rules and "web_sensitive_file" in rules
    assert late["run"]["from"] == "2026-11-17T14:03:00" and late["run"]["to"] == "2026-11-17T14:19:59"
    assert late["run"]["lines"] == full["run"]["lines"] and late["summary"]["events"] < full["summary"]["events"]
    assert "2026-11-17T14:03" <= late["run"]["start_ts"] and late["run"]["end_ts"] < "2026-11-17T14:20"
    assert late["summary"]["rejected"] == 0
    lines = log.read_text().splitlines()
    for f in findings_of(late):
        assert all(lines[e["line"] - 1] == e["text"] for e in f["evidence"])

    # a bound with an offset is an instant: 15:03+01:00 is 14:03 UTC
    offset = run_json(capsys, log, "--from", "2026-11-17T15:03:00+01:00", "--to", "2026-11-17T14:19:59Z")
    assert [f["evidence"] for f in findings_of(offset)] == [f["evidence"] for f in findings_of(late)]

    nothing = run_json(capsys, log, "--from", "2027-01-01")
    assert nothing["incidents"] == [] and nothing["summary"]["events"] == 0

    assert cli(["analyze", str(log), "--from", "yesterday"]) == 2
    assert "--from: 'yesterday' is not an ISO time" in capsys.readouterr().err
    assert cli(["analyze", str(log), "--from", "2026-11-18", "--to", "2026-11-17"]) == 2
    assert cli(["analyze", str(log), "--from", "2026-11-17", "--to", "2026-11-18T00:00:00Z"]) == 2
    capsys.readouterr()


def test_time_window_keeps_line_numbers_and_stack_traces():
    text = "\n".join([
        "2026-11-17 10:00:00,000 ERROR early failure",
        "Traceback (most recent call last):",
        "2026-11-17 11:00:00,000 ERROR late failure",
        "Traceback (most recent call last):",
        '  File "app.py", line 3, in handler',
        "2026-11-17 12:00:00,000 INFO done",
    ])
    kept = restrict(text, C.defaults(), parse_time("2026-11-17T10:30"), parse_time("2026-11-17 11:30"))
    assert kept.splitlines() == ["", ""] + text.splitlines()[2:5] + [""]
    report = analyze_sync(text, "app.log", time_from=parse_time("2026-11-17T10:30"))
    (finding,) = findings_of(report)
    assert [e["line"] for e in finding["evidence"]] == [3, 4, 5]


# ------------------------------------------------------------------ output formats
def test_ecs_lines(samples, tmp_path, capsys):
    out = tmp_path / "findings.ndjson"
    assert cli(["analyze", str(samples / "web_attack.log"), "-q", "--ecs", str(out)]) == 0
    docs = [json.loads(line) for line in out.read_text().splitlines()]
    report = analyze_sync((samples / "web_attack.log").read_bytes(), "web_attack.log")
    assert len(docs) == len(findings_of(report)) == report["summary"]["findings_total"]
    (sqli,) = [d for d in docs if d["rule"]["id"] == "web_sql_injection" and d["mazlog"]["tier"] == "CONFIRMED"]
    assert sqli == {
        "@timestamp": sqli["event"]["start"],
        "ecs": {"version": "8.11.0"},
        "event": {"kind": "alert", "category": ["web", "intrusion_detection"], "provider": "mazlog", "severity": 3,
                  "start": sqli["event"]["start"], "end": sqli["event"]["end"]},
        "message": "2 request(s) from 192.0.2.77 carrying SQL Injection payloads; HTTP [200]: server answered "
                   "with success.",
        "rule": {"id": "web_sql_injection", "name": "Web SQL injection"},
        "threat": {"framework": "MITRE ATT&CK", "technique": {
            "id": ["T1190"], "reference": ["https://attack.mitre.org/techniques/T1190/"],
            "name": ["Exploit Public-Facing Application"]}},
        "source": {"ip": "192.0.2.77"},
        "related": {"ip": ["192.0.2.77"]},
        "url": {"path": "/products"},
        "log": {"file": {"path": "web_attack.log"}},
        "mazlog": {"incident_id": "INC-001", "incident_detected": True, "finding_id": sqli["mazlog"]["finding_id"],
                   "tier": "CONFIRMED", "confidence": sqli["mazlog"]["confidence"]},
    }
    assert sqli["event"]["start"].startswith("2026-11-17T14:")
    for d in docs:
        assert d["event"]["kind"] == "alert" and d["event"]["severity"] in (1, 2, 3, 4)
        assert d["log"]["file"]["path"] == "web_attack.log" and d["mazlog"]["incident_id"].startswith("INC-")
        assert ("threat" in d) == (not d["rule"]["id"].startswith(("any_", "web_server_error")))

    assert cli(["analyze", str(samples / "benign_auth.log"), "--ecs", "-", "--set", "normalizer.default_year=2026"]) == 0
    assert capsys.readouterr().out == ""
    assert cli(["analyze", str(samples / "web_attack.log"), "--ecs", "-", "--json", "-"]) == 2
    assert "only one output" in capsys.readouterr().err


def test_ecs_separates_techniques_and_sub_techniques(samples):
    report = analyze_sync((samples / "ssh_compromise.log").read_bytes(), "ssh_compromise.log",
                          {"normalizer": {"default_year": 2026}})
    docs = {d["mazlog"]["finding_id"]: d for d in to_ecs(report, C.RULES)}
    (finding,) = [f for f in findings_of(report) if f["rule"] == "syslog_ssh_brute_force" and f["tier"] == "CONFIRMED"]
    doc = docs[finding["id"]]
    assert doc["event"]["category"] == ["authentication", "intrusion_detection"]
    assert doc["threat"]["technique"] == {
        "id": ["T1110", "T1078"],
        "reference": ["https://attack.mitre.org/techniques/T1110/", "https://attack.mitre.org/techniques/T1078/"],
        "name": ["Brute Force", "Valid Accounts"],
        "subtechnique": {"id": ["T1110.001"], "reference": ["https://attack.mitre.org/techniques/T1110/001/"],
                         "name": ["Brute Force: Password Guessing"]}}
    assert doc["source"] == {"ip": finding["entities"]["ips"][0]} and "url" not in doc
    assert doc["related"]["user"] == finding["entities"]["users"]
    assert ("user" in doc) == (len(finding["entities"]["users"]) == 1)


def test_navigator_layer(samples, tmp_path, capsys):
    out = tmp_path / "layer.json"
    assert cli(["analyze", str(samples / "ssh_compromise.log"), "--set", "normalizer.default_year=2026", "-q",
                "--navigator", str(out)]) == 0
    layer = json.loads(out.read_text())
    assert set(layer) == {"name", "versions", "domain", "description", "techniques", "gradient"}
    assert layer["domain"] == "enterprise-attack" and layer["name"] == "mazlog: ssh_compromise.log"
    assert layer["versions"] == {"layer": "4.5", "navigator": "5.1.0"}
    assert layer["gradient"] == {"colors": ["#ffe766", "#ff6666"], "minValue": 1, "maxValue": 4}
    by_id = {t["techniqueID"]: t for t in layer["techniques"]}
    assert len(by_id) == len(layer["techniques"])
    assert by_id["T1110.001"] == {"techniqueID": "T1110.001", "score": 3, "comment": "rules: syslog_ssh_brute_force"}
    assert by_id["T1110"] == {"techniqueID": "T1110", "showSubtechniques": True}
    assert by_id["T1078"]["score"] == 3 and "syslog_off_hours_login" in by_id["T1078"]["comment"]
    for t in layer["techniques"]:
        assert set(t) <= {"techniqueID", "score", "comment", "showSubtechniques"}
        assert t["techniqueID"].split(".")[0] in {x.split(".")[0] for x in g.MITRE}

    report = analyze_sync((samples / "ssh_compromise.log").read_bytes(), "ssh_compromise.log",
                          {"normalizer": {"default_year": 2026}})
    found = {t for f in findings_of(report) for t in f["mitre"]}
    assert {t["techniqueID"] for t in to_navigator(report)["techniques"] if "score" in t} == found

    assert cli(["analyze", str(samples / "web_attack.log"), "--navigator", "-", "--min-level", "HIGH"]) == 0
    high = json.loads(capsys.readouterr().out)
    assert {t["techniqueID"] for t in high["techniques"]} == {"T1078", "T1110", "T1190", "T1552", "T1552.001"}
