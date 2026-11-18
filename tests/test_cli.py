"""The analyze filters and output formats, and the explain and rules commands."""

import json

import pytest

from mazlog import config as C
from mazlog import governance as g
from mazlog.cli import main as cli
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
