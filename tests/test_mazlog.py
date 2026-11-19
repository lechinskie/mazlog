import asyncio
import copy
import json
import re

import pytest

from mazlog import config as C
from mazlog import governance as g
from mazlog.agents import Agent, InputError, validate_input
from mazlog.bus import REQUEST, Bus
from mazlog.cli import main as cli
from mazlog.pipeline import analyze_sync
from mazlog.report import findings, to_json, to_text
from scenarios import evaluate_dir, generate

ORIG = ["line one", "Nov 17 02:10:05 web01 sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2"]


def finding(**kw):
    f = {"id": "T-1", "agent": "signatures", "rule": "r", "domain": g.SECURITY, "tier": g.CONFIRMED,
         "severity": "HIGH", "confidence": 90, "evidence": [{"line": 2, "text": ORIG[1]}, {"line": 1, "text": ORIG[0]}]}
    f.update(kw)
    return f


CFG = C.defaults()


# ------------------------------------------------------------------ Verifier audit
def test_guard_rejects_fabricated_evidence():
    rec = g.audit_finding(finding(evidence=[{"line": 2, "text": "Accepted password for root"}]), ORIG, CFG)
    assert rec["status"] == "FAIL" and rec["checks"]["verbatim"] == "FAIL"


def test_guard_rejects_missing_evidence_and_bad_line():
    assert g.audit_finding(finding(evidence=[]), ORIG, CFG)["status"] == "FAIL"
    assert g.audit_finding(finding(evidence=[{"line": 99, "text": "x"}]), ORIG, CFG)["status"] == "FAIL"


def test_guard_domain_isolation():
    rec = g.audit_finding(finding(agent="anomaly", domain=g.APPLICATION), ORIG, CFG)
    assert rec["status"] == "FAIL" and rec["checks"]["domain"] == "FAIL"


def test_guard_caps_contained_at_92():
    f = finding(tier=g.CONTAINED, confidence=99, severity="MEDIUM")
    rec = g.audit_finding(f, ORIG, CFG)
    assert rec["status"] == "CORRECTED" and f["confidence"] == 92


def test_guard_single_source_and_never_100():
    f = finding(confidence=100, evidence=[{"line": 2, "text": ORIG[1]}])
    g.audit_finding(f, ORIG, CFG)
    assert f["confidence"] == 95
    f = finding(confidence=100)
    g.audit_finding(f, ORIG, CFG)
    assert f["confidence"] == 99


def test_guard_suspicious_band_and_low_reclassification():
    f = finding(tier=g.SUSPICIOUS, confidence=97, severity="MEDIUM")
    g.audit_finding(f, ORIG, CFG)
    assert f["confidence"] == 84
    f = finding(tier=g.SUSPICIOUS, confidence=40, severity="MEDIUM")
    g.audit_finding(f, ORIG, CFG)
    assert f["tier"] == g.LOW and f["severity"] == "LOW"


def test_guard_critical_requires_crash_evidence():
    f = finding(domain=g.APPLICATION, tier=g.EXPLICIT, severity="CRITICAL")
    g.audit_finding(f, ORIG, CFG)
    assert f["severity"] == "HIGH"
    crash = ["kernel: app[42]: segfault at 0 ip 00007f sp 00007ff error 4"]
    f = finding(domain=g.APPLICATION, tier=g.EXPLICIT, severity="CRITICAL", evidence=[{"line": 1, "text": crash[0]}])
    g.audit_finding(f, crash, CFG)
    assert f["severity"] == "CRITICAL"


def test_guard_blocked_attack_cannot_be_high():
    f = finding(tier=g.CONTAINED, confidence=80, severity="CRITICAL")
    g.audit_finding(f, ORIG, CFG)
    assert f["severity"] == "MEDIUM"


# ------------------------------------------------------------------ config and input validation
def test_config_validation():
    assert C.validate({})["rules"]["syslog_ssh_brute_force"]["threshold"] == 5
    cfg = C.validate({"rules": {"syslog_ssh_brute_force": {"threshold": "7"}}})
    assert cfg["rules"]["syslog_ssh_brute_force"]["threshold"] == 7
    for bad in ({"rules": {"syslog_ssh_brute_force": {"threshold": 0}}},
                {"rules": {"syslog_off_hours_login": {"start": "25:00"}}},
                {"rules": {"syslog_off_hours_login": {"start": "19:00", "end": "08:00"}}},
                {"rules": {"syslog_off_hours_login": {"weekdays": [7]}}},
                {"rules": {"syslog_unknown_ip_login": {"allowlist": ["not-an-ip"]}}},
                {"rules": {"web_sensitive_file": {"patterns": ["("]}}},
                {"rules": {"web_shell": {"script_pattern": "["}}},
                {"verifier": {"low_max": 70}}):
        with pytest.raises(C.ConfigError):
            C.validate(bad)


def test_config_file_holds_only_overrides(tmp_path, capsys):
    p = tmp_path / "c.json"
    cfg = C.defaults()
    cfg["rules"]["any_rate_spike"]["z_threshold"] = 2.5
    C.save(cfg, p)
    assert json.loads(p.read_text()) == {"rules": {"any_rate_spike": {"z_threshold": 2.5}}}
    assert C.load(p) == cfg
    C.save(C.defaults(), p)
    assert json.loads(p.read_text()) == {}


def test_unknown_config_keys_warn_and_are_ignored(tmp_path, capsys):
    p = tmp_path / "c.json"
    p.write_text(json.dumps({"anomaly": {"enabled": False}, "relator": {"window": 5},
                             "rules": {"auth_ssh_brute_force": {"threshold": 9},
                                       "web_scan_404": {"threshold": 40, "burst": 1}},
                             "colour": "red"}))
    cfg = C.load(p)
    err = capsys.readouterr().err
    assert err == (f"mazlog: warning: {p}: unknown settings ignored: anomaly, relator.window, "
                   "rules.auth_ssh_brute_force, rules.web_scan_404.burst, colour\n")
    assert cfg["rules"]["web_scan_404"]["threshold"] == 40
    assert cli(["--config", str(p), "config", "get", "rules.web_scan_404.threshold"]) == 0
    p.write_text(json.dumps({"rules": {"web_scan_404": {"threshold": 0}}}))
    assert cli(["--config", str(p), "config", "show"]) == 2


def test_input_validation():
    cfg = C.defaults()
    with pytest.raises(InputError):
        validate_input(b"", "a.log", cfg)
    with pytest.raises(InputError):
        validate_input(b"\x00\x01\x02", "a.log", cfg)
    with pytest.raises(InputError):
        validate_input(b"hello", "a.exe", cfg)
    for name in ("auth.log.1", "ssl_access_log", "access_log.3"):
        assert list(validate_input(b"hello", name, cfg).blocks(10)) == [["hello"]]


def test_large_input_is_split_into_bounded_blocks():
    line = '1.2.3.4 - - [17/Nov/2026:14:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "x"\n'
    rep = analyze_sync(line * 30000, "ssl_access_log", {"coordinator": {"max_chunks": 10}})
    assert rep["run"]["chunks"] == 10 and rep["run"]["chunk_size"] == 3000
    assert rep["summary"]["events"] == 30000


# ------------------------------------------------------------------ end to end
@pytest.fixture(scope="module")
def samples(tmp_path_factory):
    d = tmp_path_factory.mktemp("samples")
    generate(d)
    return d


def test_scenarios_meet_ground_truth(samples):
    res = evaluate_dir(samples)
    for name, r in res["scenarios"].items():
        assert r["missed"] == [], name
        assert r["false_positive_findings"] == [], name
        assert r["incidents_ok"], name


def test_ssh_incident_is_correlated(samples):
    rep = analyze_sync((samples / "ssh_compromise.log").read_text(), "ssh_compromise.log",
                       {"normalizer": {"default_year": 2026}})
    inc = rep["incidents"][0]
    assert {"syslog_ssh_brute_force", "syslog_sudo_after_failures", "syslog_off_hours_login"} <= set(inc["rules"])
    assert {"T1110.001", "T1078", "T1548.003"} <= {m["id"] for m in inc["mitre"]}
    # the daytime CI login with the same account is not pulled in (outside the correlation window)
    assert "10.0.0.50" not in inc["entities"]["ips"]


def fabricated(events):
    """A finding whose evidence never appears in the log, plus an overconfident blocked attack."""
    e = events[0]
    base = dict(agent="signatures", mitre=[], entities={"ips": ["6.6.6.6"], "users": []}, category="Brute Force",
                first_epoch=e["epoch"], last_epoch=e["epoch"], first_ts=e["timestamp"], last_ts=e["timestamp"],
                event_count=1, domain=g.SECURITY, description="test")
    return [
        {**base, "id": "T-1", "rule": "fake", "tier": g.CONFIRMED, "severity": "HIGH", "confidence": 97,
         "evidence": [{"line": e["line"], "text": "Accepted password for root from 6.6.6.6 port 22 ssh2"}]},
        {**base, "id": "T-2", "rule": "overconfident", "tier": g.CONTAINED, "severity": "CRITICAL", "confidence": 99,
         "evidence": [{"line": e["line"], "text": e["raw"]}]},
        {**base, "id": "T-3", "rule": "out_of_domain", "domain": g.HARDWARE, "tier": g.EXPLICIT, "severity": "HIGH",
         "confidence": 90, "evidence": [{"line": e["line"], "text": e["raw"]}]},
    ]


def test_wrong_findings_are_caught_end_to_end(samples):
    rep = analyze_sync((samples / "web_attack.log").read_text(), "web_attack.log", extra_findings=fabricated)
    audit = {a["rule"]: a for a in rep["audit"]}
    assert audit["fake"]["status"] == "FAIL"
    assert audit["out_of_domain"]["status"] == "FAIL"
    over = audit["overconfident"]
    assert over["status"] == "CORRECTED" and over["final_confidence"] == 92 and over["final_severity"] == "MEDIUM"
    assert not any(f["rule"] == "fake" for i in rep["incidents"] for f in i["findings"])


def test_message_protocol(samples):
    rep = analyze_sync((samples / "app_errors.log").read_text(), "app_errors.log")
    perfs = {m["performative"] for m in rep["trace"]}
    assert perfs <= {"REQUEST", "INFORM", "FAILURE"} and "FAILURE" not in perfs
    first = rep["trace"][0]
    assert first["sender"] == "coordinator" and first["receiver"] == "verifier"
    for m in rep["trace"]:
        assert m["language"] == "json" and m["ontology"] == "mazlog-log-analysis"
        assert m["conversation_id"] == rep["run"]["run_id"]
        assert (m["protocol"] == "fipa-request") == bool(m["reply_with"] or m["in_reply_to"])
    requests = [m for m in rep["trace"] if m["performative"] == "REQUEST"]
    assert requests and all(m["reply_with"] and m["receiver"] == "normalizer" for m in requests)
    assert [m["content"]["phase"] for m in requests] == ["profile", "profile", "detect", "detect"]
    replies = [m for m in rep["trace"] if m["in_reply_to"]]
    assert [(m["sender"], m["receiver"], m["in_reply_to"]) for m in replies] == [
        ("normalizer", "coordinator", "profile-end"), ("normalizer", "coordinator", "detect-end")]
    assert set(rep["run"]["stages"]) == {"normalizer", "signatures", "anomaly", "verifier", "relator"}


def test_failure_names_the_request_it_answers():
    async def run():
        bus = Bus("c1")
        coordinator = bus.register("coordinator")

        class Broken(Agent):
            name = "normalizer"

            async def handle(self, msg):
                raise RuntimeError("boom")

        task = asyncio.create_task(Broken(bus, {}).run())
        await bus.send("coordinator", "normalizer", REQUEST, {"type": "chunk"}, protocol="fipa-request",
                       reply_with="chunk-0")
        reply = await asyncio.wait_for(coordinator.get(), 5)
        task.cancel()
        return reply

    reply = asyncio.run(run())
    assert reply.performative == "FAILURE" and reply.in_reply_to == "chunk-0" and reply.protocol == "fipa-request"
    assert reply.conversation_id == "c1" and "boom" in reply.content["error"]


def test_config_changes_behaviour(samples):
    text = (samples / "ssh_compromise.log").read_text()
    base = {"normalizer": {"default_year": 2026}}
    strict = copy.deepcopy(base)
    strict["rules"] = {"syslog_ssh_brute_force": {"threshold": 50}, "syslog_sudo_after_failures": {"enabled": False}}
    rules = {f["rule"] for f in findings(analyze_sync(text, "a.log", strict))}
    assert "syslog_ssh_brute_force" not in rules and "syslog_sudo_after_failures" not in rules
    loose = copy.deepcopy(base)
    loose["rules"] = {"syslog_ssh_brute_force": {"threshold": 3, "window_s": 3600}}
    rules = [f for f in findings(analyze_sync(text, "a.log", loose)) if f["rule"] == "syslog_ssh_brute_force"]
    assert any("198.51.100.7" in f["entities"]["ips"] for f in rules)


def test_audit_lists_the_findings_of_each_detector_in_order(samples):
    rep = analyze_sync((samples / "web_attack.log").read_text(), "web_attack.log",
                       {"rules": {"any_rate_spike": {"z_threshold": 1.0, "min_events": 1}}},
                       extra_findings=fabricated)
    ids = [a["finding_id"] for a in rep["audit"]]
    signatures = [i for i in ids if not i.startswith("ANO-")]
    assert any(i.startswith("ANO-") for i in ids) and ids[:len(signatures)] == signatures
    for prefix in ("SIG-", "ANO-"):
        own = [i for i in ids if i.startswith(prefix)]
        assert own == sorted(own)


# ------------------------------------------------------------------ reports
def test_terminal_report_is_a_timeline_per_incident(samples):
    rep = analyze_sync((samples / "web_attack.log").read_text(), "web_attack.log", extra_findings=fabricated)
    text = to_text(rep)
    (inc,), other = rep["incidents"], rep["other_activity"][0]
    assert text.startswith(f"web_attack.log: 1 incident, other activity in {len(rep['other_activity'])} groups "
                           "(--all lists them)\n")
    assert "\nINC-001  HIGH  2026-11-17 14:02:00 .. 14:25:46 UTC\n  who:  192.0.2.77\n\n" in text
    times = []
    for f in inc["findings"]:
        stage = (f["tactics"] or [f["category"]])[0]
        assert f"  {f['first_ts'][11:19]}  {stage}\n    {f['rule']}: {f['description']}\n" in text
        assert not any(e["text"] in text for e in f["evidence"])
        times.append(f["first_ts"])
    assert times == sorted(times) and "logs:" not in text
    assert "  14:25:31  Initial Access\n    web_sql_injection: 2 requests from 192.0.2.77" in text
    assert "Verifier rejected 2 findings: T-1, T-3\n" in text
    # the header; a blank line, the incident's two header lines, a blank line and two lines per finding;
    # the Verifier's two lines
    assert len(text.splitlines()) == 1 + 4 + 2 * len(inc["findings"]) + 2
    assert other["id"] not in text
    everything = to_text(rep, show_all=True)
    assert "\nOther activity (below the incident criteria):\n" in everything
    assert f"\n{other['id']}  {other['severity']}  " in everything and "(--all lists them)" not in everything


def test_json_report_holds_no_internal_fields(samples):
    rep = analyze_sync((samples / "web_attack.log").read_text(), "web_attack.log")
    out = to_json(rep)
    assert set(out) == {"generated_at", "summary", "run", "incidents", "other_activity", "audit"}
    assert set(out["run"]) == {"filename", "log_type", "lines", "start_ts", "end_ts", "run_id", "elapsed_s"}
    assert set(out["summary"]) == {"findings_total", "verified", "corrected", "rejected", "incidents",
                                   "other_activity", "events"}
    inc = out["incidents"][0]
    assert set(inc) == set(out["other_activity"][0]) == {"id", "severity", "confidence", "rules", "entities",
                                                         "mitre", "start_ts", "end_ts", "findings"}
    assert inc["id"] == "INC-001" and out["other_activity"][0]["id"] == "ACT-001"
    assert inc["findings"][0]["first_ts"].endswith("+00:00")
    assert not {"first_epoch", "last_epoch"} & set(inc["findings"][0])
    assert inc["findings"][0]["evidence"] == rep["incidents"][0]["findings"][0]["evidence"]
    assert "first_epoch" in rep["incidents"][0]["findings"][0] and "stages" in rep["run"]
    assert "markdown" not in out and "recommend" not in json.dumps(out).lower()
    full = to_json(rep, trace=True)
    assert full["config"] == rep["config"] and full["trace"] == rep["trace"]
    assert {k: v for k, v in full.items() if k not in ("config", "trace")} == out


def test_observer_gets_the_trace_live_and_the_written_report(samples):
    events = []
    rep = analyze_sync((samples / "app_errors.log").read_text(), "app_errors.log", observer=events.append)
    assert [e["message"] for e in events if e["type"] == "message"] == rep["trace"]
    assert events[-1] == {"type": "report", "report": to_json(rep)}


# ------------------------------------------------------------------ command line
def test_cli_analyze(samples, tmp_path, capsys):
    log = samples / "ssh_compromise.log"
    out = tmp_path / "r.json"
    assert cli(["analyze", str(log), "--set", "normalizer.default_year=2026", "--json", "-o", str(out)]) == 0
    rep = json.loads(out.read_text())
    assert rep["summary"]["incidents"] >= 1 and "trace" not in rep and "config" not in rep
    assert "stages" not in rep["run"] and "first_epoch" not in rep["incidents"][0]["findings"][0]
    assert cli(["analyze", str(log), "--set", "normalizer.default_year=2026", "--json", "-o", str(out), "--trace"]) == 0
    rep = json.loads(out.read_text())
    assert rep["config"]["normalizer"]["default_year"] == 2026 and rep["trace"][0]["sender"] == "coordinator"
    assert cli(["analyze", str(log), "--set", "normalizer.default_year=2026", "-q", "--fail-on-incident"]) == 1
    benign = samples / "benign_auth.log"
    assert cli(["analyze", str(benign), "--set", "normalizer.default_year=2026", "-q", "--fail-on-incident"]) == 0
    assert cli(["analyze", str(log), "--set", "no.such=1"]) == 2
    assert cli(["analyze", str(tmp_path / "missing.log")]) == 2
    capsys.readouterr()


def test_cli_config(tmp_path, capsys):
    cfg = tmp_path / "c.json"
    assert cli(["--config", str(cfg), "config", "set", "rules.web_login_brute_force.threshold=10",
                'rules.web_login_brute_force.paths=["/login"]', "rules.web_scan_404.enabled=false"]) == 0
    assert json.loads(cfg.read_text()) == {"rules": {
        "web_login_brute_force": {"threshold": 10, "paths": ["/login"]}, "web_scan_404": {"enabled": False}}}
    assert cli(["--config", str(cfg), "config", "set", "rules.web_scan_404.enabled=true"]) == 0
    assert "web_scan_404" not in json.loads(cfg.read_text())["rules"]
    fresh = tmp_path / "new.json"
    assert cli(["--config", str(fresh), "config", "init"]) == 0 and json.loads(fresh.read_text()) == {}
    assert cli(["--config", str(cfg), "config", "set", "rules.web_login_brute_force.threshold=0"]) == 2
    assert cli(["--config", str(cfg), "config", "set", "rules.web_login_brute_force.paths=[\"(\"]"]) == 2
    assert cli(["--config", str(cfg), "config", "init"]) == 2  # refuses to overwrite
    capsys.readouterr()
    assert cli(["--config", str(cfg), "config", "list", "web_login_brute_force.threshold"]) == 0
    out = capsys.readouterr().out
    assert "rules.web_login_brute_force.threshold = 10" in out and "(default 5)" in out
    assert "mazlog" not in out and "source" not in out
    assert cli(["--config", str(cfg), "config", "list"]) == 0
    out = capsys.readouterr().out
    assert "[Le et al. 2026, Fig. 13]" in out and "[Le et al., iCMR 2026, arXiv:2611.10612, Fig. 9-b]" in out
    assert not re.search(r"mazlog|user decision|project default|Le2026|Hmimou2025", out)
