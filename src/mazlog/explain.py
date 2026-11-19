"""mazlog explain: how a log line is parsed and which rules it concerns.

Each line is taken on its own. A rule that decides on one event is run on the line and either matches or
not. A rule that needs several events (a threshold in a time window, a sequence, statistics over the log)
cannot match one line: the functions below say whether the line is an event the rule counts, and what else
the rule needs.
"""

from __future__ import annotations

import re
from datetime import datetime
from typing import Callable

from .detectors import DETECTORS
from .events import Event
from .governance import audit_finding
from .parsers import detect_line_type, parse_line, use_zone
from .profile import Profile
from .rules import RuleSet, profile_spec
from .text import plural


def _ssh_failure_burst(ev: Event, p: dict) -> str | None:
    need = f"{p['threshold']} failed SSH logins from one IP within {p['window_s']}s"
    if ev.event_type == "auth_failure" and ev.source_ip:
        return f"a failed SSH login; the rule needs {need}"
    if ev.event_type == "auth_invalid_user" and ev.source_ip:
        return f"an SSH login attempt with an unknown user; the rule needs {need}"
    if ev.event_type == "auth_success" and ev.source_ip:
        return f"a successful login; the rule needs {need} before it"
    return None


def _service_failure_burst(ev: Event, p: dict) -> str | None:
    if ev.event_type == "service_auth_failure":
        return (f"a failed {ev.service} authentication; the rule needs {p['threshold']} from one client within "
                f"{p['window_s']}s")
    return None


def _db_failure_burst(ev: Event, p: dict) -> str | None:
    if ev.event_type == "db_auth_failure":
        return f"a refused database login; the rule needs {p['threshold']} from one client within {p['window_s']}s"
    return None


def _sudo_after_failures(ev: Event, p: dict) -> str | None:
    if not ev.user:
        return None
    if ev.event_type in ("auth_failure", "sudo_auth_failure", "sudo_failure"):
        return (f"a failed authentication; the rule needs {p['min_failures']} by one user, then a successful "
                f"sudo within {p['window_s']}s")
    if ev.event_type == "sudo_success":
        return (f"a successful sudo; the rule needs {plural(p['min_failures'], 'failed authentication')} by "
                f"'{ev.user}' in the {p['window_s']}s before it")
    return None


def _http_404_burst(ev: Event, p: dict) -> str | None:
    if ev.event_type == "http_request" and ev.status == 404:
        return f"an HTTP 404; the rule needs {p['threshold']} for one IP within {p['window_s']}s"
    return None


def _http_login_failure_burst(ev: Event, p: dict) -> str | None:
    if ev.event_type != "http_request" or ev.method != "POST":
        return None
    if not any(re.search(x, ev.url_path, re.I) for x in p["paths"]):
        return None
    need = f"{p['threshold']} refused logins from one IP within {p['window_s']}s"
    if ev.status in p["failure_statuses"]:
        return f"a refused login; the rule needs {need}"
    if 200 <= ev.status < 300:
        return f"a successful login; the rule needs {need} before it"
    return None


def _http_5xx_burst(ev: Event, p: dict) -> str | None:
    if ev.event_type == "http_request" and ev.status >= 500:
        return f"an HTTP 5xx; the rule needs {p['threshold']} for one IP on one path within {p['window_s']}s"
    return None


def _response_size_outlier(ev: Event, p: dict) -> str | None:
    if ev.event_type == "http_request" and 200 <= ev.status < 300:
        return "a 2xx response; the rule compares its size with the other responses in the log"
    return None


def _rate_zscore(ev: Event, p: dict) -> str | None:
    if ev.epoch is None:
        return None
    return f"the rule compares the number of events per {p['window_s']}s window across the log"


def _source_zscore(ev: Event, p: dict) -> str | None:
    return "the rule compares the number of events per source IP across the log" if ev.source_ip else None


# Detectors that need several events, with the function that says what a single event is to them.
NEEDS_MORE_EVENTS: dict[str, Callable[[Event, dict], str | None]] = {
    "ssh_failure_burst": _ssh_failure_burst,
    "service_failure_burst": _service_failure_burst,
    "db_failure_burst": _db_failure_burst,
    "sudo_after_failures": _sudo_after_failures,
    "http_404_burst": _http_404_burst,
    "http_login_failure_burst": _http_login_failure_burst,
    "http_5xx_burst": _http_5xx_burst,
    "response_size_outlier": _response_size_outlier,
    "rate_zscore": _rate_zscore,
    "source_zscore": _source_zscore,
}

_FIELDS = (("event_type", "event"), ("timestamp", "time"), ("severity", "severity"), ("source_ip", "source_ip"),
           ("user", "user"), ("method", "method"), ("path", "path"), ("status", "status"), ("size", "size"),
           ("user_agent", "user_agent"), ("target_user", "target_user"), ("command", "command"),
           ("attempts", "attempts"), ("uid", "uid"), ("service", "service"))


def _run_alone(ev: Event, rule, cfg: dict) -> list[dict]:
    """The findings of one rule on a log that holds only this event."""
    rules = {rule.id: rule}
    profile = Profile(profile_spec(cfg, rules)).add([ev])
    run = RuleSet(DETECTORS[rule.detector].agent, cfg, rules, profile)
    run.feed([ev])
    return run.finish()


def _rule_lines(ev: Event, originals: list[str], cfg: dict, rules: dict) -> list[str]:
    out, silent, disabled = [], [], []
    for rule in rules.values():
        if rule.logsource not in (ev.log_type, "any"):
            continue
        params = cfg["rules"][rule.id]
        if not params["enabled"]:
            disabled.append(rule.id)
            continue
        if rule.detector in NEEDS_MORE_EVENTS:
            what = NEEDS_MORE_EVENTS[rule.detector](ev, params)
            if what:
                out.append(f"    {rule.id}: needs more events: {what}")
            else:
                silent.append(rule.id)
            continue
        findings = _run_alone(ev, rule, cfg)
        for f in findings:
            audit_finding(f, originals, cfg)
            out.append(f"    {rule.id}: match, {f['tier']}, {f['severity']}: {f['description']}")
        if not findings:
            silent.append(rule.id)
    if silent:
        out.append(f"    no match: {', '.join(silent)}")
    if disabled:
        out.append(f"    disabled: {', '.join(disabled)}")
    return out


def explain(lines: list[str], cfg: dict, rules: dict) -> str:
    """The explanation of each line: log type, parsed fields and rules. `rules` is config.RULES."""
    year = cfg["normalizer"]["default_year"] or datetime.now().year
    use_zone(cfg["normalizer"]["timezone"])
    blocks, prev = [], None
    for number, raw in enumerate(lines, 1):
        out = [f"line {number}: {raw}"]
        ev = parse_line(number, raw, year, prev)
        if ev is None:
            out += [f"  log type: {detect_line_type(raw)}", "  not parsed: no rule sees this line"]
            blocks.append(out)
            continue
        prev = ev
        out.append(f"  log type: {ev.log_type}")
        fields = ev.as_dict()
        out += [f"  {label}: {fields[key]}" for key, label in _FIELDS if fields.get(key) not in (None, "", "-")]
        if fields.get("severity") == "DEBUG" and cfg["normalizer"]["drop_debug"]:
            out.append("  not analyzed: DEBUG lines are dropped (normalizer.drop_debug)")
        elif ev.event_type == "stack_frame":
            out.append(f"  rules: none of its own; it is reported with the error on line {ev.parent_line}")
        else:
            out += ["  rules:"] + _rule_lines(ev, lines, cfg, rules)
        blocks.append(out)
    return "\n\n".join("\n".join(b) for b in blocks) + "\n"
