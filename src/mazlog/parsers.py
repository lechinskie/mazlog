"""Regex parsers that turn raw lines into normalized events.

Event schema (Le2026 Header Formatter + Hmimou2025 normalization):
    line        1-based line number in the original file
    raw         the original line, verbatim
    log_type    syslog | web | app | unknown
    event_type  e.g. auth_failure, auth_success, sudo_success, http_request, app_log, stack_frame
    timestamp   ISO 8601
    epoch       float seconds (naive times are read as UTC; only differences matter)
    local_time  "HH:MM" wall clock as written in the log
    weekday     0=Monday..6
    severity    INFO | WARN | ERROR | DEBUG | CRITICAL
    source_ip   client / remote address, if any
    user        account, if any
    message     free text
    extra       type-specific fields (status, path, user_agent, target_user, command, attempts...)
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

SEVERITIES = ("DEBUG", "INFO", "WARN", "ERROR", "CRITICAL")
_LEVEL_MAP = {
    "TRACE": "DEBUG", "DEBUG": "DEBUG", "FINE": "DEBUG",
    "INFO": "INFO", "NOTICE": "INFO",
    "WARN": "WARN", "WARNING": "WARN",
    "ERROR": "ERROR", "ERR": "ERROR", "SEVERE": "ERROR",
    "CRITICAL": "CRITICAL", "CRIT": "CRITICAL", "FATAL": "CRITICAL", "ALERT": "CRITICAL", "EMERG": "CRITICAL",
}

# --- syslog (auth.log, syslog) -------------------------------------------------
SYSLOG_CLASSIC = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s(?P<time>\d\d:\d\d:\d\d)\s(?P<host>\S+)\s"
    r"(?P<proc>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)
SYSLOG_ISO = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s(?P<host>\S+)\s"
    r"(?P<proc>[^\s\[:]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)
SSH_FAILED = re.compile(
    r"Failed (?:password|publickey|none|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>[0-9a-fA-F:.]+)"
)
SSH_ACCEPTED = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")
SSH_INVALID = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[0-9a-fA-F:.]+)")
SUDO_CMD = re.compile(
    r"^\s*(?P<user>\S+) : (?:(?P<attempts>\d+) incorrect password attempts? ; )?(?:.*?; )?"
    r"USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.*)$"
)
SU_OK = re.compile(r"Successful su for (?P<target>\S+) by (?P<user>\S+)")
SU_SESSION = re.compile(r"pam_unix\(su(?:-l)?:session\): session opened for user (?P<target>[^\s(]+)(?:\(uid=\d+\))? "
                        r"by (?P<user>[^\s(]*)\(uid=(?P<uid>\d+)\)")
PAM_FAIL = re.compile(r"authentication failure;.*?(?:rhost=(?P<ip>\S*))?\s+user=(?P<user>\S+)")
SEGFAULT = re.compile(r"segfault at|general protection fault|kernel panic|Out of memory: Kill", re.I)

# --- web access (Apache/Nginx common & combined) -------------------------------
WEB = re.compile(
    r'^(?P<ip>[0-9a-fA-F:.]+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<req>[^"]*)" (?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)

# --- application logs ----------------------------------------------------------
APP = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s+"
    r"(?:\[(?P<l1>[A-Za-z]+)\]|(?P<l2>TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|SEVERE|FATAL|CRITICAL))\s*"
    r"(?:\[(?P<thread>[^\]]*)\]\s*)?(?P<msg>.*)$"
)
STACK_FRAME = re.compile(
    r"^(?:\s+at\s|\s+File \"|Traceback \(most recent call last\)|Caused by:|\s+\.\.\. \d+ more"
    r"|[\w.$]+(?:Exception|Error)(?::|$)|\s{2,}\S)"
)
IP_IN_TEXT = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
USER_IN_TEXT = re.compile(r"\buser(?:name)?[=: ]+['\"]?(?P<user>[\w.@-]+)", re.I)

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


def _dt_fields(dt: datetime) -> dict[str, Any]:
    aware = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return {
        "timestamp": dt.isoformat(),
        "epoch": aware.timestamp(),
        "local_time": dt.strftime("%H:%M"),
        "weekday": dt.weekday(),
    }


def _parse_iso(s: str) -> datetime | None:
    s = s.replace(",", ".")
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(s.replace(" ", "T", 1))
    except ValueError:
        return None


def detect_line_type(line: str) -> str:
    if WEB.match(line):
        return "web"
    if SYSLOG_CLASSIC.match(line) or SYSLOG_ISO.match(line):
        return "syslog"
    if APP.match(line) or line.lstrip().startswith("{"):
        return "app"
    return "unknown"


def detect_file_type(lines: list[str], sample: int = 200) -> str:
    counts: dict[str, int] = {}
    for ln in lines[:sample]:
        if ln.strip():
            t = detect_line_type(ln)
            counts[t] = counts.get(t, 0) + 1
    known = {k: v for k, v in counts.items() if k != "unknown"}
    if not known:
        return "unknown"
    return max(known, key=known.get)


def _base(line_no: int, raw: str, log_type: str) -> dict[str, Any]:
    return {
        "line": line_no, "raw": raw, "log_type": log_type, "event_type": "other",
        "timestamp": None, "epoch": None, "local_time": None, "weekday": None,
        "severity": "INFO", "source_ip": None, "user": None, "message": "", "extra": {},
    }


def parse_syslog(line_no: int, raw: str, year: int) -> dict[str, Any] | None:
    m = SYSLOG_CLASSIC.match(raw)
    if m:
        try:
            dt = datetime(year, _MONTHS[m["mon"]], int(m["day"]),
                          *map(int, m["time"].split(":")))
        except (KeyError, ValueError):
            return None
    else:
        m = SYSLOG_ISO.match(raw)
        if not m:
            return None
        dt = _parse_iso(m["ts"])
        if dt is None:
            return None
    ev = _base(line_no, raw, "syslog")
    ev.update(_dt_fields(dt))
    proc, msg = m["proc"], m["msg"]
    ev["message"] = msg
    ev["extra"] = {"host": m["host"], "process": proc}

    if (f := SSH_FAILED.search(msg)):
        ev.update(event_type="auth_failure", severity="WARN", user=f["user"], source_ip=f["ip"])
        ev["extra"]["service"] = "ssh"
    elif (a := SSH_ACCEPTED.search(msg)):
        ev.update(event_type="auth_success", user=a["user"], source_ip=a["ip"])
        ev["extra"]["service"] = "ssh"
    elif (i := SSH_INVALID.search(msg)):
        # Usually followed by a "Failed password for invalid user" line; not counted twice.
        ev.update(event_type="auth_invalid_user", severity="WARN", user=i["user"] or None, source_ip=i["ip"])
    elif proc == "sudo" and (s := SUDO_CMD.match(msg)):
        attempts = int(s["attempts"] or 0)
        ev.update(user=s["user"])
        ev["extra"].update(target_user=s["target"], command=s["cmd"])
        if attempts:
            ev.update(event_type="sudo_failure", severity="WARN")
            ev["extra"]["attempts"] = attempts
        else:
            ev["event_type"] = "sudo_success"
    elif (s := SU_OK.search(msg)) or (s := SU_SESSION.search(msg)):
        # Debian logs both lines for one su; the rule groups them, so both are kept as evidence.
        ev.update(event_type="su_success", user=s["user"] or None)
        ev["extra"]["target_user"] = s["target"]
        if "uid" in s.groupdict() and s["uid"] is not None:
            ev["extra"]["uid"] = int(s["uid"])
    elif (p := PAM_FAIL.search(msg)):
        service = "sudo" if "sudo" in msg or proc == "sudo" else ("ssh" if "sshd" in msg else proc)
        ev.update(severity="WARN", user=p["user"], source_ip=(p["ip"] or None))
        ev["extra"]["service"] = service
        # sshd PAM failures duplicate the "Failed password" line, so only sudo/su count as failures.
        ev["event_type"] = "sudo_auth_failure" if service in ("sudo", "su") else "pam_failure"
    elif SEGFAULT.search(msg):
        ev.update(event_type="crash", severity="CRITICAL")
    else:
        ip = IP_IN_TEXT.search(msg)
        if ip:
            ev["source_ip"] = ip.group(0)
    return ev


def parse_web(line_no: int, raw: str) -> dict[str, Any] | None:
    m = WEB.match(raw)
    if not m:
        return None
    try:
        dt = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    ev = _base(line_no, raw, "web")
    ev.update(_dt_fields(dt))
    parts = m["req"].split(" ")
    method = parts[0] if len(parts) >= 2 else ""
    path = " ".join(parts[1:-1]) if len(parts) >= 3 else (parts[1] if len(parts) == 2 else m["req"])
    status = int(m["status"])
    ev.update(
        event_type="http_request",
        source_ip=m["ip"],
        user=None if m["user"] == "-" else m["user"],
        message=m["req"],
        severity="ERROR" if status >= 500 else ("WARN" if status >= 400 else "INFO"),
    )
    ev["extra"] = {"method": method, "path": path, "status": status,
                   "size": int(m["size"]) if m["size"].isdigit() else 0,
                   "user_agent": m["ua"] or "", "referer": m["ref"] or ""}
    return ev


def parse_app(line_no: int, raw: str) -> dict[str, Any] | None:
    m = APP.match(raw)
    if not m:
        return None
    dt = _parse_iso(m["ts"])
    if dt is None:
        return None
    level = (m["l1"] or m["l2"] or "INFO").upper()
    ev = _base(line_no, raw, "app")
    ev.update(_dt_fields(dt))
    msg = m["msg"]
    ev.update(event_type="app_log", severity=_LEVEL_MAP.get(level, "INFO"), message=msg)
    if (ip := IP_IN_TEXT.search(msg)):
        ev["source_ip"] = ip.group(0)
    if (u := USER_IN_TEXT.search(msg)):
        ev["user"] = u["user"]
    if m["thread"]:
        ev["extra"]["thread"] = m["thread"]
    return ev


_JSON_KEYS = {
    "timestamp": ("timestamp", "@timestamp", "time", "ts", "date"),
    "level": ("level", "severity", "loglevel", "lvl"),
    "message": ("message", "msg", "event", "text"),
    "ip": ("src_ip", "source_ip", "sourceAddress", "client_ip", "remote_addr", "ip", "clientip"),
    "user": ("user", "username", "user_name", "account"),
}


def parse_json(line_no: int, raw: str) -> dict[str, Any] | None:
    s = raw.strip()
    if not s.startswith("{"):
        return None
    try:
        obj = json.loads(s)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None

    def pick(kind: str) -> Any:
        for k in _JSON_KEYS[kind]:
            if k in obj and obj[k] not in (None, ""):
                return obj[k]
        return None

    ev = _base(line_no, raw, "app")
    ts = pick("timestamp")
    dt = _parse_iso(str(ts)) if ts is not None else None
    if dt:
        ev.update(_dt_fields(dt))
    level = str(pick("level") or "INFO").upper()
    ev.update(event_type="app_log", severity=_LEVEL_MAP.get(level, "INFO"),
              message=str(pick("message") or ""), source_ip=pick("ip"), user=pick("user"))
    return ev


def parse_line(line_no: int, raw: str, year: int, prev: dict[str, Any] | None) -> dict[str, Any] | None:
    """Parse one line. `prev` is the previous parsed event (for stack-trace continuation)."""
    if not raw.strip():
        return None
    ev = parse_web(line_no, raw) or parse_syslog(line_no, raw, year) or parse_app(line_no, raw) \
        or parse_json(line_no, raw)
    if ev:
        return ev
    if prev is not None and prev.get("log_type") == "app" and STACK_FRAME.match(raw):
        ev = _base(line_no, raw, "app")
        for k in ("timestamp", "epoch", "local_time", "weekday", "source_ip", "user"):
            ev[k] = prev.get(k)
        parent = prev["extra"].get("parent_line", prev["line"]) if prev["event_type"] == "stack_frame" else prev["line"]
        ev.update(event_type="stack_frame", severity=prev["severity"], message=raw.strip())
        ev["extra"] = {"parent_line": parent}
        return ev
    return None
