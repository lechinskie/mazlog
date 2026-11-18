"""Regex parsers that turn raw lines into events (see events.py for the fields)."""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import unquote_plus

from .events import AppEvent, Event, SyslogEvent, WebEvent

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
_WEB_TIME = re.compile(r"(\d\d)/([A-Z][a-z]{2})/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-])(\d\d)([0-5]\d)", re.ASCII)
_SEGFAULT_WORDS = ("segfault at", "general protection fault", "kernel panic", "out of memory: kill")
_CACHE_MAX = 50_000

# Per-process caches. Consecutive lines share their second, clients, user agents and paths, so most lines
# reuse an earlier result; each cache is emptied when it reaches _CACHE_MAX entries.
_web_times: dict[str, tuple | None] = {}
_syslog_times: dict[tuple, tuple | None] = {}
_iso_times: dict[str, tuple | None] = {}
_paths: dict[str, tuple[str, str, str]] = {}
_strings: dict[str, str] = {}


def _stamp(dt: datetime) -> tuple[str, float, str, int]:
    """(timestamp, epoch, local_time, weekday) of a parsed time."""
    aware = dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    return dt.isoformat(), aware.timestamp(), dt.strftime("%H:%M"), dt.weekday()


def _parse_iso(s: str) -> datetime | None:
    s = s.replace(",", ".")
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(s.replace(" ", "T", 1))
    except ValueError:
        return None


def _iso_time(ts: str) -> tuple | None:
    stamp = _iso_times.get(ts, 0)
    if stamp == 0:
        dt = _parse_iso(ts)
        if len(_iso_times) >= _CACHE_MAX:
            _iso_times.clear()
        stamp = _iso_times[ts] = _stamp(dt) if dt else None
    return stamp


def _web_time(ts: str) -> tuple | None:
    """Stamp of an Apache time such as 17/Nov/2026:14:02:00 +0000.

    The usual fixed-width form is read by position; anything else goes through strptime, which decides
    what is valid.
    """
    stamp = _web_times.get(ts, 0)
    if stamp == 0:
        dt = None
        m = _WEB_TIME.fullmatch(ts)
        if m:
            day, mon, year, hh, mm, ss, sign, tzh, tzm = m.groups()
            try:
                offset = timedelta(hours=int(tzh), minutes=int(tzm))
                dt = datetime(int(year), _MONTHS[mon], int(day), int(hh), int(mm), int(ss),
                              tzinfo=timezone(-offset if sign == "-" else offset))
            except (KeyError, ValueError):
                dt = None
        if dt is None:
            try:
                dt = datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z")
            except ValueError:
                dt = None
        if len(_web_times) >= _CACHE_MAX:
            _web_times.clear()
        stamp = _web_times[ts] = _stamp(dt) if dt else None
    return stamp


def _syslog_time(year: int, mon: str, day: str, time: str) -> tuple | None:
    key = (year, mon, day, time)
    stamp = _syslog_times.get(key, 0)
    if stamp == 0:
        try:
            stamp = _stamp(datetime(year, _MONTHS[mon], int(day), *map(int, time.split(":"))))
        except (KeyError, ValueError):
            stamp = None
        if len(_syslog_times) >= _CACHE_MAX:
            _syslog_times.clear()
        _syslog_times[key] = stamp
    return stamp


def _shared(s: str) -> str:
    """One object per distinct string, for values that repeat on many lines."""
    try:
        return _strings[s]
    except KeyError:
        if len(_strings) >= _CACHE_MAX:
            _strings.clear()
        _strings[s] = s
        return s


def _decoded(path: str) -> tuple[str, str, str]:
    """(path, url_path, target) of a request path, decoded once per distinct path."""
    try:
        return _paths[path]
    except KeyError:
        if "%" in path or "+" in path:
            target = unquote_plus(unquote_plus(path))
            url_path = unquote_plus(path.split("?")[0])
        else:
            target, url_path = path, (path.split("?")[0] if "?" in path else path)
        if len(_paths) >= _CACHE_MAX:
            _paths.clear()
        entry = _paths[path] = (path, url_path, target)
        return entry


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


def _is_crash(msg: str) -> bool:
    if msg.isascii():
        low = msg.lower()
        return any(w in low for w in _SEGFAULT_WORDS)
    return SEGFAULT.search(msg) is not None


def parse_syslog(line_no: int, raw: str, year: int) -> SyslogEvent | None:
    m = SYSLOG_CLASSIC.match(raw)
    if m:
        stamp = _syslog_time(year, m["mon"], m["day"], m["time"])
    else:
        m = SYSLOG_ISO.match(raw)
        if not m:
            return None
        stamp = _iso_time(m["ts"])
    if stamp is None:
        return None
    proc, msg = m["proc"], m["msg"]
    event_type, severity, ip, user = "other", "INFO", None, None
    target = command = attempts = uid = None
    # Each regex needs the literal text tested before it, so most lines skip most of the regexes.
    if "Failed " in msg and (f := SSH_FAILED.search(msg)):
        event_type, severity, user, ip = "auth_failure", "WARN", f["user"], f["ip"]
    elif "Accepted " in msg and (a := SSH_ACCEPTED.search(msg)):
        event_type, user, ip = "auth_success", a["user"], a["ip"]
    elif "Invalid user " in msg and (i := SSH_INVALID.search(msg)):
        # Usually followed by a "Failed password for invalid user" line; not counted twice.
        event_type, severity, user, ip = "auth_invalid_user", "WARN", i["user"] or None, i["ip"]
    elif proc == "sudo" and (s := SUDO_CMD.match(msg)):
        user, target, command = s["user"], s["target"], s["cmd"]
        if int(s["attempts"] or 0):
            event_type, severity, attempts = "sudo_failure", "WARN", int(s["attempts"])
        else:
            event_type = "sudo_success"
    elif ("Successful su for " in msg and (s := SU_OK.search(msg))) or \
            ("session opened for user " in msg and (s := SU_SESSION.search(msg))):
        # Debian logs both lines for one su; the rule groups them, so both are kept as evidence.
        event_type, user, target = "su_success", s["user"] or None, s["target"]
        if "uid" in s.groupdict() and s["uid"] is not None:
            uid = int(s["uid"])
    elif "authentication failure;" in msg and (p := PAM_FAIL.search(msg)):
        service = "sudo" if "sudo" in msg or proc == "sudo" else ("ssh" if "sshd" in msg else proc)
        severity, user, ip = "WARN", p["user"], (p["ip"] or None)
        # sshd PAM failures duplicate the "Failed password" line, so only sudo/su count as failures.
        event_type = "sudo_auth_failure" if service in ("sudo", "su") else "pam_failure"
    elif _is_crash(msg):
        event_type, severity = "crash", "CRITICAL"
    elif "." in msg and (found := IP_IN_TEXT.search(msg)):
        ip = found.group(0)
    timestamp, epoch, local_time, weekday = stamp
    return SyslogEvent(line_no, raw, event_type, timestamp, epoch, local_time, weekday, severity,
                       ip and _shared(ip), user and _shared(user), msg, target, command, attempts, uid)


def parse_web(line_no: int, raw: str) -> WebEvent | None:
    m = WEB.match(raw)
    if not m:
        return None
    ip, user, ts, req, status, size, _referer, ua = m.groups()
    stamp = _web_time(ts)
    if stamp is None:
        return None
    parts = req.split(" ")
    if len(parts) == 3:
        method, path = parts[0], parts[1]
    else:
        method = parts[0] if len(parts) >= 2 else ""
        path = " ".join(parts[1:-1]) if len(parts) >= 3 else (parts[1] if len(parts) == 2 else req)
    if path:
        path, url_path, target = _decoded(path)
    else:
        url_path, target = "", unquote_plus(unquote_plus(req))
    return WebEvent(line_no, raw, stamp[0], stamp[1], _shared(ip), None if user == "-" else _shared(user),
                    _shared(method), path, int(status), int(size) if size.isdigit() else 0,
                    _shared(ua) if ua else "", url_path, target)


def parse_app(line_no: int, raw: str) -> AppEvent | None:
    m = APP.match(raw)
    if not m:
        return None
    stamp = _iso_time(m["ts"])
    if stamp is None:
        return None
    level = (m["l1"] or m["l2"] or "INFO").upper()
    msg = m["msg"]
    ip = IP_IN_TEXT.search(msg) if "." in msg else None
    user = USER_IN_TEXT.search(msg)
    return AppEvent(line_no, raw, "app_log", stamp[0], stamp[1], _LEVEL_MAP.get(level, "INFO"),
                    ip.group(0) if ip else None, user["user"] if user else None, msg, None)


_JSON_KEYS = {
    "timestamp": ("timestamp", "@timestamp", "time", "ts", "date"),
    "level": ("level", "severity", "loglevel", "lvl"),
    "message": ("message", "msg", "event", "text"),
    "ip": ("src_ip", "source_ip", "sourceAddress", "client_ip", "remote_addr", "ip", "clientip"),
    "user": ("user", "username", "user_name", "account"),
}


def parse_json(line_no: int, raw: str) -> AppEvent | None:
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

    ts = pick("timestamp")
    dt = _parse_iso(str(ts)) if ts is not None else None
    timestamp, epoch = _stamp(dt)[:2] if dt else (None, None)
    level = str(pick("level") or "INFO").upper()
    return AppEvent(line_no, raw, "app_log", timestamp, epoch, _LEVEL_MAP.get(level, "INFO"), pick("ip"),
                    pick("user"), str(pick("message") or ""), None)


def _stack_frame(line_no: int, raw: str, prev: Event) -> AppEvent:
    parent = prev.parent_line if prev.event_type == "stack_frame" else prev.line
    return AppEvent(line_no, raw, "stack_frame", prev.timestamp, prev.epoch, prev.severity, prev.source_ip,
                    prev.user, raw.strip(), parent)


def parse_line(line_no: int, raw: str, year: int, prev: Event | None, log_type: str | None = None) -> Event | None:
    """Parse one line.

    `prev` is the previous parsed event (for stack-trace continuation). `log_type` is the type of the file,
    if known: its parser is tried first. The result is the same as trying web, syslog, application and
    JSON in that order, because the earlier parsers are still tried on the lines they could match.
    """
    if not raw.strip():
        return None
    if log_type == "syslog":
        ev = parse_syslog(line_no, raw, year)
        if ev is None:
            ev = parse_web(line_no, raw) or parse_app(line_no, raw) or parse_json(line_no, raw)
        elif '] "' in raw:
            ev = parse_web(line_no, raw) or ev
    elif log_type == "app":
        ev = parse_app(line_no, raw)
        if ev is None:
            ev = parse_web(line_no, raw) or parse_syslog(line_no, raw, year) or parse_json(line_no, raw)
        elif raw[10:11] == "T":
            ev = parse_syslog(line_no, raw, year) or ev
    else:
        ev = parse_web(line_no, raw) or parse_syslog(line_no, raw, year) or parse_app(line_no, raw) \
            or parse_json(line_no, raw)
    if ev is None and prev is not None and prev.log_type == "app" and STACK_FRAME.match(raw):
        ev = _stack_frame(line_no, raw, prev)
    return ev
