"""Regex parsers that turn raw lines into events (see events.py for the fields).

Every event time is given in UTC. A time written with a UTC offset is converted; a time written without
one (classic syslog, most application logs) is read in the time zone set with use_zone().
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone, tzinfo
from typing import Any, NamedTuple
from urllib.parse import unquote_plus
from zoneinfo import ZoneInfo

from .events import AppEvent, DbEvent, Event, SyslogEvent, WebEvent
from .profile import Profile, ProfileSpec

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
SU_TO = re.compile(r"\(to (?P<target>\S+)\) (?P<user>\S+) on ")  # su of util-linux
SU_SESSION = re.compile(r"pam_unix\(su(?:-l)?:session\): session opened for user (?P<target>[^\s(]+)(?:\(uid=\d+\))? "
                        r"by (?P<user>[^\s(]*)\(uid=(?P<uid>\d+)\)")
PAM_FAIL = re.compile(r"authentication failure;.*?\brhost=(?P<ip>\S*)(?:\s+user=(?P<user>\S+))?")
PAM_SERVICE = re.compile(r"pam_\w+\((?P<service>[^:)\s]+):auth\)")
NEW_USER = re.compile(r"new user: name=(?P<user>[^,\s]+), UID=(?P<uid>\d+), GID=(?P<gid>\d+)")
GROUP_ADD = re.compile(r"add '(?P<user>[^']+)' to group '(?P<group>[^']+)'"
                       r"|user (?P<user2>\S+) added by \S+ to group (?P<group2>\S+)")
PASSWORD_CHANGED = re.compile(r"password changed for (?P<user>\S+)")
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
# --- database server logs ------------------------------------------------------
# MySQL and MariaDB error log and general query log: 2020-04-16T05:13:40.861934Z 344 [Note] ...,
# 2021-11-09  5:13:11 8 [Warning] ..., 161209 14:18:50 [Warning] ..., 2023-07-31T08:34:16.116872Z 14 Connect ...
MYSQL = re.compile(
    r"^(?:(?P<date>\d{4}-\d\d-\d\d)[T ] ?(?P<time>\d{1,2}:\d\d:\d\d(?:\.\d+)?)(?P<zone>Z|[+-]\d\d:\d\d)?"
    r"|(?P<short>\d{6}) {1,2}(?P<time2>\d{1,2}:\d\d:\d\d))"
    r"\s+(?:(?P<thread>\d+)\s+)?"
    r"(?:\[(?P<level>Note|Warning|ERROR|System)\]|(?P<cmd>Connect|Query|Quit|Init DB|Prepare|Execute|Close stmt|"
    r"Field List|Statistics|Ping)(?=\s|$))\s*(?P<msg>.*)$"
)
# PostgreSQL with the default log_line_prefix or one that adds the client and "user@database":
# 2020-04-15 12:04:45.416 CEST [24981] FATAL:  password authentication failed for user "root"
PGSQL = re.compile(
    r"^(?P<lead>(?:[0-9a-fA-F:.]+ )?)(?P<ts>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?) "
    r"(?P<zone>[A-Z]{2,5}|[+-]\d\d(?::?\d\d)?)(?P<prefix>[ :].*?)??"
    r"\b(?P<level>DEBUG[1-5]?|LOG|INFO|NOTICE|WARNING|ERROR|FATAL|PANIC|STATEMENT|DETAIL|HINT|CONTEXT|LOCATION|QUERY):"
    r"\s+(?P<msg>.*)$"
)
MYSQL_DENIED = re.compile(r"Access denied for user '(?P<user>[^']*)'@'(?P<host>[^']*)'")
PGSQL_DENIED = re.compile(r"\w+ authentication failed for user \"(?P<user>[^\"]*)\"")
PGSQL_SESSION = re.compile(r"(?P<user>[\w.$-]+)@[\w.$-]+")
_DB_LEVELS = {"Note": "INFO", "System": "INFO", "Warning": "WARN", "WARNING": "WARN", "ERROR": "ERROR",
              "FATAL": "ERROR", "PANIC": "CRITICAL"}

IP_IN_TEXT = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
USER_IN_TEXT = re.compile(r"\buser(?:name)?[=: ]+['\"]?(?P<user>[\w.@-]+)", re.I)

_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}
_WEB_DAY = re.compile(r"(\d\d)/([A-Z][a-z]{2})/(\d{4}): ([+-])(\d\d)([0-5]\d)", re.ASCII)  # date and zone
_CACHE_MAX = 50_000

# Per-process caches. Consecutive lines share their day, second, clients, user agents and paths, so most
# lines reuse an earlier result; a cache that can grow is emptied when it reaches _CACHE_MAX entries.
_web_times: dict[str, tuple | None] = {}
_web_days: dict[str, tuple | None] = {}
_syslog_days: dict[tuple, tuple | None] = {}
_iso_times: dict[str, tuple | None] = {}
_paths: dict[str, tuple[str, str, str]] = {}
_strings: dict[str, str] = {}


UTC = timezone.utc
_OFFSET = re.compile(r"([+-])(\d\d):?(\d\d)")
_zone: tzinfo = UTC  # the zone of the times written without one
_zone_name = "UTC"


def zone(name: str) -> tzinfo:
    """A time zone by name: UTC, an IANA name (America/Sao_Paulo) or a fixed offset (+07:00, -0300)."""
    if name.upper() in ("UTC", "Z"):
        return UTC
    m = _OFFSET.fullmatch(name)
    if m:
        offset = timedelta(hours=int(m[2]), minutes=int(m[3]))
        return timezone(-offset if m[1] == "-" else offset)
    try:
        return ZoneInfo(name)
    except (LookupError, ValueError, OSError):
        raise ValueError(f"unknown time zone '{name}'") from None


def use_zone(name: str) -> None:
    """Read the times written without a UTC offset in this zone, from now on in this process."""
    global _zone, _zone_name
    if name != _zone_name:
        _zone, _zone_name = zone(name), name
        _syslog_days.clear()
        _iso_times.clear()


def _stamp(dt: datetime) -> tuple[str, float, str, int]:
    """(timestamp in UTC, epoch, time of day and weekday as written) of a parsed time."""
    utc = (dt if dt.tzinfo else dt.replace(tzinfo=_zone)).astimezone(UTC)
    return utc.isoformat(), utc.timestamp(), f"{dt.hour:02d}:{dt.minute:02d}", dt.weekday()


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


def _clock(time: str) -> int:
    """Seconds since midnight of "HH:MM:SS", or -1 if it is not a time of day."""
    if len(time) == 8 and time.isascii() and time[2] == ":" == time[5] and time[0:2].isdigit() \
            and time[3:5].isdigit() and time[6:8].isdigit():
        h, m, sec = int(time[0:2]), int(time[3:5]), int(time[6:8])
        if h < 24 and m < 60 and sec < 60:
            return h * 3600 + m * 60 + sec
    return -1


def _web_time(ts: str) -> tuple | None:
    """Stamp of an Apache time such as 17/Nov/2026:14:02:00 +0000.

    The usual fixed-width form is read by position: the date and the zone once per day, the time of day by
    arithmetic. Anything else goes through strptime, which decides what is valid.
    """
    stamp = _web_times.get(ts, 0)
    if stamp == 0:
        stamp = None
        clock = _clock(ts[12:20]) if len(ts) == 26 else -1
        day_key = ts[:12] + ts[20:]
        day = _web_days.get(day_key, 0) if clock >= 0 else None
        if day == 0:
            day = None
            m = _WEB_DAY.fullmatch(day_key)
            if m:
                d, mon, year, sign, tzh, tzm = m.groups()
                try:
                    offset = timedelta(hours=int(tzh), minutes=int(tzm))
                    midnight = datetime(int(year), _MONTHS[mon], int(d),
                                        tzinfo=timezone(-offset if sign == "-" else offset))
                    # the date as text only when the log is written in UTC: then it is the UTC date too
                    day = (midnight.isoformat()[:11] if not offset else None, midnight.timestamp(),
                           midnight.weekday())
                except (KeyError, ValueError):
                    pass
            _web_days[day_key] = day
        if day is not None:
            time, epoch = ts[12:20], day[1] + clock
            iso = day[0] + time + "+00:00" if day[0] else datetime.fromtimestamp(epoch, UTC).isoformat()
            stamp = (iso, epoch, time[:5], day[2])
        else:
            try:
                stamp = _stamp(datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z"))
            except ValueError:
                pass
        if len(_web_times) >= _CACHE_MAX:
            _web_times.clear()
            _web_days.clear()
        _web_times[ts] = stamp
    return stamp


def _syslog_time(year: int, mon: str, day: str, time: str) -> tuple | None:
    """Stamp of a classic syslog time such as "Nov 17 02:10:05" (the regex guarantees the digits)."""
    key = (year, mon, day)
    midnight = _syslog_days.get(key, 0)
    if midnight == 0:
        try:
            dt = datetime(year, _MONTHS[mon], int(day))
            midnight = (dt.isoformat()[:11], dt.replace(tzinfo=UTC).timestamp(), dt.weekday())
        except (KeyError, ValueError):
            midnight = None
        _syslog_days[key] = midnight
    if midnight is None:
        return None
    h, m, sec = int(time[0:2]), int(time[3:5]), int(time[6:8])
    if h > 23 or m > 59 or sec > 59:
        return None
    if _zone is not UTC or not time.isascii():  # a day of another zone may have a clock change
        return _stamp(datetime(year, _MONTHS[mon], int(day), h, m, sec))
    return midnight[0] + time + "+00:00", midnight[1] + (h * 3600 + m * 60 + sec), time[:5], midnight[2]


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
    if MYSQL.match(line) or PGSQL.match(line):
        return "db"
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
        return ("segfault at" in low or "general protection fault" in low or "kernel panic" in low
                or "out of memory: kill" in low)
    return SEGFAULT.search(msg) is not None


def parse_syslog(line_no: int, raw: str, year: int) -> SyslogEvent | None:
    m = SYSLOG_CLASSIC.match(raw)
    if m:
        mon, day, time, _host, proc, _pid, msg = m.groups()
        stamp = _syslog_time(year, mon, day, time)
    else:
        m = SYSLOG_ISO.match(raw)
        if not m:
            return None
        ts, _host, proc, _pid, msg = m.groups()
        stamp = _iso_time(ts)
    if stamp is None:
        return None
    event_type, severity, ip, user = "other", "INFO", None, None
    target = command = attempts = uid = service = None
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
            (proc == "su" and msg.startswith("(to ") and (s := SU_TO.match(msg))) or \
            ("session opened for user " in msg and (s := SU_SESSION.search(msg))):
        # One su is logged in two lines; the rule groups them, so both are kept as evidence.
        event_type, user, target = "su_success", s["user"] or None, s["target"]
        if "uid" in s.groupdict() and s["uid"] is not None:
            uid = int(s["uid"])
    elif "authentication failure;" in msg and (p := PAM_FAIL.search(msg)):
        named = PAM_SERVICE.search(msg)
        name = named["service"] if named else proc.partition("(")[0]
        severity, user, ip = "WARN", p["user"], (p["ip"] or None)
        if name in ("sudo", "su", "su-l") or proc == "sudo":
            event_type = "sudo_auth_failure"
        elif name == "sshd" and named:
            # duplicates the "Failed password" line of the same attempt; the old "sshd(pam_unix)" format
            # comes from systems that log nothing else about the failure
            event_type = "pam_failure"
        else:
            event_type, service = "service_auth_failure", name
    elif "Access denied for user " in msg and (d := MYSQL_DENIED.search(msg)):
        # MySQL or MariaDB writing its error log to syslog
        event_type, severity, user, service = "service_auth_failure", "WARN", d["user"] or None, proc
        ip = d["host"] if IP_IN_TEXT.fullmatch(d["host"]) else None
    elif "new user: " in msg and (n := NEW_USER.search(msg)):
        event_type, user, uid = "account_created", n["user"], int(n["uid"])
    elif " to group " in msg and (a := GROUP_ADD.search(msg)):
        event_type, user = "group_member_added", a["user"] or a["user2"]
    elif "password changed for " in msg and (c := PASSWORD_CHANGED.search(msg)):
        event_type, user = "password_changed", c["user"]
    elif _is_crash(msg):
        event_type, severity = "crash", "CRITICAL"
    elif "." in msg and (found := IP_IN_TEXT.search(msg)):
        ip = found.group(0)
    timestamp, epoch, local_time, weekday = stamp
    return SyslogEvent(line_no, raw, event_type, timestamp, epoch, local_time, weekday, severity,
                       ip and _shared(ip), user and _shared(user), msg, target, command, attempts, uid, service)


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


def parse_db(line_no: int, raw: str) -> DbEvent | None:
    """A line of a MySQL, MariaDB or PostgreSQL server log."""
    ip = user = None
    m = MYSQL.match(raw) if raw[:1].isdigit() else None
    if m:
        if m["short"]:
            s = m["short"]
            stamp = _iso_time(f"20{s[:2]}-{s[2:4]}-{s[4:]}T{m['time2']:0>8}")
        else:
            zone_ = "+00:00" if m["zone"] == "Z" else m["zone"] or ""
            stamp = _iso_time(f"{m['date']}T{m['time']:0>8}{zone_}")
        level, msg = _DB_LEVELS.get(m["level"], "INFO"), m["msg"]
        denied = MYSQL_DENIED.search(msg) if "Access denied" in msg else None
        if denied:
            user = denied["user"] or None
            ip = denied["host"] if IP_IN_TEXT.fullmatch(denied["host"]) or ":" in denied["host"] else None
    else:
        m = PGSQL.match(raw)
        if not m:
            return None
        zone_ = m["zone"]
        # UTC and numeric offsets say when; an abbreviation such as CEST or EST names no single zone, so
        # the time is read like one written without a zone
        offset = "+00:00" if zone_ in ("UTC", "GMT") else zone_ if zone_[0] in "+-" else ""
        stamp = _iso_time(m["ts"].replace(" ", "T") + offset)
        level, msg = _DB_LEVELS.get(m["level"], "DEBUG" if m["level"].startswith("DEBUG") else "INFO"), m["msg"]
        where = m["lead"] + (m["prefix"] or "")
        found = IP_IN_TEXT.search(where)
        ip = found.group(0) if found else None
        session = PGSQL_SESSION.search(where)
        user = session["user"] if session else None
        denied = PGSQL_DENIED.search(msg) if "authentication failed" in msg else None
        if denied:
            user = denied["user"] or user
    if stamp is None:
        return None
    return DbEvent(line_no, raw, "db_auth_failure" if denied else "db_log", stamp[0], stamp[1], level,
                   ip and _shared(ip), user and _shared(user), msg)


def _stack_frame(line_no: int, raw: str, prev: Event) -> AppEvent:
    parent = prev.parent_line if prev.event_type == "stack_frame" else prev.line
    return AppEvent(line_no, raw, "stack_frame", prev.timestamp, prev.epoch, prev.severity, prev.source_ip,
                    prev.user, raw.strip(), parent)


def parse_line(line_no: int, raw: str, year: int, prev: Event | None, log_type: str | None = None) -> Event | None:
    """Parse one line.

    `prev` is the previous parsed event (for stack-trace continuation). `log_type` is the type of the file,
    if known: its parser is tried first. Except in a database log, the result is the same as trying web,
    syslog, application, JSON and database in that order, because the earlier parsers are still tried on
    the lines they could match. A database log is read as one first: some of its lines also look like
    application log lines.
    """
    if not raw.strip():
        return None
    if log_type == "syslog":
        ev = parse_syslog(line_no, raw, year)
        if ev is None:
            ev = parse_web(line_no, raw) or parse_app(line_no, raw) or parse_json(line_no, raw) \
                or parse_db(line_no, raw)
        elif '] "' in raw:
            ev = parse_web(line_no, raw) or ev
    elif log_type == "app":
        ev = parse_app(line_no, raw)
        if ev is None:
            ev = parse_web(line_no, raw) or parse_syslog(line_no, raw, year) or parse_json(line_no, raw) \
                or parse_db(line_no, raw)
        elif raw[10:11] == "T":
            ev = parse_syslog(line_no, raw, year) or ev
    elif log_type == "db":
        ev = parse_db(line_no, raw) or parse_web(line_no, raw) or parse_syslog(line_no, raw, year) \
            or parse_app(line_no, raw) or parse_json(line_no, raw)
    else:
        ev = parse_web(line_no, raw) or parse_syslog(line_no, raw, year) or parse_app(line_no, raw) \
            or parse_json(line_no, raw) or parse_db(line_no, raw)
    if ev is None and prev is not None and prev.log_type == "app" and STACK_FRAME.match(raw):
        ev = _stack_frame(line_no, raw, prev)
    return ev


def written_year(lines: list[str]) -> int | None:
    """The year of the first time among the lines that is written with one. Classic syslog times have none."""
    for raw in lines:
        if SYSLOG_CLASSIC.match(raw):
            continue
        ev = parse_line(0, raw, 1, None)
        if ev is not None and ev.timestamp:
            return int(ev.timestamp[:4])
    return None


class Block(NamedTuple):
    """One parsed block of lines. A block is parsed without the blocks before it; `leading` and `orphans`
    are what `Stitcher` needs to make the result the same as parsing the lines in one sequence."""

    events: list[Event]  # every event, or only the `leading` first ones when the events are not wanted
    count: int  # events
    empty: int
    unparsed: int
    debug_dropped: int
    first: tuple | None  # earliest and latest (epoch, timestamp) written in the block
    last: tuple | None
    leading: int  # events before the first time in the block: they have no time yet
    orphans: list[tuple[int, str]]  # stack-trace-like lines before the first parsed line
    prev: Event | None  # last parsed event, kept or not
    last_epoch: float | None
    min_epoch: float | None  # over the events that have a time
    max_epoch: float | None
    disorder: float  # largest step back in time inside the block
    profile: Profile | None


def parse_block(start: int, lines: list[str], year: int, log_type: str, drop_debug: bool,
                spec: ProfileSpec | None, keep_events: bool, tz: str = "UTC") -> Block:
    """Parse the lines of a block; `start` is the number of its first line and `tz` the zone of the
    times written without one."""
    use_zone(tz)
    out: list[Event] = []
    orphans: list[tuple[int, str]] = []
    empty = unparsed = dropped = leading = 0
    prev = first = last = last_epoch = None
    line_no = start - 1
    for raw in lines:
        line_no += 1
        if not raw.strip():
            empty += 1
            continue
        ev = parse_line(line_no, raw, year, prev, log_type)
        if ev is None:
            unparsed += 1
            if prev is None and STACK_FRAME.match(raw):
                orphans.append((line_no, raw))
            continue
        if ev.timestamp is not None:
            stamp = (ev.epoch, ev.timestamp)
            if first is None:
                first = last = stamp
            elif stamp < first:
                first = stamp
            elif stamp > last:
                last = stamp
        if ev.epoch is None:
            if last_epoch is not None:
                ev = ev._replace(epoch=last_epoch)
        else:
            last_epoch = ev.epoch
        prev = ev
        if drop_debug and type(ev) is not WebEvent and ev.severity == "DEBUG":
            dropped += 1
            continue
        if last_epoch is None:
            leading += 1
        out.append(ev)
    lo = hi = None
    disorder = 0.0
    for i in range(leading, len(out)):
        t = out[i].epoch
        if hi is None:
            lo = hi = t
        elif t >= hi:
            hi = t
        else:
            disorder = max(disorder, hi - t)
            if t < lo:
                lo = t
    profile = Profile(spec).add(out) if spec is not None else None
    return Block(out if keep_events else out[:leading], len(out), empty, unparsed, dropped, first, last, leading,
                 orphans, prev, last_epoch, lo, hi, disorder, profile)


class Stitcher:
    """Joins blocks parsed on their own into the sequence a single pass over the lines gives.

    Two things cross a block boundary: a stack trace continues the last application event of the previous
    block, and an event without a time takes the time of the event before it.
    """

    def __init__(self, drop_debug: bool):
        self.drop_debug = drop_debug
        self.prev: Event | None = None
        self.last_epoch: float | None = None
        self.high: float | None = None  # latest time so far
        self.disorder = 0.0
        self.counts = {"events": 0, "empty": 0, "debug_dropped": 0, "unparsed": 0}
        self.first: tuple | None = None
        self.last: tuple | None = None

    def add(self, block: Block) -> tuple[list[Event], list[Event]]:
        """Account for the next block. Returns (the events it adds at its start, its events as given)."""
        frames: list[Event] = []
        counts = self.counts
        prev, last_epoch = self.prev, self.last_epoch
        if block.orphans and prev is not None and prev.log_type == "app":
            for line_no, raw in block.orphans:
                prev = ev = _stack_frame(line_no, raw, prev)
                if ev.epoch is not None:
                    last_epoch = ev.epoch
                counts["unparsed"] -= 1
                if self.drop_debug and ev.severity == "DEBUG":
                    counts["debug_dropped"] += 1
                else:
                    counts["events"] += 1
                    frames.append(ev)
        events = block.events
        fixed = events[:block.leading]
        if fixed and last_epoch is not None:
            fixed = [e._replace(epoch=last_epoch) for e in fixed]
            events = fixed + events[block.leading:]
        late = [e.epoch for e in frames + fixed if e.epoch is not None]
        if block.min_epoch is not None:
            late.append(block.min_epoch)
        if late and self.high is not None:
            self.disorder = max(self.disorder, self.high - min(late))
        self.disorder = max(self.disorder, block.disorder)
        for t in late + ([block.max_epoch] if block.max_epoch is not None else []):
            if self.high is None or t > self.high:
                self.high = t
        counts["events"] += block.count
        counts["empty"] += block.empty
        counts["unparsed"] += block.unparsed
        counts["debug_dropped"] += block.debug_dropped
        for stamp in (block.first, block.last):
            if stamp is not None:
                self.first = min(self.first or stamp, stamp)
                self.last = max(self.last or stamp, stamp)
        if block.prev is not None:
            prev = block.prev
            if prev.epoch is None and last_epoch is not None:
                prev = prev._replace(epoch=last_epoch)
        self.prev = prev
        self.last_epoch = block.last_epoch if block.last_epoch is not None else last_epoch
        return frames, events
