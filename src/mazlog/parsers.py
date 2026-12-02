"""Regex parsers that turn raw lines into events (see events.py for the fields).

Every event time is in UTC. A time written without a UTC offset is read in the zone set with
use_zone().
"""

from __future__ import annotations

import json
import math
import re
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from functools import lru_cache
from sys import intern
from typing import Any, NamedTuple
from urllib.parse import unquote_plus
from zoneinfo import ZoneInfo

from .events import AppEvent, Event, SyslogEvent, WebEvent
from .profile import Profile, ProfileSpec

_LEVEL_MAP = {
    "TRACE": "DEBUG",
    "DEBUG": "DEBUG",
    "FINE": "DEBUG",
    "INFO": "INFO",
    "NOTICE": "INFO",
    "WARN": "WARN",
    "WARNING": "WARN",
    "ERROR": "ERROR",
    "ERR": "ERROR",
    "SEVERE": "ERROR",
    "CRITICAL": "CRITICAL",
    "CRIT": "CRITICAL",
    "FATAL": "CRITICAL",
    "ALERT": "CRITICAL",
    "EMERG": "CRITICAL",
}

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
SSH_ACCEPTED = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)"
)
SSH_INVALID = re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>[0-9a-fA-F:.]+)")
SUDO_CMD = re.compile(
    r"^\s*(?P<user>\S+) : (?:(?P<attempts>\d+) incorrect password attempts? ; )?(?:.*?; )?"
    r"USER=(?P<target>\S+) ; COMMAND=(?P<cmd>.*)$"
)
SU_OK = re.compile(r"Successful su for (?P<target>\S+) by (?P<user>\S+)")
SU_TO = re.compile(r"\(to (?P<target>\S+)\) (?P<user>\S+) on ")
SU_SESSION = re.compile(
    r"pam_unix\(su(?:-l)?:session\): session opened for user (?P<target>[^\s(]+)(?:\(uid=\d+\))? "
    r"by (?P<user>[^\s(]*)\(uid=(?P<uid>\d+)\)"
)
PAM_FAIL = re.compile(r"authentication failure;.*?\brhost=(?P<ip>\S*)(?:\s+user=(?P<user>\S+))?")
PAM_SERVICE = re.compile(r"pam_\w+\((?P<service>[^:)\s]+):auth\)")
NEW_USER = re.compile(r"new user: name=(?P<user>[^,\s]+), UID=(?P<uid>\d+), GID=(?P<gid>\d+)")
GROUP_ADD = re.compile(
    r"add '(?P<user>[^']+)' to group '(?P<group>[^']+)'"
    r"|user (?P<user2>\S+) added by \S+ to group (?P<group2>\S+)"
)
PASSWORD_CHANGED = re.compile(r"password changed for (?P<user>\S+)")
CRASH_TEXTS = ("segfault at", "general protection fault", "kernel panic", "out of memory: kill")

WEB = re.compile(
    r'^(?P<ip>[0-9a-fA-F:.]+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<req>[^"]*)" (?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)

APP = re.compile(
    r"^(?P<ts>\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?)\s+"
    r"(?:\[(?P<l1>[A-Za-z]+)\]|(?P<l2>TRACE|DEBUG|INFO|NOTICE|WARN|WARNING|ERROR|SEVERE|FATAL|CRITICAL))\s*"
    r"(?:\[(?P<thread>[^\]]*)\]\s*)?(?P<msg>.*)$"
)
STACK_FRAME = re.compile(
    r"^(?:\s+at\s|\s+File \"|Traceback \(most recent call last\)|Caused by:|\s+\.\.\. \d+ more"
    r"|[\w.$]+(?:Exception|Error)(?::|$)|\s{2,}\S)"
)
IP_IN_TEXT = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
USER_IN_TEXT = re.compile(r"\buser(?:name)?[=: ]+['\"]?(?P<user>[\w.@-]+)", re.IGNORECASE)

_MONTH_NAMES = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
_MONTHS = {name: number for number, name in enumerate(_MONTH_NAMES, 1)}
_WEB_DAY = re.compile(r"(\d\d)/([A-Z][a-z]{2})/(\d{4}): ([+-])(\d\d)([0-5]\d)", re.ASCII)
_OFFSET = re.compile(r"([+-])(\d\d):?(\d\d)")
_YEAR = re.compile(r"(?<!\d)\d{4}(?!\d)")
_CACHE_MAX = 50_000

# the zone of the times written without one
_zone: tzinfo = UTC
_zone_name = "UTC"


def zone(name: str) -> tzinfo:
    """A time zone by name: UTC, an IANA name (America/Sao_Paulo) or a fixed offset (+07:00, -0300)."""
    unknown = ValueError(f"unknown time zone '{name}'")

    if name.upper() in ("UTC", "Z"):
        return UTC

    m = _OFFSET.fullmatch(name)
    if m:
        sign, hours, minutes = m[1], int(m[2]), int(m[3])
        if hours > 23 or minutes > 59:
            raise unknown

        offset = timedelta(hours=hours, minutes=minutes)
        return timezone(-offset if sign == "-" else offset)

    try:
        return ZoneInfo(name)
    except (LookupError, ValueError, OSError):
        raise unknown from None


def use_zone(name: str) -> None:
    """Read the times written without a UTC offset in this zone, from now on in this process."""
    global _zone, _zone_name

    if name != _zone_name:
        _zone, _zone_name = zone(name), name
        _syslog_minute.cache_clear()
        _iso_time.cache_clear()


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


@lru_cache(_CACHE_MAX)
def _iso_time(ts: str) -> tuple | None:
    dt = _parse_iso(ts)
    return _stamp(dt) if dt else None


def _clock(time: str) -> int:
    """Seconds since midnight of "HH:MM:SS", or -1 if it is not a time of day."""
    digits = time[0:2] + time[3:5] + time[6:8]

    if len(time) == 8 and time[2] == ":" == time[5] and digits.isascii() and digits.isdigit():
        h, m, sec = int(time[0:2]), int(time[3:5]), int(time[6:8])
        if h < 24 and m < 60 and sec < 60:
            return h * 3600 + m * 60 + sec

    return -1


@lru_cache(_CACHE_MAX)
def _web_day(date_and_zone: str) -> tuple | None:
    """(the date as text if the log is written in UTC, epoch of midnight, weekday)."""
    m = _WEB_DAY.fullmatch(date_and_zone)
    if not m:
        return None

    day, mon, year, sign, tz_hours, tz_minutes = m.groups()
    offset = timedelta(hours=int(tz_hours), minutes=int(tz_minutes))

    try:
        tz = timezone(-offset if sign == "-" else offset)
        midnight = datetime(int(year), _MONTHS[mon], int(day), tzinfo=tz)
    except (KeyError, ValueError):
        return None

    return None if offset else midnight.isoformat()[:11], midnight.timestamp(), midnight.weekday()


@lru_cache(_CACHE_MAX)
def _web_time(ts: str) -> tuple | None:
    """Stamp of an Apache time such as 17/Nov/2026:14:02:00 +0000."""
    time = ts[12:20]
    clock = _clock(time) if len(ts) == 26 else -1
    day = _web_day(ts[:12] + ts[20:]) if clock >= 0 else None

    if day is None:
        try:
            return _stamp(datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z"))
        except ValueError:
            return None

    utc_date, midnight, weekday = day
    epoch = midnight + clock
    iso = utc_date + time + "+00:00" if utc_date else datetime.fromtimestamp(epoch, UTC).isoformat()
    return iso, epoch, time[:5], weekday


@lru_cache(_CACHE_MAX)
def _syslog_minute(year: int, mon: str, day: str, hour: str, minute: str) -> tuple | None:
    try:
        return _stamp(datetime(year, _MONTHS[mon], int(day), int(hour), int(minute)))
    except (KeyError, ValueError):
        return None


def _syslog_time(year: int, mon: str, day: str, time: str) -> tuple | None:
    """Stamp of a classic syslog time such as "Nov 17 02:10:05" (the regex guarantees the digits)."""
    hour, minute, sec = time[0:2], time[3:5], time[6:8]
    start = _syslog_minute(year, mon, day, hour, minute)

    if start is None or int(sec) > 59:
        return None

    iso, epoch, clock, weekday = start
    whole_minute_offset = iso[17:19] == "00"

    if not whole_minute_offset or not sec.isascii():
        return _stamp(datetime(year, _MONTHS[mon], int(day), int(hour), int(minute), int(sec)))

    return iso[:17] + sec + iso[19:], epoch + int(sec), clock, weekday


@lru_cache(_CACHE_MAX)
def _decoded(path: str) -> tuple[str, str, str]:
    """(path, url_path, target) of a request path."""
    url_path = path.split("?")[0]

    if "%" in path or "+" in path:
        return path, unquote_plus(url_path), unquote_plus(unquote_plus(path))

    return path, url_path, path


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

    if "Failed " in msg and (f := SSH_FAILED.search(msg)):
        event_type, severity, user, ip = "auth_failure", "WARN", f["user"], f["ip"]
    elif "Accepted " in msg and (a := SSH_ACCEPTED.search(msg)):
        event_type, user, ip = "auth_success", a["user"], a["ip"]
    elif "Invalid user " in msg and (i := SSH_INVALID.search(msg)):
        event_type, severity, user, ip = "auth_invalid_user", "WARN", i["user"] or None, i["ip"]
    elif proc == "sudo" and (s := SUDO_CMD.match(msg)):
        user, target, command = s["user"], s["target"], s["cmd"]

        if int(s["attempts"] or 0):
            event_type, severity, attempts = "sudo_failure", "WARN", int(s["attempts"])
        else:
            event_type = "sudo_success"
    elif (
        ("Successful su for " in msg and (s := SU_OK.search(msg)))
        or (proc == "su" and msg.startswith("(to ") and (s := SU_TO.match(msg)))
        or ("session opened for user " in msg and (s := SU_SESSION.search(msg)))
    ):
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
            event_type = "pam_failure"
        else:
            event_type, service = "service_auth_failure", name
    elif "new user: " in msg and (n := NEW_USER.search(msg)):
        event_type, user, uid = "account_created", n["user"], int(n["uid"])
    elif " to group " in msg and (a := GROUP_ADD.search(msg)):
        event_type, user = "group_member_added", a["user"] or a["user2"]
    elif "password changed for " in msg and (c := PASSWORD_CHANGED.search(msg)):
        event_type, user = "password_changed", c["user"]
    elif any(text in msg.lower() for text in CRASH_TEXTS):
        event_type, severity = "crash", "CRITICAL"
    elif "." in msg and (found := IP_IN_TEXT.search(msg)):
        ip = found.group(0)

    timestamp, epoch, local_time, weekday = stamp
    return SyslogEvent(
        line_no,
        raw,
        event_type,
        timestamp,
        epoch,
        local_time,
        weekday,
        severity,
        ip and intern(ip),
        user and intern(user),
        msg,
        target,
        command,
        attempts,
        uid,
        service,
    )


def parse_web(line_no: int, raw: str) -> WebEvent | None:
    m = WEB.match(raw)
    if not m:
        return None

    ip, user, ts, req, status, size, _referer, ua = m.groups()
    stamp = _web_time(ts)
    if stamp is None:
        return None

    parts = req.split(" ")
    if len(parts) == 1:
        method, path = "", req
    elif len(parts) == 2:
        method, path = parts
    else:
        method, path = parts[0], " ".join(parts[1:-1])

    if path:
        path, url_path, target = _decoded(path)
    else:
        url_path, target = "", unquote_plus(unquote_plus(req))

    return WebEvent(
        line_no,
        raw,
        stamp[0],
        stamp[1],
        intern(ip),
        None if user == "-" else intern(user),
        intern(method),
        path,
        int(status),
        int(size) if size.isdigit() else 0,
        intern(ua) if ua else "",
        url_path,
        target,
    )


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
    return AppEvent(
        line_no,
        raw,
        "app_log",
        stamp[0],
        stamp[1],
        _LEVEL_MAP.get(level, "INFO"),
        ip.group(0) if ip else None,
        user["user"] if user else None,
        msg,
        None,
    )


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
    return AppEvent(
        line_no,
        raw,
        "app_log",
        timestamp,
        epoch,
        _LEVEL_MAP.get(level, "INFO"),
        pick("ip"),
        pick("user"),
        str(pick("message") or ""),
        None,
    )


def _stack_frame(line_no: int, raw: str, prev: Event) -> AppEvent:
    parent = prev.parent_line if prev.event_type == "stack_frame" else prev.line
    return AppEvent(
        line_no,
        raw,
        "stack_frame",
        prev.timestamp,
        prev.epoch,
        prev.severity,
        prev.source_ip,
        prev.user,
        raw.strip(),
        parent,
    )


def parse_line(
    line_no: int, raw: str, year: int, prev: Event | None, log_type: str | None = None
) -> Event | None:
    """Parse one line. `prev` is the previous parsed event, which a stack-trace line continues.

    The parser of `log_type` is tried first; the result is the same as trying web, syslog,
    application and JSON in that order.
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
            ev = (
                parse_web(line_no, raw)
                or parse_syslog(line_no, raw, year)
                or parse_json(line_no, raw)
            )
        elif raw[10:11] == "T":
            ev = parse_syslog(line_no, raw, year) or ev
    else:
        ev = (
            parse_web(line_no, raw)
            or parse_syslog(line_no, raw, year)
            or parse_app(line_no, raw)
            or parse_json(line_no, raw)
        )

    if ev is None and prev is not None and prev.log_type == "app" and STACK_FRAME.match(raw):
        ev = _stack_frame(line_no, raw, prev)

    return ev


def written_year(lines: list[str]) -> int | None:
    """The year of the first time among the lines that is written with one."""
    for raw in lines:
        if SYSLOG_CLASSIC.match(raw):
            continue

        ev = parse_line(0, raw, 1, None)
        if ev is not None and ev.timestamp:
            # the timestamp is in UTC: around New Year its year may differ from the written one
            year = int(ev.timestamp[:4])
            m = _YEAR.search(raw)
            return int(m[0]) if m and abs(int(m[0]) - year) == 1 else year

    return None


class Block(NamedTuple):
    """A block of lines parsed without the blocks before it; `Stitcher` joins the blocks."""

    events: list[Event]
    count: int
    empty: int
    unparsed: int
    debug_dropped: int
    first: tuple | None  # earliest and latest (epoch, timestamp)
    last: tuple | None
    leading: int  # events before the first time in the block, which have no time yet
    orphans: list[tuple[int, str]]  # stack-trace-like lines before the first parsed line
    prev: Event | None
    last_epoch: float | None
    min_epoch: float | None
    max_epoch: float | None
    disorder: float
    profile: Profile | None


def parse_block(
    start: int,
    lines: list[str],
    year: int,
    log_type: str,
    drop_debug: bool,
    spec: ProfileSpec | None,
    keep_events: bool,
    tz: str = "UTC",
) -> Block:
    """Parse the lines of a block; `start` is the number of its first line."""
    use_zone(tz)
    out: list[Event] = []
    orphans: list[tuple[int, str]] = []
    empty = unparsed = dropped = leading = 0
    prev = first = last = last_epoch = None

    for line_no, raw in enumerate(lines, start):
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

    for ev in out[leading:]:
        t = ev.epoch

        if hi is None:
            lo = hi = t
        elif t >= hi:
            hi = t
        else:
            disorder = max(disorder, hi - t)
            lo = min(lo, t)

    profile = Profile(spec).add(out) if spec is not None else None
    return Block(
        out if keep_events else out[:leading],
        len(out),
        empty,
        unparsed,
        dropped,
        first,
        last,
        leading,
        orphans,
        prev,
        last_epoch,
        lo,
        hi,
        disorder,
        profile,
    )


class Stitcher:
    """Joins blocks parsed on their own into the sequence a single pass over the lines gives.

    Two things cross a block boundary: a stack trace continues the last application event of the
    previous block, and an event without a time takes the time of the event before it.
    """

    def __init__(self, drop_debug: bool):
        self.drop_debug = drop_debug
        self.prev: Event | None = None
        self.last_epoch: float | None = None
        self.latest = -math.inf
        self.disorder = 0.0
        self.counts = {"events": 0, "empty": 0, "debug_dropped": 0, "unparsed": 0}
        self.first: tuple | None = None
        self.last: tuple | None = None

    def add(self, block: Block) -> tuple[list[Event], list[Event]]:
        """Returns (the stack frames to put before the block, the events of the block)."""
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
        fixed = events[: block.leading]
        if fixed and last_epoch is not None:
            fixed = [e._replace(epoch=last_epoch) for e in fixed]
            events = fixed + events[block.leading :]

        times = [e.epoch for e in frames + fixed if e.epoch is not None]

        if block.min_epoch is not None:
            times += [block.min_epoch, block.max_epoch]

        if times:
            self.disorder = max(self.disorder, self.latest - min(times))
            self.latest = max(self.latest, *times)

        self.disorder = max(self.disorder, block.disorder)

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
