"""Normalized events: one immutable record per parsed log line.

line        1-based line number in the original file
epoch       seconds in UTC, or None
url_path    web: the path URL-decoded, without the query string
target      web: the whole request target, URL-decoded twice
local_time  syslog: "HH:MM" as written in the log
weekday     syslog: 0 = Monday
parent_line app: for a stack frame, the line of the log entry it belongs to
"""

from __future__ import annotations

from collections import namedtuple
from typing import Any


class _Event:
    __slots__ = ()

    def __reduce__(self):
        return tuple.__new__, (type(self), tuple(self))

    def as_dict(self) -> dict[str, Any]:
        return {"log_type": self.log_type, "event_type": self.event_type, **self._asdict()}


class WebEvent(
    _Event,
    namedtuple(
        "WebEvent",
        "line raw timestamp epoch source_ip user method path status size "
        "user_agent url_path target",
    ),
):
    __slots__ = ()
    log_type = "web"
    event_type = "http_request"


class SyslogEvent(
    _Event,
    namedtuple(
        "SyslogEvent",
        "line raw event_type timestamp epoch local_time weekday "
        "severity source_ip user message target_user command "
        "attempts uid service",
    ),
):
    __slots__ = ()
    log_type = "syslog"


class AppEvent(
    _Event,
    namedtuple(
        "AppEvent",
        "line raw event_type timestamp epoch severity source_ip user message parent_line",
    ),
):
    __slots__ = ()
    log_type = "app"


Event = WebEvent | SyslogEvent | AppEvent
