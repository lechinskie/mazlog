"""Normalized events: one compact, immutable record per parsed log line.

Fields shared by every event:
    line        1-based line number in the original file
    raw         the original line, verbatim
    log_type    syslog | web | app | db
    event_type  e.g. auth_failure, auth_success, sudo_success, http_request, app_log, stack_frame,
                db_auth_failure, db_log
    timestamp   ISO 8601, or None
    epoch       float seconds (naive times are read as UTC; only differences matter), or None
    source_ip   client / remote address, if any
    user        account, if any

Web events add the request (method, path, status, size, user_agent) and two decoded forms of the path:
url_path (URL-decoded, without the query string) and target (the whole request target, URL-decoded twice).
Syslog events add severity, message, local_time ("HH:MM" as written in the log), weekday (0 = Monday) and
target_user, command, attempts and uid for sudo and su lines, and service for the authentication failures
of other PAM services (dovecot, vsftpd, ...). Application events add severity, message
and parent_line (stack frames: the line of the log entry they belong to). Database events (the server
logs of MySQL, MariaDB and PostgreSQL) add severity and message; source_ip is the client and user the
database account, when the line names them.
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


class WebEvent(_Event, namedtuple("WebEvent", "line raw timestamp epoch source_ip user method path status size "
                                              "user_agent url_path target")):
    __slots__ = ()
    log_type = "web"
    event_type = "http_request"


class SyslogEvent(_Event, namedtuple("SyslogEvent", "line raw event_type timestamp epoch local_time weekday "
                                                    "severity source_ip user message target_user command "
                                                    "attempts uid service")):
    __slots__ = ()
    log_type = "syslog"


class AppEvent(_Event, namedtuple("AppEvent", "line raw event_type timestamp epoch severity source_ip user "
                                              "message parent_line")):
    __slots__ = ()
    log_type = "app"


class DbEvent(_Event, namedtuple("DbEvent", "line raw event_type timestamp epoch severity source_ip user message")):
    __slots__ = ()
    log_type = "db"


Event = WebEvent | SyslogEvent | AppEvent | DbEvent
