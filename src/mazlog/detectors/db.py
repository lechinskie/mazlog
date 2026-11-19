"""Detectors for database server logs (MySQL, MariaDB, PostgreSQL) and for SQL errors in any log."""

from __future__ import annotations

import re

from .. import governance as g
from ..events import Event
from .base import Bursts, Matcher, Param, RuleRun, detector
from .syslog import SPRAY_USERS, THRESHOLD, WINDOW_MAX, _guessing


@detector(
    THRESHOLD,
    Param("window_s", "int", "Window (s)", "Sliding window for counting failures.", 1, WINDOW_MAX),
    SPRAY_USERS,
)
class db_failure_burst(RuleRun):
    """Refused database logins per client. A server log that does not name the client (the default
    PostgreSQL line prefix) gives one group for all of them. Such a log shows a successful login only
    when connection logging is on, so the outcome is not known."""

    kinds = frozenset({"db_auth_failure"})

    def start(self) -> None:
        self.bursts = Bursts(self.ctx.max_evidence, self.p["window_s"], self.p["threshold"])

    def select(self, events: list[Event]) -> list[Event]:
        return [e for e in events if e.event_type == "db_auth_failure"]

    def feed(self, events: list[Event]) -> None:
        for e in events:
            burst = self.bursts.add(e.source_ip, e)
            if burst.info is None:
                burst.info = set()
            if e.user:
                burst.info.add(e.user)

    def finish(self) -> list[dict]:
        win = self.p["window_s"]
        out = []
        for ip, cl in self.bursts.qualifying():
            technique, spray = _guessing(cl.info, self.p)
            who = f"from {ip}" if ip else "(the log does not name the client)"
            out.append(self.ctx.finding(
                self.rule, category="Brute Force", domain=g.SECURITY, tier=g.SUSPICIOUS,
                mitre=[technique], evs=cl, total=cl.n,
                description=f"{cl.n} refused database logins {who} in {int(cl.end - cl.start)}s "
                            f"(peak {cl.peak} in {win}s){spray}; the log does not show whether a login succeeded.",
                ips=[ip], users=cl.info))
        return out


@detector(
    Param("keywords", "list[str]", "Error messages", "Texts of SQL error messages, compared without regard to "
          "case; * stands for any text."),
)
class sql_error_message(RuleRun):
    """Messages of a database log or of an application log (by the rule's logsource) that carry a SQL
    error text: someone is sending broken SQL, which is how injection is probed. One finding per client,
    or one for the log when it names none."""

    stream = "events"

    def start(self) -> None:
        self.kind = "db_log" if self.rule.logsource == "db" else "app_log"
        self.match = Matcher([".*".join(re.escape(part) for part in k.split("*")) for k in self.p["keywords"]])
        self.groups: dict = {}

    def select(self, events: list[Event]) -> list[Event]:
        return [e for e in events if e.event_type == self.kind and self.match(e.message)]

    def feed(self, events: list[Event]) -> None:
        for e in events:
            group = self.groups.get(e.source_ip)
            if group is None:
                group = self.groups[e.source_ip] = self.ctx.group(set())
            group.add(e)
            if e.user:
                group.info.add(e.user)

    def finish(self) -> list[dict]:
        out = []
        for ip, group in self.groups.items():
            first = group.head[0]
            out.append(self.ctx.finding(
                self.rule, category="SQL Error", domain=g.SECURITY, tier=g.SUSPICIOUS, mitre=["T1190"],
                evs=group, total=group.n,
                description=f"{group.n} SQL error {'message' if group.n == 1 else 'messages'}"
                            + (f" for client {ip}" if ip else "") + f", first: {first.message[:120]}",
                ips=[ip], users=group.info))
        return out
