"""Detectors for syslog events (sshd, sudo, su, kernel)."""

from __future__ import annotations

import ipaddress
from collections import deque

from .. import governance as g
from ..events import Event
from ..parsers import GROUP_ADD, NEW_USER
from ..text import plural
from .base import Bursts, Param, RuleRun, detector, message_template

WINDOW_MAX = 86400
FAILURES = ("auth_failure", "sudo_auth_failure", "sudo_failure")


THRESHOLD = Param("threshold", "int", "Failures", "Failed logins from the same IP inside the window.", 2, 100000)
SPRAY_USERS = Param("spray_users", "int", "Users for spraying", "A burst that tries at least this many different "
                    "users is reported as password spraying instead of password guessing.", 2, 100000)


def _guessing(users: set, p: dict) -> tuple[str, str]:
    """The ATT&CK technique of a burst and what to say about its users."""
    n = len(users)
    if n >= p["spray_users"]:
        return "T1110.003", f" against {n} different users (password spraying)"
    return "T1110.001", ""


@detector(
    THRESHOLD,
    Param("window_s", "int", "Window (s)", "Sliding window for counting failures; also the longest delay before a "
          "success counts as the attack succeeding.", 1, WINDOW_MAX),
    SPRAY_USERS,
)
class ssh_failure_burst(RuleRun):
    """A burst remembers its users and the first successful login of its IP that falls inside it or up to
    one window after it: [users, login].

    A failed attempt is a "Failed password" line, or an "Invalid user" line that no "Failed password" line
    for the same IP and user follows (servers that refuse the user before any password is tried). To tell,
    the events are counted PAIR_S seconds after they arrive.
    """

    kinds = frozenset({"auth_failure", "auth_invalid_user", "auth_success"})
    PAIR_S = 30

    def start(self) -> None:
        self.win = self.p["window_s"]
        self.bursts = Bursts(self.ctx.max_evidence, self.win, self.p["threshold"])
        self.same_second: list[Event] = []  # logins at the latest time seen: a burst may start there
        self.queue: deque[Event] = deque()  # the events of the last PAIR_S seconds, not counted yet
        self.unpaired: dict[tuple, deque[Event]] = {}  # (IP, user) -> "Invalid user" lines in the queue
        self.paired: set[int] = set()  # lines of the "Invalid user" events whose "Failed" line arrived

    def select(self, events: list[Event]) -> list[Event]:
        return [e for e in events if e.source_ip and e.event_type in self.kinds]

    def feed(self, events: list[Event]) -> None:
        queue, hold = self.queue, self.PAIR_S
        for e in events:
            while queue and queue[0].epoch < e.epoch - hold:
                self._count(queue.popleft())
            kind = e.event_type
            if kind == "auth_invalid_user":
                self.unpaired.setdefault((e.source_ip, e.user), deque()).append(e)
            elif kind == "auth_failure":
                waiting = self.unpaired.get((e.source_ip, e.user))
                if waiting:
                    self.paired.add(waiting.popleft().line)
            queue.append(e)

    def _count(self, e: Event) -> None:
        kind = e.event_type
        if kind == "auth_invalid_user":
            if e.line in self.paired:
                self.paired.discard(e.line)
                return
            waiting = self.unpaired[(e.source_ip, e.user)]
            waiting.popleft()
            if not waiting:
                del self.unpaired[(e.source_ip, e.user)]
        if kind == "auth_success":
            if self.same_second and self.same_second[0].epoch != e.epoch:
                self.same_second = []
            self.same_second.append(e)
            burst = self.bursts.open(e.source_ip)
            if burst is not None and burst.info[1] is None and e.epoch <= burst.end + self.win:
                burst.info[1] = e
            return
        burst = self.bursts.add(e.source_ip, e)
        if burst.info is None:
            burst.info = [set(), next((s for s in self.same_second if s.epoch == e.epoch
                                       and s.source_ip == e.source_ip), None)]
        if e.user:
            burst.info[0].add(e.user)

    def finish(self) -> list[dict]:
        while self.queue:
            self._count(self.queue.popleft())
        win = self.win
        out = []
        for ip, cl in self.bursts.qualifying():
            users, won = cl.info
            span = int(cl.end - cl.start)
            technique, spray = _guessing(users, self.p)
            what = f"{cl.n} failed SSH logins from {ip} in {span}s (peak {cl.peak} in {win}s){spray}"
            if won:
                out.append(self.ctx.finding(
                    self.rule, category="Brute Force", domain=g.SECURITY, tier=g.CONFIRMED,
                    mitre=[technique, "T1078"], evs=cl, extra_evidence=[won], total=cl.n + 1,
                    description=f"{what} followed by a successful login as '{won.user}'.",
                    ips=[ip], users=users | {won.user}))
            else:
                out.append(self.ctx.finding(
                    self.rule, category="Brute Force", domain=g.SECURITY, tier=g.CONTAINED,
                    mitre=[technique], evs=cl, total=cl.n,
                    description=f"{what}, no successful login: attack contained.",
                    ips=[ip], users=users))
        return out


@detector(
    THRESHOLD,
    Param("window_s", "int", "Window (s)", "Sliding window for counting failures.", 1, WINDOW_MAX),
    SPRAY_USERS,
)
class service_failure_burst(RuleRun):
    """PAM authentication failures of services other than sshd, sudo and su, per client and service. The
    successful logins of these services are in their own logs, so the outcome is not known."""

    kinds = frozenset({"service_auth_failure"})

    def start(self) -> None:
        self.bursts = Bursts(self.ctx.max_evidence, self.p["window_s"], self.p["threshold"])

    def select(self, events: list[Event]) -> list[Event]:
        return [e for e in events if e.event_type == "service_auth_failure"]

    def feed(self, events: list[Event]) -> None:
        for e in events:
            burst = self.bursts.add((e.source_ip, e.service), e)
            if burst.info is None:
                burst.info = set()
            if e.user:
                burst.info.add(e.user)

    def finish(self) -> list[dict]:
        win = self.p["window_s"]
        out = []
        for (ip, service), cl in self.bursts.qualifying():
            technique, spray = _guessing(cl.info, self.p)
            out.append(self.ctx.finding(
                self.rule, category="Brute Force", domain=g.SECURITY, tier=g.SUSPICIOUS,
                mitre=[technique], evs=cl, total=cl.n,
                description=f"{cl.n} failed {service} authentications from {ip or 'a local client'} in "
                            f"{int(cl.end - cl.start)}s (peak {cl.peak} in {win}s){spray}; this log does not "
                            f"record the successful logins of {service}.",
                ips=[ip], users=cl.info))
        return out


@detector(
    Param("min_failures", "int", "Failures before sudo", "How many failed authentications (SSH or sudo) count as "
          "'several'.", 1, 1000),
    Param("window_s", "int", "Window (s)", "Failures must happen within this time before the successful sudo.",
          1, WINDOW_MAX),
)
class sudo_after_failures(RuleRun):
    """Keeps the failures of the last window. A sudo is judged once every event of its second has been
    seen, because failures logged in the same second count."""

    kinds = frozenset({"sudo_success", *FAILURES})

    def start(self) -> None:
        self.recent: deque[Event] = deque()  # failures of the last window, of every user
        self.waiting: list[Event] = []  # sudo events of the second being read
        self.last_fired: dict[str, float] = {}
        self.findings: list[dict] = []

    def select(self, events: list[Event]) -> list[Event]:
        return [e for e in events if e.event_type in FAILURES or (e.event_type == "sudo_success" and e.user)]

    def feed(self, events: list[Event]) -> None:
        win, recent, waiting = self.p["window_s"], self.recent, self.waiting
        for e in events:
            if waiting and waiting[0].epoch != e.epoch:
                self._judge()
            if e.event_type == "sudo_success":
                waiting.append(e)
            else:
                while recent and recent[0].epoch < e.epoch - win:
                    recent.popleft()
                recent.append(e)

    def _judge(self) -> None:
        win, need, cap = self.p["window_s"], self.p["min_failures"], self.ctx.max_evidence
        for e in self.waiting:
            u, t = e.user, e.epoch
            if u in self.last_fired and t - self.last_fired[u] <= win:
                continue
            prior = [x for x in self.recent if x.user == u and t - win <= x.epoch <= t]
            n_auth = sum(1 for x in prior if x.event_type == "auth_failure")
            n_pam = sum(1 for x in prior if x.event_type == "sudo_auth_failure")
            n_sudo = sum((x.attempts or 1) for x in prior if x.event_type == "sudo_failure")
            count = n_auth + max(n_pam, n_sudo)
            if count < need:
                continue
            self.last_fired[u] = t
            # evidence: the most recent failures plus the sudo line itself
            self.findings.append(dict(
                category="Privilege Escalation", domain=g.SECURITY,
                tier=g.CONFIRMED, mitre=["T1548.003"], evs=prior[-(cap - 1):] if cap > 1 else [],
                extra_evidence=[e], total=len(prior) + 1,
                description=f"User '{u}' ran sudo as '{e.target_user}' ({e.command}) after "
                            f"{plural(count, 'failed authentication')} in the previous {win}s.",
                ips={x.source_ip for x in prior}, users=[u]))
        self.waiting.clear()

    def finish(self) -> list[dict]:
        self._judge()
        return [self.ctx.finding(self.rule, **f) for f in self.findings]


class _Session:
    """A service account's su or sudo: its log lines and the sudo commands of the target user that follow."""

    __slots__ = ("first", "target", "same", "follow", "commands", "targets")

    def __init__(self, first: Event, follow):
        self.first = first
        self.target = first.target_user or "root"
        self.same: list[Event] = []
        self.follow = follow  # Group
        self.commands: dict[str, None] = {}  # the first distinct commands, in order
        self.targets: set[str] = set()


@detector(
    Param("accounts", "list[str]", "Service accounts", "Accounts that should never open an interactive session."),
    Param("uid_max", "int", "System UID limit", "su sessions opened by a UID from 1 up to this value also count "
          "(Linux system accounts). 0 = off.", 0, 65535),
    Param("window_s", "int", "Follow-up window (s)", "Sudo by the target user within this time after the su is "
          "part of the same finding.", 1, 604800),
)
class service_account_session(RuleRun):
    kinds = frozenset({"sudo_success", "su_success"})
    SAME_SWITCH_S = 5  # su lines of one switch (Debian logs two) are at most this far apart
    COMMANDS_SHOWN = 4

    def start(self) -> None:
        self.accounts = set(self.p["accounts"])
        self.sessions: list[_Session] = []
        self.open: list[_Session] = []  # sessions that can still get lines
        self.same_second: list[Event] = []  # sudo events at the latest time seen: a session may start there

    def _is_service(self, e: Event) -> bool:
        return (e.user in self.accounts) or (e.uid is not None and 0 < e.uid <= self.p["uid_max"])

    def select(self, events: list[Event]) -> list[Event]:
        return [e for e in events if e.event_type in self.kinds]

    def feed(self, events: list[Event]) -> None:
        win = self.p["window_s"]
        reach = max(win, self.SAME_SWITCH_S)
        for e in events:
            kind = e.event_type
            t = e.epoch
            if self.open and t - self.open[0].first.epoch > reach:
                self.open = [s for s in self.open if t - s.first.epoch <= reach]
            if kind == "sudo_success":
                if self.same_second and self.same_second[0].epoch != t:
                    self.same_second = []
                self.same_second.append(e)
                for s in self.open:
                    if s.first.event_type == "su_success" and e.user == s.target and 0 <= t - s.first.epoch <= win:
                        self._follow(s, e)
            if not self._is_service(e):
                continue
            # a line of a switch already found belongs to it; otherwise it starts a new one
            owner = next((s for s in self.open if e.target_user == s.target
                          and 0 <= t - s.first.epoch <= self.SAME_SWITCH_S), None)
            if owner is None:
                owner = _Session(e, self.ctx.group())
                self.sessions.append(owner)
                self.open.append(owner)
                if kind == "su_success":
                    for x in self.same_second:
                        if x.epoch == t and x.user == owner.target:
                            self._follow(owner, x)
                if e.target_user != owner.target:
                    continue
            owner.same.append(e)

    def _follow(self, s: _Session, e: Event) -> None:
        s.follow.add(e)
        if len(s.commands) < self.COMMANDS_SHOWN:
            s.commands.setdefault(e.command)
        s.targets.add(e.target_user)

    def finish(self) -> list[dict]:
        out = []
        for s in self.sessions:
            e, target, follow = s.first, s.target, s.follow
            actor = next((x.user for x in s.same if x.user), None) or f"uid={e.uid}"
            how = "ran sudo as" if e.event_type == "sudo_success" else "switched (su) to"
            desc = f"Service account '{actor}' {how} '{target}'"
            if follow.n:
                desc += (f"; then '{target}' ran {plural(follow.n, 'sudo command')} as "
                         f"{sorted(s.targets)}: " + "; ".join(c[:60] for c in s.commands))
            evs = self.ctx.group()
            for x in s.same:
                evs.add(x)
            evs.extend(follow)
            out.append(self.ctx.finding(
                self.rule, category="Privilege Escalation", domain=g.SECURITY, tier=g.CONFIRMED,
                mitre=["T1078", "T1548.003"] if follow.n or e.event_type == "sudo_success" else ["T1078"],
                evs=evs, description=desc + ".",
                ips=[x.source_ip for x in s.same], users=[actor if not actor.startswith("uid=") else None, target]))
        return out


class _Logins(RuleRun):
    """Successful logins that `suspicious` selects, grouped by user and source IP."""

    kinds = frozenset({"auth_success"})

    def start(self) -> None:
        self.groups: dict[tuple, object] = {}

    def suspicious(self, e: Event) -> bool:
        raise NotImplementedError

    def select(self, events: list[Event]) -> list[Event]:
        return [e for e in events if e.event_type == "auth_success" and self.suspicious(e)]

    def feed(self, events: list[Event]) -> None:
        for e in events:
            group = self.groups.get((e.user, e.source_ip))
            if group is None:
                group = self.groups[(e.user, e.source_ip)] = self.ctx.group()
            group.add(e)


def _check_hours(p: dict) -> str | None:
    return None if p["start"] < p["end"] else "start must be before end"


@detector(
    Param("start", "time", "Business hours start"),
    Param("end", "time", "Business hours end"),
    Param("weekdays", "list[int]", "Business days", "0 = Monday ... 6 = Sunday.", 0, 6),
    check=_check_hours,
)
class login_outside_hours(_Logins):
    def suspicious(self, e: Event) -> bool:
        p = self.p
        return e.weekday not in p["weekdays"] or not (p["start"] <= e.local_time < p["end"])

    def finish(self) -> list[dict]:
        p = self.p
        return [self.ctx.finding(
            self.rule, category="Out-of-hours Access", domain=g.SECURITY, tier=g.SUSPICIOUS,
            mitre=["T1078"], evs=evs,
            description=f"{plural(evs.n, 'successful login')} as '{u}' from {ip} outside business hours "
                        f"({p['start']}-{p['end']}, days {p['weekdays']}).",
            ips=[ip], users=[u]) for (u, ip), evs in self.groups.items()]


@detector(
    Param("allowlist", "list[cidr]", "Known IPs / CIDRs", "e.g. 10.0.0.0/8, 192.168.1.10. The rule is inactive "
          "while the list is empty."),
)
class login_outside_allowlist(_Logins):
    def start(self) -> None:
        super().start()
        self.nets = [ipaddress.ip_network(n, strict=False) for n in self.p["allowlist"]]
        self.unknown: dict[str | None, bool] = {}

    def suspicious(self, e: Event) -> bool:
        if not self.nets:
            return False
        unknown = self.unknown.get(e.source_ip)
        if unknown is None:
            try:
                addr = ipaddress.ip_address(e.source_ip)
                unknown = not any(addr in n for n in self.nets)
            except ValueError:
                unknown = False
            self.unknown[e.source_ip] = unknown
        return unknown

    def finish(self) -> list[dict]:
        return [self.ctx.finding(
            self.rule, category="Unknown Source", domain=g.SECURITY, tier=g.SUSPICIOUS,
            mitre=["T1078"], evs=evs,
            description=f"{plural(evs.n, 'successful login')} as '{u}' from {ip}, which is not in the allowlist.",
            ips=[ip], users=[u]) for (u, ip), evs in self.groups.items()]


class _PerUser(RuleRun):
    """Events of the rule's kinds, grouped by the account they are about."""

    def start(self) -> None:
        self.groups: dict[str, object] = {}

    def select(self, events: list[Event]) -> list[Event]:
        return [e for e in events if e.event_type in self.kinds and e.user]

    def feed(self, events: list[Event]) -> None:
        for e in events:
            group = self.groups.get(e.user)
            if group is None:
                group = self.groups[e.user] = self.ctx.group(self.new_info())
            group.add(e)
            self.note(group, e)

    def new_info(self):
        return None

    def note(self, group, e: Event) -> None:
        pass


@detector(
    Param("privileged_gids", "list[int]", "Privileged group ids", "A new account with UID 0 or with one of these "
          "primary groups is privileged (0 = root, 10 = wheel, 27 = sudo).", 0, 4294967295),
)
class account_created(_PerUser):
    kinds = frozenset({"account_created"})

    def new_info(self):
        return []

    def note(self, group, e: Event) -> None:
        gid = NEW_USER.search(e.message)["gid"]
        group.info[:] = [e.uid, int(gid)]

    def finish(self) -> list[dict]:
        out = []
        for user, evs in self.groups.items():
            uid, gid = evs.info
            privileged = uid == 0 or gid in self.p["privileged_gids"]
            out.append(self.ctx.finding(
                self.rule, category="Account Creation", domain=g.SECURITY,
                tier=g.CONFIRMED if privileged else g.SUSPICIOUS, mitre=["T1136.001"], evs=evs,
                description=f"Local account '{user}' was created with UID {uid} and GID {gid}"
                            + (": a privileged account." if privileged else "."),
                users=[user]))
        return out


@detector(
    Param("groups", "list[str]", "Privileged groups", "Groups whose members can become root."),
)
class privileged_group_add(_PerUser):
    kinds = frozenset({"group_member_added"})

    def start(self) -> None:
        super().start()
        self.privileged = set(self.p["groups"])

    def _group(self, e: Event) -> str:
        m = GROUP_ADD.search(e.message)
        return m["group"] or m["group2"]

    def select(self, events: list[Event]) -> list[Event]:
        return [e for e in events if e.event_type == "group_member_added" and e.user
                and self._group(e) in self.privileged]

    def new_info(self):
        return set()

    def note(self, group, e: Event) -> None:
        group.info.add(self._group(e))

    def finish(self) -> list[dict]:
        return [self.ctx.finding(
            self.rule, category="Account Manipulation", domain=g.SECURITY, tier=g.CONFIRMED, mitre=["T1098"],
            evs=evs,
            description=f"Account '{user}' was added to the privileged {'group' if len(evs.info) == 1 else 'groups'} "
                        f"{', '.join(sorted(evs.info))}.",
            users=[user]) for user, evs in self.groups.items()]


@detector()
class password_changed(_PerUser):
    kinds = frozenset({"password_changed"})

    def finish(self) -> list[dict]:
        return [self.ctx.finding(
            self.rule, category="Account Manipulation", domain=g.SECURITY, tier=g.SUSPICIOUS, mitre=["T1098"],
            evs=evs,
            description=f"The password of '{user}' was changed" + (f" {evs.n} times." if evs.n > 1 else "."),
            users=[user]) for user, evs in self.groups.items()]


@detector()
class crash_event(RuleRun):
    """Segfaults, kernel panics and OOM kills, as classified by the parser."""

    stream = "events"

    def start(self) -> None:
        self.groups: dict[str, object] = {}

    def select(self, events: list[Event]) -> list[Event]:
        return [e for e in events if e.event_type == "crash"]

    def feed(self, events: list[Event]) -> None:
        for e in events:
            template = message_template(e.message)
            group = self.groups.get(template)
            if group is None:
                group = self.groups[template] = self.ctx.group((e.message, set()))
            group.add(e)
            group.info[1].add(e.source_ip)

    def finish(self) -> list[dict]:
        return [self.ctx.finding(
            self.rule, category="Crash", domain=g.APPLICATION, tier=g.EXPLICIT, mitre=[],
            severity="CRITICAL", evs=evs,
            description=f"{evs.n} process crash(es): {evs.info[0][:140]}",
            ips=evs.info[1]) for evs in self.groups.values()]
