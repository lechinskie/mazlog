"""Detectors for web access log events (http_request)."""

from __future__ import annotations

import base64
import binascii
import re
import statistics
from functools import lru_cache
from urllib.parse import unquote_plus

from .. import governance as g
from ..events import WebEvent
from ..text import plural
from .base import Bursts, Param, RuleRun, detector, fallback_page_needs, matcher

WINDOW_MAX = 86400


@detector(
    Param(
        "threshold", "int", "404 count", "404 responses for one IP inside the window.", 2, 1000000
    ),
    Param("window_s", "int", "Window (s)", "Sliding window.", 1, WINDOW_MAX),
)
class http_404_burst(RuleRun):
    stream = "web"

    def start(self) -> None:
        self.bursts = Bursts(self.ctx.max_evidence, self.p["window_s"], self.p["threshold"])

    def select(self, events: list[WebEvent]) -> list[WebEvent]:
        return [e for e in events if e.status == 404]

    def feed(self, events: list[WebEvent]) -> None:
        for e in events:
            self.bursts.add(e.source_ip, e)

    def finish(self) -> list[dict]:
        win = self.p["window_s"]
        return [
            self.ctx.finding(
                self.rule,
                category="Scanning",
                domain=g.SECURITY,
                tier=g.SUSPICIOUS,
                mitre=["T1595.003"],
                evs=cl,
                total=cl.n,
                description=f"{cl.n} HTTP 404 responses for {ip} (peak {cl.peak} in {win}s): "
                f"content discovery / scanning without a clear payload.",
                ips=[ip],
            )
            for ip, cl in self.bursts.qualifying()
        ]


@detector(
    Param("category", "str", "Finding category", "Name of the attack class in the findings."),
    Param(
        "blocked_statuses",
        "list[int]",
        "Blocked statuses",
        "HTTP statuses that mean the request was blocked (CONTAINED).",
    ),
    Param(
        "patterns",
        "list[regex]",
        "Payload patterns",
        "Regular expressions matched (case-insensitive) on the URL-decoded request target.",
    ),
)
class url_payload(RuleRun):
    """Payload patterns on the twice URL-decoded request target."""

    stream = "web"

    def start(self) -> None:
        self.blocked = set(self.p["blocked_statuses"])
        self.match = matcher(self.p["patterns"])

    def new_info(self) -> tuple[set, set]:
        return set(), set()

    def select(self, events: list[WebEvent]) -> list[WebEvent]:
        return [e for e in events if self.match(e.target)]

    def _tier(self, status: int) -> str:
        if 200 <= status < 300:
            return g.CONFIRMED
        if status in self.blocked:
            return g.CONTAINED

        return g.SUSPICIOUS

    def feed(self, events: list[WebEvent]) -> None:
        for e in events:
            group = self.group((e.source_ip, self._tier(e.status)))
            group.add(e)
            statuses, users = group.info
            statuses.add(e.status)
            users.add(e.user)

    def finish(self) -> list[dict]:
        cat = self.p["category"]
        outcomes = {
            g.CONFIRMED: "server answered with success",
            g.CONTAINED: "request was blocked",
            g.SUSPICIOUS: "no evidence of success",
        }
        out = []

        for (ip, tier), evs in self.groups.items():
            statuses, users = evs.info
            out.append(
                self.ctx.finding(
                    self.rule,
                    category=cat,
                    domain=g.SECURITY,
                    tier=tier,
                    mitre=self.rule.techniques,
                    evs=evs,
                    description=f"{plural(evs.n, 'request')} from {ip} carrying {cat} payloads; "
                    f"HTTP {sorted(statuses)}: {outcomes[tier]}.",
                    ips=[ip],
                    users=users,
                )
            )

        return out


@detector(
    Param(
        "patterns",
        "list[str]",
        "Scanner names",
        "Case-insensitive substrings searched in the User-Agent.",
    ),
)
class user_agent_substring(RuleRun):
    stream = "web"

    def start(self) -> None:
        self.names = [x.lower() for x in self.p["patterns"]]
        self.tool = lru_cache(50_000)(self._tool)

    def _tool(self, user_agent: str) -> str | None:
        low = user_agent.lower()
        return next((name for name in self.names if name in low), None)

    def select(self, events: list[WebEvent]) -> list[WebEvent]:
        return [e for e in events if self.tool(e.user_agent)]

    def feed(self, events: list[WebEvent]) -> None:
        for e in events:
            self.group((e.source_ip, self.tool(e.user_agent))).add(e)

    def finish(self) -> list[dict]:
        return [
            self.ctx.finding(
                self.rule,
                category="Scanning",
                domain=g.SECURITY,
                tier=g.SUSPICIOUS,
                mitre=["T1595.002"],
                evs=evs,
                description=f"{plural(evs.n, 'request')} from {ip} with scanner User-Agent '{tool}'.",
                ips=[ip],
            )
            for (ip, tool), evs in self.groups.items()
        ]


@detector(
    Param("category", "str", "Finding category", "Name of the finding class in the reports."),
    Param(
        "patterns",
        "list[regex]",
        "Path patterns",
        "Regular expressions matched (case-insensitive) on the URL path without query string.",
    ),
)
class served_path_match(RuleRun):
    """Paths that must not be served, answered with 2xx."""

    stream = "web"

    @staticmethod
    def needs(p: dict, cfg: dict) -> dict:
        return fallback_page_needs(cfg)

    def start(self) -> None:
        self.match = matcher(self.p["patterns"])

    def new_info(self) -> list:
        return [set(), 0]

    def select(self, events: list[WebEvent]) -> list[WebEvent]:
        fallback_sizes = self.ctx.fallback_sizes
        return [
            e
            for e in events
            if 200 <= e.status < 300
            and e.size > 0
            and e.size not in fallback_sizes
            and self.match(e.url_path)
        ]

    def feed(self, events: list[WebEvent]) -> None:
        for e in events:
            group = self.group(e.source_ip)
            group.add(e)
            group.info[0].add(e.url_path)
            group.info[1] += e.size

    def finish(self) -> list[dict]:
        out = []

        for ip, evs in self.groups.items():
            paths, total = sorted(evs.info[0]), evs.info[1]
            more = f" (+{len(paths) - 6} more)" if len(paths) > 6 else ""
            out.append(
                self.ctx.finding(
                    self.rule,
                    category=self.p["category"],
                    domain=g.SECURITY,
                    tier=g.CONFIRMED,
                    mitre=self.rule.techniques,
                    evs=evs,
                    description=f"{plural(evs.n, 'successful request')} by {ip} for "
                    f"{plural(len(paths), 'path')} ({total / 1048576:.1f} MB): {', '.join(paths[:6])}{more}.",
                    ips=[ip],
                )
            )

        return out


def _decoded_params(e: WebEvent) -> list[str]:
    """Query values that are valid base64 of printable text (how many web shells receive commands)."""
    query = e.path.partition("?")[2]
    out = []

    for part in query.split("&"):
        val = unquote_plus(part.partition("=")[2])
        if len(val) < 4 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", val):
            continue

        try:
            raw = base64.b64decode(
                val + "=" * (-len(val) % 4),
                altchars=b"-_" if "-" in val or "_" in val else None,
                validate=True,
            )
            txt = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue

        if txt.isprintable() and any(c.isalpha() for c in txt):
            out.append(txt)

    return out


@detector(
    Param(
        "script_pattern",
        "regex",
        "Script extensions",
        "Regular expression matched on the URL path.",
    ),
    Param(
        "upload_dirs",
        "list[regex]",
        "Upload/static directories",
        "Regular expressions matched on the URL path. A script under one of them is treated as planted.",
    ),
)
class script_in_upload_dir(RuleRun):
    stream = "web"
    COMMANDS_KEPT = 6

    @staticmethod
    def needs(p: dict, cfg: dict) -> dict:
        return fallback_page_needs(cfg)

    def start(self) -> None:
        self.is_script = matcher([self.p["script_pattern"]])
        self.in_upload_dir = matcher(self.p["upload_dirs"])

    def new_info(self) -> dict[str, None]:
        """The first decoded commands, in order."""
        return {}

    def select(self, events: list[WebEvent]) -> list[WebEvent]:
        fallback_sizes = self.ctx.fallback_sizes
        return [
            e
            for e in events
            if 200 <= e.status < 300
            and e.size not in fallback_sizes
            and self.is_script(e.url_path)
            and self.in_upload_dir(e.url_path)
        ]

    def feed(self, events: list[WebEvent]) -> None:
        for e in events:
            group = self.group((e.source_ip, e.url_path))
            group.add(e)

            if len(group.info) < self.COMMANDS_KEPT and "?" in e.path:
                for cmd in _decoded_params(e):
                    if len(group.info) < self.COMMANDS_KEPT:
                        group.info.setdefault(cmd)

    def finish(self) -> list[dict]:
        out = []

        for (ip, path), evs in self.groups.items():
            cmds = list(evs.info)
            desc = (
                f"{plural(evs.n, 'successful request')} by {ip} to the script {path}, "
                "which sits in an upload/static directory"
            )

            if cmds:
                shown = "; ".join(c[:60] for c in cmds[:5])
                desc += f"; decoded parameters: {shown}" + (" ..." if len(cmds) > 5 else "")

            out.append(
                self.ctx.finding(
                    self.rule,
                    category="Web Shell",
                    domain=g.SECURITY,
                    tier=g.CONFIRMED,
                    mitre=["T1505.003", "T1059"],
                    evs=evs,
                    description=desc + ".",
                    ips=[ip],
                )
            )

        return out


@detector(
    Param(
        "factor",
        "float",
        "Times the baseline",
        "Flag responses at least this many times the baseline size.",
        1,
        1e9,
    ),
    Param("min_mb", "float", "Min size (MB)", "Never flag responses smaller than this.", 0, 1e6),
    Param(
        "min_samples",
        "int",
        "Min requests per path",
        "A path with fewer 2xx requests is compared with the site-wide median instead of its own.",
        2,
        100000,
    ),
)
class response_size_outlier(RuleRun):
    """The baseline is the path's median size, or the site-wide median below `min_samples` requests."""

    stream = "web"

    @staticmethod
    def needs(p: dict, cfg: dict) -> dict:
        return {"sizes": True, "large_size": max(p["min_mb"] * 1048576, p["factor"])}

    def start(self) -> None:
        self.floor = self.p["min_mb"] * 1048576
        self.sizes: dict[str, list[int]] = {path: [] for path in self.ctx.profile.large_paths}
        self.candidates: list[WebEvent] = []

    def new_info(self) -> int:
        """The largest response of the group."""
        return 0

    def select(self, events: list[WebEvent]) -> list[WebEvent]:
        if not self.sizes:
            return []

        return [e for e in events if 200 <= e.status < 300 and e.url_path in self.sizes]

    def feed(self, events: list[WebEvent]) -> None:
        for e in events:
            self.sizes[e.url_path].append(e.size)

            if e.size >= self.floor and e.size >= self.p["factor"]:
                self.candidates.append(e)

    def finish(self) -> list[dict]:
        if not self.candidates:
            return []

        min_n, factor = self.p["min_samples"], self.p["factor"]
        site = self.ctx.profile.median_size()
        base = {
            path: (statistics.median(v) if len(v) >= min_n else site)
            for path, v in self.sizes.items()
            if v
        }

        for e in self.candidates:
            if e.size >= factor * max(1, base[e.url_path]):
                group = self.group((e.source_ip, e.url_path))
                group.add(e)
                group.info = max(group.info, e.size)

        out = []

        for (ip, path), evs in self.groups.items():
            biggest = evs.info
            out.append(
                self.ctx.finding(
                    self.rule,
                    category="Large Data Transfer",
                    domain=g.SECURITY,
                    tier=g.SUSPICIOUS,
                    mitre=["T1213"],
                    evs=evs,
                    description=f"{plural(evs.n, 'response')} of up to {biggest / 1048576:.1f} MB on {path} for {ip} "
                    f"(baseline {base[path] / 1024:.1f} KB, x{biggest / max(1, base[path]):.0f}).",
                    ips=[ip],
                )
            )

        return out


@detector(
    Param(
        "threshold", "int", "Failures", "Refused logins from one IP inside the window.", 2, 100000
    ),
    Param(
        "window_s",
        "int",
        "Window (s)",
        "Sliding window; also the longest delay before a success counts as the attack succeeding.",
        1,
        WINDOW_MAX,
    ),
    Param(
        "paths",
        "list[regex]",
        "Login path patterns",
        "Regular expressions matched on the URL path of POST requests.",
    ),
    Param(
        "failure_statuses",
        "list[int]",
        "Login failure statuses",
        "HTTP statuses that mean the login was refused.",
    ),
)
class http_login_failure_burst(RuleRun):
    """A burst remembers (its paths, per path [number of successful logins, the first one]): the
    logins of its IP that fall inside it or up to one window after it."""

    stream = "web"

    def start(self) -> None:
        self.win = self.p["window_s"]
        self.is_login = matcher(self.p["paths"])
        self.fail_statuses = set(self.p["failure_statuses"])
        self.bursts = Bursts(self.ctx.max_evidence, self.win, self.p["threshold"])
        self.same_second: list[WebEvent] = []  # logins at the latest time seen

    def _success(self, burst, e: WebEvent) -> None:
        seen = burst.info[1].get(e.url_path)
        if seen is None:
            burst.info[1][e.url_path] = [1, e]
        else:
            seen[0] += 1

    def select(self, events: list[WebEvent]) -> list[WebEvent]:
        return [
            e
            for e in events
            if e.method == "POST"
            and (e.status in self.fail_statuses or 200 <= e.status < 300)
            and self.is_login(e.url_path)
        ]

    def feed(self, events: list[WebEvent]) -> None:
        for e in events:
            if e.status in self.fail_statuses:
                burst = self.bursts.add(e.source_ip, e)
                if burst.info is None:
                    burst.info = (set(), {})

                    for s in self.same_second:
                        if s.epoch == e.epoch and s.source_ip == e.source_ip:
                            self._success(burst, s)

                burst.info[0].add(e.url_path)
            else:
                if self.same_second and self.same_second[0].epoch != e.epoch:
                    self.same_second = []

                self.same_second.append(e)
                burst = self.bursts.open(e.source_ip)
                if burst is not None and e.epoch <= burst.end + self.win:
                    self._success(burst, e)

    def finish(self) -> list[dict]:
        out = []

        for ip, cl in self.bursts.qualifying():
            paths, successes = cl.info
            won = [successes[p] for p in paths if p in successes]
            ok = sum(n for n, _ in won)
            first = min((e for _, e in won), key=lambda e: (e.epoch, e.line), default=None)
            outcome = f"followed by {plural(ok, 'successful login')}" if ok else "no success seen"
            out.append(
                self.ctx.finding(
                    self.rule,
                    category="Brute Force",
                    domain=g.SECURITY,
                    tier=g.CONFIRMED if ok else g.CONTAINED,
                    mitre=["T1110", "T1078"] if ok else ["T1110"],
                    evs=cl,
                    extra_evidence=[first] if ok else [],
                    total=cl.n + ok,
                    description=f"{plural(cl.n, 'refused web login')} from {ip} on "
                    f"{', '.join(sorted(paths))} (peak {cl.peak} in {self.win}s), {outcome}.",
                    ips=[ip],
                )
            )

        return out


@detector(
    Param(
        "threshold",
        "int",
        "5xx count",
        "5xx responses for one IP on one path inside the window.",
        2,
        1000000,
    ),
    Param("window_s", "int", "Window (s)", "Sliding window.", 1, WINDOW_MAX),
)
class http_5xx_burst(RuleRun):
    stream = "web"

    def start(self) -> None:
        self.bursts = Bursts(self.ctx.max_evidence, self.p["window_s"], self.p["threshold"])

    def select(self, events: list[WebEvent]) -> list[WebEvent]:
        return [e for e in events if e.status >= 500]

    def feed(self, events: list[WebEvent]) -> None:
        for e in events:
            self.bursts.add((e.source_ip, e.url_path), e)

    def finish(self) -> list[dict]:
        win = self.p["window_s"]
        return [
            self.ctx.finding(
                self.rule,
                category="Injection Probing",
                domain=g.SECURITY,
                tier=g.SUSPICIOUS,
                mitre=["T1190"],
                evs=cl,
                description=f"{cl.n} HTTP 5xx on {path} for {ip} (peak {cl.peak} in {win}s): the "
                f"endpoint is being probed; payloads in request bodies are not logged.",
                ips=[ip],
            )
            for (ip, path), cl in self.bursts.qualifying()
        ]


@detector()
class http_5xx_by_path(RuleRun):
    stream = "events"

    def new_info(self) -> tuple[set, set]:
        return set(), set()

    def select(self, events: list) -> list[WebEvent]:
        return [e for e in events if type(e) is WebEvent and e.status >= 500]

    def feed(self, events: list[WebEvent]) -> None:
        for e in events:
            group = self.group(e.url_path)
            group.add(e)
            clients, statuses = group.info
            clients.add(e.source_ip)
            statuses.add(e.status)

    def finish(self) -> list[dict]:
        out = []

        for path, evs in self.groups.items():
            clients, statuses = sorted(evs.info[0]), sorted(evs.info[1])
            more = " ..." if len(clients) > 5 else ""
            out.append(
                self.ctx.finding(
                    self.rule,
                    category="Server Error",
                    domain=g.APPLICATION,
                    tier=g.PARTIAL,
                    mitre=[],
                    evs=evs,
                    description=f"{evs.n} HTTP {statuses} "
                    f"{'response' if evs.n == 1 else 'responses'} on {path} "
                    f"from {plural(len(clients), 'client')}: {', '.join(clients[:5])}{more}.",
                )
            )

        return out
