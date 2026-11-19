"""Detectors for web access log events (http_request)."""

from __future__ import annotations

import base64
import binascii
import re
import statistics
from urllib.parse import unquote_plus

from .. import governance as g
from ..events import WebEvent
from ..text import plural
from .base import Bursts, Matcher, Param, RuleRun, detector, fallback_page_needs

WINDOW_MAX = 86400


@detector(
    Param("threshold", "int", "404 count", "404 responses for one IP inside the window.", 2, 1000000),
    Param("window_s", "int", "Window (s)", "Sliding window.", 1, WINDOW_MAX),
)
class http_404_burst(RuleRun):
    stream = "web"

    def start(self) -> None:
        self.bursts = Bursts(self.ctx.max_evidence, self.p["window_s"], self.p["threshold"])

    def select(self, events: list[WebEvent]) -> list[WebEvent]:
        return [e for e in events if e.status == 404]

    def feed(self, events: list[WebEvent]) -> None:
        add = self.bursts.add
        for e in events:
            add(e.source_ip, e)

    def finish(self) -> list[dict]:
        win = self.p["window_s"]
        return [self.ctx.finding(
            self.rule, category="Scanning", domain=g.SECURITY, tier=g.SUSPICIOUS,
            mitre=["T1595.003"], evs=cl, total=cl.n,
            description=f"{cl.n} HTTP 404 responses for {ip} (peak {cl.peak} in {win}s): "
                        f"content discovery / scanning without a clear payload.",
            ips=[ip]) for ip, cl in self.bursts.qualifying()]


@detector(
    Param("category", "str", "Finding category", "Name of the attack class in the findings."),
    Param("blocked_statuses", "list[int]", "Blocked statuses", "HTTP statuses that mean the request was blocked "
          "(CONTAINED)."),
    Param("patterns", "list[regex]", "Payload patterns", "Regular expressions matched (case-insensitive) on the "
          "URL-decoded request target."),
)
class url_payload(RuleRun):
    """Payload patterns on the twice URL-decoded request target; one finding per source IP and outcome."""

    stream = "web"

    def start(self) -> None:
        self.blocked = set(self.p["blocked_statuses"])
        self.match = Matcher(self.p["patterns"])
        self.groups: dict[tuple, object] = {}

    def select(self, events: list[WebEvent]) -> list[WebEvent]:
        match = self.match
        return [e for e in events if match(e.target)]

    def feed(self, events: list[WebEvent]) -> None:
        for e in events:
            status = e.status
            if 200 <= status < 300:
                tier = g.CONFIRMED
            elif status in self.blocked:
                tier = g.CONTAINED
            else:
                tier = g.SUSPICIOUS
            group = self.groups.get((e.source_ip, tier))
            if group is None:
                group = self.groups[(e.source_ip, tier)] = self.ctx.group((set(), set()))
            group.add(e)
            group.info[0].add(status)
            group.info[1].add(e.user)

    def finish(self) -> list[dict]:
        cat = self.p["category"]
        out = []
        for (ip, tier), evs in self.groups.items():
            statuses, users = evs.info
            outcome = {g.CONFIRMED: "server answered with success", g.CONTAINED: "request was blocked",
                       g.SUSPICIOUS: "no evidence of success"}[tier]
            out.append(self.ctx.finding(
                self.rule, category=cat, domain=g.SECURITY, tier=tier, mitre=self.rule.techniques, evs=evs,
                description=f"{plural(evs.n, 'request')} from {ip} carrying {cat} payloads; HTTP {sorted(statuses)}: "
                            f"{outcome}.",
                ips=[ip], users=users))
        return out


@detector(
    Param("patterns", "list[str]", "Scanner names", "Case-insensitive substrings searched in the User-Agent."),
)
class user_agent_substring(RuleRun):
    stream = "web"

    def start(self) -> None:
        self.names = [x.lower() for x in self.p["patterns"]]
        self.tools: dict[str, str | None] = {}  # User-Agent -> the first scanner name it contains
        self.groups: dict[tuple, object] = {}

    def _tool(self, ua: str) -> str | None:
        try:
            return self.tools[ua]
        except KeyError:
            low = ua.lower()
            if len(self.tools) >= 50_000:
                self.tools.clear()
            tool = self.tools[ua] = next((t for t in self.names if t in low), None)
            return tool

    def select(self, events: list[WebEvent]) -> list[WebEvent]:
        tool = self._tool
        return [e for e in events if tool(e.user_agent)]

    def feed(self, events: list[WebEvent]) -> None:
        for e in events:
            tool = self._tool(e.user_agent)
            group = self.groups.get((e.source_ip, tool))
            if group is None:
                group = self.groups[(e.source_ip, tool)] = self.ctx.group()
            group.add(e)

    def finish(self) -> list[dict]:
        return [self.ctx.finding(
            self.rule, category="Scanning", domain=g.SECURITY, tier=g.SUSPICIOUS,
            mitre=["T1595.002"], evs=evs,
            description=f"{plural(evs.n, 'request')} from {ip} with scanner User-Agent '{tool}'.",
            ips=[ip]) for (ip, tool), evs in self.groups.items()]


@detector(
    Param("category", "str", "Finding category", "Name of the finding class in the reports."),
    Param("patterns", "list[regex]", "Path patterns",
          "Regular expressions matched (case-insensitive) on the URL path without query string."),
)
class served_path_match(RuleRun):
    """Paths that must not be served, answered with 2xx; one finding per source IP."""

    stream = "web"

    @staticmethod
    def needs(p: dict, cfg: dict) -> dict:
        return fallback_page_needs(cfg)

    def start(self) -> None:
        self.match = Matcher(self.p["patterns"])
        self.groups: dict[str, object] = {}

    def select(self, events: list[WebEvent]) -> list[WebEvent]:
        match, shell_sizes = self.match, self.ctx.fallback_sizes
        return [e for e in events
                if 200 <= e.status < 300 and e.size > 0 and e.size not in shell_sizes and match(e.url_path)]

    def feed(self, events: list[WebEvent]) -> None:
        for e in events:
            group = self.groups.get(e.source_ip)
            if group is None:
                group = self.groups[e.source_ip] = self.ctx.group([set(), 0])
            group.add(e)
            group.info[0].add(e.url_path)
            group.info[1] += e.size

    def finish(self) -> list[dict]:
        out = []
        for ip, evs in self.groups.items():
            paths, total = sorted(evs.info[0]), evs.info[1]
            out.append(self.ctx.finding(
                self.rule, category=self.p["category"], domain=g.SECURITY, tier=g.CONFIRMED,
                mitre=self.rule.techniques, evs=evs,
                description=f"{plural(evs.n, 'successful request')} by {ip} for "
                            f"{plural(len(paths), 'path')} ({total / 1048576:.1f} MB): {', '.join(paths[:6])}"
                            + (f" (+{len(paths) - 6} more)" if len(paths) > 6 else "") + ".",
                ips=[ip]))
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
            raw = base64.b64decode(val + "=" * (-len(val) % 4), altchars=b"-_" if "-" in val or "_" in val else None,
                                   validate=True)
            txt = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if txt.isprintable() and any(c.isalpha() for c in txt):
            out.append(txt)
    return out


@detector(
    Param("script_pattern", "regex", "Script extensions", "Regular expression matched on the URL path."),
    Param("upload_dirs", "list[regex]", "Upload/static directories",
          "Regular expressions matched on the URL path. A script under one of them is treated as planted."),
)
class script_in_upload_dir(RuleRun):
    stream = "web"
    COMMANDS_KEPT = 6  # the description shows five and says whether there are more

    @staticmethod
    def needs(p: dict, cfg: dict) -> dict:
        return fallback_page_needs(cfg)

    def start(self) -> None:
        self.script, self.dirs = Matcher([self.p["script_pattern"]]), Matcher(self.p["upload_dirs"])
        self.groups: dict[tuple, object] = {}

    def select(self, events: list[WebEvent]) -> list[WebEvent]:
        shell_sizes, script, dirs = self.ctx.fallback_sizes, self.script, self.dirs
        return [e for e in events
                if 200 <= e.status < 300 and e.size not in shell_sizes and script(e.url_path) and dirs(e.url_path)]

    def feed(self, events: list[WebEvent]) -> None:
        for e in events:
            group = self.groups.get((e.source_ip, e.url_path))
            if group is None:
                group = self.groups[(e.source_ip, e.url_path)] = self.ctx.group({})
            group.add(e)
            if len(group.info) < self.COMMANDS_KEPT and "?" in e.path:
                for cmd in _decoded_params(e):
                    if len(group.info) < self.COMMANDS_KEPT:
                        group.info.setdefault(cmd)

    def finish(self) -> list[dict]:
        out = []
        for (ip, path), evs in self.groups.items():
            cmds = list(evs.info)
            desc = f"{plural(evs.n, 'successful request')} by {ip} to the script {path}, which sits in an upload/static directory"
            if cmds:
                desc += f"; decoded parameters: {'; '.join(c[:60] for c in cmds[:5])}" + (" ..." if len(cmds) > 5 else "")
            out.append(self.ctx.finding(
                self.rule, category="Web Shell", domain=g.SECURITY, tier=g.CONFIRMED,
                mitre=["T1505.003", "T1059"], evs=evs, description=desc + ".", ips=[ip]))
        return out


@detector(
    Param("factor", "float", "Times the baseline", "Flag responses at least this many times the baseline size.", 1, 1e9),
    Param("min_mb", "float", "Min size (MB)", "Never flag responses smaller than this.", 0, 1e6),
    Param("min_samples", "int", "Min requests per path", "A path with fewer 2xx requests is compared with the "
          "site-wide median instead of its own.", 2, 100000),
)
class response_size_outlier(RuleRun):
    """The baseline is the path's median size, or the site-wide median below `min_samples` requests.

    Only paths that served a response large enough to be flagged are followed: their response sizes for
    the median, and their large responses as candidates.
    """

    stream = "web"

    @staticmethod
    def needs(p: dict, cfg: dict) -> dict:
        return {"sizes": True, "large_size": max(p["min_mb"] * 1048576, p["factor"])}

    def start(self) -> None:
        self.floor = self.p["min_mb"] * 1048576
        self.sizes: dict[str, list[int]] = {path: [] for path in self.ctx.profile.large_paths}
        self.candidates: list[WebEvent] = []

    def select(self, events: list[WebEvent]) -> list[WebEvent]:
        sizes = self.sizes
        return [e for e in events if 200 <= e.status < 300 and e.url_path in sizes] if sizes else []

    def feed(self, events: list[WebEvent]) -> None:
        sizes, floor, factor = self.sizes, self.floor, self.p["factor"]
        for e in events:
            sizes[e.url_path].append(e.size)
            if e.size >= floor and e.size >= factor:
                self.candidates.append(e)

    def finish(self) -> list[dict]:
        if not self.candidates:
            return []
        min_n, factor = self.p["min_samples"], self.p["factor"]
        site = self.ctx.profile.median_size()
        base = {path: (statistics.median(v) if len(v) >= min_n else site) for path, v in self.sizes.items() if v}
        groups: dict[tuple, object] = {}
        for e in self.candidates:
            if e.size >= factor * max(1, base[e.url_path]):
                group = groups.get((e.source_ip, e.url_path))
                if group is None:
                    group = groups[(e.source_ip, e.url_path)] = self.ctx.group(0)
                group.add(e)
                group.info = max(group.info, e.size)
        out = []
        for (ip, path), evs in groups.items():
            biggest = evs.info
            out.append(self.ctx.finding(
                self.rule, category="Large Data Transfer", domain=g.SECURITY, tier=g.SUSPICIOUS,
                mitre=["T1213"], evs=evs,
                description=f"{plural(evs.n, 'response')} of up to {biggest / 1048576:.1f} MB on {path} for {ip} "
                            f"(baseline {base[path] / 1024:.1f} KB, x{biggest / max(1, base[path]):.0f}).",
                ips=[ip]))
        return out


@detector(
    Param("threshold", "int", "Failures", "Refused logins from one IP inside the window.", 2, 100000),
    Param("window_s", "int", "Window (s)", "Sliding window; also the longest delay before a success counts as "
          "the attack succeeding.", 1, WINDOW_MAX),
    Param("paths", "list[regex]", "Login path patterns", "Regular expressions matched on the URL path of POST "
          "requests."),
    Param("failure_statuses", "list[int]", "Login failure statuses", "HTTP statuses that mean the login was "
          "refused."),
)
class http_login_failure_burst(RuleRun):
    """A burst remembers, per path, the successful logins of its IP that fall inside it or up to one window
    after it: [count, first]. Only those on a path the burst failed on count in the end."""

    stream = "web"

    def start(self) -> None:
        self.win = self.p["window_s"]
        self.is_login = Matcher(self.p["paths"])
        self.fail_statuses = set(self.p["failure_statuses"])
        self.bursts = Bursts(self.ctx.max_evidence, self.win, self.p["threshold"])
        self.same_second: list[WebEvent] = []  # successes at the latest time seen: a burst may start there

    def _success(self, burst, e: WebEvent) -> None:
        seen = burst.info[1].get(e.url_path)
        if seen is None:
            burst.info[1][e.url_path] = [1, e]
        else:
            seen[0] += 1

    def select(self, events: list[WebEvent]) -> list[WebEvent]:
        is_login, fail_statuses = self.is_login, self.fail_statuses
        return [e for e in events if e.method == "POST" and (e.status in fail_statuses or 200 <= e.status < 300)
                and is_login(e.url_path)]

    def feed(self, events: list[WebEvent]) -> None:
        win, fail_statuses, bursts = self.win, self.fail_statuses, self.bursts
        for e in events:
            if e.status in fail_statuses:
                burst = bursts.add(e.source_ip, e)
                if burst.info is None:
                    burst.info = (set(), {})  # paths that failed, successes per path
                    for s in self.same_second:
                        if s.epoch == e.epoch and s.source_ip == e.source_ip:
                            self._success(burst, s)
                burst.info[0].add(e.url_path)
            else:
                if self.same_second and self.same_second[0].epoch != e.epoch:
                    self.same_second = []
                self.same_second.append(e)
                burst = bursts.open(e.source_ip)
                if burst is not None and e.epoch <= burst.end + win:
                    self._success(burst, e)

    def finish(self) -> list[dict]:
        win = self.win
        out = []
        for ip, cl in self.bursts.qualifying():
            paths, successes = cl.info
            won = [successes[p] for p in paths if p in successes]
            ok = sum(n for n, _ in won)
            first = min((e for _, e in won), key=lambda e: (e.epoch, e.line), default=None)
            out.append(self.ctx.finding(
                self.rule, category="Brute Force", domain=g.SECURITY, tier=g.CONFIRMED if ok else g.CONTAINED,
                mitre=["T1110", "T1078"] if ok else ["T1110"], evs=cl, extra_evidence=[first] if ok else [],
                total=cl.n + ok,
                description=f"{plural(cl.n, 'refused web login')} from {ip} on {', '.join(sorted(paths))} "
                            f"(peak {cl.peak} in {win}s)"
                            + (f", followed by {plural(ok, 'successful login')}." if ok else ", no success seen."),
                ips=[ip]))
        return out


@detector(
    Param("threshold", "int", "5xx count", "5xx responses for one IP on one path inside the window.", 2, 1000000),
    Param("window_s", "int", "Window (s)", "Sliding window.", 1, WINDOW_MAX),
)
class http_5xx_burst(RuleRun):
    stream = "web"

    def start(self) -> None:
        self.bursts = Bursts(self.ctx.max_evidence, self.p["window_s"], self.p["threshold"])

    def select(self, events: list[WebEvent]) -> list[WebEvent]:
        return [e for e in events if e.status >= 500]

    def feed(self, events: list[WebEvent]) -> None:
        add = self.bursts.add
        for e in events:
            add((e.source_ip, e.url_path), e)

    def finish(self) -> list[dict]:
        win = self.p["window_s"]
        return [self.ctx.finding(
            self.rule, category="Injection Probing", domain=g.SECURITY, tier=g.SUSPICIOUS,
            mitre=["T1190"], evs=cl,
            description=f"{cl.n} HTTP 5xx on {path} for {ip} (peak {cl.peak} in {win}s): the "
                        f"endpoint is being probed; payloads in request bodies are not logged.",
            ips=[ip]) for (ip, path), cl in self.bursts.qualifying()]


@detector()
class http_5xx_by_path(RuleRun):
    """One finding per path. Client IPs are listed but are not correlation entities, otherwise one buggy
    endpoint would merge every client that hit it into a single incident."""

    stream = "events"

    def start(self) -> None:
        self.groups: dict[str, object] = {}

    def select(self, events: list) -> list[WebEvent]:
        return [e for e in events if type(e) is WebEvent and e.status >= 500]

    def feed(self, events: list[WebEvent]) -> None:
        for e in events:
            group = self.groups.get(e.url_path)
            if group is None:
                group = self.groups[e.url_path] = self.ctx.group((set(), set()))
            group.add(e)
            group.info[0].add(e.source_ip)
            group.info[1].add(e.status)

    def finish(self) -> list[dict]:
        out = []
        for path, evs in self.groups.items():
            clients, statuses = sorted(evs.info[0]), sorted(evs.info[1])
            out.append(self.ctx.finding(
                self.rule, category="Server Error", domain=g.APPLICATION, tier=g.PARTIAL, mitre=[], evs=evs,
                description=f"{evs.n} HTTP {statuses} {'response' if evs.n == 1 else 'responses'} on {path} "
                            f"from {plural(len(clients), 'client')}: {', '.join(clients[:5])}"
                            + (" ..." if len(clients) > 5 else "") + "."))
        return out
