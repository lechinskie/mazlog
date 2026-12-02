"""The profile of a log: the few statistics rules need about the whole log before they see its events.

The Normalizer builds it in the first round, block by block. Its size depends on the number of distinct
time windows, sources and response sizes, not on the number of lines. The behaviour of the sources is the
exception: it holds the distinct paths each source requested in each window.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from zlib import crc32

from .events import Event, WebEvent


@dataclass(frozen=True)
class ProfileSpec:
    """What to collect, as requested by the enabled rules."""

    window_s: int = 0  # events are counted per window of this many seconds; 0 = not needed
    sources: bool = False  # events per source IP
    sizes: bool = False  # how often each 2xx response size occurs
    fallback_min_paths: int = 0  # distinct paths kept per 2xx response size; 0 = not needed
    large_size: float | None = None  # note the paths that served a 2xx response of at least this size
    behaviour_s: int = 0  # what each source requested per window of this many seconds; 0 = not needed

    @classmethod
    def combine(cls, requests: list[dict]) -> "ProfileSpec":
        windows = [r["window_s"] for r in requests if "window_s" in r]
        large = [r["large_size"] for r in requests if "large_size" in r]
        behaviour = [r["behaviour_s"] for r in requests if "behaviour_s" in r]
        return cls(window_s=math.gcd(*windows) if windows else 0,
                   behaviour_s=math.gcd(*behaviour) if behaviour else 0,
                   sources=any(r.get("sources") for r in requests),
                   sizes=any(r.get("sizes") for r in requests),
                   fallback_min_paths=max((r.get("fallback_min_paths", 0) for r in requests), default=0),
                   large_size=min(large) if large else None)


class Behaviour:
    """The web requests of one source in one time window, as counters."""

    __slots__ = ("n", "posts", "client_errors", "server_errors", "queries", "log_size", "paths", "agents")

    def __init__(self):
        self.n = self.posts = self.client_errors = self.server_errors = self.queries = 0
        self.log_size = 0.0  # sum of log(1 + response size)
        self.paths: dict[int, int] = {}  # checksum of the path -> requests
        self.agents: set[int] = set()  # checksums of the user agents

    def add(self, e: WebEvent) -> None:
        self.n += 1
        if e.method == "POST":
            self.posts += 1
        if 400 <= e.status < 500:
            self.client_errors += 1
        elif e.status >= 500:
            self.server_errors += 1
        if "?" in e.path:
            self.queries += 1
        self.log_size += math.log1p(max(0, e.size))
        path = crc32(e.url_path.encode("utf-8", "replace"))
        self.paths[path] = self.paths.get(path, 0) + 1
        self.agents.add(crc32((e.user_agent or "").encode("utf-8", "replace")))

    def merge(self, other: "Behaviour") -> None:
        self.n += other.n
        self.posts += other.posts
        self.client_errors += other.client_errors
        self.server_errors += other.server_errors
        self.queries += other.queries
        self.log_size += other.log_size
        for path, n in other.paths.items():
            self.paths[path] = self.paths.get(path, 0) + n
        self.agents |= other.agents


@dataclass
class Profile:
    spec: ProfileSpec = ProfileSpec()
    windows: dict[int, int] = field(default_factory=dict)  # window number (epoch // window_s) -> events
    sources: dict[str, int] = field(default_factory=dict)  # source IP -> events, in order of appearance
    sizes: dict[int, int] = field(default_factory=dict)  # 2xx response size -> responses
    size_paths: dict[int, set[str]] = field(default_factory=dict)  # 2xx response size -> distinct paths
    large_paths: set[str] = field(default_factory=set)
    behaviour: dict[tuple[str, int], Behaviour] = field(default_factory=dict)  # (source IP, window number)
    disorder_s: float = 0.0  # how far back in time a line goes relative to the lines before it, at most

    def add(self, events: list[Event]) -> "Profile":
        """Count the events that have a time."""
        spec = self.spec
        win, cap, large = spec.window_s, spec.fallback_min_paths, spec.large_size
        windows, sources, sizes, size_paths = self.windows, self.sources, self.sizes, self.size_paths
        web = spec.sizes or cap or large is not None
        span, behaviour = spec.behaviour_s, self.behaviour
        for e in events:
            t = e.epoch
            if t is None:
                continue
            if win:
                w = int(t // win)
                windows[w] = windows.get(w, 0) + 1
            if spec.sources and e.source_ip:
                sources[e.source_ip] = sources.get(e.source_ip, 0) + 1
            if span and type(e) is WebEvent and e.source_ip:
                key = (e.source_ip, int(t // span))
                seen = behaviour.get(key)
                if seen is None:
                    seen = behaviour[key] = Behaviour()
                seen.add(e)
            if web and type(e) is WebEvent and 200 <= e.status < 300:
                size = e.size
                if spec.sizes:
                    sizes[size] = sizes.get(size, 0) + 1
                if cap and size > 0:
                    paths = size_paths.get(size)
                    if paths is None:
                        size_paths[size] = {e.url_path}
                    elif len(paths) < cap:
                        paths.add(e.url_path)
                if large is not None and size >= large:
                    self.large_paths.add(e.url_path)
        return self

    def merge(self, other: "Profile") -> None:
        """Add the profile of the next block."""
        for mine, theirs in ((self.windows, other.windows), (self.sources, other.sources), (self.sizes, other.sizes)):
            for key, n in theirs.items():
                mine[key] = mine.get(key, 0) + n
        cap = self.spec.fallback_min_paths
        for size, paths in other.size_paths.items():
            known = self.size_paths.get(size)
            if known is None:
                self.size_paths[size] = paths
            elif len(known) < cap:
                known |= paths
        self.large_paths |= other.large_paths
        for key, theirs in other.behaviour.items():
            mine = self.behaviour.get(key)
            if mine is None:
                self.behaviour[key] = theirs
            else:
                mine.merge(theirs)

    def window_counts(self, window_s: int) -> dict[int, int]:
        """Events per window of `window_s` seconds, a multiple of the profile's own window."""
        k = window_s // self.spec.window_s
        if k == 1:
            return self.windows
        counts: dict[int, int] = {}
        for w, n in self.windows.items():
            counts[w // k] = counts.get(w // k, 0) + n
        return counts

    def behaviour_per(self, window_s: int) -> dict[tuple[str, int], Behaviour]:
        """The behaviour per window of `window_s` seconds, a multiple of the profile's own window."""
        k = window_s // self.spec.behaviour_s
        if k == 1:
            return self.behaviour
        out: dict[tuple[str, int], Behaviour] = {}
        for (ip, w), seen in self.behaviour.items():
            whole = out.get((ip, w // k))
            if whole is None:
                whole = out[ip, w // k] = Behaviour()
            whole.merge(seen)
        return out

    def median_size(self) -> float:
        """Median 2xx response size."""
        n = sum(self.sizes.values())
        lower = upper = None
        seen = 0
        for size in sorted(self.sizes):
            seen += self.sizes[size]
            if lower is None and seen >= (n + 1) // 2:
                lower = size
            if seen >= n // 2 + 1:
                upper = size
                break
        return lower if n % 2 else (lower + upper) / 2
