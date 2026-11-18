"""The profile of a log: the few statistics rules need about the whole log before they see its events.

The Normalizer builds it in the first round, block by block. Its size depends on the number of distinct
time windows, sources and response sizes, not on the number of lines.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field

from .events import Event, WebEvent


@dataclass(frozen=True)
class ProfileSpec:
    """What to collect, as requested by the enabled rules."""

    window_s: int = 0  # events are counted per window of this many seconds; 0 = not needed
    sources: bool = False  # events per source IP
    sizes: bool = False  # how often each 2xx response size occurs
    fallback_min_paths: int = 0  # distinct paths kept per 2xx response size; 0 = not needed
    large_size: float | None = None  # note the paths that served a 2xx response of at least this size

    @classmethod
    def combine(cls, requests: list[dict]) -> "ProfileSpec":
        windows = [r["window_s"] for r in requests if "window_s" in r]
        large = [r["large_size"] for r in requests if "large_size" in r]
        return cls(window_s=math.gcd(*windows) if windows else 0,
                   sources=any(r.get("sources") for r in requests),
                   sizes=any(r.get("sizes") for r in requests),
                   fallback_min_paths=max((r.get("fallback_min_paths", 0) for r in requests), default=0),
                   large_size=min(large) if large else None)


@dataclass
class Profile:
    spec: ProfileSpec = ProfileSpec()
    windows: dict[int, int] = field(default_factory=dict)  # window number (epoch // window_s) -> events
    sources: dict[str, int] = field(default_factory=dict)  # source IP -> events, in order of appearance
    sizes: dict[int, int] = field(default_factory=dict)  # 2xx response size -> responses
    size_paths: dict[int, set[str]] = field(default_factory=dict)  # 2xx response size -> distinct paths
    large_paths: set[str] = field(default_factory=set)
    disorder_s: float = 0.0  # how far back in time a line goes relative to the lines before it, at most

    def add(self, events: list[Event]) -> "Profile":
        """Count the events that have a time."""
        spec = self.spec
        win, cap, large = spec.window_s, spec.fallback_min_paths, spec.large_size
        windows, sources, sizes, size_paths = self.windows, self.sources, self.sizes, self.size_paths
        web = spec.sizes or cap or large is not None
        for e in events:
            t = e.epoch
            if t is None:
                continue
            if win:
                w = int(t // win)
                windows[w] = windows.get(w, 0) + 1
            if spec.sources and e.source_ip:
                sources[e.source_ip] = sources.get(e.source_ip, 0) + 1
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

    def window_counts(self, window_s: int) -> dict[int, int]:
        """Events per window of `window_s` seconds, a multiple of the profile's own window."""
        k = window_s // self.spec.window_s
        if k == 1:
            return self.windows
        counts: dict[int, int] = {}
        for w, n in self.windows.items():
            counts[w // k] = counts.get(w // k, 0) + n
        return counts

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
