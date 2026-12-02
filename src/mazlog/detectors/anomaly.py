"""Statistical detectors, run by the Anomaly agent on events that have a timestamp."""

from __future__ import annotations

import math
import random
import statistics
from collections.abc import Callable
from typing import NamedTuple

from .. import governance as g
from ..events import Event
from ..profile import Behaviour
from ..text import plural
from .base import Context, Param, RuleRun, detector

Z_THRESHOLD = Param(
    "z_threshold", "float", "z-score threshold", "Flag scores at or above this value.", 0.5, 100
)
MIN_EVENTS = Param(
    "min_events",
    "int",
    "Min events",
    "Events a flagged window or source must contain. On sparse "
    "logs most windows are empty, so a single event would otherwise score above the threshold.",
    1,
    1000000,
)


class _Sample:
    """The events behind an anomaly: the first ones, their number, users and time range."""

    __slots__ = ("first", "head", "last", "n", "seen_at", "users")

    def __init__(self, seen_at: tuple = ()):
        self.head: list[Event] = []
        self.n = 0
        self.users: set = set()
        self.first: Event | None = None
        self.last: Event | None = None
        self.seen_at = seen_at

    def add(self, e: Event, cap: int) -> None:
        self.n += 1

        if self.n <= cap:
            self.head.append(e)

        if e.user:
            self.users.add(e.user)

        if self.first is None:
            self.first = self.last = e
        elif e.epoch < self.first.epoch:
            self.first = e
        elif e.epoch > self.last.epoch:
            self.last = e


def _finding(
    ctx: Context,
    rule,
    category: str,
    evs: _Sample,
    strength: float,
    description: str,
    ips: list,
    **score,
) -> dict:
    """`strength` raises the confidence with the distance of the score from its threshold."""
    return {
        "id": ctx.next_id("ANO"),
        "agent": ctx.agent,
        "rule": rule.id,
        "category": category,
        "domain": g.SECURITY,
        "tier": g.SUSPICIOUS,
        "severity": g.TIER_SEVERITY[g.SUSPICIOUS],
        "confidence": int(min(99, 60 + strength + 2 * math.log2(max(2, evs.n)))),
        "mitre": [],
        "tactics": rule.tactics,
        "entities": {"ips": sorted({i for i in ips if i}), "users": sorted(evs.users)},
        "first_epoch": evs.first.epoch,
        "last_epoch": evs.last.epoch,
        "first_ts": evs.first.timestamp,
        "last_ts": evs.last.timestamp,
        "event_count": evs.n,
        **score,
        "description": description,
        "evidence": [{"line": e.line, "text": e.raw} for e in evs.head],
    }


def _runs(items: list, follows: Callable) -> list[list]:
    """Group sorted items into runs in which each one follows the one before."""
    runs: list[list] = []

    for item in items:
        if runs and follows(runs[-1][-1], item):
            runs[-1].append(item)
        else:
            runs.append([item])

    return runs


def _log_scale(vals: list[float]) -> tuple[float, float, float, float]:
    """Median, MAD, mean and standard deviation of log counts."""
    med = statistics.median(vals)
    return (
        med,
        statistics.median(abs(v - med) for v in vals),
        statistics.mean(vals),
        statistics.pstdev(vals),
    )


def _robust_z(v: float, med: float, mad: float, mean: float, sd: float) -> float:
    """Median/MAD z-score; the classic score when more than half of the values are equal."""
    if mad > 0:
        return 0.6745 * (v - med) / mad

    return (v - mean) / sd if sd else 0.0


class _Spike(NamedTuple):
    """Consecutive spike windows, which are one finding."""

    windows: list[int]
    z: float
    whole: _Sample
    by_ip: dict[str, _Sample]


@detector(
    Param(
        "window_s",
        "int",
        "Window (s)",
        "Length of the time windows in which events are counted.",
        1,
        86400,
    ),
    Z_THRESHOLD,
    Param(
        "min_samples",
        "int",
        "Min windows",
        "Windows the log must span before scores are computed.",
        2,
        100000,
    ),
    MIN_EVENTS,
    agent="anomaly",
)
class rate_zscore(RuleRun):
    """Events per time window. A spike is a window that is an outlier on two scores:

    - the robust z-score of log(count) across the windows that have events. Alone, on a busy log
      with a heavy tail, it flags windows only a few times the median;
    - the classic z-score of the count across every window of the log. Alone, on a sparse log where
      most windows are empty, it flags every busy minute.
    """

    stream = "events"

    @staticmethod
    def needs(p: dict, cfg: dict) -> dict:
        return {"window_s": p["window_s"]}

    def start(self) -> None:
        p = self.p
        self.spikes: list[_Spike] = []
        self.spike_of: dict[int, _Spike] = {}
        counts = self.ctx.profile.window_counts(p["window_s"])

        if not counts:
            return

        lo, hi = min(counts), max(counts)
        n_windows = hi - lo + 1
        if n_windows < p["min_samples"] or n_windows > 5_000_000:
            return

        logs = {i: math.log(c) for i, c in counts.items()}
        self.median, mad, mean, sd = _log_scale(list(logs.values()))
        score = {i: _robust_z(v, self.median, mad, mean, sd) for i, v in logs.items()}
        total = sum(counts.values())
        all_mean = total / n_windows
        all_sd = math.sqrt(max(0.0, sum(c * c for c in counts.values()) / n_windows - all_mean**2))
        if all_sd <= 0:
            return

        thr = p["z_threshold"]
        spike_windows = sorted(
            i
            for i, c in counts.items()
            if c >= p["min_events"] and score[i] >= thr and (c - all_mean) / all_sd >= thr
        )

        for windows in _runs(spike_windows, lambda prev, i: i == prev + 1):
            spike = _Spike(windows, max(score[i] for i in windows), _Sample(), {})
            self.spikes.append(spike)
            self.spike_of.update(dict.fromkeys(windows, spike))

    def _window(self, e: Event) -> int:
        return int(e.epoch // self.p["window_s"])

    def select(self, events: list[Event]) -> list[Event]:
        if not self.spike_of:
            return []

        return [e for e in events if self._window(e) in self.spike_of]

    def feed(self, events: list[Event]) -> None:
        cap = self.ctx.max_evidence

        for e in events:
            window = self._window(e)
            spike = self.spike_of[window]
            spike.whole.add(e, cap)

            if not e.source_ip:
                continue

            sample = spike.by_ip.get(e.source_ip)
            if sample is None:
                sample = spike.by_ip[e.source_ip] = _Sample((window, e.line))
            elif window < sample.seen_at[0]:
                sample.seen_at = (window, e.line)

            sample.add(e, cap)

    @staticmethod
    def _dominant(spike: _Spike) -> tuple[str | None, _Sample | None]:
        """The IP with at least half of the events; on a tie the one that appears first."""
        if not spike.by_ip:
            return None, None

        ip, sample = max(
            spike.by_ip.items(), key=lambda kv: (kv[1].n, -kv[1].seen_at[0], -kv[1].seen_at[1])
        )
        return (ip, sample) if sample.n >= 0.5 * spike.whole.n else (None, None)

    def finish(self) -> list[dict]:
        win, thr = self.p["window_s"], self.p["z_threshold"]
        out = []

        for spike in self.spikes:
            z, whole = spike.z, spike.whole
            ip, sample = self._dominant(spike)
            what = (
                f"{whole.n} events in {len(spike.windows) * win}s vs. median "
                f"{math.exp(self.median):.0f} per {win}s window (robust z on log scale = {z:.1f})"
            )
            out.append(
                _finding(
                    self.ctx,
                    self.rule,
                    "Anomalous Volume",
                    sample or whole,
                    5 * (z - thr),
                    f"{what}; {sample.n} from {ip}." if ip else f"{what}.",
                    [ip] if ip else [],
                    z_score=round(z, 2),
                )
            )

        return out


@detector(
    Z_THRESHOLD,
    Param(
        "min_samples",
        "int",
        "Min sources",
        "Source IPs the log must contain before scores are computed.",
        2,
        100000,
    ),
    MIN_EVENTS,
    agent="anomaly",
)
class source_zscore(RuleRun):
    """Events per source IP, robust (median/MAD) z-score of log(count) across sources."""

    stream = "events"

    @staticmethod
    def needs(p: dict, cfg: dict) -> dict:
        return {"sources": True}

    def start(self) -> None:
        thr, min_ev = self.p["z_threshold"], self.p["min_events"]
        self.outliers: dict[str, tuple[float, _Sample]] = {}
        totals = self.ctx.profile.sources

        if len(totals) < self.p["min_samples"]:
            return

        logs = {ip: math.log(n) for ip, n in totals.items()}
        self.median, mad, mean, sd = _log_scale(list(logs.values()))

        for ip, n in totals.items():
            z = _robust_z(logs[ip], self.median, mad, mean, sd)
            if z >= thr and n >= min_ev:
                self.outliers[ip] = (z, _Sample())

    def select(self, events: list[Event]) -> list[Event]:
        if not self.outliers:
            return []

        return [e for e in events if e.source_ip in self.outliers]

    def feed(self, events: list[Event]) -> None:
        for e in events:
            _, sample = self.outliers[e.source_ip]
            sample.add(e, self.ctx.max_evidence)

    def finish(self) -> list[dict]:
        thr = self.p["z_threshold"]
        return [
            _finding(
                self.ctx,
                self.rule,
                "Anomalous Source",
                evs,
                5 * (z - thr),
                f"{ip} produced {evs.n} events vs. median {math.exp(self.median):.0f} per source "
                f"(robust z on log scale = {z:.1f}).",
                [ip],
                z_score=round(z, 2),
            )
            for ip, (z, evs) in self.outliers.items()
        ]


_EULER = 0.5772156649
_SEED = 0  # a fixed seed gives the same findings on every run


def _average_path(n: int) -> float:
    """Average path length of an unsuccessful search in a binary search tree of n points
    (Liu et al., eq. 1)."""
    return 2.0 * (math.log(n - 1) + _EULER) - 2.0 * (n - 1) / n if n > 1 else 0.0


def _grow(rows: list[tuple], depth: int, limit: int, rng: random.Random):
    """An isolation tree: (feature, split value, left, right), or the number of rows in a leaf."""
    if depth >= limit or len(rows) <= 1:
        return len(rows)

    spans = []

    for q in range(len(rows[0])):
        lo, hi = min(r[q] for r in rows), max(r[q] for r in rows)
        if lo < hi:
            spans.append((q, lo, hi))

    if not spans:
        return len(rows)

    q, lo, hi = rng.choice(spans)
    split = rng.uniform(lo, hi)
    return (
        q,
        split,
        _grow([r for r in rows if r[q] < split], depth + 1, limit, rng),
        _grow([r for r in rows if r[q] >= split], depth + 1, limit, rng),
    )


class _Forest:
    """An Isolation Forest. A point that few random splits separate from the others is an anomaly:
    its score is close to 1; a score around 0.5 or below is ordinary."""

    def __init__(self, rows: list[tuple], trees: int, sample_size: int):
        rng = random.Random(_SEED)
        self.size = min(sample_size, len(rows))
        limit = math.ceil(math.log2(max(2, self.size)))
        self.trees = [_grow(rng.sample(rows, self.size), 0, limit, rng) for _ in range(trees)]

    def score(self, row: tuple) -> float:
        total = 0.0

        for node in self.trees:
            depth = 0

            while type(node) is tuple:
                node = node[2] if row[node[0]] < node[1] else node[3]
                depth += 1

            total += depth + _average_path(node)

        return 2.0 ** (-(total / len(self.trees)) / _average_path(self.size))


def _count(v: float) -> int:
    return round(math.exp(v))


def _percent(v: float) -> str:
    return f"{100 * v:.0f}%"


class _Feature(NamedTuple):
    """What the forest sees of a source in a window."""

    value: Callable[[Behaviour], float]
    written: Callable[[float], object]  # the value as shown for the median
    said: Callable[[float], str]  # the value as it reads in a description


def _size(v: float) -> int:
    return round(math.expm1(v))


_FEATURES = (
    _Feature(lambda b: math.log(b.n), _count, lambda v: plural(_count(v), "request")),
    _Feature(
        lambda b: math.log(len(b.paths)), _count, lambda v: plural(_count(v), "distinct path")
    ),
    _Feature(
        lambda b: max(b.paths.values()) / b.n,
        _percent,
        lambda v: f"{_percent(v)} of the requests for one path",
    ),
    _Feature(lambda b: b.posts / b.n, _percent, lambda v: f"{_percent(v)} POST"),
    _Feature(lambda b: b.client_errors / b.n, _percent, lambda v: f"{_percent(v)} answered 4xx"),
    _Feature(lambda b: b.server_errors / b.n, _percent, lambda v: f"{_percent(v)} answered 5xx"),
    _Feature(
        lambda b: b.log_size / b.n,
        _size,
        lambda v: f"responses of about {plural(_size(v), 'byte')}",
    ),
    _Feature(lambda b: math.log(len(b.agents)), _count, lambda v: plural(_count(v), "user agent")),
    _Feature(lambda b: b.queries / b.n, _percent, lambda v: f"{_percent(v)} with a query string"),
)


def _features(b: Behaviour) -> tuple:
    return tuple(feature.value(b) for feature in _FEATURES)


class _Outlier(NamedTuple):
    """Consecutive flagged windows of one source, which are one finding."""

    ip: str
    windows: int
    score: float  # the highest of its windows
    why: str
    sample: _Sample


@detector(
    Param(
        "window_s",
        "int",
        "Window (s)",
        "Length of the time windows in which the requests of a source are described.",
        1,
        86400,
    ),
    Param(
        "score_threshold",
        "float",
        "Score threshold",
        "Flag isolation scores at or above this value. Scores "
        "range from 0 to 1; around 0.5 or below is ordinary.",
        0.5,
        1,
    ),
    Param(
        "min_samples",
        "int",
        "Min samples",
        "Windows of sources the log must contain before the model is "
        "trained. With few, every window looks unusual.",
        2,
        100000000,
    ),
    Param(
        "min_events",
        "int",
        "Min requests",
        "Requests a source needs in a window for the window to be a sample.",
        1,
        1000000,
    ),
    Param("trees", "int", "Trees", "Isolation trees in the forest.", 10, 1000),
    Param("sample_size", "int", "Sample size", "Samples each tree is built from.", 16, 4096),
    agent="anomaly",
)
class isolation_forest(RuleRun):
    """How each source behaves in each time window, scored by an Isolation Forest trained on the
    log itself."""

    stream = "web"

    @staticmethod
    def needs(p: dict, cfg: dict) -> dict:
        return {"behaviour_s": p["window_s"]}

    def start(self) -> None:
        p = self.p
        self.outliers: list[_Outlier] = []
        self.outlier_of: dict[tuple[str, int], _Outlier] = {}
        rows = {
            key: _features(b)
            for key, b in self.ctx.profile.behaviour_per(p["window_s"]).items()
            if b.n >= p["min_events"]
        }

        if len(rows) < p["min_samples"]:
            return

        forest = _Forest(sorted(rows.values()), p["trees"], p["sample_size"])
        scores: dict[tuple, float] = {}

        for row in rows.values():
            if row not in scores:
                scores[row] = forest.score(row)

        flagged = sorted(key for key, row in rows.items() if scores[row] >= p["score_threshold"])
        if not flagged:
            return

        columns = list(zip(*rows.values()))
        medians = [statistics.median(col) for col in columns]
        scales = [
            1.4826 * statistics.median(abs(v - m) for v in col) or statistics.pstdev(col)
            for col, m in zip(columns, medians)
        ]

        def follows(prev: tuple, key: tuple) -> bool:
            return key[0] == prev[0] and key[1] == prev[1] + 1

        for run in _runs(flagged, follows):
            top = max(run, key=lambda key: (scores[rows[key]], -key[1]))
            outlier = _Outlier(
                ip=run[0][0],
                windows=len(run),
                score=scores[rows[top]],
                why=self._why(rows[top], medians, scales),
                sample=_Sample(),
            )
            self.outliers.append(outlier)
            self.outlier_of.update(dict.fromkeys(run, outlier))

    @staticmethod
    def _why(row: tuple, medians: list[float], scales: list[float]) -> str:
        """The three features of a sample furthest from the median of the log, each with that
        median."""
        distance = {
            i: abs(v - m) / scale
            for i, (v, m, scale) in enumerate(zip(row, medians, scales))
            if scale
        }
        out = []

        for i in sorted(distance, key=lambda i: (-distance[i], i))[:3]:
            feature = _FEATURES[i]
            out.append(f"{feature.said(row[i])} (median {feature.written(medians[i])})")

        return ", ".join(out)

    def _key(self, e: Event) -> tuple[str, int]:
        return e.source_ip, int(e.epoch // self.p["window_s"])

    def select(self, events: list[Event]) -> list[Event]:
        if not self.outlier_of:
            return []

        return [e for e in events if self._key(e) in self.outlier_of]

    def feed(self, events: list[Event]) -> None:
        for e in events:
            self.outlier_of[self._key(e)].sample.add(e, self.ctx.max_evidence)

    def finish(self) -> list[dict]:
        win, thr = self.p["window_s"], self.p["score_threshold"]
        return [
            _finding(
                self.ctx,
                self.rule,
                "Anomalous Behaviour",
                o.sample,
                100 * (o.score - thr),
                f"{o.ip} sent {o.sample.n} requests in {o.windows * win}s that differ from the rest "
                f"of the log (isolation score {o.score:.2f}): {o.why}.",
                [o.ip],
                anomaly_score=round(o.score, 2),
            )
            for o in self.outliers
        ]
