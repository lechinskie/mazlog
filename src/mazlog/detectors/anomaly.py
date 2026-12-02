"""Statistical detectors, run by the Anomaly agent on events that have a timestamp.

Findings are SUSPICIOUS: abnormal, but no proof of an attack. The statistics come from the profile, so
the windows and sources to report are known before the events arrive.

Two rules score one number with a z-score. The third, an Isolation Forest (Liu, Ting and Zhou, ICDM 2008),
is a model learned from the log being analyzed: it scores how each source behaves in each time window.
"""

from __future__ import annotations

import math
import random
import statistics

from .. import governance as g
from ..events import Event
from ..profile import Behaviour
from ..text import plural
from .base import Context, Param, RuleRun, detector


Z_THRESHOLD = Param("z_threshold", "float", "z-score threshold", "Flag scores at or above this value.", 0.5, 100)
MIN_EVENTS = Param("min_events", "int", "Min events", "Events a flagged window or source must contain. On sparse "
                   "logs most windows are empty, so a single event would otherwise score above the threshold.",
                   1, 1000000)


class _Sample:
    """The events behind an anomaly, in line order: the first ones, their number, users and time range."""

    __slots__ = ("head", "n", "users", "first", "last", "seen_at")

    def __init__(self, seen_at: tuple = ()):
        self.head: list[Event] = []
        self.n = 0
        self.users: set = set()
        self.first: Event | None = None  # earliest and latest event; the lowest line on equal times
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


def _finding(ctx: Context, rule, category: str, evs: _Sample, strength: float, description: str,
             ips: list, **score) -> dict:
    """`strength` raises the confidence with the distance of the score from its threshold."""
    return {
        "id": ctx.next_id("ANO"), "agent": ctx.agent, "rule": rule.id, "category": category,
        "domain": g.SECURITY, "tier": g.SUSPICIOUS, "severity": g.TIER_SEVERITY[g.SUSPICIOUS],
        "confidence": int(min(99, 60 + strength + 2 * math.log2(max(2, evs.n)))),
        "mitre": [], "tactics": rule.tactics, "entities": {"ips": sorted({i for i in ips if i}), "users": sorted(evs.users)},
        "first_epoch": evs.first.epoch, "last_epoch": evs.last.epoch,
        "first_ts": evs.first.timestamp, "last_ts": evs.last.timestamp,
        "event_count": evs.n, **score,
        "description": description,
        "evidence": [{"line": e.line, "text": e.raw} for e in evs.head],
    }


def _log_scale(vals: list[float]) -> tuple[float, float, float, float]:
    """Median, MAD, mean and standard deviation of log counts."""
    med = statistics.median(vals)
    return med, statistics.median(abs(v - med) for v in vals), statistics.mean(vals), statistics.pstdev(vals)


def _robust_z(v: float, med: float, mad: float, mean: float, sd: float) -> float:
    """Median/MAD z-score; the classic score when more than half of the values are equal (MAD 0)."""
    if mad > 0:
        return 0.6745 * (v - med) / mad
    return (v - mean) / sd if sd else 0.0


@detector(
    Param("window_s", "int", "Window (s)", "Length of the time windows in which events are counted.", 1, 86400),
    Z_THRESHOLD,
    Param("min_samples", "int", "Min windows", "Windows the log must span before scores are computed.", 2, 100000),
    MIN_EVENTS,
    agent="anomaly",
)
class rate_zscore(RuleRun):
    """Events per time window. A spike is a window that is an outlier on two scores:

    - the robust (median/MAD) z-score of log(count) across the windows that have events. Alone, on a busy
      log with a heavy tail, it flags windows only a few times the median;
    - the classic z-score of the count across every window of the log. Alone, on a sparse log where most
      windows are empty, it flags every busy minute.
    """

    stream = "events"

    @staticmethod
    def needs(p: dict, cfg: dict) -> dict:
        return {"window_s": p["window_s"]}

    def start(self) -> None:
        p = self.p
        self.runs: list[tuple] = []  # consecutive spike windows are one finding: (windows, z, whole, by IP)
        self.run_of: dict[int, tuple] = {}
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
        # the classic score over every window of the log, empty ones included
        total = sum(counts.values())
        all_mean = total / n_windows
        all_sd = math.sqrt(max(0.0, sum(c * c for c in counts.values()) / n_windows - all_mean ** 2))
        if all_sd <= 0:
            return
        thr = p["z_threshold"]
        spikes = sorted(i for i, c in counts.items() if c >= p["min_events"] and score[i] >= thr
                        and (c - all_mean) / all_sd >= thr)
        windows: list[list[int]] = []
        for i in spikes:
            if windows and i == windows[-1][-1] + 1:
                windows[-1].append(i)
            else:
                windows.append([i])
        for run in windows:
            entry = (run, max(score[i] for i in run), _Sample(), {})
            self.runs.append(entry)
            self.run_of.update(dict.fromkeys(run, entry))

    def select(self, events: list[Event]) -> list[Event]:
        run_of, win = self.run_of, self.p["window_s"]
        return [e for e in events if int(e.epoch // win) in run_of] if run_of else []

    def feed(self, events: list[Event]) -> None:
        run_of, win, cap = self.run_of, self.p["window_s"], self.ctx.max_evidence
        for e in events:
            window = int(e.epoch // win)
            entry = run_of[window]
            entry[2].add(e, cap)
            ip = e.source_ip
            if ip:
                sample = entry[3].get(ip)
                if sample is None:
                    sample = entry[3][ip] = _Sample((window, e.line))
                elif window < sample.seen_at[0]:
                    sample.seen_at = (window, e.line)
                sample.add(e, cap)

    def finish(self) -> list[dict]:
        win, thr = self.p["window_s"], self.p["z_threshold"]
        out = []
        for run, z, whole, by_ip in self.runs:
            # the IP with most events; on a tie the one that appears first, by window and then by line
            ip, top = max(by_ip.items(), key=lambda kv: (kv[1].n, -kv[1].seen_at[0], -kv[1].seen_at[1]),
                          default=(None, None))
            dominant = ip if ip and top.n >= 0.5 * whole.n else None
            out.append(_finding(
                self.ctx, self.rule, "Anomalous Volume", top if dominant else whole, 5 * (z - thr),
                f"{whole.n} events in {len(run) * win}s vs. median {math.exp(self.median):.0f} per {win}s window "
                f"(robust z on log scale = {z:.1f})" + (f"; {top.n} from {dominant}." if dominant else "."),
                [dominant] if dominant else [], z_score=round(z, 2)))
        return out


@detector(
    Z_THRESHOLD,
    Param("min_samples", "int", "Min sources", "Source IPs the log must contain before scores are computed.",
          2, 100000),
    MIN_EVENTS,
    agent="anomaly",
)
class source_zscore(RuleRun):
    """Events per source IP, robust (median/MAD) z-score of log(count) across sources.

    Robust because one outlier can never reach z >= 3 with the classic score when there are few sources;
    log because per-IP volume in web traffic is heavy-tailed, so on the raw scale almost every busy client
    is an outlier.
    """

    stream = "events"

    @staticmethod
    def needs(p: dict, cfg: dict) -> dict:
        return {"sources": True}

    def start(self) -> None:
        thr, min_ev = self.p["z_threshold"], self.p["min_events"]
        self.outliers: dict[str, tuple] = {}  # IP -> (z, events)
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
        outliers = self.outliers
        return [e for e in events if e.source_ip in outliers] if outliers else []

    def feed(self, events: list[Event]) -> None:
        outliers, cap = self.outliers, self.ctx.max_evidence
        for e in events:
            outliers[e.source_ip][1].add(e, cap)

    def finish(self) -> list[dict]:
        thr = self.p["z_threshold"]
        return [_finding(
            self.ctx, self.rule, "Anomalous Source", evs, 5 * (z - thr),
            f"{ip} produced {evs.n} events vs. median {math.exp(self.median):.0f} per source "
            f"(robust z on log scale = {z:.1f}).", [ip], z_score=round(z, 2))
            for ip, (z, evs) in self.outliers.items()]


_EULER = 0.5772156649
_SEED = 0  # the trees are random; a fixed seed gives the same findings on every run


def _average_path(n: int) -> float:
    """Average path length of an unsuccessful search in a binary search tree of n points (Liu et al., eq. 1)."""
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
    return (q, split, _grow([r for r in rows if r[q] < split], depth + 1, limit, rng),
            _grow([r for r in rows if r[q] >= split], depth + 1, limit, rng))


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


# What the forest sees of a source in a window: the name of each feature, its value, how the value is
# written and how it reads in a description.
_FEATURES = (
    ("requests", lambda b: math.log(b.n), _count, lambda v: plural(_count(v), "request")),
    ("paths", lambda b: math.log(len(b.paths)), _count, lambda v: plural(_count(v), "distinct path")),
    ("top_path", lambda b: max(b.paths.values()) / b.n, _percent,
     lambda v: f"{_percent(v)} of the requests for one path"),
    ("post", lambda b: b.posts / b.n, _percent, lambda v: f"{_percent(v)} POST"),
    ("client_errors", lambda b: b.client_errors / b.n, _percent, lambda v: f"{_percent(v)} answered 4xx"),
    ("server_errors", lambda b: b.server_errors / b.n, _percent, lambda v: f"{_percent(v)} answered 5xx"),
    ("size", lambda b: b.log_size / b.n, lambda v: round(math.expm1(v)),
     lambda v: f"responses of about {plural(round(math.expm1(v)), 'byte')}"),
    ("agents", lambda b: math.log(len(b.agents)), _count, lambda v: plural(_count(v), "user agent")),
    ("query", lambda b: b.queries / b.n, _percent, lambda v: f"{_percent(v)} with a query string"),
)


def _features(b: Behaviour) -> tuple:
    return tuple(value(b) for _, value, _, _ in _FEATURES)


@detector(
    Param("window_s", "int", "Window (s)", "Length of the time windows in which the requests of a source are "
          "described.", 1, 86400),
    Param("score_threshold", "float", "Score threshold", "Flag isolation scores at or above this value. Scores "
          "range from 0 to 1; around 0.5 or below is ordinary.", 0.5, 1),
    Param("min_samples", "int", "Min samples", "Windows of sources the log must contain before the model is "
          "trained. With few, every window looks unusual.", 2, 100000000),
    Param("min_events", "int", "Min requests", "Requests a source needs in a window for the window to be a "
          "sample.", 1, 1000000),
    Param("trees", "int", "Trees", "Isolation trees in the forest.", 10, 1000),
    Param("sample_size", "int", "Sample size", "Samples each tree is built from.", 16, 4096),
    agent="anomaly",
)
class isolation_forest(RuleRun):
    """How each source behaves in each time window, scored by an Isolation Forest trained on the log itself.

    A sample is one source in one window, described by `_FEATURES`. The forest isolates the samples with
    random splits; the ones that take few splits differ from the rest of the log. Consecutive flagged
    windows of a source are one finding.
    """

    stream = "web"

    @staticmethod
    def needs(p: dict, cfg: dict) -> dict:
        return {"behaviour_s": p["window_s"]}

    def start(self) -> None:
        p = self.p
        self.runs: list[tuple] = []  # (source, windows, highest score, why, events)
        self.run_of: dict[tuple[str, int], tuple] = {}
        rows = {key: _features(b) for key, b in self.ctx.profile.behaviour_per(p["window_s"]).items()
                if b.n >= p["min_events"]}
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
        scales = [1.4826 * statistics.median(abs(v - m) for v in col) or statistics.pstdev(col)
                  for col, m in zip(columns, medians)]
        windows: list[list[tuple]] = []
        for key in flagged:
            if windows and key[0] == windows[-1][-1][0] and key[1] == windows[-1][-1][1] + 1:
                windows[-1].append(key)
            else:
                windows.append([key])
        for run in windows:
            top = max(run, key=lambda key: (scores[rows[key]], -key[1]))
            entry = (run[0][0], [w for _, w in run], scores[rows[top]], self._why(rows[top], medians, scales),
                     _Sample())
            self.runs.append(entry)
            self.run_of.update(dict.fromkeys(run, entry))

    @staticmethod
    def _why(row: tuple, medians: list[float], scales: list[float]) -> str:
        """The three features of a sample furthest from the median of the log, each with that median."""
        distance = {i: abs(v - m) / scale for i, (v, m, scale) in enumerate(zip(row, medians, scales)) if scale}
        out = []
        for i in sorted(distance, key=lambda i: (-distance[i], i))[:3]:
            _, _, written, said = _FEATURES[i]
            out.append(f"{said(row[i])} (median {written(medians[i])})")
        return ", ".join(out)

    def select(self, events: list[Event]) -> list[Event]:
        run_of, win = self.run_of, self.p["window_s"]
        return [e for e in events if (e.source_ip, int(e.epoch // win)) in run_of] if run_of else []

    def feed(self, events: list[Event]) -> None:
        run_of, win, cap = self.run_of, self.p["window_s"], self.ctx.max_evidence
        for e in events:
            run_of[e.source_ip, int(e.epoch // win)][4].add(e, cap)

    def finish(self) -> list[dict]:
        win, thr = self.p["window_s"], self.p["score_threshold"]
        return [_finding(
            self.ctx, self.rule, "Anomalous Behaviour", evs, 100 * (score - thr),
            f"{ip} sent {evs.n} requests in {len(windows) * win}s that differ from the rest of the log "
            f"(isolation score {score:.2f}): {why}.", [ip], anomaly_score=round(score, 2))
            for ip, windows, score, why, evs in self.runs]
