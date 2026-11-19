"""Statistical detectors, run by the Anomaly agent on events that have a timestamp.

Findings are SUSPICIOUS: abnormal, but no proof of an attack. The statistics come from the profile, so
the windows and sources to report are known before the events arrive.
"""

from __future__ import annotations

import math
import statistics

from .. import governance as g
from ..events import Event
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


def _finding(ctx: Context, rule, category: str, evs: _Sample, z: float, thr: float, description: str,
             ips: list) -> dict:
    return {
        "id": ctx.next_id("ANO"), "agent": ctx.agent, "rule": rule.id, "category": category,
        "domain": g.SECURITY, "tier": g.SUSPICIOUS, "severity": g.TIER_SEVERITY[g.SUSPICIOUS],
        "confidence": int(min(99, 60 + 5 * (z - thr) + 2 * math.log2(max(2, evs.n)))),
        "mitre": [], "tactics": rule.tactics, "entities": {"ips": sorted({i for i in ips if i}), "users": sorted(evs.users)},
        "first_epoch": evs.first.epoch, "last_epoch": evs.last.epoch,
        "first_ts": evs.first.timestamp, "last_ts": evs.last.timestamp,
        "event_count": evs.n, "z_score": round(z, 2),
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
                self.ctx, self.rule, "Anomalous Volume", top if dominant else whole, z, thr,
                f"{whole.n} events in {len(run) * win}s vs. median {math.exp(self.median):.0f} per {win}s window "
                f"(robust z on log scale = {z:.1f})" + (f"; {top.n} from {dominant}." if dominant else "."),
                [dominant] if dominant else []))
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
            self.ctx, self.rule, "Anomalous Source", evs, z, thr,
            f"{ip} produced {evs.n} events vs. median {math.exp(self.median):.0f} per source "
            f"(robust z on log scale = {z:.1f}).", [ip]) for ip, (z, evs) in self.outliers.items()]
