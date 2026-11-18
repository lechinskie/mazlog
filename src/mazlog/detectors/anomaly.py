"""Statistical detectors, run by the Anomaly agent on events that have a timestamp.

Findings are SUSPICIOUS: abnormal, but no proof of an attack.
"""

from __future__ import annotations

import math
import statistics
from collections import Counter, defaultdict

from .. import governance as g
from .base import Context, Param, detector


Z_THRESHOLD = Param("z_threshold", "float", "z-score threshold", "Flag scores at or above this value.", 0.5, 100)
MIN_EVENTS = Param("min_events", "int", "Min events", "Events a flagged window or source must contain. On sparse "
                   "logs most windows are empty, so a single event would otherwise score above the threshold.",
                   1, 1000000)


def _finding(ctx: Context, rule, category: str, evs: list[dict], z: float, thr: float, description: str,
             ips: list) -> dict:
    shown = sorted(evs, key=lambda e: e["line"])[:ctx.max_evidence]
    ips = sorted({i for i in ips if i})
    users = sorted({e["user"] for e in evs if e.get("user")})
    return {
        "id": ctx.next_id("ANO"), "agent": ctx.agent, "rule": rule.id, "category": category,
        "domain": g.SECURITY, "tier": g.SUSPICIOUS, "severity": g.TIER_SEVERITY[g.SUSPICIOUS],
        "confidence": int(min(99, 60 + 5 * (z - thr) + 2 * math.log2(max(2, len(evs))))),
        "mitre": [], "entities": {"ips": ips, "users": users},
        "first_epoch": min(e["epoch"] for e in evs), "last_epoch": max(e["epoch"] for e in evs),
        "first_ts": min(evs, key=lambda e: e["epoch"])["timestamp"],
        "last_ts": max(evs, key=lambda e: e["epoch"])["timestamp"],
        "event_count": len(evs), "z_score": round(z, 2),
        "description": description,
        "evidence": [{"line": e["line"], "text": e["raw"]} for e in shown],
    }


@detector(
    Param("window_s", "int", "Window (s)", "Length of the time windows in which events are counted.", 1, 86400),
    Z_THRESHOLD,
    Param("min_samples", "int", "Min windows", "Windows the log must span before scores are computed.", 2, 100000),
    MIN_EVENTS,
    agent="anomaly",
)
def rate_zscore(ctx: Context, rule, p: dict) -> list[dict]:
    """Events per time window, classic z-score across all windows of the log."""
    win, thr, min_n, min_ev = p["window_s"], p["z_threshold"], p["min_samples"], p["min_events"]
    if not ctx.events:
        return []
    buckets: dict[int, list[dict]] = defaultdict(list)
    for e in ctx.events:
        buckets[int(e["epoch"] // win)].append(e)
    lo, hi = min(buckets), max(buckets)
    n_windows = hi - lo + 1
    if n_windows < min_n or n_windows > 5_000_000:
        return []
    counts = [len(buckets.get(i, ())) for i in range(lo, hi + 1)]
    mean = sum(counts) / n_windows
    sd = math.sqrt(sum((c - mean) ** 2 for c in counts) / n_windows)
    if sd <= 0:
        return []
    spikes = sorted(i for i, evs in buckets.items() if len(evs) >= min_ev and (len(evs) - mean) / sd >= thr)
    runs: list[list[int]] = []  # consecutive spike windows are one finding
    for i in spikes:
        if runs and i == runs[-1][-1] + 1:
            runs[-1].append(i)
        else:
            runs.append([i])
    out = []
    for run in runs:
        evs = [e for i in run for e in buckets[i]]
        z = max((len(buckets[i]) - mean) / sd for i in run)
        top = Counter(e["source_ip"] for e in evs if e["source_ip"]).most_common(1)
        ip, ip_n = top[0] if top else (None, 0)
        dominant = ip if ip and ip_n >= 0.5 * len(evs) else None
        shown = [e for e in evs if e["source_ip"] == dominant] if dominant else evs
        out.append(_finding(
            ctx, rule, "Anomalous Volume", shown, z, thr,
            f"{len(evs)} events in {len(run) * win}s vs. mean {mean:.1f} per {win}s window "
            f"(z={z:.1f})" + (f"; {ip_n} from {dominant}." if dominant else "."),
            [dominant] if dominant else []))
    return out


@detector(
    Z_THRESHOLD,
    Param("min_samples", "int", "Min sources", "Source IPs the log must contain before scores are computed.",
          2, 100000),
    MIN_EVENTS,
    agent="anomaly",
)
def source_zscore(ctx: Context, rule, p: dict) -> list[dict]:
    """Events per source IP, robust (median/MAD) z-score of log(count) across sources.

    Robust because one outlier can never reach z >= 3 with the classic score when there are few sources;
    log because per-IP volume in web traffic is heavy-tailed, so on the raw scale almost every busy client
    is an outlier.
    """
    thr, min_n, min_ev = p["z_threshold"], p["min_samples"], p["min_events"]
    per_src: dict[str, list[dict]] = defaultdict(list)
    for e in ctx.events:
        if e["source_ip"]:
            per_src[e["source_ip"]].append(e)
    if len(per_src) < min_n:
        return []
    totals = {ip: len(v) for ip, v in per_src.items()}
    logs = {ip: math.log(n) for ip, n in totals.items()}
    vals = list(logs.values())
    med = statistics.median(vals)
    mad = statistics.median(abs(v - med) for v in vals)
    sd = statistics.pstdev(vals)
    mean = statistics.mean(vals)
    out = []
    for ip, n in totals.items():
        if mad > 0:
            z = 0.6745 * (logs[ip] - med) / mad
        else:
            z = (logs[ip] - mean) / sd if sd else 0.0
        if z >= thr and n >= min_ev:
            out.append(_finding(
                ctx, rule, "Anomalous Source", per_src[ip], z, thr,
                f"{ip} produced {n} events vs. median {math.exp(med):.0f} per source "
                f"(robust z on log scale = {z:.1f}).", [ip]))
    return out
