"""4. Anomaly detector: simple statistics for behaviour no rule covers.

Hmimou2025 Fig. 4: "detects unusual patterns over time (high frequency of events in a short
space of time...)". Two checks:
  rate_spike      events per time window, classic z-score across all windows of the log
  source_outlier  events per source IP, robust (median/MAD) z-score of log(count) across
                  sources: robust because one outlier can never reach z>=3 with the classic
                  score when there are few sources; log because web traffic is heavy-tailed
Findings are SUSPICIOUS (60-84%): abnormal, but no proof of an attack.
"""

from __future__ import annotations

import asyncio
import math
import statistics
from collections import Counter, defaultdict

from .. import governance as g
from ..bus import INFORM, Message
from .base import ANOMALY, VERIFIER, Agent


class AnomalyDetector(Agent):
    name = ANOMALY

    def __init__(self, bus, cfg):
        super().__init__(bus, cfg)
        self.events: list[dict] = []
        self.n = 0

    async def handle(self, msg: Message) -> None:
        c = msg.content
        if c["type"] == "events":
            self.events.extend(e for e in c["events"] if e.get("epoch") is not None)
            await self.set_state("working", f"{len(self.events)} events in windows")
        elif c["type"] == "end":
            await self.set_state("working", f"z-scores over {len(self.events)} events")
            findings = await asyncio.to_thread(self.detect, self.events) if self.cfg["anomaly"]["enabled"] else []
            if findings:
                await self.send(VERIFIER, INFORM, {"type": "findings", "findings": findings})
            await self.send(VERIFIER, INFORM, {"type": "detector_done", "agent": self.name, "count": len(findings)})
            await self.stage_done(findings=len(findings))

    def _finding(self, rule, category, evs, z, description, ips):
        self.n += 1
        cap = self.cfg["signatures"]["max_evidence_lines"]
        thr = self.cfg["anomaly"]["z_threshold"]
        shown = sorted(evs, key=lambda e: e["line"])[:cap]
        ips = sorted({i for i in ips if i})
        users = sorted({e["user"] for e in evs if e.get("user")})
        return {
            "id": f"ANO-{self.n:03d}", "agent": self.name, "rule": rule, "category": category,
            "domain": g.SECURITY, "tier": g.SUSPICIOUS, "severity": g.TIER_SEVERITY[g.SUSPICIOUS],
            "confidence": int(min(99, 60 + 5 * (z - thr) + 2 * math.log2(max(2, len(evs))))),
            "mitre": [], "entities": {"ips": ips, "users": users},
            "first_epoch": min(e["epoch"] for e in evs), "last_epoch": max(e["epoch"] for e in evs),
            "first_ts": min(evs, key=lambda e: e["epoch"])["timestamp"],
            "last_ts": max(evs, key=lambda e: e["epoch"])["timestamp"],
            "event_count": len(evs), "z_score": round(z, 2),
            "description": description,
            "evidence": [{"line": e["line"], "text": e["raw"]} for e in shown],
            "recommendation": g.recommendation(rule, g.SUSPICIOUS, ips, users),
        }

    def detect(self, events: list[dict]) -> list[dict]:
        a = self.cfg["anomaly"]
        win, thr, min_n, min_ev = a["window_s"], a["z_threshold"], a["min_samples"], a["min_events"]
        out = []
        if not events:
            return out
        # --- rate spike over time windows
        buckets: dict[int, list[dict]] = defaultdict(list)
        for e in events:
            buckets[int(e["epoch"] // win)].append(e)
        lo, hi = min(buckets), max(buckets)
        n_windows = hi - lo + 1
        if n_windows >= min_n and n_windows <= 5_000_000:
            counts = [len(buckets.get(i, ())) for i in range(lo, hi + 1)]
            mean = sum(counts) / n_windows
            sd = math.sqrt(sum((c - mean) ** 2 for c in counts) / n_windows)
            if sd > 0:
                spikes = sorted(i for i, evs in buckets.items() if len(evs) >= min_ev and (len(evs) - mean) / sd >= thr)
                # merge consecutive spike windows
                runs: list[list[int]] = []
                for i in spikes:
                    if runs and i == runs[-1][-1] + 1:
                        runs[-1].append(i)
                    else:
                        runs.append([i])
                for run in runs:
                    evs = [e for i in run for e in buckets[i]]
                    z = max((len(buckets[i]) - mean) / sd for i in run)
                    top = Counter(e["source_ip"] for e in evs if e["source_ip"]).most_common(1)
                    ip, ip_n = top[0] if top else (None, 0)
                    dominant = ip if ip and ip_n >= 0.5 * len(evs) else None
                    shown = [e for e in evs if e["source_ip"] == dominant] if dominant else evs
                    out.append(self._finding(
                        "rate_spike", "Anomalous Volume", shown, z,
                        f"{len(evs)} events in {len(run) * win}s vs. mean {mean:.1f} per {win}s window "
                        f"(z={z:.1f})" + (f"; {ip_n} from {dominant}." if dominant else "."),
                        [dominant] if dominant else []))
        # --- source outliers: robust z-score on log(count). Per-IP volume in web traffic is very
        # skewed, so on the raw scale almost every busy client is an "outlier".
        per_src: dict[str, list[dict]] = defaultdict(list)
        for e in events:
            if e["source_ip"]:
                per_src[e["source_ip"]].append(e)
        if len(per_src) >= min_n:
            totals = {ip: len(v) for ip, v in per_src.items()}
            logs = {ip: math.log(n) for ip, n in totals.items()}
            vals = list(logs.values())
            med = statistics.median(vals)
            mad = statistics.median(abs(v - med) for v in vals)
            sd = statistics.pstdev(vals)
            mean = statistics.mean(vals)
            for ip, n in totals.items():
                if mad > 0:
                    z = 0.6745 * (logs[ip] - med) / mad
                else:
                    z = (logs[ip] - mean) / sd if sd else 0.0
                if z >= thr and n >= min_ev:
                    out.append(self._finding(
                        "source_outlier", "Anomalous Source", per_src[ip], z,
                        f"{ip} produced {n} events vs. median {math.exp(med):.0f} per source "
                        f"(robust z on log scale = {z:.1f}).", [ip]))
        return out
