"""3. Signature detector: replaces Suricata/RegEx stage of Hmimou2025 with a small rule set.

Rule definitions follow Hmimou2025 Fig. 4 (repeated failures, unknown IPs, out-of-hours access,
system errors, known signatures such as brute force and SQL injection, successful sudo after
failed authentications) and Le2026 Fig. 9-b (confidence tiers, Brute Force / SQL Injection /
XSS categories, MITRE ATT&CK mapping).
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import ipaddress
import re
import statistics
from collections import defaultdict
from typing import Any, Iterable
from urllib.parse import unquote_plus

from .. import governance as g
from ..bus import INFORM, Message
from .base import SIGNATURES, VERIFIER, Agent

WEB_ATTACKS: dict[str, tuple[str, list[str], list[re.Pattern]]] = {
    "sqli": ("SQL Injection", ["T1190"], [re.compile(p, re.I) for p in (
        r"union(?:\s|/\*.*?\*/)+(?:all\s+)?select",
        r"'\s*(?:or|and)\s*'?\d+'?\s*=\s*'?\d+",
        r"\bor\s+1\s*=\s*1\b",
        r"\b(?:sleep|benchmark|pg_sleep)\s*\(",
        r"\bwaitfor\s+delay\b",
        r"\binformation_schema\b",
        r";\s*(?:drop|delete|insert|update)\s+\w",
        r"'\s*(?:--|#)",
    )]),
    "xss": ("XSS", ["T1190"], [re.compile(p, re.I) for p in (
        r"<\s*script", r"javascript\s*:", r"\bon(?:error|load|mouseover|focus)\s*=",
        r"<\s*(?:img|svg|iframe|body)\b[^>]*>", r"document\.cookie", r"\balert\s*\(",
    )]),
    "traversal": ("Path Traversal", ["T1190"], [re.compile(p, re.I) for p in (
        r"\.\./", r"\.\.\\", r"/etc/(?:passwd|shadow|hosts|group)\b", r"\b(?:win|boot)\.ini\b", r"/proc/self/",
    )]),
    "cmdi": ("Command Injection", ["T1190", "T1059.004"], [re.compile(p, re.I) for p in (
        r"(?:;|\||&&|\$\(|`)\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|bash|sh|ping|python\d?|perl)\b",
    )]),
}
EXCEPTION_RE = re.compile(r"\b[\w.$]*(?:Exception|Error)\b|\b(?:errno|error code|code)[=: ]+\d+", re.I)


def _clusters(events: list[dict], gap: float) -> Iterable[list[dict]]:
    """Split time-sorted events where the gap between consecutive events exceeds `gap`."""
    cur: list[dict] = []
    for ev in events:
        if cur and ev["epoch"] - cur[-1]["epoch"] > gap:
            yield cur
            cur = []
        cur.append(ev)
    if cur:
        yield cur


def _max_in_window(events: list[dict], window: float) -> int:
    best, j = 0, 0
    for i, ev in enumerate(events):
        while ev["epoch"] - events[j]["epoch"] > window:
            j += 1
        best = max(best, i - j + 1)
    return best


def _template(msg: str) -> str:
    return re.sub(r"0x[0-9a-f]+|\d+", "#", msg, flags=re.I)[:120]


class SignatureDetector(Agent):
    name = SIGNATURES

    def __init__(self, bus, cfg, extra_findings=None):
        super().__init__(bus, cfg)
        self.extra_findings = extra_findings  # test hook: callable(events) -> findings
        self._fallback_cache: set[int] | None = None
        self.events: list[dict] = []
        self.n = 0

    async def handle(self, msg: Message) -> None:
        c = msg.content
        if c["type"] == "events":
            self.events.extend(c["events"])
            await self.set_state("working", f"{len(self.events)} events buffered")
        elif c["type"] == "end":
            await self.set_state("working", f"matching rules on {len(self.events)} events")
            findings = await asyncio.to_thread(self.detect, self.events)
            if self.extra_findings:
                findings += self.extra_findings(self.events)
            if findings:
                await self.send(VERIFIER, INFORM, {"type": "findings", "findings": findings})
            await self.send(VERIFIER, INFORM, {"type": "detector_done", "agent": self.name, "count": len(findings)})
            await self.stage_done(findings=len(findings))

    # ------------------------------------------------------------------ helpers
    def _finding(self, *, rule: str, category: str, domain: str, tier: str, mitre: list[str],
                 evs: list[dict], description: str, severity: str | None = None,
                 total: int | None = None, strength: float = 0.0, extra_evidence: list[dict] | None = None,
                 ips: Iterable[str | None] = (), users: Iterable[str | None] = ()) -> dict[str, Any]:
        self.n += 1
        cap = self.cfg["signatures"]["max_evidence_lines"]
        extra_evidence = extra_evidence or []
        head = evs[: max(1, cap - len(extra_evidence))]
        ev_lines = sorted({e["line"]: e for e in head + extra_evidence}.values(), key=lambda e: e["line"])
        all_evs = evs + extra_evidence
        ips_l = sorted({i for i in ips if i})
        users_l = sorted({u for u in users if u})
        epochs = [e["epoch"] for e in all_evs if e.get("epoch") is not None]
        stamps = sorted((e["epoch"], e["timestamp"]) for e in all_evs if e.get("epoch") is not None)
        return {
            "id": f"SIG-{self.n:03d}", "agent": self.name, "rule": rule, "category": category,
            "domain": domain, "tier": tier,
            "severity": severity or g.TIER_SEVERITY[tier],
            "confidence": g.propose_confidence(tier, len(ev_lines), strength),
            "mitre": mitre,
            "entities": {"ips": ips_l, "users": users_l},
            "first_epoch": min(epochs) if epochs else None, "last_epoch": max(epochs) if epochs else None,
            "first_ts": stamps[0][1] if stamps else None, "last_ts": stamps[-1][1] if stamps else None,
            "event_count": total if total is not None else len(all_evs),
            "description": description,
            "evidence": [{"line": e["line"], "text": e["raw"]} for e in ev_lines],
            "recommendation": g.recommendation(rule, tier, ips_l, users_l),
        }

    # ------------------------------------------------------------------ rules
    def detect(self, events: list[dict]) -> list[dict]:
        s = self.cfg["signatures"]
        timed = sorted((e for e in events if e.get("epoch") is not None), key=lambda e: (e["epoch"], e["line"]))
        out: list[dict] = []
        if s["brute_force"]["enabled"]:
            out += self.brute_force(timed)
        if s["priv_esc"]["enabled"]:
            out += self.priv_esc(timed)
        if s["web_scan"]["enabled"]:
            out += self.web_scan(timed)
        if s["web_attacks"]["enabled"]:
            out += self.web_attacks(timed)
        if s["scanner_ua"]["enabled"]:
            out += self.scanner_ua(timed)
        web = [e for e in timed if e["event_type"] == "http_request"]
        if s["sensitive_files"]["enabled"]:
            out += self.sensitive_files(web)
        if s["webshell"]["enabled"]:
            out += self.webshell(web)
        if s["service_account"]["enabled"]:
            out += self.service_account(timed)
        if s["large_response"]["enabled"]:
            out += self.large_response(web)
        if s["web_login"]["enabled"]:
            out += self.web_login(web)
        if s["error_burst"]["enabled"]:
            out += self.error_burst(web)
        if s["off_hours"]["enabled"]:
            out += self.off_hours(timed)
        if s["unknown_ip"]["enabled"] and s["unknown_ip"]["allowlist"]:
            out += self.unknown_ip(timed)
        if s["app_errors"]["enabled"]:
            out += self.app_errors(events)
        return out

    def brute_force(self, timed: list[dict]) -> list[dict]:
        p = self.cfg["signatures"]["brute_force"]
        win, thr = p["window_s"], p["threshold"]
        by_ip: dict[str, list[dict]] = defaultdict(list)
        successes: dict[str, list[dict]] = defaultdict(list)
        for e in timed:
            if e["event_type"] == "auth_failure" and e["source_ip"]:
                by_ip[e["source_ip"]].append(e)
            elif e["event_type"] == "auth_success" and e["source_ip"]:
                successes[e["source_ip"]].append(e)
        out = []
        for ip, fails in by_ip.items():
            for cl in _clusters(fails, win):
                peak = _max_in_window(cl, win)
                if peak < thr:
                    continue
                start, end = cl[0]["epoch"], cl[-1]["epoch"]
                ok = [x for x in successes.get(ip, []) if start <= x["epoch"] <= end + win]
                users = {e["user"] for e in cl}
                span = int(end - start)
                if ok:
                    won = ok[0]
                    out.append(self._finding(
                        rule="ssh_brute_force", category="Brute Force", domain=g.SECURITY, tier=g.CONFIRMED,
                        mitre=["T1110.001", "T1078"], evs=cl, extra_evidence=[won], total=len(cl) + 1,
                        description=f"{len(cl)} failed SSH logins from {ip} in {span}s (peak {peak} in {win}s) "
                                    f"followed by a successful login as '{won['user']}'.",
                        ips=[ip], users=users | {won["user"]}))
                else:
                    out.append(self._finding(
                        rule="ssh_brute_force", category="Brute Force", domain=g.SECURITY, tier=g.CONTAINED,
                        mitre=["T1110.001"], evs=cl, total=len(cl),
                        description=f"{len(cl)} failed SSH logins from {ip} in {span}s (peak {peak} in {win}s), "
                                    f"no successful login: attack contained.",
                        ips=[ip], users=users))
        return out

    def priv_esc(self, timed: list[dict]) -> list[dict]:
        p = self.cfg["signatures"]["priv_esc"]
        win, need = p["window_s"], p["min_failures"]
        fail_types = {"auth_failure", "sudo_auth_failure", "sudo_failure"}
        out = []
        last_fired: dict[str, float] = {}
        for e in timed:
            if e["event_type"] != "sudo_success" or not e["user"]:
                continue
            u, t = e["user"], e["epoch"]
            if u in last_fired and t - last_fired[u] <= win:
                continue
            prior = [x for x in timed if x["user"] == u and x["event_type"] in fail_types and t - win <= x["epoch"] <= t]
            n_auth = sum(1 for x in prior if x["event_type"] == "auth_failure")
            n_pam = sum(1 for x in prior if x["event_type"] == "sudo_auth_failure")
            n_sudo = sum(x["extra"].get("attempts", 1) for x in prior if x["event_type"] == "sudo_failure")
            count = n_auth + max(n_pam, n_sudo)
            if count < need:
                continue
            last_fired[u] = t
            cmd = e["extra"].get("command", "")
            target = e["extra"].get("target_user", "root")
            ips = {x["source_ip"] for x in prior}
            # keep the most recent failures + the sudo line itself as evidence
            cap = self.cfg["signatures"]["max_evidence_lines"]
            out.append(self._finding(
                rule="privilege_escalation", category="Privilege Escalation", domain=g.SECURITY,
                tier=g.CONFIRMED, mitre=["T1548.003"], evs=prior[-(cap - 1):] if cap > 1 else [],
                extra_evidence=[e], total=len(prior) + 1,
                description=f"User '{u}' ran sudo as '{target}' ({cmd}) after {count} failed "
                            f"authentication(s) in the previous {win}s.",
                ips=ips, users=[u]))
        return out

    def web_scan(self, timed: list[dict]) -> list[dict]:
        p = self.cfg["signatures"]["web_scan"]
        win, thr = p["window_s"], p["threshold"]
        by_ip: dict[str, list[dict]] = defaultdict(list)
        for e in timed:
            if e["event_type"] == "http_request" and e["extra"].get("status") == 404:
                by_ip[e["source_ip"]].append(e)
        out = []
        for ip, evs in by_ip.items():
            for cl in _clusters(evs, win):
                peak = _max_in_window(cl, win)
                if peak >= thr:
                    out.append(self._finding(
                        rule="web_scan", category="Scanning", domain=g.SECURITY, tier=g.SUSPICIOUS,
                        mitre=["T1595.003"], evs=cl, total=len(cl),
                        description=f"{len(cl)} HTTP 404 responses for {ip} (peak {peak} in {win}s): "
                                    f"content discovery / scanning without a clear payload.",
                        ips=[ip]))
        return out

    def web_attacks(self, timed: list[dict]) -> list[dict]:
        p = self.cfg["signatures"]["web_attacks"]
        blocked = set(p["blocked_statuses"])
        groups: dict[tuple, list[dict]] = defaultdict(list)
        for e in timed:
            if e["event_type"] != "http_request":
                continue
            target = e["extra"].get("path", "") or e["message"]
            decoded = unquote_plus(unquote_plus(target))
            status = e["extra"].get("status", 0)
            if 200 <= status < 300:
                tier = g.CONFIRMED
            elif status in blocked:
                tier = g.CONTAINED
            else:
                tier = g.SUSPICIOUS
            for key, (_cat, _m, pats) in WEB_ATTACKS.items():
                if p.get(key) and any(r.search(decoded) for r in pats):
                    groups[(key, e["source_ip"], tier)].append(e)
        out = []
        for (key, ip, tier), evs in groups.items():
            cat, mitre, _ = WEB_ATTACKS[key]
            statuses = sorted({e["extra"]["status"] for e in evs})
            outcome = {g.CONFIRMED: "server answered with success", g.CONTAINED: "request was blocked",
                       g.SUSPICIOUS: "no evidence of success"}[tier]
            out.append(self._finding(
                rule="web_attack", category=cat, domain=g.SECURITY, tier=tier, mitre=mitre, evs=evs,
                description=f"{len(evs)} request(s) from {ip} carrying {cat} payloads; HTTP {statuses}: {outcome}.",
                ips=[ip], users=[e["user"] for e in evs]))
        return out

    @staticmethod
    def _path(e: dict) -> str:
        return unquote_plus((e["extra"].get("path") or "").split("?")[0])

    def _fallback_sizes(self, web: list[dict]) -> set[int]:
        """Response sizes of a catch-all page (single-page app shell): 2xx for many distinct paths."""
        p = self.cfg["signatures"]["sensitive_files"]
        if not p["ignore_fallback_page"]:
            return set()
        if self._fallback_cache is None:
            paths_by_size: dict[int, set[str]] = defaultdict(set)
            for e in web:
                if 200 <= e["extra"]["status"] < 300 and e["extra"].get("size", 0) > 0:
                    paths_by_size[e["extra"]["size"]].add(self._path(e))
            self._fallback_cache = {sz for sz, ps in paths_by_size.items() if len(ps) >= p["fallback_min_paths"]}
        return self._fallback_cache

    @staticmethod
    def _decoded_params(e: dict) -> list[str]:
        """Query values that are valid base64 of printable text (how many web shells receive commands)."""
        query = (e["extra"].get("path") or "").partition("?")[2]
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

    def webshell(self, web: list[dict]) -> list[dict]:
        p = self.cfg["signatures"]["webshell"]
        script = re.compile(p["script_pattern"], re.I)
        dirs = [re.compile(x, re.I) for x in p["upload_dirs"]]
        shell_sizes = self._fallback_sizes(web)
        groups: dict[tuple, list[dict]] = defaultdict(list)
        for e in web:
            size = e["extra"].get("size", 0)
            if not 200 <= e["extra"]["status"] < 300 or size in shell_sizes:
                continue
            path = self._path(e)
            if script.search(path) and any(r.search(path) for r in dirs):
                groups[(e["source_ip"], path)].append(e)
        out = []
        for (ip, path), evs in groups.items():
            cmds = list(dict.fromkeys(c for e in evs for c in self._decoded_params(e)))
            desc = f"{len(evs)} successful request(s) by {ip} to the script {path}, which sits in an upload/static directory"
            if cmds:
                desc += f"; decoded parameters: {'; '.join(c[:60] for c in cmds[:5])}" + (" ..." if len(cmds) > 5 else "")
            out.append(self._finding(
                rule="webshell", category="Web Shell", domain=g.SECURITY, tier=g.CONFIRMED,
                mitre=["T1505.003", "T1059"], evs=evs, description=desc + ".", ips=[ip]))
        return out

    def service_account(self, timed: list[dict]) -> list[dict]:
        p = self.cfg["signatures"]["service_account"]
        accounts, uid_max, win = set(p["accounts"]), p["uid_max"], p["window_s"]

        def is_service(e: dict) -> bool:
            uid = e["extra"].get("uid")
            return (e["user"] in accounts) or (uid is not None and 0 < uid <= uid_max)

        starts = [e for e in timed if e["event_type"] in ("su_success", "sudo_success") and is_service(e)]
        out = []
        used: set[int] = set()
        for e in starts:
            if e["line"] in used:
                continue
            target = e["extra"].get("target_user") or "root"
            # the su lines of the same switch (Debian logs two) and the target's sudo commands afterwards
            same = [x for x in starts if x["line"] not in used and x["extra"].get("target_user") == target
                    and 0 <= x["epoch"] - e["epoch"] <= 5]
            used |= {x["line"] for x in same}
            actor = next((x["user"] for x in same if x["user"]), None) or f"uid={e['extra'].get('uid')}"
            follow = [x for x in timed if x["event_type"] == "sudo_success" and x["user"] == target
                      and 0 <= x["epoch"] - e["epoch"] <= win] if e["event_type"] == "su_success" else []
            how = "ran sudo as" if e["event_type"] == "sudo_success" else "switched (su) to"
            desc = f"Service account '{actor}' {how} '{target}'"
            if follow:
                cmds = list(dict.fromkeys(x["extra"].get("command", "") for x in follow))
                desc += (f"; then '{target}' ran {len(follow)} sudo command(s) as "
                         f"{sorted({x['extra'].get('target_user', 'root') for x in follow})}: " + "; ".join(c[:60] for c in cmds[:4]))
            out.append(self._finding(
                rule="service_account_escalation", category="Privilege Escalation", domain=g.SECURITY,
                tier=g.CONFIRMED, mitre=["T1078", "T1548.003"] if follow or e["event_type"] == "sudo_success" else ["T1078"],
                evs=same + follow, description=desc + ".",
                ips=[x["source_ip"] for x in same], users=[actor if not actor.startswith("uid=") else None, target]))
        return out

    def sensitive_files(self, web: list[dict]) -> list[dict]:
        p = self.cfg["signatures"]["sensitive_files"]
        pats = [re.compile(x, re.I) for x in p["patterns"]]
        shell_sizes = self._fallback_sizes(web)
        groups: dict[str, list[dict]] = defaultdict(list)
        for e in web:
            size = e["extra"].get("size", 0)
            if 200 <= e["extra"]["status"] < 300 and size > 0 and size not in shell_sizes:
                if any(r.search(self._path(e)) for r in pats):
                    groups[e["source_ip"]].append(e)
        out = []
        for ip, evs in groups.items():
            paths = sorted({self._path(e) for e in evs})
            total = sum(e["extra"]["size"] for e in evs)
            out.append(self._finding(
                rule="sensitive_file", category="Sensitive Data Exposure", domain=g.SECURITY, tier=g.CONFIRMED,
                mitre=["T1552.001"], evs=evs,
                description=f"{len(evs)} successful download(s) of sensitive path(s) by {ip} "
                            f"({total / 1048576:.1f} MB): {', '.join(paths[:6])}"
                            + (f" (+{len(paths) - 6} more)" if len(paths) > 6 else "") + ".",
                ips=[ip]))
        return out

    def large_response(self, web: list[dict]) -> list[dict]:
        p = self.cfg["signatures"]["large_response"]
        min_n = self.cfg["anomaly"]["min_samples"]
        ok = [e for e in web if 200 <= e["extra"]["status"] < 300]
        if not ok:
            return []
        by_path: dict[str, list[int]] = defaultdict(list)
        for e in ok:
            by_path[self._path(e)].append(e["extra"].get("size", 0))
        site = statistics.median(e["extra"].get("size", 0) for e in ok)
        base = {path: (statistics.median(v) if len(v) >= min_n else site) for path, v in by_path.items()}
        floor = p["min_mb"] * 1048576
        groups: dict[tuple, list[dict]] = defaultdict(list)
        for e in ok:
            size, path = e["extra"].get("size", 0), self._path(e)
            if size >= floor and size >= p["factor"] * max(1, base[path]):
                groups[(e["source_ip"], path)].append(e)
        out = []
        for (ip, path), evs in groups.items():
            biggest = max(e["extra"]["size"] for e in evs)
            out.append(self._finding(
                rule="large_response", category="Large Data Transfer", domain=g.SECURITY, tier=g.SUSPICIOUS,
                mitre=["T1213"], evs=evs,
                description=f"{len(evs)} response(s) of up to {biggest / 1048576:.1f} MB on {path} for {ip} "
                            f"(baseline {base[path] / 1024:.1f} KB, x{biggest / max(1, base[path]):.0f}).",
                ips=[ip]))
        return out

    def web_login(self, web: list[dict]) -> list[dict]:
        p = self.cfg["signatures"]["web_login"]
        win, thr = p["window_s"], p["threshold"]
        pats = [re.compile(x, re.I) for x in p["paths"]]
        fail_st = set(p["failure_statuses"])
        fails: dict[str, list[dict]] = defaultdict(list)
        wins: dict[tuple, list[dict]] = defaultdict(list)
        for e in web:
            if e["extra"].get("method") != "POST" or not any(r.search(self._path(e)) for r in pats):
                continue
            if e["extra"]["status"] in fail_st:
                fails[e["source_ip"]].append(e)
            elif 200 <= e["extra"]["status"] < 300:
                wins[(e["source_ip"], self._path(e))].append(e)
        out = []
        for ip, evs in fails.items():
            for cl in _clusters(evs, win):
                peak = _max_in_window(cl, win)
                if peak < thr:
                    continue
                start, end = cl[0]["epoch"], cl[-1]["epoch"]
                paths = {self._path(e) for e in cl}
                ok = sorted((x for pth in paths for x in wins.get((ip, pth), [])
                             if start <= x["epoch"] <= end + win), key=lambda x: x["epoch"])
                tier = g.CONFIRMED if ok else g.CONTAINED
                out.append(self._finding(
                    rule="web_login_attack", category="Brute Force", domain=g.SECURITY, tier=tier,
                    mitre=["T1110", "T1078"] if ok else ["T1110"], evs=cl, extra_evidence=ok[:1],
                    total=len(cl) + len(ok),
                    description=f"{len(cl)} refused web login(s) from {ip} on {', '.join(sorted(paths))} "
                                f"(peak {peak} in {win}s)"
                                + (f", followed by {len(ok)} successful login(s)." if ok else ", no success seen."),
                    ips=[ip]))
        return out

    def error_burst(self, web: list[dict]) -> list[dict]:
        p = self.cfg["signatures"]["error_burst"]
        win, thr = p["window_s"], p["threshold"]
        groups: dict[tuple, list[dict]] = defaultdict(list)
        for e in web:
            if e["extra"]["status"] >= 500:
                groups[(e["source_ip"], self._path(e))].append(e)
        out = []
        for (ip, path), evs in groups.items():
            for cl in _clusters(evs, win):
                peak = _max_in_window(cl, win)
                if peak >= thr:
                    out.append(self._finding(
                        rule="error_burst", category="Injection Probing", domain=g.SECURITY, tier=g.SUSPICIOUS,
                        mitre=["T1190"], evs=cl,
                        description=f"{len(cl)} HTTP 5xx on {path} for {ip} (peak {peak} in {win}s): the "
                                    f"endpoint is being probed; payloads in request bodies are not logged.",
                        ips=[ip]))
        return out

    def scanner_ua(self, timed: list[dict]) -> list[dict]:
        pats = [x.lower() for x in self.cfg["signatures"]["scanner_ua"]["patterns"]]
        groups: dict[tuple, list[dict]] = defaultdict(list)
        for e in timed:
            ua = (e["extra"].get("user_agent") or "").lower() if e["event_type"] == "http_request" else ""
            if ua:
                tool = next((t for t in pats if t in ua), None)
                if tool:
                    groups[(e["source_ip"], tool)].append(e)
        return [self._finding(
            rule="scanner_user_agent", category="Scanning", domain=g.SECURITY, tier=g.SUSPICIOUS,
            mitre=["T1595.002"], evs=evs,
            description=f"{len(evs)} request(s) from {ip} with scanner User-Agent '{tool}'.",
            ips=[ip]) for (ip, tool), evs in groups.items()]

    def _logins(self, timed: list[dict]) -> list[dict]:
        return [e for e in timed if e["event_type"] == "auth_success"]

    def off_hours(self, timed: list[dict]) -> list[dict]:
        p = self.cfg["signatures"]["off_hours"]
        groups: dict[tuple, list[dict]] = defaultdict(list)
        for e in self._logins(timed):
            if e["weekday"] not in p["weekdays"] or not (p["start"] <= e["local_time"] < p["end"]):
                groups[(e["user"], e["source_ip"])].append(e)
        return [self._finding(
            rule="off_hours_login", category="Out-of-hours Access", domain=g.SECURITY, tier=g.SUSPICIOUS,
            mitre=["T1078"], evs=evs,
            description=f"{len(evs)} successful login(s) as '{u}' from {ip} outside business hours "
                        f"({p['start']}-{p['end']}, days {p['weekdays']}).",
            ips=[ip], users=[u]) for (u, ip), evs in groups.items()]

    def unknown_ip(self, timed: list[dict]) -> list[dict]:
        nets = [ipaddress.ip_network(n, strict=False) for n in self.cfg["signatures"]["unknown_ip"]["allowlist"]]
        groups: dict[tuple, list[dict]] = defaultdict(list)
        for e in self._logins(timed):
            try:
                addr = ipaddress.ip_address(e["source_ip"])
            except ValueError:
                continue
            if not any(addr in n for n in nets):
                groups[(e["user"], e["source_ip"])].append(e)
        return [self._finding(
            rule="unknown_ip_login", category="Unknown Source", domain=g.SECURITY, tier=g.SUSPICIOUS,
            mitre=["T1078"], evs=evs,
            description=f"{len(evs)} successful login(s) as '{u}' from {ip}, which is not in the allowlist.",
            ips=[ip], users=[u]) for (u, ip), evs in groups.items()]

    def app_errors(self, events: list[dict]) -> list[dict]:
        out = []
        frames: dict[int, list[dict]] = defaultdict(list)
        for e in events:
            if e["event_type"] == "stack_frame":
                frames[e["extra"]["parent_line"]].append(e)
        # crashes (segfault, kernel panic, OOM kill)
        crashes: dict[str, list[dict]] = defaultdict(list)
        for e in events:
            if e["event_type"] == "crash":
                crashes[_template(e["message"])].append(e)
        for tpl, evs in crashes.items():
            out.append(self._finding(
                rule="app_crash", category="Crash", domain=g.APPLICATION, tier=g.EXPLICIT, mitre=[],
                severity="CRITICAL", evs=evs,
                description=f"{len(evs)} process crash(es): {evs[0]['message'][:140]}",
                ips=[e["source_ip"] for e in evs]))
        # application errors/exceptions
        errs: dict[str, list[dict]] = defaultdict(list)
        for e in events:
            if e["event_type"] == "app_log" and e["severity"] in ("ERROR", "CRITICAL"):
                errs[_template(e["message"])].append(e)
        for tpl, evs in errs.items():
            stack = [f for e in evs for f in frames.get(e["line"], [])]
            explicit = bool(stack) or any(EXCEPTION_RE.search(e["message"]) for e in evs)
            tier = g.EXPLICIT if explicit else g.PARTIAL
            critical = any(e["severity"] == "CRITICAL" for e in evs)
            sev = "CRITICAL" if critical else ("HIGH" if explicit else "MEDIUM")
            cap = self.cfg["signatures"]["max_evidence_lines"]
            ev_main = evs[: max(1, cap // 2)]
            out.append(self._finding(
                rule="app_exception", category="Application Error", domain=g.APPLICATION, tier=tier, mitre=[],
                severity=sev, evs=ev_main, extra_evidence=stack[: cap - len(ev_main)], total=len(evs),
                description=f"{len(evs)}x {evs[0]['severity']}: {evs[0]['message'][:140]}"
                            + (f" (stack trace, {len(stack)} frame lines)" if stack else ""),
                ips=[e["source_ip"] for e in evs], users=[e["user"] for e in evs]))
        # HTTP 5xx, grouped per endpoint. Client IPs are listed but not used as correlation entities,
        # otherwise one buggy endpoint would merge every client that hit it into a single incident.
        fives: dict[str, list[dict]] = defaultdict(list)
        for e in events:
            if e["event_type"] == "http_request" and e["extra"].get("status", 0) >= 500:
                fives[self._path(e)].append(e)
        for path, evs in fives.items():
            clients = sorted({e["source_ip"] for e in evs})
            out.append(self._finding(
                rule="http_5xx", category="Server Error", domain=g.APPLICATION, tier=g.PARTIAL, mitre=[],
                evs=evs,
                description=f"{len(evs)} HTTP {sorted({e['extra']['status'] for e in evs})} response(s) on {path} "
                            f"from {len(clients)} client(s): {', '.join(clients[:5])}"
                            + (" ..." if len(clients) > 5 else "") + "."))
        return out
