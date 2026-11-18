"""Detectors for web access log events (http_request)."""

from __future__ import annotations

import base64
import binascii
import re
import statistics
from collections import defaultdict
from urllib.parse import unquote_plus

from .. import governance as g
from .base import Context, Param, clusters, detector, max_in_window, url_path

WINDOW_MAX = 86400
# payload class -> (finding category, ATT&CK techniques); the patterns come from the rule file
PAYLOAD_CLASSES = {
    "sqli": ("SQL Injection", ["T1190"]),
    "xss": ("XSS", ["T1190"]),
    "traversal": ("Path Traversal", ["T1190"]),
    "cmdi": ("Command Injection", ["T1190", "T1059.004"]),
}


@detector(
    Param("threshold", "int", "404 count", "404 responses for one IP inside the window.", 2, 1000000),
    Param("window_s", "int", "Window (s)", "Sliding window.", 1, WINDOW_MAX),
)
def http_404_burst(ctx: Context, rule, p: dict) -> list[dict]:
    win, thr = p["window_s"], p["threshold"]
    by_ip: dict[str, list[dict]] = defaultdict(list)
    for e in ctx.web:
        if e["extra"].get("status") == 404:
            by_ip[e["source_ip"]].append(e)
    out = []
    for ip, evs in by_ip.items():
        for cl in clusters(evs, win):
            peak = max_in_window(cl, win)
            if peak >= thr:
                out.append(ctx.finding(
                    rule, category="Scanning", domain=g.SECURITY, tier=g.SUSPICIOUS,
                    mitre=["T1595.003"], evs=cl, total=len(cl),
                    description=f"{len(cl)} HTTP 404 responses for {ip} (peak {peak} in {win}s): "
                                f"content discovery / scanning without a clear payload.",
                    ips=[ip]))
    return out


@detector(
    Param("blocked_statuses", "list[int]", "Statuses meaning 'blocked'",
          "HTTP statuses read as BLOCKED/DROPPED (CONTAINED)."),
    Param("sqli", "bool", "SQL injection", source="Le2026 Fig. 9-b / Hmimou2025 Fig. 4"),
    Param("sqli_patterns", "list[regex]", "SQL injection patterns"),
    Param("xss", "bool", "XSS", source="Le2026 Fig. 9-b"),
    Param("xss_patterns", "list[regex]", "XSS patterns"),
    Param("traversal", "bool", "Path traversal"),
    Param("traversal_patterns", "list[regex]", "Path traversal patterns"),
    Param("cmdi", "bool", "Command injection"),
    Param("cmdi_patterns", "list[regex]", "Command injection patterns"),
)
def url_payload(ctx: Context, rule, p: dict) -> list[dict]:
    """Payload patterns matched (case-insensitive) on the twice URL-decoded request target."""
    blocked = set(p["blocked_statuses"])
    patterns = {key: [re.compile(x, re.I) for x in p[f"{key}_patterns"]] for key in PAYLOAD_CLASSES if p[key]}
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for e in ctx.web:
        target = e["extra"].get("path", "") or e["message"]
        decoded = unquote_plus(unquote_plus(target))
        status = e["extra"].get("status", 0)
        if 200 <= status < 300:
            tier = g.CONFIRMED
        elif status in blocked:
            tier = g.CONTAINED
        else:
            tier = g.SUSPICIOUS
        for key, pats in patterns.items():
            if any(r.search(decoded) for r in pats):
                groups[(key, e["source_ip"], tier)].append(e)
    out = []
    for (key, ip, tier), evs in groups.items():
        cat, mitre = PAYLOAD_CLASSES[key]
        statuses = sorted({e["extra"]["status"] for e in evs})
        outcome = {g.CONFIRMED: "server answered with success", g.CONTAINED: "request was blocked",
                   g.SUSPICIOUS: "no evidence of success"}[tier]
        out.append(ctx.finding(
            rule, category=cat, domain=g.SECURITY, tier=tier, mitre=mitre, evs=evs,
            description=f"{len(evs)} request(s) from {ip} carrying {cat} payloads; HTTP {statuses}: {outcome}.",
            ips=[ip], users=[e["user"] for e in evs]))
    return out


@detector(
    Param("patterns", "list[str]", "Scanner names", "Case-insensitive substrings searched in the User-Agent."),
)
def user_agent_substring(ctx: Context, rule, p: dict) -> list[dict]:
    names = [x.lower() for x in p["patterns"]]
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for e in ctx.web:
        ua = (e["extra"].get("user_agent") or "").lower()
        if ua:
            tool = next((t for t in names if t in ua), None)
            if tool:
                groups[(e["source_ip"], tool)].append(e)
    return [ctx.finding(
        rule, category="Scanning", domain=g.SECURITY, tier=g.SUSPICIOUS,
        mitre=["T1595.002"], evs=evs,
        description=f"{len(evs)} request(s) from {ip} with scanner User-Agent '{tool}'.",
        ips=[ip]) for (ip, tool), evs in groups.items()]


@detector(
    Param("patterns", "list[regex]", "Sensitive path patterns",
          "Regular expressions matched (case-insensitive) on the URL path without query string."),
)
def served_path_match(ctx: Context, rule, p: dict) -> list[dict]:
    pats = [re.compile(x, re.I) for x in p["patterns"]]
    shell_sizes = ctx.fallback_sizes
    groups: dict[str, list[dict]] = defaultdict(list)
    for e in ctx.web:
        size = e["extra"].get("size", 0)
        if 200 <= e["extra"]["status"] < 300 and size > 0 and size not in shell_sizes:
            if any(r.search(url_path(e)) for r in pats):
                groups[e["source_ip"]].append(e)
    out = []
    for ip, evs in groups.items():
        paths = sorted({url_path(e) for e in evs})
        total = sum(e["extra"]["size"] for e in evs)
        out.append(ctx.finding(
            rule, category="Sensitive Data Exposure", domain=g.SECURITY, tier=g.CONFIRMED,
            mitre=["T1552.001"], evs=evs,
            description=f"{len(evs)} successful download(s) of sensitive path(s) by {ip} "
                        f"({total / 1048576:.1f} MB): {', '.join(paths[:6])}"
                        + (f" (+{len(paths) - 6} more)" if len(paths) > 6 else "") + ".",
            ips=[ip]))
    return out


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


@detector(
    Param("script_pattern", "regex", "Script extensions", "Regular expression matched on the URL path."),
    Param("upload_dirs", "list[regex]", "Upload/static directories",
          "Regular expressions matched on the URL path. A script under one of them is treated as planted."),
)
def script_in_upload_dir(ctx: Context, rule, p: dict) -> list[dict]:
    script = re.compile(p["script_pattern"], re.I)
    dirs = [re.compile(x, re.I) for x in p["upload_dirs"]]
    shell_sizes = ctx.fallback_sizes
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for e in ctx.web:
        size = e["extra"].get("size", 0)
        if not 200 <= e["extra"]["status"] < 300 or size in shell_sizes:
            continue
        path = url_path(e)
        if script.search(path) and any(r.search(path) for r in dirs):
            groups[(e["source_ip"], path)].append(e)
    out = []
    for (ip, path), evs in groups.items():
        cmds = list(dict.fromkeys(c for e in evs for c in _decoded_params(e)))
        desc = f"{len(evs)} successful request(s) by {ip} to the script {path}, which sits in an upload/static directory"
        if cmds:
            desc += f"; decoded parameters: {'; '.join(c[:60] for c in cmds[:5])}" + (" ..." if len(cmds) > 5 else "")
        out.append(ctx.finding(
            rule, category="Web Shell", domain=g.SECURITY, tier=g.CONFIRMED,
            mitre=["T1505.003", "T1059"], evs=evs, description=desc + ".", ips=[ip]))
    return out


@detector(
    Param("factor", "float", "Times the baseline", "Flag responses at least this many times the baseline size.", 1, 1e9),
    Param("min_mb", "float", "Min size (MB)", "Never flag responses smaller than this.", 0, 1e6),
)
def response_size_outlier(ctx: Context, rule, p: dict) -> list[dict]:
    """The baseline is the path's median size, or the site-wide median below anomaly.min_samples requests."""
    min_n = ctx.cfg["anomaly"]["min_samples"]
    ok = [e for e in ctx.web if 200 <= e["extra"]["status"] < 300]
    if not ok:
        return []
    by_path: dict[str, list[int]] = defaultdict(list)
    for e in ok:
        by_path[url_path(e)].append(e["extra"].get("size", 0))
    site = statistics.median(e["extra"].get("size", 0) for e in ok)
    base = {path: (statistics.median(v) if len(v) >= min_n else site) for path, v in by_path.items()}
    floor = p["min_mb"] * 1048576
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for e in ok:
        size, path = e["extra"].get("size", 0), url_path(e)
        if size >= floor and size >= p["factor"] * max(1, base[path]):
            groups[(e["source_ip"], path)].append(e)
    out = []
    for (ip, path), evs in groups.items():
        biggest = max(e["extra"]["size"] for e in evs)
        out.append(ctx.finding(
            rule, category="Large Data Transfer", domain=g.SECURITY, tier=g.SUSPICIOUS,
            mitre=["T1213"], evs=evs,
            description=f"{len(evs)} response(s) of up to {biggest / 1048576:.1f} MB on {path} for {ip} "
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
def http_login_failure_burst(ctx: Context, rule, p: dict) -> list[dict]:
    win, thr = p["window_s"], p["threshold"]
    pats = [re.compile(x, re.I) for x in p["paths"]]
    fail_st = set(p["failure_statuses"])
    fails: dict[str, list[dict]] = defaultdict(list)
    wins: dict[tuple, list[dict]] = defaultdict(list)
    for e in ctx.web:
        if e["extra"].get("method") != "POST" or not any(r.search(url_path(e)) for r in pats):
            continue
        if e["extra"]["status"] in fail_st:
            fails[e["source_ip"]].append(e)
        elif 200 <= e["extra"]["status"] < 300:
            wins[(e["source_ip"], url_path(e))].append(e)
    out = []
    for ip, evs in fails.items():
        for cl in clusters(evs, win):
            peak = max_in_window(cl, win)
            if peak < thr:
                continue
            start, end = cl[0]["epoch"], cl[-1]["epoch"]
            paths = {url_path(e) for e in cl}
            ok = sorted((x for pth in paths for x in wins.get((ip, pth), [])
                         if start <= x["epoch"] <= end + win), key=lambda x: x["epoch"])
            tier = g.CONFIRMED if ok else g.CONTAINED
            out.append(ctx.finding(
                rule, category="Brute Force", domain=g.SECURITY, tier=tier,
                mitre=["T1110", "T1078"] if ok else ["T1110"], evs=cl, extra_evidence=ok[:1],
                total=len(cl) + len(ok),
                description=f"{len(cl)} refused web login(s) from {ip} on {', '.join(sorted(paths))} "
                            f"(peak {peak} in {win}s)"
                            + (f", followed by {len(ok)} successful login(s)." if ok else ", no success seen."),
                ips=[ip]))
    return out


@detector(
    Param("threshold", "int", "5xx count", "5xx responses for one IP on one path inside the window.", 2, 1000000),
    Param("window_s", "int", "Window (s)", "Sliding window.", 1, WINDOW_MAX),
)
def http_5xx_burst(ctx: Context, rule, p: dict) -> list[dict]:
    win, thr = p["window_s"], p["threshold"]
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for e in ctx.web:
        if e["extra"]["status"] >= 500:
            groups[(e["source_ip"], url_path(e))].append(e)
    out = []
    for (ip, path), evs in groups.items():
        for cl in clusters(evs, win):
            peak = max_in_window(cl, win)
            if peak >= thr:
                out.append(ctx.finding(
                    rule, category="Injection Probing", domain=g.SECURITY, tier=g.SUSPICIOUS,
                    mitre=["T1190"], evs=cl,
                    description=f"{len(cl)} HTTP 5xx on {path} for {ip} (peak {peak} in {win}s): the "
                                f"endpoint is being probed; payloads in request bodies are not logged.",
                    ips=[ip]))
    return out


@detector()
def http_5xx_by_path(ctx: Context, rule, p: dict) -> list[dict]:
    """One finding per path. Client IPs are listed but are not correlation entities, otherwise one buggy
    endpoint would merge every client that hit it into a single incident."""
    fives: dict[str, list[dict]] = defaultdict(list)
    for e in ctx.events:
        if e["event_type"] == "http_request" and e["extra"].get("status", 0) >= 500:
            fives[url_path(e)].append(e)
    out = []
    for path, evs in fives.items():
        clients = sorted({e["source_ip"] for e in evs})
        out.append(ctx.finding(
            rule, category="Server Error", domain=g.APPLICATION, tier=g.PARTIAL, mitre=[], evs=evs,
            description=f"{len(evs)} HTTP {sorted({e['extra']['status'] for e in evs})} response(s) on {path} "
                        f"from {len(clients)} client(s): {', '.join(clients[:5])}"
                        + (" ..." if len(clients) > 5 else "") + "."))
    return out
