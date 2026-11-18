"""Configuration schema, defaults and validation.

Every tunable number lives here, together with where it comes from:
  - "Le2026"   -> Le, Mac Nguyen & Tran, iCMR 2026 (arXiv:2611.10612)
  - "Hmimou2025" -> Hmimou et al., IEEE Access 13, 2025 (doi:10.1109/ACCESS.2025.3602681)
  - "mazlog"   -> project default (the papers do not define a value)
"""

from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_FILE = "mazlog.config.json"


@dataclass(frozen=True)
class Field:
    path: str
    default: Any
    type: str  # int | float | bool | str | time | list[str] | list[int]
    label: str
    description: str
    source: str = "mazlog"
    min: float | None = None
    max: float | None = None


SCHEMA: list[Field] = [
    # ---------------------------------------------------------------- coordinator
    Field("coordinator.chunk_size", 200, "int", "Block size (lines)",
          "Lines per block sent from the Coordinator to the Normalizer.", "mazlog", 10, 1_000_000),
    Field("coordinator.max_chunks", 100, "int", "Max blocks per run",
          "For large files the block size grows so a run has at most this many blocks "
          "(keeps the agent conversation readable).", "mazlog", 1, 100000),
    Field("coordinator.max_file_mb", 500.0, "float", "Max file size (MB)",
          "Input validation: larger files are refused. Needs about 15x the file size in RAM while analysing (measured: 134 MB log -> 1.9 GB).",
          "mazlog", 0.01, 8192),
    Field("coordinator.allowed_extensions", [".log", ".txt", ".json", ".csv"], "list[str]",
          "Accepted extensions",
          "Input validation: supported formats. Empty list accepts any extension. Files without an "
          "extension (ssl_access_log, secure) or with only a rotation number (access_log.1) are always "
          "accepted and judged by content.",
          "Hmimou2025 Fig. 4"),
    # ---------------------------------------------------------------- normalizer
    Field("normalizer.drop_debug", True, "bool", "Drop DEBUG lines",
          "Eliminate standard debugging lines before analysis.", "Hmimou2025 Fig. 4"),
    Field("normalizer.default_year", 0, "int", "Year for syslog lines",
          "Classic syslog timestamps have no year. 0 = current year.", "mazlog", 0, 9999),
    # ---------------------------------------------------------------- signatures
    Field("signatures.max_evidence_lines", 10, "int", "Max evidence lines per finding",
          "Evidence lines attached to each finding (the full count is still reported).", "mazlog", 1, 1000),
    Field("signatures.brute_force.enabled", True, "bool", "SSH brute force",
          "Repeated failed SSH logins from one IP. If a login from the same IP then succeeds, "
          "the finding becomes CONFIRMED (T1110 + T1078).", "Hmimou2025 / Le2026 Fig. 9-b"),
    Field("signatures.brute_force.threshold", 5, "int", "Brute force: failures",
          "Failed logins from the same IP inside the window.", "mazlog", 2, 100000),
    Field("signatures.brute_force.window_s", 60, "int", "Brute force: window (s)",
          "Sliding window for counting failures; also the max delay before a success counts "
          "as the attack succeeding.", "mazlog", 1, 86400),
    Field("signatures.priv_esc.enabled", True, "bool", "Privilege escalation",
          "Successful sudo after several failed authentications of the same user.",
          "Hmimou2025 Sec. III-C"),
    Field("signatures.priv_esc.min_failures", 3, "int", "Priv-esc: failures before sudo",
          "How many failed authentications (SSH or sudo) count as 'several'.", "mazlog", 1, 1000),
    Field("signatures.priv_esc.window_s", 300, "int", "Priv-esc: window (s)",
          "Failures must happen within this time before the successful sudo.", "mazlog", 1, 86400),
    Field("signatures.web_scan.enabled", True, "bool", "Web scanning (404 bursts)",
          "Many 404 responses for one IP: scanning without a clear payload (SUSPICIOUS).",
          "Le2026 Fig. 9-b"),
    Field("signatures.web_scan.threshold", 20, "int", "Scan: 404 count",
          "404 responses for one IP inside the window.", "mazlog", 2, 1000000),
    Field("signatures.web_scan.window_s", 60, "int", "Scan: window (s)", "Sliding window.", "mazlog", 1, 86400),
    Field("signatures.web_attacks.enabled", True, "bool", "Web attack payloads",
          "Payload signatures in requests. Outcome by HTTP status: 2xx = CONFIRMED, "
          "blocked (403/406/429/444) = CONTAINED, other = SUSPICIOUS.", "Le2026 Fig. 9-b"),
    Field("signatures.web_attacks.sqli", True, "bool", "SQL injection", "", "Le2026 Fig. 9-b / Hmimou2025 Fig. 4"),
    Field("signatures.web_attacks.xss", True, "bool", "XSS", "", "Le2026 Fig. 9-b"),
    Field("signatures.web_attacks.traversal", True, "bool", "Path traversal", "", "mazlog"),
    Field("signatures.web_attacks.cmdi", True, "bool", "Command injection", "", "mazlog"),
    Field("signatures.web_attacks.blocked_statuses", [403, 406, 429, 444], "list[int]",
          "Statuses meaning 'blocked'", "HTTP statuses read as BLOCKED/DROPPED (CONTAINED).", "mazlog"),
    Field("signatures.scanner_ua.enabled", True, "bool", "Scanner user agents",
          "Known scanner tools in the User-Agent (SUSPICIOUS).", "mazlog (w3af example: Le2026 test case 3)"),
    Field("signatures.scanner_ua.patterns",
          ["sqlmap", "nikto", "nmap", "masscan", "w3af", "acunetix", "nessus", "openvas",
           "dirbuster", "gobuster", "ffuf", "wfuzz", "wpscan", "nuclei", "zgrab", "hydra", "burp"],
          "list[str]", "Scanner names", "Case-insensitive substrings searched in the User-Agent.", "mazlog"),
    Field("signatures.sensitive_files.enabled", True, "bool", "Sensitive file exposure",
          "A 2xx response on a secrets/backup/log/admin-dashboard path means its content was served "
          "(CONFIRMED, T1552.001).", "mazlog (user decision)"),
    Field("signatures.sensitive_files.patterns",
          [r"/\.env(?:\.\w+)?$", r"/\.git/", r"/\.svn/", r"/\.htpasswd$", r"/\.aws/", r"/\.ssh/",
           r"/storage/logs/", r"/(?:laravel|debug|error|access)\.log$",
           r"\.(?:sql|bak|old|orig|swp|backup|dump)$", r"/phpinfo\.php$",
           r"/(?:horizon|telescope)(?:/|$)", r"/server-status$", r"/actuator/(?:env|heapdump)$"],
          "list[str]", "Sensitive path patterns",
          "Regular expressions matched (case-insensitive) on the URL path without query string.", "mazlog"),
    Field("signatures.sensitive_files.ignore_fallback_page", True, "bool", "Ignore catch-all page",
          "Single-page apps answer unknown paths with their app shell (HTTP 200, always the same size). "
          "A response whose size is served 2xx for many different paths is that page, not the file.", "mazlog"),
    Field("signatures.sensitive_files.fallback_min_paths", 50, "int", "Catch-all page: min paths",
          "A response size seen on at least this many distinct 2xx paths is treated as the catch-all page.",
          "mazlog", 2, 1000000),
    Field("signatures.webshell.enabled", True, "bool", "Web shell",
          "A script (.php, .jsp, .asp, ...) served with 2xx from a directory that should only hold uploaded or "
          "static files: code planted through an upload and then executed (CONFIRMED, T1505.003). Base64 "
          "parameters are decoded in the description. The catch-all page setting of sensitive files applies.",
          "mazlog (user decision)"),
    Field("signatures.webshell.script_pattern",
          r"\.(?:php\d?|phtml|phar|jsp|jspx|asp|aspx|ashx|cgi|pl)$", "str", "Script extensions",
          "Regular expression matched on the URL path.", "mazlog"),
    Field("signatures.webshell.upload_dirs",
          [r"/uploads?/", r"/upload_files?/", r"/files/", r"/media/", r"/images?/", r"/img/", r"/tmp/",
           r"/static/", r"/assets/", r"/avatars?/", r"/attachments?/"],
          "list[str]", "Upload/static directories",
          "Regular expressions matched on the URL path. A script under one of them is treated as planted.", "mazlog"),
    Field("signatures.service_account.enabled", True, "bool", "Service account escalation",
          "A service account (web server, database, ...) switching to another user with su or running sudo: "
          "what follows a web shell (CONFIRMED, T1078 + T1548.003). Sudo by the target user inside the window "
          "is attached as evidence.", "mazlog (user decision)"),
    Field("signatures.service_account.accounts",
          ["www-data", "apache", "nginx", "httpd", "nobody", "tomcat", "daemon", "mysql", "postgres", "redis",
           "jenkins", "git"], "list[str]", "Service accounts",
          "Accounts that should never open an interactive session.", "mazlog"),
    Field("signatures.service_account.uid_max", 999, "int", "System UID limit",
          "su sessions opened by a UID from 1 up to this value also count (Linux system accounts). 0 = off.",
          "mazlog", 0, 65535),
    Field("signatures.service_account.window_s", 3600, "int", "Follow-up window (s)",
          "Sudo by the target user within this time after the su is part of the same finding.", "mazlog", 1, 604800),
    Field("signatures.large_response.enabled", True, "bool", "Large response (data leak)",
          "A response much larger than usual for its path (SUSPICIOUS, T1213). The baseline is the path's "
          "median size, or the site-wide median when the path has fewer than anomaly.min_samples requests.",
          "mazlog (user decision)"),
    Field("signatures.large_response.factor", 10.0, "float", "Large response: x baseline",
          "Flag responses at least this many times the baseline size.", "mazlog", 1, 1e9),
    Field("signatures.large_response.min_mb", 5.0, "float", "Large response: min size (MB)",
          "Never flag responses smaller than this.", "mazlog", 0, 1e6),
    Field("signatures.web_login.enabled", True, "bool", "Web login attacks",
          "Failed logins over HTTP from one IP inside the window. A later 2xx on "
          "the same login path from that IP makes it CONFIRMED (T1110 + T1078).", "mazlog (user decision; "
          "Credential Stuffing category: Le2026 Fig. 9-b)"),
    Field("signatures.web_login.threshold", 5, "int", "Web login: failures",
          "Refused logins from one IP inside the window (default = SSH brute-force threshold).", "mazlog", 2, 100000),
    Field("signatures.web_login.window_s", 60, "int", "Web login: window (s)", "", "mazlog", 1, 86400),
    Field("signatures.web_login.paths", [r"login", r"/auth/", r"signin", r"/session", r"/token"], "list[str]",
          "Login path patterns", "Regular expressions matched on the URL path.", "mazlog"),
    Field("signatures.web_login.failure_statuses", [400, 401, 403, 422, 429], "list[int]",
          "Login failure statuses", "HTTP statuses that mean the login was refused.", "mazlog"),
    Field("signatures.error_burst.enabled", True, "bool", "Error burst on one endpoint",
          "Many 5xx for one IP on one endpoint: injection probing, typical when the payload travels in a "
          "POST body that the access log does not record (SUSPICIOUS, T1190).", "mazlog (user decision)"),
    Field("signatures.error_burst.threshold", 10, "int", "Error burst: 5xx count", "", "mazlog", 2, 1000000),
    Field("signatures.error_burst.window_s", 600, "int", "Error burst: window (s)", "", "mazlog", 1, 86400),
    Field("signatures.off_hours.enabled", True, "bool", "Out-of-hours access",
          "Successful logins outside the business window.", "Hmimou2025 Fig. 4"),
    Field("signatures.off_hours.start", "08:00", "time", "Business hours start", "", "mazlog"),
    Field("signatures.off_hours.end", "18:00", "time", "Business hours end", "", "mazlog"),
    Field("signatures.off_hours.weekdays", [0, 1, 2, 3, 4], "list[int]", "Business days",
          "0 = Monday ... 6 = Sunday.", "mazlog"),
    Field("signatures.unknown_ip.enabled", True, "bool", "Logins from unknown IPs",
          "Successful logins from IPs outside the allowlist. Inactive while the allowlist is empty.",
          "Hmimou2025 Fig. 4"),
    Field("signatures.unknown_ip.allowlist", [], "list[str]", "Known IPs / CIDRs",
          "e.g. 10.0.0.0/8, 192.168.1.10", "mazlog"),
    Field("signatures.app_errors.enabled", True, "bool", "System / application errors",
          "HTTP 5xx, segmentation faults, exceptions and stack traces (Application domain).",
          "Hmimou2025 Fig. 4 / Le2026"),
    # ---------------------------------------------------------------- anomaly
    Field("anomaly.enabled", True, "bool", "Anomaly detector", "Statistical detector.", "Hmimou2025 Fig. 4"),
    Field("anomaly.window_s", 60, "int", "Window (s)", "Time bucket for event counting.", "mazlog", 1, 86400),
    Field("anomaly.z_threshold", 3.0, "float", "z-score threshold",
          "Windows/sources at or above this score are flagged.", "mazlog", 0.5, 100),
    Field("anomaly.min_samples", 5, "int", "Min samples",
          "Minimum number of windows (or sources) needed before computing z-scores.", "mazlog", 2, 100000),
    Field("anomaly.min_events", 10, "int", "Min events per anomaly",
          "A flagged window/source must contain at least this many events. On sparse logs most windows "
          "are empty, so a single event already scores z>3 without this floor.", "mazlog", 1, 1000000),
    # ---------------------------------------------------------------- verifier (hallucination guard)
    Field("verifier.contained_cap", 92, "int", "Cap: CONTAINED",
          "Blocked/dropped attacks never exceed this confidence.", "Le2026 Fig. 9-b, 13", 0, 100),
    Field("verifier.suspicious_min", 60, "int", "SUSPICIOUS lower bound",
          "Below this a finding is reclassified as LOW.", "Le2026 Fig. 9-b", 0, 100),
    Field("verifier.suspicious_max", 84, "int", "Cap: SUSPICIOUS", "", "Le2026 Fig. 9-b", 0, 100),
    Field("verifier.low_max", 59, "int", "Cap: LOW", "Noise / inconclusive.", "Le2026 Fig. 9-b", 0, 100),
    Field("verifier.single_source_cap", 95, "int", "Cap: single-source",
          "Findings backed by a single evidence line never exceed this.", "Le2026 Fig. 13", 0, 100),
    Field("verifier.max_confidence", 99, "int", "Absolute cap", "Confidence is never 100%.", "Le2026 Fig. 13", 0, 100),
    Field("verifier.app_partial_cap", 74, "int", "Cap: application without diagnostics",
          "Errors without an explicit code/exception stay below 75%.", "Le2026 (hardware/app analysts)", 0, 100),
    Field("verifier.critical_keywords",
          ["segfault", "segmentation fault", "core dumped", "kernel panic", "panic", "crash",
           "corrupt", "outofmemory", "out of memory", "oom-killer", "shutting down", "outage",
           "service unavailable", "fatal"],
          "list[str]", "CRITICAL evidence keywords",
          "CRITICAL is kept only when the evidence shows a crash, data corruption or outage.",
          "Le2026 Hallucination Guard"),
    # ---------------------------------------------------------------- relator
    Field("relator.correlation_window_s", 600, "int", "Correlation window (s)",
          "Findings sharing an IP or user and closer than this form one incident.",
          "mazlog (entity+time correlation: Hmimou2025 Sec. III-E)", 1, 604800),
    Field("relator.llm.enabled", False, "bool", "Local LLM summary",
          "Ask a local Ollama model to write the narrative from verified findings only.", "mazlog"),
    Field("relator.llm.endpoint", "http://localhost:11434/api/generate", "str", "Ollama endpoint", "", "mazlog"),
    Field("relator.llm.model", "llama3.2:3b", "str", "Model", "", "mazlog"),
    Field("relator.llm.timeout_s", 60, "int", "LLM timeout (s)", "", "mazlog", 1, 600),
]

FIELDS = {f.path: f for f in SCHEMA}
_TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


class ConfigError(ValueError):
    pass


def _set(d: dict, path: str, value: Any) -> None:
    keys = path.split(".")
    for k in keys[:-1]:
        d = d.setdefault(k, {})
    d[keys[-1]] = value


def _get(d: dict, path: str, default: Any = KeyError) -> Any:
    cur: Any = d
    for k in path.split("."):
        if not isinstance(cur, dict) or k not in cur:
            if default is KeyError:
                raise KeyError(path)
            return default
        cur = cur[k]
    return cur


def defaults() -> dict:
    out: dict = {}
    for f in SCHEMA:
        _set(out, f.path, copy.deepcopy(f.default))
    return out


def _coerce(f: Field, value: Any) -> Any:
    t = f.type
    try:
        if t == "bool":
            if isinstance(value, bool):
                return value
            if isinstance(value, str) and value.lower() in ("true", "false", "1", "0", "yes", "no"):
                return value.lower() in ("true", "1", "yes")
            raise ValueError("expected boolean")
        if t == "int":
            if isinstance(value, bool):
                raise ValueError("expected integer")
            v = int(value)
            if float(value) != v:
                raise ValueError("expected integer")
        elif t == "float":
            v = float(value)
        elif t in ("str", "time"):
            v = str(value).strip()
            if t == "time" and not _TIME_RE.match(v):
                raise ValueError("expected HH:MM")
            return v
        elif t == "list[str]":
            if isinstance(value, str):
                value = [x for x in (s.strip() for s in value.split(",")) if x]
            return [str(x) for x in value]
        elif t == "list[int]":
            if isinstance(value, str):
                value = [x for x in (s.strip() for s in value.split(",")) if x]
            return [int(x) for x in value]
        else:
            raise ValueError(f"unknown type {t}")
    except (TypeError, ValueError) as e:
        raise ConfigError(f"{f.path}: {e}") from None
    if f.min is not None and v < f.min:
        raise ConfigError(f"{f.path}: must be >= {f.min}")
    if f.max is not None and v > f.max:
        raise ConfigError(f"{f.path}: must be <= {f.max}")
    return v


def validate(user: dict) -> dict:
    """Merge a (possibly partial) user config over defaults and validate it."""
    if not isinstance(user, dict):
        raise ConfigError("config must be a JSON object")
    out = defaults()
    for f in SCHEMA:
        val = _get(user, f.path, None)
        if val is not None:
            _set(out, f.path, _coerce(f, val))
    v = out["verifier"]
    if not v["low_max"] < v["suspicious_min"] <= v["suspicious_max"]:
        raise ConfigError("verifier: need low_max < suspicious_min <= suspicious_max")
    if out["signatures"]["off_hours"]["start"] >= out["signatures"]["off_hours"]["end"]:
        raise ConfigError("signatures.off_hours: start must be before end")
    if any(d < 0 or d > 6 for d in out["signatures"]["off_hours"]["weekdays"]):
        raise ConfigError("signatures.off_hours.weekdays: values must be 0..6")
    for path in ("signatures.sensitive_files.patterns", "signatures.web_login.paths",
                 "signatures.webshell.upload_dirs"):
        for pat in _get(out, path):
            try:
                re.compile(pat)
            except re.error as e:
                raise ConfigError(f"{path}: invalid regular expression '{pat}' ({e})") from None
    try:
        re.compile(out["signatures"]["webshell"]["script_pattern"])
    except re.error as e:
        raise ConfigError(f"signatures.webshell.script_pattern: invalid regular expression ({e})") from None
    import ipaddress

    for net in out["signatures"]["unknown_ip"]["allowlist"]:
        try:
            ipaddress.ip_network(net, strict=False)
        except ValueError:
            raise ConfigError(f"signatures.unknown_ip.allowlist: invalid IP/CIDR '{net}'") from None
    return out


def load(path: str | Path | None = None, must_exist: bool = True) -> dict:
    p = Path(path) if path else Path(DEFAULT_CONFIG_FILE)
    if not p.exists():
        if path and must_exist:
            raise ConfigError(f"config file not found: {p}")
        return defaults()
    try:
        return validate(json.loads(p.read_text()))
    except json.JSONDecodeError as e:
        raise ConfigError(f"{p}: invalid JSON ({e})") from None


def save(cfg: dict, path: str | Path | None = None) -> Path:
    p = Path(path) if path else Path(DEFAULT_CONFIG_FILE)
    p.write_text(json.dumps(validate(cfg), indent=2) + "\n")
    return p


def override(cfg: dict, assignment: str) -> dict:
    """Apply one "path=value" (CLI --set). The value may be JSON (lists, numbers, booleans) or plain text."""
    path, sep, raw = assignment.partition("=")
    path = path.strip()
    if not sep:
        raise ConfigError(f"expected PATH=VALUE, got '{assignment}'")
    if path not in FIELDS:
        hint = [p for p in FIELDS if path.split(".")[-1] in p]
        raise ConfigError(f"unknown setting '{path}'" + (f" (did you mean {', '.join(hint[:4])}?)" if hint else
                                                         "; see `mazlog config list`"))
    raw = raw.strip()
    try:
        value = json.loads(raw)
    except json.JSONDecodeError:
        value = raw
    if FIELDS[path].type in ("str", "time"):
        value = raw  # keep text as typed
    out = copy.deepcopy(cfg)
    _set(out, path, value)
    return validate(out)


def get(cfg: dict, path: str) -> Any:
    return _get(cfg, path)


def schema_json() -> list[dict]:
    return [
        {"path": f.path, "default": f.default, "type": f.type, "label": f.label,
         "description": f.description, "source": f.source, "min": f.min, "max": f.max}
        for f in SCHEMA
    ]
