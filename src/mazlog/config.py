"""Settings: schema, defaults, validation, load and save.

A setting is addressed by a dotted path. There are two kinds:
  - non-rule settings (coordinator.*, normalizer.*, signatures.*, anomaly.*, verifier.*, relator.*),
    declared here;
  - rule settings, rules.<rule-id>.enabled and rules.<rule-id>.<parameter>, generated from the rule files
    (mazlog/rules/) and the parameters their detectors declare. The rule file gives the default.

Every setting names where its value comes from:
  - "Le2026"     -> Le, Mac Nguyen & Tran, iCMR 2026 (arXiv:2611.10612)
  - "Hmimou2025" -> Hmimou et al., IEEE Access 13, 2025 (doi:10.1109/ACCESS.2025.3602681)
  - "mazlog"     -> project default (the papers do not define a value)
"""

from __future__ import annotations

import copy
import ipaddress
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .detectors import DETECTORS
from .rules import Rule, RuleError, builtin_rules, load_rules

DEFAULT_CONFIG_FILE = "mazlog.config.json"
USER_RULES_DIR = "rules.d"
TYPES = ("int", "float", "bool", "str", "time", "regex", "list[str]", "list[int]", "list[regex]", "list[cidr]")


@dataclass(frozen=True)
class Field:
    path: str
    default: Any
    type: str  # one of TYPES
    label: str
    description: str
    source: str = "mazlog"
    min: float | None = None  # for lists: bounds of each item
    max: float | None = None


SETTINGS: list[Field] = [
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
    Field("normalizer.drop_debug", True, "bool", "Drop DEBUG lines",
          "Eliminate standard debugging lines before analysis.", "Hmimou2025 Fig. 4"),
    Field("normalizer.default_year", 0, "int", "Year for syslog lines",
          "Classic syslog timestamps have no year. 0 = current year.", "mazlog", 0, 9999),
    Field("signatures.max_evidence_lines", 10, "int", "Max evidence lines per finding",
          "Evidence lines attached to each finding (the full count is still reported).", "mazlog", 1, 1000),
    Field("signatures.ignore_fallback_page", True, "bool", "Ignore catch-all page",
          "Single-page apps answer unknown paths with their app shell (HTTP 200, always the same size). "
          "A response whose size is served 2xx for many different paths is that page, not the file. "
          "Used by the web_sensitive_file and web_shell rules.", "mazlog"),
    Field("signatures.fallback_min_paths", 50, "int", "Catch-all page: min paths",
          "A response size seen on at least this many distinct 2xx paths is treated as the catch-all page.",
          "mazlog", 2, 1000000),
    Field("anomaly.enabled", True, "bool", "Anomaly detector", "Statistical detector.", "Hmimou2025 Fig. 4"),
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
    Field("relator.correlation_window_s", 600, "int", "Correlation window (s)",
          "Findings sharing an IP or user and closer than this form one incident.",
          "mazlog (entity+time correlation: Hmimou2025 Sec. III-E)", 1, 604800),
    Field("relator.llm.enabled", False, "bool", "Local LLM summary",
          "Ask a local Ollama model to write the narrative from verified findings only.", "mazlog"),
    Field("relator.llm.endpoint", "http://localhost:11434/api/generate", "str", "Ollama endpoint", "", "mazlog"),
    Field("relator.llm.model", "llama3.2:3b", "str", "Model", "", "mazlog"),
    Field("relator.llm.timeout_s", 60, "int", "LLM timeout (s)", "", "mazlog", 1, 600),
]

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


def _in_range(f: Field, v: float) -> None:
    if f.min is not None and v < f.min:
        raise ConfigError(f"{f.path}: must be >= {f.min}")
    if f.max is not None and v > f.max:
        raise ConfigError(f"{f.path}: must be <= {f.max}")


def _regex(f: Field, pattern: str) -> str:
    try:
        re.compile(pattern)
    except re.error as e:
        raise ConfigError(f"{f.path}: invalid regular expression '{pattern}' ({e})") from None
    return pattern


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
        elif t in ("str", "time", "regex"):
            v = str(value).strip()
            if t == "time" and not _TIME_RE.match(v):
                raise ValueError("expected HH:MM")
            return _regex(f, v) if t == "regex" else v
        elif t.startswith("list["):
            if isinstance(value, str):
                value = [x for x in (s.strip() for s in value.split(",")) if x]
            if t == "list[int]":
                items = [int(x) for x in value]
                for x in items:
                    _in_range(f, x)
                return items
            items = [str(x) for x in value]
            if t == "list[regex]":
                for x in items:
                    _regex(f, x)
            elif t == "list[cidr]":
                for x in items:
                    try:
                        ipaddress.ip_network(x, strict=False)
                    except ValueError:
                        raise ConfigError(f"{f.path}: invalid IP/CIDR '{x}'") from None
            return items
        else:
            raise ValueError(f"unknown type {t}")
    except ConfigError:
        raise
    except (TypeError, ValueError) as e:
        raise ConfigError(f"{f.path}: {e}") from None
    _in_range(f, v)
    return v


def _rule_fields(rule: Rule) -> list[Field]:
    """The settings of one rule: `enabled` plus one per detector parameter, defaults from the rule file."""
    det = DETECTORS[rule.detector]
    fields = [Field(f"rules.{rule.id}.enabled", True, "bool", rule.title, rule.description,
                    "; ".join(rule.references))]
    for p in det.params:
        f = Field(f"rules.{rule.id}.{p.name}", rule.params[p.name], p.type, f"{rule.title}: {p.label}",
                  p.description, p.source, p.min, p.max)
        try:
            if _coerce(f, f.default) != f.default:
                raise ConfigError(f"{f.path}: expected {p.type}")
        except ConfigError as e:
            raise RuleError(f"{rule.path}: [detection] {str(e).removeprefix(f'rules.{rule.id}.')}") from None
        fields.append(f)
    error = det.check(rule.params) if det.check else None
    if error:
        raise RuleError(f"{rule.path}: [detection] {error}")
    return fields


RULES: dict[str, Rule] = {}  # the rules in use, in evaluation order
SCHEMA: list[Field] = []
FIELDS: dict[str, Field] = {}


def use_rules(user_dir: str | Path | None = None) -> None:
    """Use the builtin rules plus the rule files in `user_dir`, and rebuild the settings from them."""
    global RULES, SCHEMA, FIELDS
    rules = load_rules(Path(user_dir)) if user_dir and Path(user_dir).is_dir() else builtin_rules()
    schema = SETTINGS + [f for rule_id in sorted(rules) for f in _rule_fields(rules[rule_id])]
    RULES, SCHEMA, FIELDS = rules, schema, {f.path: f for f in schema}


def user_rules_dir(config_path: str | Path | None = None) -> Path:
    """The user rule directory: rules.d/ next to the config file."""
    return Path(config_path or DEFAULT_CONFIG_FILE).parent / USER_RULES_DIR


use_rules()


def defaults() -> dict:
    out: dict = {}
    for f in SCHEMA:
        _set(out, f.path, copy.deepcopy(f.default))
    return out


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
    for rule in RULES.values():
        check = DETECTORS[rule.detector].check
        error = check(out["rules"][rule.id]) if check else None
        if error:
            raise ConfigError(f"rules.{rule.id}: {error}")
    return out


def unknown_keys(user: dict, prefix: str = "") -> list[str]:
    """Dotted paths in a user config that are not settings."""
    out = []
    for key, value in user.items():
        path = f"{prefix}{key}"
        if path in FIELDS:
            continue
        if isinstance(value, dict) and any(p.startswith(path + ".") for p in FIELDS):
            out += unknown_keys(value, path + ".")
        else:
            out.append(path)
    return out


def overrides(cfg: dict) -> dict:
    """The settings of `cfg` whose value differs from the default."""
    out: dict = {}
    for f in SCHEMA:
        value = _get(cfg, f.path, None)
        if value is not None and value != f.default:
            _set(out, f.path, value)
    return out


def load(path: str | Path | None = None, must_exist: bool = True) -> dict:
    """Read a config file and merge it over the defaults. Unknown keys are reported on stderr and ignored."""
    p = Path(path) if path else Path(DEFAULT_CONFIG_FILE)
    if not p.exists():
        if path and must_exist:
            raise ConfigError(f"config file not found: {p}")
        return defaults()
    try:
        user = json.loads(p.read_text())
    except json.JSONDecodeError as e:
        raise ConfigError(f"{p}: invalid JSON ({e})") from None
    cfg = validate(user)
    for key in unknown_keys(user):
        print(f"mazlog: warning: {p}: unknown setting '{key}' ignored", file=sys.stderr)
    return cfg


def save(cfg: dict, path: str | Path | None = None) -> Path:
    """Write the settings that differ from the defaults."""
    p = Path(path) if path else Path(DEFAULT_CONFIG_FILE)
    p.write_text(json.dumps(overrides(validate(cfg)), indent=2) + "\n")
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
    if FIELDS[path].type in ("str", "time", "regex"):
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
