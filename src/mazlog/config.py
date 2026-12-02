"""Settings: schema, defaults, validation, load and save.

A setting is addressed by a dotted path. General settings (coordinator.*, normalizer.*, ...) are
declared here. Rule settings, rules.<rule-id>.enabled and rules.<rule-id>.<parameter>, are generated
from the rule files, which give the defaults.
"""

from __future__ import annotations

import copy
import difflib
import ipaddress
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .detectors import DETECTORS
from .parsers import zone
from .rules import Rule, RuleError, builtin_rules, load_rules

DEFAULT_CONFIG_FILE = "mazlog.config.json"
USER_RULES_DIR = "rules.d"
TYPES = (
    "int",
    "float",
    "bool",
    "str",
    "time",
    "timezone",
    "regex",
    "list[str]",
    "list[int]",
    "list[regex]",
    "list[cidr]",
)
TEXT_TYPES = ("str", "time", "timezone", "regex")


@dataclass(frozen=True)
class Field:
    path: str
    default: Any
    type: str
    label: str
    description: str = ""
    min: float | None = None  # for lists: bounds of each item
    max: float | None = None
    source: str = ""  # the publication that defines the value, if any


LE_TIERS = "Le et al. 2026, Fig. 9-b"
LE_GUARD = "Le et al. 2026, Fig. 13"

SETTINGS: list[Field] = [
    Field(
        "coordinator.chunk_size",
        200,
        "int",
        "Block size (lines)",
        "Lines per block sent from the Coordinator to the Normalizer.",
        10,
        1_000_000,
    ),
    Field(
        "coordinator.max_chunks",
        100,
        "int",
        "Max blocks per run",
        "For large files the block size grows so that a run has at most this many blocks. A block never "
        "exceeds 50000 lines unless the block size is set higher, so very large files have more blocks.",
        1,
        100000,
    ),
    Field(
        "coordinator.max_file_mb",
        10240.0,
        "float",
        "Max file size (MB)",
        "Larger files are refused. Files are read in blocks, so the limit may exceed the memory of the "
        "machine.",
        0.01,
        1048576,
    ),
    Field(
        "coordinator.allowed_extensions",
        [".log", ".txt", ".json", ".csv"],
        "list[str]",
        "Accepted extensions",
        "An empty list accepts any extension. Files without an extension (ssl_access_log, secure) or with "
        "only a rotation number (access_log.1) are always accepted.",
    ),
    Field(
        "normalizer.drop_debug", True, "bool", "Drop DEBUG lines", "DEBUG lines are not analyzed."
    ),
    Field(
        "normalizer.default_year",
        0,
        "int",
        "Year for syslog lines",
        "Classic syslog timestamps have no year. 0 = current year.",
        0,
        9999,
    ),
    Field(
        "normalizer.timezone",
        "UTC",
        "timezone",
        "Time zone of the logs",
        "Zone of the log times written without a UTC offset (classic syslog, most application "
        "logs): UTC, an IANA name such as America/Sao_Paulo, or a fixed offset such as -03:00. Every time "
        "is reported in UTC.",
    ),
    Field(
        "normalizer.workers",
        0,
        "int",
        "Parser processes",
        "Worker processes that parse a log of more than 100000 lines. 0 = one per CPU, at most 8; "
        "1 = parse in the main process.",
        0,
        64,
    ),
    Field(
        "signatures.max_evidence_lines",
        10,
        "int",
        "Max evidence lines per finding",
        "Evidence lines kept per finding. The finding still counts every matching event.",
        1,
        1000,
    ),
    Field(
        "signatures.ignore_fallback_page",
        True,
        "bool",
        "Ignore catch-all page",
        "Single-page apps answer unknown paths with the same page (HTTP 200, always the same size). Such a "
        "response is not the requested file, so web_sensitive_file and web_shell skip it.",
    ),
    Field(
        "signatures.fallback_min_paths",
        50,
        "int",
        "Catch-all page: min paths",
        "A response size served with 2xx on at least this many distinct paths is the catch-all page.",
        2,
        1000000,
    ),
    Field(
        "verifier.contained_cap",
        92,
        "int",
        "Max confidence: CONTAINED",
        "A blocked attack never exceeds this confidence.",
        0,
        100,
        LE_TIERS,
    ),
    Field(
        "verifier.suspicious_min",
        60,
        "int",
        "Min confidence: SUSPICIOUS",
        "Below this value a finding is reclassified as LOW.",
        0,
        100,
        LE_TIERS,
    ),
    Field("verifier.suspicious_max", 84, "int", "Max confidence: SUSPICIOUS", "", 0, 100, LE_TIERS),
    Field("verifier.low_max", 59, "int", "Max confidence: LOW", "", 0, 100, LE_TIERS),
    Field(
        "verifier.single_source_cap",
        95,
        "int",
        "Max confidence: one evidence line",
        "A finding backed by a single evidence line never exceeds this confidence.",
        0,
        100,
        LE_GUARD,
    ),
    Field(
        "verifier.max_confidence",
        99,
        "int",
        "Max confidence",
        "No finding reaches 100%.",
        0,
        100,
        LE_GUARD,
    ),
    Field(
        "verifier.app_partial_cap",
        74,
        "int",
        "Max confidence: error without diagnostics",
        "An application error without an error code, exception name or stack trace stays below 75%.",
        0,
        100,
        "Le et al. 2026, Fig. 10",
    ),
    Field(
        "verifier.critical_keywords",
        [
            "segfault",
            "segmentation fault",
            "core dumped",
            "kernel panic",
            "panic",
            "crash",
            "corrupt",
            "outofmemory",
            "out of memory",
            "oom-killer",
            "shutting down",
            "outage",
            "service unavailable",
            "fatal",
        ],
        "list[str]",
        "CRITICAL evidence keywords",
        "CRITICAL is kept only when an evidence line contains one of these: a crash, data corruption or an "
        "outage.",
        source=LE_GUARD,
    ),
    Field(
        "relator.correlation_window_s",
        600,
        "int",
        "Correlation window (s)",
        "Findings that share an IP or a user and are closer than this belong together.",
        1,
        604800,
    ),
    Field(
        "relator.session_timeout_s",
        125,
        "int",
        "Attack session timeout (s)",
        "With --correlate: code running on the server through a web request (a web shell, an injected "
        "command) and activity of a web server account in a system log belong together when the activity "
        "starts during those requests or at most this long after them.",
        1,
        86400,
        "Valeur et al., IEEE TDSC 2004, Section 4.8",
    ),
    Field(
        "relator.web_accounts",
        ["www-data", "apache", "apache2", "httpd", "nginx", "tomcat"],
        "list[str]",
        "Web server accounts",
        "The system accounts the web server and its applications run as.",
    ),
]

_TIME_RE = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


class ConfigError(ValueError):
    pass


def _set(d: dict, path: str, value: Any) -> None:
    keys = path.split(".")
    for k in keys[:-1]:
        d = d.setdefault(k, {})

    d[keys[-1]] = value


def _get(d: Any, path: str) -> Any:
    """The value at a dotted path, or None."""
    for key in path.split("."):
        if not isinstance(d, dict) or key not in d:
            return None

        d = d[key]

    return d


def _in_range(f: Field, v: float) -> None:
    if f.min is not None and v < f.min:
        raise ConfigError(f"{f.path}: must be >= {f.min}")
    if f.max is not None and v > f.max:
        raise ConfigError(f"{f.path}: must be <= {f.max}")


def _regex(f: Field, pattern: str) -> None:
    try:
        re.compile(pattern)
    except re.error as e:
        raise ConfigError(f"{f.path}: invalid regular expression '{pattern}' ({e})") from None


def _cidr(f: Field, text: str) -> None:
    try:
        ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise ConfigError(f"{f.path}: invalid IP/CIDR '{text}'") from None


def _bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.lower() in ("true", "false", "1", "0", "yes", "no"):
        return value.lower() in ("true", "1", "yes")

    raise ValueError("expected boolean")


def _int(value: Any) -> int:
    if isinstance(value, bool):
        raise TypeError("expected integer")

    v = int(value)
    if float(value) != v:
        raise ValueError("expected integer")

    return v


def _text(f: Field, value: Any) -> str:
    v = str(value).strip()

    if f.type == "time" and not _TIME_RE.match(v):
        raise ValueError("expected HH:MM")

    if f.type == "timezone":
        zone(v)

    if f.type == "regex":
        _regex(f, v)

    return v


def _list(f: Field, value: Any) -> list:
    if isinstance(value, str):
        value = [x.strip() for x in value.split(",") if x.strip()]

    if f.type == "list[int]":
        numbers = [int(x) for x in value]

        for x in numbers:
            _in_range(f, x)

        return numbers

    items = [str(x) for x in value]
    check = {"list[regex]": _regex, "list[cidr]": _cidr}.get(f.type)

    if check:
        for x in items:
            check(f, x)

    return items


def _coerce(f: Field, value: Any) -> Any:
    t = f.type

    try:
        if t == "bool":
            return _bool(value)
        if t in TEXT_TYPES:
            return _text(f, value)
        if t.startswith("list["):
            return _list(f, value)

        if t == "int":
            v = _int(value)
        elif t == "float":
            v = float(value)
        else:
            raise ValueError(f"unknown type {t}")
    except ConfigError:
        raise
    except (TypeError, ValueError) as e:
        raise ConfigError(f"{f.path}: {e}") from None

    _in_range(f, v)
    return v


def _rule_fields(rule: Rule) -> list[Field]:
    """The settings of one rule: `enabled` plus one per detector parameter."""
    det = DETECTORS[rule.detector]
    fields = [
        Field(
            f"rules.{rule.id}.enabled",
            True,
            "bool",
            rule.title,
            rule.description,
            source="; ".join(r for r in rule.references if not r.startswith("https://")),
        )
    ]

    for p in det.params:
        f = Field(
            f"rules.{rule.id}.{p.name}",
            rule.params[p.name],
            p.type,
            p.label,
            p.description,
            p.min,
            p.max,
        )

        try:
            if _coerce(f, f.default) != f.default:
                raise ConfigError(f"{f.path}: expected {p.type}")
        except ConfigError as e:
            why = str(e).removeprefix(f"rules.{rule.id}.")
            raise RuleError(f"{rule.path}: [detection] {why}") from None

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
        val = _get(user, f.path)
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
        value = _get(cfg, f.path)
        if value is not None and value != f.default:
            _set(out, f.path, value)

    return out


def load(path: str | Path | None = None, must_exist: bool = True) -> dict:
    """Read a config file and merge it over the defaults."""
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
    unknown = ", ".join(unknown_keys(user))

    if unknown:
        print(f"mazlog: warning: {p}: unknown settings ignored: {unknown}", file=sys.stderr)

    return cfg


def save(cfg: dict, path: str | Path | None = None) -> Path:
    """Write the settings that differ from the defaults."""
    p = Path(path) if path else Path(DEFAULT_CONFIG_FILE)
    p.write_text(json.dumps(overrides(validate(cfg)), indent=2) + "\n")
    return p


def override(cfg: dict, assignment: str) -> dict:
    """Apply one "path=value" (CLI --set). The value may be JSON or plain text."""
    path, sep, raw = assignment.partition("=")
    path = path.strip()

    if not sep:
        raise ConfigError(f"expected PATH=VALUE, got '{assignment}'")
    if path not in FIELDS:
        raise ConfigError(unknown_setting(path))

    value = raw = raw.strip()

    if FIELDS[path].type not in TEXT_TYPES:
        try:
            value = json.loads(raw)
        except json.JSONDecodeError:
            pass

    out = copy.deepcopy(cfg)
    _set(out, path, value)
    return validate(out)


def get(cfg: dict, path: str) -> Any:
    value = _get(cfg, path)
    if value is None:
        raise KeyError(path)

    return value


def unknown_setting(path: str) -> str:
    """The error for a setting that does not exist, with the closest names."""
    close = difflib.get_close_matches(path, FIELDS, n=3, cutoff=0.6)
    close += [p for p in FIELDS if p not in close and path.split(".")[-1] in p][: 3 - len(close)]
    return f"unknown setting '{path}'" + (f" (did you mean {', '.join(close)}?)" if close else "")


def schema_json() -> list[dict]:
    return [
        {
            "path": f.path,
            "default": f.default,
            "type": f.type,
            "label": f.label,
            "description": f.description,
            "source": f.source,
            "min": f.min,
            "max": f.max,
        }
        for f in SCHEMA
    ]
