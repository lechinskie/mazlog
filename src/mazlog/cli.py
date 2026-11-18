"""mazlog command line.

    mazlog analyze FILE [--set PATH=VALUE ...] [--json OUT] [--all] [--trace] [--fail-on-incident]
    mazlog config [show | list [FILTER] | get PATH | set PATH=VALUE ... | init]

Exit codes: 0 done, 1 incident detected (only with --fail-on-incident), 2 bad input or configuration.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from . import config as config_mod
from .formats import to_ecs, to_navigator
from .governance import SEVERITY_ORDER
from .report import to_json, to_text, with_min_level
from .rules import RuleError
from .timewindow import parse_time


def _load_cfg(args) -> dict:
    cfg = config_mod.load(args.config, must_exist=bool(args.config))
    for item in getattr(args, "set", None) or []:
        cfg = config_mod.override(cfg, item)
    return cfg


def cmd_analyze(args) -> int:
    from .agents import InputError
    from .pipeline import analyze_sync

    cfg = _load_cfg(args)
    if [args.json, args.ecs, args.navigator].count("-") > 1:
        print("mazlog: only one output can be written to standard output", file=sys.stderr)
        return 2
    if args.file == "-":
        data, name = sys.stdin.buffer.read(), args.name or "stdin"
    else:
        p = Path(args.file)
        if not p.is_file():
            print(f"mazlog: not a file: {p}", file=sys.stderr)
            return 2
        data, name = p.read_bytes(), args.name or p.name

    window = {}
    for option in ("from", "to"):
        value = getattr(args, f"time_{option}")
        if value:
            try:
                window[f"time_{option}"] = parse_time(value)
            except ValueError:
                print(f"mazlog: --{option}: '{value}' is not an ISO time such as 2026-11-17T14:00 or "
                      "2026-11-17T14:00:00+01:00", file=sys.stderr)
                return 2
    if len(window) == 2 and bool(window["time_from"].tzinfo) != bool(window["time_to"].tzinfo):
        print("mazlog: --from and --to must both have a UTC offset, or neither", file=sys.stderr)
        return 2
    if len(window) == 2 and window["time_from"] > window["time_to"]:
        print("mazlog: --from is later than --to", file=sys.stderr)
        return 2

    def obs(ev):
        if args.trace and ev["type"] == "message":
            m = ev["message"]
            link = "".join(f"  {k.replace('_', '-')}={m[k]}" for k in ("reply_with", "in_reply_to") if m[k])
            print(f"  [{m['id']:>4}] {m['sender']:>11} -> {m['receiver']:<11} {m['performative']:<8} "
                  f"{m['content'].get('type', '')}{link}", file=sys.stderr)

    try:
        rep = analyze_sync(data, name, cfg, observer=obs, **window)
    except InputError as err:
        print(f"mazlog: input rejected: {err}", file=sys.stderr)
        return 2
    if args.min_level:
        rep = with_min_level(rep, args.min_level)
    outputs = {
        "json": lambda: json.dumps(to_json(rep, trace=args.trace), indent=2, default=str) + "\n",
        "ecs": lambda: "".join(json.dumps(doc) + "\n" for doc in to_ecs(rep, config_mod.RULES)),
        "navigator": lambda: json.dumps(to_navigator(rep), indent=2) + "\n",
    }
    targets = {name: getattr(args, name) for name in outputs if getattr(args, name)}
    if not args.quiet and "-" not in targets.values():
        print(to_text(rep, args.all), end="")
    for name, target in targets.items():
        if target == "-":
            sys.stdout.write(outputs[name]())
        else:
            Path(target).write_text(outputs[name]())
    return 1 if args.fail_on_incident and rep["summary"]["incidents_detected"] else 0


def cmd_explain(args) -> int:
    from .explain import explain

    cfg = _load_cfg(args)
    if args.file and args.line:
        print("mazlog: give the lines as arguments or with --file, not both", file=sys.stderr)
        return 2
    if args.line:
        lines = [part for arg in args.line for part in arg.splitlines()]
    elif args.file in (None, "-"):
        lines = sys.stdin.read().splitlines()
    else:
        p = Path(args.file)
        if not p.is_file():
            print(f"mazlog: not a file: {p}", file=sys.stderr)
            return 2
        lines = p.read_text(errors="replace").splitlines()
    lines = [line for line in lines if line.strip()]
    if not lines:
        print("mazlog: no log line to explain", file=sys.stderr)
        return 2
    print(explain(lines, cfg, config_mod.RULES), end="")
    return 0


def cmd_config(args) -> int:
    target = Path(args.config or config_mod.DEFAULT_CONFIG_FILE)
    action = args.action or "show"
    if action == "init":
        if target.exists() and not args.force:
            print(f"mazlog: {target} already exists (--force resets it to the defaults)", file=sys.stderr)
            return 2
        print(f"wrote {config_mod.save(config_mod.defaults(), target)}")
        return 0
    cfg = config_mod.load(target, must_exist=False)
    if action == "show":
        src = target if target.exists() else "built-in defaults"
        print(f"# effective configuration ({src})", file=sys.stderr)
        print(json.dumps(cfg, indent=2))
    elif action == "list":
        flt = (args.items[0] if args.items else "").lower()
        for f in config_mod.SCHEMA:
            if flt and flt not in f.path.lower() and flt not in f.label.lower():
                continue
            cur = config_mod.get(cfg, f.path)
            changed = "" if cur == f.default else f"   (default {json.dumps(f.default)})"
            rng = f" [{f.min:g}..{f.max:g}]" if f.min is not None and f.max is not None else ""
            print(f"{f.path} = {json.dumps(cur)}{changed}")
            print(f"    {f.label}{rng}. {f.description}".rstrip() + (f"  [{f.source}]" if f.source else ""))
    elif action == "get":
        for path in args.items:
            print(json.dumps(config_mod.get(cfg, path)))
    elif action == "set":
        if not args.items:
            print("mazlog: usage: mazlog config set PATH=VALUE [PATH=VALUE ...]", file=sys.stderr)
            return 2
        for item in args.items:
            cfg = config_mod.override(cfg, item)
        config_mod.save(cfg, target)
        for item in args.items:
            path = item.partition("=")[0].strip()
            print(f"{path} = {json.dumps(config_mod.get(cfg, path))}")
        print(f"saved {target}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="mazlog", description="Multi-agent security log analyzer",
                                 epilog="Settings: `mazlog config list`. Exit codes: 0 ok, 1 incident "
                                        "(with --fail-on-incident), 2 bad input/config.")
    ap.add_argument("--version", action="version", version=f"mazlog {__version__}")
    ap.add_argument("--config", metavar="FILE",
                    help=f"configuration JSON (default: ./{config_mod.DEFAULT_CONFIG_FILE} if present, else built-in defaults)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="analyze a log file", description="Analyze one log file (syslog such as auth.log, "
                       "Apache/Nginx access log, application log or JSON lines). Use - to read standard input.")
    a.add_argument("file", help="log file, or - for standard input")
    a.add_argument("--name", help="file name to report (and to guess the log type from), e.g. with stdin")
    a.add_argument("--set", action="append", metavar="PATH=VALUE",
                   help="override one setting for this run (repeatable), e.g. --set rules.web_scan_404.threshold=40")
    a.add_argument("--json", metavar="FILE", help="write the full report as JSON: incidents, findings, evidence "
                   "lines and the Verifier audit. With - it goes to standard output, replacing the terminal report")
    a.add_argument("--ecs", metavar="FILE", help="write one JSON line per finding with Elastic Common Schema "
                   "fields, for Elastic or OpenSearch (- for standard output)")
    a.add_argument("--navigator", metavar="FILE", help="write a MITRE ATT&CK Navigator layer with the techniques "
                   "found, scored by severity (- for standard output)")
    a.add_argument("--min-level", type=str.upper, choices=SEVERITY_ORDER, metavar="LEVEL",
                   help="show and write only findings of this severity or higher: LOW, MEDIUM, HIGH or CRITICAL")
    a.add_argument("--from", dest="time_from", metavar="TIME",
                   help="analyze only events at or after this ISO time, e.g. 2026-11-17T14:00 (as written in "
                        "the log) or 2026-11-17T14:00:00+01:00")
    a.add_argument("--to", dest="time_to", metavar="TIME", help="analyze only events at or before this ISO time")
    a.add_argument("--all", action="store_true", help="list every incident, not only detected ones")
    a.add_argument("--quiet", "-q", action="store_true", help="print nothing (use with --json or the exit code)")
    a.add_argument("--trace", action="store_true", help="print every agent message to stderr, and add the messages "
                   "and the settings in effect to the JSON report")
    a.add_argument("--fail-on-incident", action="store_true", help="exit with 1 when an incident is detected")
    a.set_defaults(func=cmd_analyze)

    e = sub.add_parser("explain", help="show how single log lines are parsed and which rules they concern",
                       description="For each line: the log type, the fields mazlog reads from it, and the rules "
                       "of that log type. A rule that decides on one event either matches the line or not. A "
                       "rule that needs several events (a threshold, a time window, statistics) says what it "
                       "needs. Lines are read from the arguments, from --file, or from standard input.")
    e.add_argument("line", nargs="*", help="a log line, quoted")
    e.add_argument("--file", "-f", metavar="FILE", help="read the lines from FILE (- for standard input)")
    e.add_argument("--set", action="append", metavar="PATH=VALUE", help="override one setting (repeatable)")
    e.set_defaults(func=cmd_explain)

    c = sub.add_parser("config", help="show, describe or change settings",
                       description="show: all settings in effect, as JSON. list [FILTER]: every setting with "
                                   "its description. get PATH. set PATH=VALUE ...: change and save. "
                                   "init: create a config file without overrides.")
    c.add_argument("action", nargs="?", choices=["show", "list", "get", "set", "init"])
    c.add_argument("items", nargs="*")
    c.add_argument("--force", action="store_true", help="init: reset an existing file to the defaults")
    c.set_defaults(func=cmd_config)

    args = ap.parse_args(argv)
    try:
        config_mod.use_rules(config_mod.user_rules_dir(args.config))
        return args.func(args)
    except RuleError as err:
        print(f"mazlog: rule error: {err}", file=sys.stderr)
        return 2
    except config_mod.ConfigError as err:
        print(f"mazlog: configuration error: {err}", file=sys.stderr)
        return 2
    except KeyError as err:
        print(f"mazlog: unknown setting {err}; see `mazlog config list`", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
