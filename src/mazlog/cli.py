"""mazlog command line.

    mazlog analyze FILE [--set PATH=VALUE ...] [--json OUT] [--md OUT] [--trace] [--fail-on-incident]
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


def _print_report(rep: dict, show_all: bool) -> None:
    s = rep["summary"]
    print(f"mazlog {__version__}  {rep['run']['filename']}  ({rep['run']['log_type']}, {s['lines']} lines, "
          f"{s['events']} events, {rep['run']['elapsed_s']}s)")
    print(f"findings {s['findings_total']} ({s['verified']} verified, {s['corrected']} corrected by the Verifier, "
          f"{s['rejected']} rejected)  ->  {s['incidents']} incident(s), {s['incidents_detected']} detected\n")
    shown = [i for i in rep["incidents"] if show_all or i["incident_detected"]]
    for inc in shown:
        flag = "DETECTED" if inc["incident_detected"] else "-"
        who = ", ".join(inc["entities"]["ips"][:4] + inc["entities"]["users"][:4]) or "-"
        print(f"{inc['id']}  {inc['severity']:<8} {inc['confidence']:>3}%  {flag:<8}  {inc['start_ts'] or '?'} .. {inc['end_ts'] or '?'}  {who}")
        for f in inc["findings"]:
            mark = "*" if f["audit"]["status"] == "CORRECTED" else " "
            print(f"   {mark} {f['id']:<8} {f['category']:<24} {f['tier']:<10} {f['confidence']:>3}%  {f['description'][:100]}")
        print()
    hidden = len(rep["incidents"]) - len(shown)
    if hidden:
        print(f"({hidden} lower-severity incident(s) not shown; use --all, or see the --md / --json report)\n")
    for a in rep["audit"]:
        if a["status"] == "FAIL":
            print(f"   x {a['finding_id']} rejected by the Verifier: {'; '.join(a['reasons'])}")
    print(rep["narrative"])


def _load_cfg(args) -> dict:
    cfg = config_mod.load(args.config, must_exist=bool(args.config))
    for item in getattr(args, "set", None) or []:
        cfg = config_mod.override(cfg, item)
    return cfg


def cmd_analyze(args) -> int:
    from .agents import InputError
    from .pipeline import analyze_sync

    cfg = _load_cfg(args)
    if args.file == "-":
        data, name = sys.stdin.buffer.read(), args.name or "stdin"
    else:
        p = Path(args.file)
        if not p.is_file():
            print(f"mazlog: not a file: {p}", file=sys.stderr)
            return 2
        data, name = p.read_bytes(), args.name or p.name

    def obs(ev):
        if args.trace and ev["type"] == "message":
            m = ev["message"]
            link = "".join(f"  {k.replace('_', '-')}={m[k]}" for k in ("reply_with", "in_reply_to") if m[k])
            print(f"  [{m['id']:>4}] {m['sender']:>11} -> {m['receiver']:<11} {m['performative']:<8} "
                  f"{m['content'].get('type', '')}{link}", file=sys.stderr)

    try:
        rep = analyze_sync(data, name, cfg, observer=obs)
    except InputError as err:
        print(f"mazlog: input rejected: {err}", file=sys.stderr)
        return 2
    if not args.quiet:
        _print_report(rep, args.all)
    if args.json:
        Path(args.json).write_text(json.dumps({k: v for k, v in rep.items() if k != "markdown"}, indent=2, default=str))
    if args.md:
        Path(args.md).write_text(rep["markdown"])
    return 1 if args.fail_on_incident and rep["summary"]["incidents_detected"] else 0


def cmd_config(args) -> int:
    target = Path(args.config or config_mod.DEFAULT_CONFIG_FILE)
    action = args.action or "show"
    if action == "init":
        if target.exists() and not args.force:
            print(f"mazlog: {target} already exists (use --force to overwrite with defaults)", file=sys.stderr)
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
            print(f"    {f.label}{rng}. {f.description}".rstrip() + f"  [source: {f.source}]")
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

    a = sub.add_parser("analyze", help="analyze a log file", description="Analyze one log file (auth/syslog, "
                       "Apache/Nginx access log, application log or JSON lines). Use - to read standard input.")
    a.add_argument("file", help="log file, or - for standard input")
    a.add_argument("--name", help="file name to report (and to guess the log type from), e.g. with stdin")
    a.add_argument("--set", action="append", metavar="PATH=VALUE",
                   help="override one setting for this run (repeatable), e.g. --set rules.web_scan_404.threshold=40")
    a.add_argument("--json", metavar="OUT", help="write the full JSON report (findings, audit, trace)")
    a.add_argument("--md", metavar="OUT", help="write the Markdown report")
    a.add_argument("--all", action="store_true", help="list every incident, not only detected ones")
    a.add_argument("--quiet", "-q", action="store_true", help="print nothing (use with --json/--md or the exit code)")
    a.add_argument("--trace", action="store_true", help="print every agent message to stderr")
    a.add_argument("--fail-on-incident", action="store_true", help="exit with 1 when an incident is detected")
    a.set_defaults(func=cmd_analyze)

    c = sub.add_parser("config", help="show, describe or change settings",
                       description="show: effective settings as JSON. list [FILTER]: every setting with its "
                                   "description and source. get PATH. set PATH=VALUE ...: change and save. "
                                   "init: write all defaults to the config file.")
    c.add_argument("action", nargs="?", choices=["show", "list", "get", "set", "init"])
    c.add_argument("items", nargs="*")
    c.add_argument("--force", action="store_true", help="init: overwrite an existing file")
    c.set_defaults(func=cmd_config)

    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except config_mod.ConfigError as err:
        print(f"mazlog: configuration error: {err}", file=sys.stderr)
        return 2
    except KeyError as err:
        print(f"mazlog: unknown setting {err}; see `mazlog config list`", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
