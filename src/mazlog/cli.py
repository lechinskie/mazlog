"""mazlog command line.

    mazlog analyze PATH ... [--correlate PATH ...] [--json | --ecs | --navigator] [-o FILE] ...
    mazlog explain [LINE ...] [-i FILE]
    mazlog rules list [FILTER] | show ID | test [ID]
    mazlog config [show | list [FILTER] | get PATH ... | set PATH=VALUE ... | init]

Exit codes: 0 done; 1 there is an incident at or above --fail-on, or a rule test failed; 2 bad input or
configuration.
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import shutil
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

from . import __version__
from . import config as config_mod
from .formats import to_ecs, to_navigator
from .governance import SEVERITY_ORDER
from .report import (
    SEVERITY_COLOR,
    combined_json,
    paint,
    to_json,
    to_text,
    total_text,
    with_min_level,
)
from .rules import RuleError
from .text import number, plural
from .timewindow import parse_time


# ------------------------------------------------------------------ messages
def fail(message: str, hint: str | None = None) -> int:
    """Print an error (and how to fix it) to stderr; return exit code 2."""
    color = _color_on(sys.stderr)
    print(f"mazlog: {paint('error', '1;31', color)}: {message}", file=sys.stderr)
    if hint:
        print(f"{paint('hint', '1', color)}: {hint}", file=sys.stderr)
    return 2


def _did_you_mean(word: str, choices) -> str | None:
    close = difflib.get_close_matches(word, list(choices), n=1, cutoff=0.6)
    return f"did you mean '{close[0]}'?" if close else None


_COLOR_MODE = "auto"


def _color_on(stream) -> bool:
    """Colour for a stream: --color always/never, else only on a terminal, without NO_COLOR and TERM=dumb."""
    if _COLOR_MODE != "auto":
        return _COLOR_MODE == "always"
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False
    return hasattr(stream, "isatty") and stream.isatty()


class Parser(argparse.ArgumentParser):
    """argparse with mazlog's error format: `mazlog: error: ...` and a hint."""

    def error(self, message: str):
        m = re.search(r"argument COMMAND: invalid choice: '([^']*)' \(choose from (.*)\)", message)
        if m:
            choices = [c.strip(" '\"") for c in m[2].split(",")]
            self.exit(fail(f"unknown command '{m[1]}'",
                           _did_you_mean(m[1], choices) or f"see '{self.prog} --help'"))
        self.exit(fail(message, f"see '{self.prog} --help'"))


def _load_cfg(args) -> dict:
    cfg = config_mod.load(args.config, must_exist=bool(args.config))
    for item in getattr(args, "set", None) or []:
        cfg = config_mod.override(cfg, item)
    return cfg


# ------------------------------------------------------------------ analyze
def _inputs(paths: list[str], cfg: dict) -> tuple[list[Path | str], list[str]]:
    """The files to analyze, in order: each file named, and the log files under each directory named
    (judged by the allowed extensions, compressed .gz included). Also the paths that do not exist."""
    from .agents import accepted_name

    files: list[Path | str] = []
    missing = []
    for p in paths:
        path = Path(p)
        if p == "-":
            files.append("-")
        elif path.is_dir():
            for f in sorted(path.rglob("*")):
                rel = f.relative_to(path)
                if f.is_file() and not any(part.startswith(".") for part in rel.parts) \
                        and accepted_name(f.name.removesuffix(".gz"), cfg):
                    files.append(f)
        elif path.is_file():
            files.append(path)
        else:
            missing.append(p)
    return files, missing


class Progress:
    """One self-erasing status line on stderr while a file is analyzed, shown only on a terminal and only
    when the analysis takes longer than half a second."""

    def __init__(self, enabled: bool):
        self.enabled = enabled
        self.name = ""
        self.started = 0.0
        self.shown = False

    def start(self, name: str) -> None:
        self.name, self.started = name, time.monotonic()

    def update(self, text: str) -> None:
        if not self.enabled or time.monotonic() - self.started < 0.5:
            return
        width = shutil.get_terminal_size((80, 20)).columns - 1
        sys.stderr.write("\r\033[K" + f"{self.name}: {text}"[:width])
        sys.stderr.flush()
        self.shown = True

    def done(self) -> None:
        if self.shown:
            sys.stderr.write("\r\033[K")
            sys.stderr.flush()
            self.shown = False

    def observer(self, trace: bool):
        def obs(ev):
            if ev["type"] != "message":
                return
            m = ev["message"]
            if trace:
                self.done()
                link = "".join(f"  {k.replace('_', '-')}={m[k]}" for k in ("reply_with", "in_reply_to") if m[k])
                print(f"  [{m['id']:>4}] {m['sender']:>11} -> {m['receiver']:<11} {m['performative']:<8} "
                      f"{m['content'].get('type', '')}{link}", file=sys.stderr)
            c = m["content"]
            if c.get("type") == "chunk" and c.get("of"):
                from .agents.coordinator import PHASES

                done = PHASES.index(c["phase"]) * c["of"] + c["chunk_id"] + 1
                self.update(f"{c['phase']} block {c['chunk_id'] + 1}/{c['of']} "
                            f"({100 * done // (len(PHASES) * c['of'])}%)")
        return obs


def _read_input(item: Path | str, cfg: dict, temps: list[Path], full_name: bool) -> tuple[Path, str]:
    """The file to analyze for one input and the name to report (the path as found with `full_name`, else the
    file name): standard input is copied to a temporary file (the log is read more than once), and a gzip file
    is decompressed to one."""
    from .agents import InputError
    from .source import gunzip, is_gzip

    if item == "-":
        with tempfile.NamedTemporaryFile(prefix="mazlog-stdin-", delete=False) as tmp:
            shutil.copyfileobj(sys.stdin.buffer, tmp)
        data = Path(tmp.name)
        temps.append(data)
        name = "stdin"
    else:
        data, name = Path(item), str(item) if full_name else Path(item).name
    if is_gzip(data):
        with tempfile.NamedTemporaryFile(prefix="mazlog-gz-", delete=False) as tmp:
            target = Path(tmp.name)
        temps.append(target)
        try:
            gunzip(data, target, int(cfg["coordinator"]["max_file_mb"] * 1048576))
        except ValueError as err:
            raise InputError(str(err)) from None
        data, name = target, name.removesuffix(".gz")
    return data, name


def _warn_if_apart(logs: list[dict]) -> None:
    """Logs of different kinds that are far apart in time cannot show the same incident. When they were
    written in the same hours, the usual cause is a log that writes local time without saying so."""
    spans = [(log["log_type"], datetime.fromisoformat(log["start_ts"]), datetime.fromisoformat(log["end_ts"]))
             for log in logs if log["start_ts"]]
    pairs = [(a, b) for n, a in enumerate(spans) for b in spans[n + 1:] if a[0] != b[0]]
    gaps = [max(a[1], b[1]) - min(a[2], b[2]) for a, b in pairs]
    if gaps and min(gaps).total_seconds() >= 1800:  # the smallest difference between two time zones
        periods = "; ".join(f"{log['filename']} {log['start_ts']} .. {log['end_ts']}" for log in logs if log["start_ts"])
        print(f"mazlog: warning: the logs do not cover the same period ({periods}). If they should, some are "
              "written in local time: set normalizer.timezone, e.g. --set normalizer.timezone=-03:00",
              file=sys.stderr)


def _time_window(args, cfg: dict) -> dict | int:
    window = {}
    for option in ("from", "to"):
        value = getattr(args, f"time_{option}")
        if value:
            try:
                window[f"time_{option}"] = parse_time(value, cfg["normalizer"]["timezone"])
            except ValueError:
                return fail(f"--{option}: '{value}' is not an ISO time",
                            "use e.g. 2026-11-17T14:00 or 2026-11-17T14:00:00+01:00")
    if len(window) == 2 and window["time_from"] > window["time_to"]:
        return fail("--from is later than --to")
    return window


def cmd_analyze(args) -> int:
    from .agents import InputError
    from .correlation import combine
    from .pipeline import analyze_sync, with_common_year

    together = [p for group in args.correlate or [] for p in group]
    if not args.paths and not together:
        args.parser_analyze.print_help(sys.stderr)
        return 2
    args.paths = args.paths + together
    cfg = _load_cfg(args)
    window = _time_window(args, cfg)
    if isinstance(window, int):
        return window
    if args.paths.count("-") > 1:
        return fail("standard input (-) can be given only once")
    files, missing = _inputs(args.paths, cfg)
    if together:  # a log named twice is one log
        seen = {}
        for item in files:
            seen.setdefault(item if item == "-" else Path(item).resolve(), item)
        files = list(seen.values())
    for p in missing:
        fail(f"no such file or directory: {p}")
    if args.name and len(files) != 1:
        return fail("--name needs exactly one input file")
    if together and len(files) < 2:
        return fail("--correlate needs at least two logs", "e.g. mazlog analyze access.log --correlate auth.log")
    if not files:
        return 2 if missing else fail("no log file found in " + ", ".join(args.paths),
                                      "accepted extensions are set by coordinator.allowed_extensions")

    progress = Progress(not args.quiet and sys.stderr.isatty() and os.environ.get("TERM") != "dumb")
    reports, bad = [], len(missing)
    temps: list[Path] = []
    try:
        if together:  # the logs must agree on the year before any is analyzed
            ready = {}
            same_name = len({Path(str(item)).name for item in files}) < len(files)
            for item in files:
                try:
                    ready[item] = _read_input(item, cfg, temps, full_name=same_name)
                except InputError as err:
                    fail(f"{item}: input rejected: {err}")
                    bad += 1
            files = list(ready)
            cfg = with_common_year(cfg, [data for data, _ in ready.values()])
        for item in files:
            shown = str(item) if item != "-" else "stdin"
            progress.start(args.name or Path(shown).name)
            progress.update("reading")
            try:
                data, name = ready[item] if together else _read_input(item, cfg, temps, full_name=len(files) > 1)
                rep = analyze_sync(data, args.name or name, cfg, observer=progress.observer(args.trace), **window)
            except InputError as err:
                progress.done()
                fail(f"{shown}: input rejected: {err}")
                bad += 1
                continue
            finally:
                if not together:
                    while temps:
                        temps.pop().unlink(missing_ok=True)
            progress.done()
            if not rep["summary"]["events"] and not args.quiet:
                if rep["run"]["log_type"] == "unknown":
                    what = "was not understood: it is not a syslog, web access, application or JSON lines log, " \
                           "so nothing in it was analyzed"
                elif window:
                    what = "has no event inside the time window"
                else:
                    what = "has no event to analyze" + (
                        ": DEBUG lines are dropped (normalizer.drop_debug)" if cfg["normalizer"]["drop_debug"] else "")
                print(f"mazlog: warning: {shown} {what}", file=sys.stderr)
            reports.append(rep)
    finally:
        for t in temps:
            t.unlink(missing_ok=True)
    if not reports:
        return 2
    if together:
        reports = [combine(reports, cfg)]
        if not args.quiet:
            _warn_if_apart(reports[0]["run"]["logs"])
    if args.min_level:
        reports = [with_min_level(rep, args.min_level) for rep in reports]

    one = len(reports) == 1

    def render(fmt: str | None, color: bool = False) -> str:
        if fmt == "json":
            data = to_json(reports[0], trace=args.trace) if one else \
                combined_json([to_json(r, trace=args.trace) for r in reports])
            return json.dumps(data, indent=2, default=str) + "\n"
        if fmt == "ecs":
            return "".join(json.dumps(doc) + "\n" for r in reports for doc in to_ecs(r, config_mod.RULES))
        if fmt == "navigator":
            return json.dumps(to_navigator(reports[0] if one else reports), indent=2) + "\n"
        text = "\n".join(to_text(r, args.all, color) for r in reports)
        return text + ("" if one else "\n" + total_text(reports))

    if args.output:
        Path(args.output).write_text(render(args.format))
    elif args.format or not args.quiet:
        sys.stdout.write(render(args.format, color=not args.format and _color_on(sys.stdout)))

    if bad:
        return 2
    floor = SEVERITY_ORDER.index(args.fail_on) if args.fail_on else None
    hit = floor is not None and any(SEVERITY_ORDER.index(inc["severity"]) >= floor
                                    for r in reports for inc in r["incidents"])
    return 1 if hit else 0


# ------------------------------------------------------------------ explain
def cmd_explain(args) -> int:
    from .explain import explain

    cfg = _load_cfg(args)
    if args.input and args.line:
        return fail("give the lines as arguments or with --input, not both")
    if args.line:
        lines = [part for arg in args.line for part in arg.splitlines()]
    elif args.input in (None, "-"):
        if args.input is None and sys.stdin.isatty():
            args.parser_explain.print_help(sys.stderr)
            return 2
        lines = sys.stdin.read().splitlines()
    else:
        p = Path(args.input)
        if not p.is_file():
            return fail(f"no such file: {p}")
        lines = p.read_text(errors="replace").splitlines()
    lines = [line for line in lines if line.strip()]
    if not lines:
        return fail("no log line to explain")
    print(explain(lines, cfg, config_mod.RULES), end="")
    return 0


# ------------------------------------------------------------------ rules
def _attack(tags) -> str:
    """ATT&CK tags as shown in a list: attack.credential_access, attack.t1110.001 -> credential_access, T1110.001."""
    names = [t.removeprefix("attack.") for t in tags]
    return ", ".join(n.upper() if n[1:2].isdigit() else n for n in names)


def _rule(rule_id: str):
    rule = config_mod.RULES.get(rule_id)
    if rule is None:
        fail(f"unknown rule '{rule_id}'", _did_you_mean(rule_id, config_mod.RULES) or "see 'mazlog rules list'")
    return rule


def cmd_rules_list(args) -> int:
    cfg = _load_cfg(args)
    flt = (args.filter or "").lower()
    floor = SEVERITY_ORDER.index(args.min_level) if args.min_level else 0
    rules = []
    for rule in sorted(config_mod.RULES.values(), key=lambda r: r.id):
        enabled = cfg["rules"][rule.id]["enabled"]
        row = (rule.id, rule.title, rule.level.upper(), "yes" if enabled else "no", _attack(rule.tags))
        if flt in " ".join(row).lower() and SEVERITY_ORDER.index(rule.level.upper()) >= floor:
            rules.append((rule, row))
    if args.json:
        print(json.dumps([{"id": r.id, "title": r.title, "level": r.level.upper(), "enabled": row[3] == "yes",
                           "logsource": r.logsource, "tags": list(r.tags), "description": r.description}
                          for r, row in rules], indent=2))
        return 0
    rows = [("ID", "TITLE", "LEVEL", "ENABLED", "ATT&CK")] + [row for _, row in rules]
    widths = [max(len(r[i]) for r in rows) for i in range(4)]
    color = _color_on(sys.stdout)
    for n, row in enumerate(rows):
        cells = [cell.ljust(w) for cell, w in zip(row, widths)]
        if n:
            cells[2] = paint(cells[2], SEVERITY_COLOR.get(row[2], ""), color)
        else:
            cells = [paint(c, "1", color) for c in cells]
        print(("  ".join(cells) + "  " + row[4]).rstrip())
    return 0


def cmd_rules_show(args) -> int:
    cfg = _load_cfg(args)
    rule = _rule(args.id)
    if rule is None:
        return 2
    print(f"# {rule.path}")
    print(rule.path.read_text(encoding="utf-8").rstrip("\n"))
    print("\n# settings in effect")
    for f in config_mod.SCHEMA:
        if f.path.startswith(f"rules.{rule.id}."):
            cur = config_mod.get(cfg, f.path)
            changed = "" if cur == f.default else f"   (default {json.dumps(f.default)})"
            print(f"{f.path} = {json.dumps(cur)}{changed}")
    return 0


def cmd_rules_test(args) -> int:
    from . import ruletest

    if args.id:
        rule = _rule(args.id)
        if rule is None:
            return 2
        rules = [rule]
    else:
        rules = sorted(config_mod.RULES.values(), key=lambda r: r.id)
    color = _color_on(sys.stdout)
    roots = [Path(args.fixtures)] if args.fixtures else [config_mod.user_rules_dir(args.config), ruletest.REPO_FIXTURES]
    cases = failed = without = 0
    for rule in rules:
        directory = ruletest.fixture_dir(rule.id, roots)
        if directory is None:
            without += 1
            continue
        print(f"{rule.id}  ({directory})")
        for log in sorted(directory.glob("*.log")):
            case = ruletest.run_case(rule.id, log)
            cases += 1
            failed += not case["passed"]
            status = paint("pass", "32", color) if case["passed"] else paint("FAIL", "1;31", color)
            print(f"  {status}  {case['name']}")
            if "error" in case:
                print(f"        {case['error']}")
            elif not case["passed"]:
                print(f"        expected: {json.dumps(case['expected'])}")
                print(f"        got:      {json.dumps(case['got'])}")
    if not cases:
        where = " or ".join(f"{root}/<rule-id>/" for root in roots)
        return fail(f"no fixtures found in {where}")
    print(f"{plural(cases, 'case')} for {plural(len(rules) - without, 'rule')}: {cases - failed} passed, "
          f"{failed} failed" + (f"; {plural(without, 'rule')} without fixtures" if without else ""))
    return 1 if failed else 0


# ------------------------------------------------------------------ config
def _config_target(args) -> Path:
    return Path(args.config or config_mod.DEFAULT_CONFIG_FILE)


def cmd_config_show(args) -> int:
    target = _config_target(args)
    cfg = _load_cfg(args)
    src = target if target.exists() else "built-in defaults"
    print(f"# effective configuration ({src})", file=sys.stderr)
    print(json.dumps(cfg, indent=2))
    return 0


def cmd_config_list(args) -> int:
    cfg = _load_cfg(args)
    flt = (args.filter or "").lower()
    fields = [f for f in config_mod.SCHEMA if not flt or flt in f.path.lower() or flt in f.label.lower()]
    if args.json:
        print(json.dumps([{**s, "value": config_mod.get(cfg, s["path"])} for s in config_mod.schema_json()
                          if s["path"] in {f.path for f in fields}], indent=2))
        return 0
    color = _color_on(sys.stdout)
    for f in fields:
        cur = config_mod.get(cfg, f.path)
        changed = "" if cur == f.default else f"   (default {json.dumps(f.default)})"
        rng = f" [{number(f.min)}..{number(f.max)}]" if f.min is not None and f.max is not None else ""
        print(f"{paint(f.path, '1', color)} = {json.dumps(cur)}{changed}")
        print(f"    {f.label}{rng}. {f.description}".rstrip() + (f"  [{f.source}]" if f.source else ""))
    return 0


def cmd_config_get(args) -> int:
    cfg = _load_cfg(args)
    for path in args.paths:
        if path not in config_mod.FIELDS:
            return fail(config_mod.unknown_setting(path), "see 'mazlog config list'")
    for path in args.paths:
        print(json.dumps(config_mod.get(cfg, path)))
    return 0


def cmd_config_set(args) -> int:
    target = _config_target(args)
    cfg = config_mod.load(target, must_exist=False)
    for item in args.assignments:
        cfg = config_mod.override(cfg, item)
    config_mod.save(cfg, target)
    for item in args.assignments:
        path = item.partition("=")[0].strip()
        print(f"{path} = {json.dumps(config_mod.get(cfg, path))}")
    print(f"saved {target}")
    return 0


def cmd_config_init(args) -> int:
    target = _config_target(args)
    if target.exists() and not args.force:
        return fail(f"{target} already exists", "--force resets it to the defaults")
    print(f"wrote {config_mod.save(config_mod.defaults(), target)}")
    return 0


# ------------------------------------------------------------------ parser
EXAMPLES = """\
examples:
  mazlog analyze /var/log/auth.log
  mazlog analyze access.log.2.gz --min-level HIGH
  mazlog analyze /var/log/nginx/ --json -o report.json
  zcat access.log.*.gz | mazlog analyze - --name access.log
  mazlog explain 'Nov 17 03:12:01 host sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2'
  mazlog rules list ssh
  mazlog config set rules.syslog_ssh_brute_force.threshold=10
"""


def _examples(*lines: str) -> str:
    return "examples:\n" + "".join(f"  {line}\n" for line in lines)


def build_parser() -> Parser:
    # --config and --color are accepted before or after the command; SUPPRESS keeps a value given before it.
    common = Parser(add_help=False)
    common.add_argument("--config", metavar="FILE", default=argparse.SUPPRESS,
                        help=f"configuration JSON (default: ./{config_mod.DEFAULT_CONFIG_FILE} if present, "
                             "else built-in defaults)")
    common.add_argument("--color", choices=("auto", "always", "never"), default=argparse.SUPPRESS,
                        help="colour the output: auto (on a terminal, unless NO_COLOR is set), always or never")
    setting = Parser(add_help=False)
    setting.add_argument("--set", action="append", metavar="PATH=VALUE",
                         help="override one setting for this run (repeatable), e.g. "
                              "--set rules.web_scan_404.threshold=40")

    def sub(group, name, parents=(), **kw):
        kw.setdefault("formatter_class", argparse.RawDescriptionHelpFormatter)
        return group.add_parser(name, parents=[common, *parents], **kw)

    ap = Parser(prog="mazlog", parents=[common], formatter_class=argparse.RawDescriptionHelpFormatter,
                description="Multi-agent security log analyzer.",
                epilog=EXAMPLES + "\nSettings: 'mazlog config list'. Exit codes: 0 done; 1 there is an "
                       "incident (with --fail-on)\nor a rule test failed; 2 bad input or configuration.")
    ap.add_argument("-V", "--version", action="version", version=f"mazlog {__version__}")
    cmds = ap.add_subparsers(dest="cmd", metavar="COMMAND", title="commands")

    a = sub(cmds, "analyze", [setting], help="analyze log files",
            description="Analyze log files: syslog such as auth.log, Apache/Nginx access logs, application "
                        "logs or JSON lines,\nplain or gzip-compressed. A directory means every log file in it. "
                        "Use - to read standard input.\nEach file is analyzed on its own, unless --correlate "
                        "names logs of the same server to analyze together.",
            epilog=_examples("mazlog analyze /var/log/auth.log", "mazlog analyze /var/log/apache2/ --min-level HIGH",
                             "mazlog analyze access.log --correlate auth.log syslog",
                             "mazlog analyze auth.log --json -o report.json",
                             "mazlog analyze access.log --navigator -o layer.json --fail-on HIGH",
                             "zcat access.log.*.gz | mazlog analyze - --name access.log"))
    a.add_argument("paths", nargs="*", metavar="PATH", help="log file, directory, or - for standard input")
    a.add_argument("--name", help="file name to report (and to guess the log type from), e.g. with stdin")
    a.add_argument("--correlate", nargs="+", action="append", metavar="PATH",
                   help="more logs of the same server: all the logs are analyzed and reported together, so that "
                        "an incident holds what each log shows of it (the web shell in the access log, the "
                        "privilege escalation in auth.log)")
    out = a.add_argument_group("output")
    fmt = out.add_mutually_exclusive_group()
    fmt.add_argument("--json", dest="format", action="store_const", const="json",
                     help="print the full report as JSON instead of the terminal report: incidents, findings, "
                          "evidence lines and the Verifier audit")
    fmt.add_argument("--ecs", dest="format", action="store_const", const="ecs",
                     help="print one JSON line per finding with Elastic Common Schema fields, for Elastic or "
                          "OpenSearch")
    fmt.add_argument("--navigator", dest="format", action="store_const", const="navigator",
                     help="print a MITRE ATT&CK Navigator layer with the techniques found, scored by severity")
    out.add_argument("-o", "--output", metavar="FILE", help="write what would be printed to FILE instead")
    out.add_argument("-a", "--all", action="store_true",
                     help="also list the other activity: related findings that are not an incident")
    out.add_argument("-q", "--quiet", action="store_true",
                     help="no terminal report and no progress line (use with the exit code)")
    out.add_argument("--trace", action="store_true", help="print every agent message to stderr, and add the "
                     "messages and the settings in effect to the JSON report")
    flt = a.add_argument_group("filters")
    flt.add_argument("--min-level", type=str.upper, choices=SEVERITY_ORDER, metavar="LEVEL",
                     help="keep only findings of this severity or higher: LOW, MEDIUM, HIGH or CRITICAL")
    flt.add_argument("--from", dest="time_from", metavar="TIME",
                     help="analyze only events at or after this ISO time, e.g. 2026-11-17T14:00 (in the time "
                          "zone of the logs, normalizer.timezone) or 2026-11-17T14:00:00+01:00")
    flt.add_argument("--to", dest="time_to", metavar="TIME", help="analyze only events at or before this ISO time")
    ex = a.add_argument_group("exit code")
    fo = ex.add_mutually_exclusive_group()
    fo.add_argument("--fail-on", type=str.upper, choices=SEVERITY_ORDER, metavar="LEVEL",
                    help="exit with 1 when there is an incident of this severity or higher")
    fo.add_argument("--fail-on-incident", dest="fail_on", action="store_const", const=SEVERITY_ORDER[0],
                    help="exit with 1 when there is any incident (same as --fail-on LOW)")
    a.set_defaults(func=cmd_analyze, parser_analyze=a)

    e = sub(cmds, "explain", [setting], help="show how single log lines are parsed and which rules they concern",
            description="For each line: the log type, the fields mazlog reads from it, and the rules of that "
                        "log type.\nA rule that decides on one event either matches the line or not. A rule "
                        "that needs several events\n(a threshold, a time window, statistics) says what it needs. "
                        "Lines are read from the arguments,\nfrom --input, or from standard input.",
            epilog=_examples("mazlog explain '203.0.113.9 - - [17/Nov/2026:14:20:14 +0000] \"GET /?q=1%27+OR+1=1-- "
                             "HTTP/1.1\" 200 512'", "mazlog explain -i suspicious-lines.log",
                             "grep sshd /var/log/auth.log | head | mazlog explain"))
    e.add_argument("line", nargs="*", help="a log line, quoted")
    e.add_argument("-i", "--input", metavar="FILE", help="read the lines from FILE (- for standard input)")
    e.set_defaults(func=cmd_explain, parser_explain=e)

    r = sub(cmds, "rules", help="list, show or test the detection rules",
            epilog=_examples("mazlog rules list", "mazlog rules list --min-level HIGH",
                             "mazlog rules show syslog_ssh_brute_force", "mazlog rules test"))
    rsub = r.add_subparsers(dest="action", metavar="COMMAND", title="commands")
    rl = sub(rsub, "list", [setting], help="every rule: id, title, level, enabled, ATT&CK tags",
             epilog=_examples("mazlog rules list web", "mazlog rules list t1110", "mazlog rules list --json"))
    rl.add_argument("filter", nargs="?", help="show only the rules whose row contains this text")
    rl.add_argument("--min-level", type=str.upper, choices=SEVERITY_ORDER, metavar="LEVEL",
                    help="show only rules of this level or higher")
    rl.add_argument("--json", action="store_true", help="print the rules as JSON")
    rl.set_defaults(func=cmd_rules_list)
    rs = sub(rsub, "show", [setting], help="the rule file and the rule's settings in effect",
             epilog=_examples("mazlog rules show web_sql_injection"))
    rs.add_argument("id", help="rule id, e.g. web_sql_injection")
    rs.set_defaults(func=cmd_rules_show)
    rt = sub(rsub, "test", help="run the fixtures of one rule, or of every rule",
             description="A fixture is a log with the findings the rule must produce on it: "
                         "<rule-id>/<case>.log and\n<rule-id>/<case>.json. mazlog looks for the <rule-id>/ "
                         "directory in rules.d/ next to the config file,\nthen in ./tests/rules/. "
                         "Exit code 1 when a case fails.",
             epilog=_examples("mazlog rules test", "mazlog rules test web_xss --fixtures my-fixtures/"))
    rt.add_argument("id", nargs="?", help="rule id (default: every rule that has fixtures)")
    rt.add_argument("--fixtures", metavar="DIR", help="look for <rule-id>/ in DIR only")
    rt.set_defaults(func=cmd_rules_test)
    r.set_defaults(func=lambda args: (r.print_help(), 0)[1])

    c = sub(cmds, "config", help="show, describe or change settings",
            description="Without a command: the settings in effect, as JSON (same as 'mazlog config show').",
            epilog=_examples("mazlog config list ssh", "mazlog config get rules.web_scan_404.threshold",
                             "mazlog config set rules.web_scan_404.threshold=40 relator.correlation_window_s=900",
                             "mazlog config init"))
    csub = c.add_subparsers(dest="action", metavar="COMMAND", title="commands")
    cs = sub(csub, "show", [setting], help="all settings in effect, as JSON")
    cs.set_defaults(func=cmd_config_show)
    cl = sub(csub, "list", [setting], help="every setting with its value and description",
             epilog=_examples("mazlog config list", "mazlog config list brute_force", "mazlog config list --json"))
    cl.add_argument("filter", nargs="?", help="show only the settings whose path or label contains this text")
    cl.add_argument("--json", action="store_true", help="print the settings as JSON")
    cl.set_defaults(func=cmd_config_list)
    cg = sub(csub, "get", [setting], help="print the value of settings",
             epilog=_examples("mazlog config get rules.web_scan_404.threshold"))
    cg.add_argument("paths", nargs="+", metavar="PATH")
    cg.set_defaults(func=cmd_config_get)
    cset = sub(csub, "set", help="change settings and save them to the config file",
               epilog=_examples("mazlog config set rules.web_scan_404.threshold=40",
                                "mazlog config set 'rules.syslog_unknown_ip_login.allowlist=[\"10.0.0.0/8\"]'"))
    cset.add_argument("assignments", nargs="+", metavar="PATH=VALUE")
    cset.set_defaults(func=cmd_config_set)
    ci = sub(csub, "init", help="create a config file without overrides")
    ci.add_argument("-f", "--force", action="store_true", help="reset an existing file to the defaults")
    ci.set_defaults(func=cmd_config_init)
    c.set_defaults(func=cmd_config_show)
    return ap


def main(argv: list[str] | None = None) -> int:
    global _COLOR_MODE
    ap = build_parser()
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        ap.print_help()
        return 0
    try:
        args = ap.parse_args(argv)
    except SystemExit as stop:  # --help, --version or a usage error, already printed
        return stop.code if isinstance(stop.code, int) else 2
    args.config = getattr(args, "config", None)
    _COLOR_MODE = getattr(args, "color", None) or "auto"
    if not args.cmd:
        ap.print_help()
        return 0
    try:
        config_mod.use_rules(config_mod.user_rules_dir(args.config))
        return args.func(args)
    except RuleError as err:
        return fail(f"rule error: {err}")
    except config_mod.ConfigError as err:
        return fail(f"configuration: {err}", "see 'mazlog config list'" if "unknown setting" in str(err) else None)
    except KeyError as err:
        return fail(config_mod.unknown_setting(str(err).strip("'")), "see 'mazlog config list'")


if __name__ == "__main__":
    sys.exit(main())
