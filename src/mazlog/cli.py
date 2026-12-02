"""mazlog command line."""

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
from pathlib import Path

from . import __version__, ruletest
from . import config as config_mod
from .agents import InputError, accepted_name
from .agents.coordinator import PHASES
from .correlation import combine
from .explain import explain
from .formats import to_ecs, to_navigator
from .governance import SEVERITY_ORDER
from .pipeline import analyze_sync, with_common_year
from .report import (
    SEVERITY_COLOR,
    combined_json,
    no_event_reason,
    paint,
    periods_apart,
    to_json,
    to_text,
    total_text,
    with_min_level,
)
from .rules import RuleError
from .source import gunzip, is_gzip
from .text import number, plural
from .timewindow import parse_time


def fail(message: str, hint: str | None = None) -> int:
    """Print an error (and how to fix it) to stderr."""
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
    """Whether to colour a stream: --color, else NO_COLOR and whether it is a terminal."""
    if _COLOR_MODE != "auto":
        return _COLOR_MODE == "always"
    if os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb":
        return False

    return hasattr(stream, "isatty") and stream.isatty()


class Parser(argparse.ArgumentParser):
    """argparse with mazlog's error format."""

    def error(self, message: str):
        m = re.search(r"argument COMMAND: invalid choice: '([^']*)' \(choose from (.*)\)", message)
        if m:
            choices = [c.strip(" '\"") for c in m[2].split(",")]
            self.exit(
                fail(
                    f"unknown command '{m[1]}'",
                    _did_you_mean(m[1], choices) or f"see '{self.prog} --help'",
                )
            )

        self.exit(fail(message, f"see '{self.prog} --help'"))


def _load_cfg(args) -> dict:
    cfg = config_mod.load(args.config, must_exist=bool(args.config))

    for item in getattr(args, "set", None) or []:
        cfg = config_mod.override(cfg, item)

    return cfg


def _inputs(paths: list[str], cfg: dict) -> tuple[list[Path | str], list[str]]:
    """(the files to analyze, the paths that do not exist). A directory gives the logs in it."""
    files: list[Path | str] = []
    missing = []

    for p in paths:
        path = Path(p)

        if p == "-":
            files.append("-")
        elif path.is_dir():
            for f in sorted(path.rglob("*")):
                hidden = any(part.startswith(".") for part in f.relative_to(path).parts)

                if f.is_file() and not hidden and accepted_name(f.name.removesuffix(".gz"), cfg):
                    files.append(f)
        elif path.is_file():
            files.append(path)
        else:
            missing.append(p)

    return files, missing


def _trace_line(m: dict) -> str:
    link = "".join(f"  {k.replace('_', '-')}={m[k]}" for k in ("reply_with", "in_reply_to") if m[k])
    return (
        f"  [{m['id']:>4}] {m['sender']:>11} -> {m['receiver']:<11} {m['performative']:<8} "
        f"{m['content'].get('type', '')}{link}"
    )


class Progress:
    """One self-erasing status line on stderr, shown once an analysis takes over half a second."""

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
                print(_trace_line(m), file=sys.stderr)

            c = m["content"]

            if c.get("type") == "chunk" and c.get("of"):
                done = PHASES.index(c["phase"]) * c["of"] + c["chunk_id"] + 1
                percent = 100 * done // (len(PHASES) * c["of"])
                self.update(f"{c['phase']} block {c['chunk_id'] + 1}/{c['of']} ({percent}%)")

        return obs


def _read_input(
    item: Path | str, cfg: dict, temps: list[Path], full_name: bool
) -> tuple[Path, str]:
    """(the file to analyze, the name to report) of one input. Standard input and gzip are
    written to temporary files, which are added to `temps`."""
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
    periods = periods_apart(logs)

    if periods:
        print(
            f"mazlog: warning: the logs do not cover the same period ({periods}). If they should, "
            "some are written in local time: set normalizer.timezone, e.g. "
            "--set normalizer.timezone=-03:00",
            file=sys.stderr,
        )


def _time_window(args, cfg: dict) -> dict | int:
    window = {}

    for option in ("from", "to"):
        value = getattr(args, f"time_{option}")
        if value:
            try:
                window[f"time_{option}"] = parse_time(value, cfg["normalizer"]["timezone"])
            except ValueError:
                return fail(
                    f"--{option}: '{value}' is not an ISO time",
                    "use e.g. 2026-11-17T14:00 or 2026-11-17T14:00:00+01:00",
                )

    if len(window) == 2 and window["time_from"] > window["time_to"]:
        return fail("--from is later than --to")

    return window


def _unique(files: list[Path | str]) -> list[Path | str]:
    seen = {}

    for item in files:
        seen.setdefault(item if item == "-" else Path(item).resolve(), item)

    return list(seen.values())


def _render(reports: list[dict], args, color: bool = False) -> str:
    one = len(reports) == 1

    if args.format == "json":
        as_json = [to_json(r, trace=args.trace) for r in reports]
        data = as_json[0] if one else combined_json(as_json)
        return json.dumps(data, indent=2, default=str) + "\n"

    if args.format == "ecs":
        docs = [doc for r in reports for doc in to_ecs(r, config_mod.RULES)]
        return "".join(json.dumps(doc) + "\n" for doc in docs)

    if args.format == "navigator":
        return json.dumps(to_navigator(reports[0] if one else reports), indent=2) + "\n"

    text = "\n".join(to_text(r, args.all, color) for r in reports)
    return text if one else text + "\n" + total_text(reports)


def _has_incident(reports: list[dict], level: str) -> bool:
    floor = SEVERITY_ORDER.index(level)
    incidents = [inc for r in reports for inc in r["incidents"]]
    return any(SEVERITY_ORDER.index(inc["severity"]) >= floor for inc in incidents)


def cmd_analyze(args) -> int:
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

    if together:
        files = _unique(files)

    for p in missing:
        fail(f"no such file or directory: {p}")

    if args.name and len(files) != 1:
        return fail("--name needs exactly one input file")

    if together and len(files) < 2:
        return fail(
            "--correlate needs at least two logs",
            "e.g. mazlog analyze access.log --correlate auth.log",
        )

    if not files and missing:
        return 2

    if not files:
        return fail(
            "no log file found in " + ", ".join(args.paths),
            "accepted extensions are set by coordinator.allowed_extensions",
        )

    progress = Progress(not args.quiet and sys.stderr.isatty() and os.environ.get("TERM") != "dumb")
    reports, bad = [], len(missing)
    temps: list[Path] = []

    try:
        if together:
            # every log is read first: the year of one may come from another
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
                if together:
                    data, name = ready[item]
                else:
                    data, name = _read_input(item, cfg, temps, full_name=len(files) > 1)

                observer = progress.observer(args.trace)
                rep = analyze_sync(data, args.name or name, cfg, observer=observer, **window)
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
                what = no_event_reason(rep, bool(window), cfg)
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

    if args.output:
        Path(args.output).write_text(_render(reports, args))
    elif args.format or not args.quiet:
        sys.stdout.write(_render(reports, args, color=not args.format and _color_on(sys.stdout)))

    if bad:
        return 2

    return 1 if args.fail_on and _has_incident(reports, args.fail_on) else 0


def cmd_explain(args) -> int:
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


def _attack(tags) -> str:
    """ATT&CK tags as shown in a list."""
    names = [t.removeprefix("attack.") for t in tags]
    return ", ".join(n.upper() if n[1:2].isdigit() else n for n in names)


def _rule(rule_id: str):
    rule = config_mod.RULES.get(rule_id)
    if rule is None:
        fail(
            f"unknown rule '{rule_id}'",
            _did_you_mean(rule_id, config_mod.RULES) or "see 'mazlog rules list'",
        )

    return rule


def cmd_rules_list(args) -> int:
    cfg = _load_cfg(args)
    flt = (args.filter or "").lower()
    floor = SEVERITY_ORDER.index(args.min_level) if args.min_level else 0
    rules = []

    for rule in sorted(config_mod.RULES.values(), key=lambda r: r.id):
        enabled = cfg["rules"][rule.id]["enabled"]
        row = (
            rule.id,
            rule.title,
            rule.level.upper(),
            "yes" if enabled else "no",
            _attack(rule.tags),
        )

        if flt in " ".join(row).lower() and SEVERITY_ORDER.index(rule.level.upper()) >= floor:
            rules.append((rule, row))

    if args.json:
        as_json = [
            {
                "id": r.id,
                "title": r.title,
                "level": r.level.upper(),
                "enabled": row[3] == "yes",
                "logsource": r.logsource,
                "tags": list(r.tags),
                "description": r.description,
            }
            for r, row in rules
        ]
        print(json.dumps(as_json, indent=2))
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
    if args.id:
        rule = _rule(args.id)
        if rule is None:
            return 2

        rules = [rule]
    else:
        rules = sorted(config_mod.RULES.values(), key=lambda r: r.id)

    color = _color_on(sys.stdout)
    roots = [config_mod.user_rules_dir(args.config), ruletest.REPO_FIXTURES]

    if args.fixtures:
        roots = [Path(args.fixtures)]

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

    tested = f"{plural(cases, 'case')} for {plural(len(rules) - without, 'rule')}"
    skipped = f"; {plural(without, 'rule')} without fixtures" if without else ""
    print(f"{tested}: {cases - failed} passed, {failed} failed{skipped}")
    return 1 if failed else 0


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
    fields = [
        f for f in config_mod.SCHEMA if not flt or flt in f.path.lower() or flt in f.label.lower()
    ]

    if args.json:
        paths = {f.path for f in fields}
        shown = [s for s in config_mod.schema_json() if s["path"] in paths]
        as_json = [{**s, "value": config_mod.get(cfg, s["path"])} for s in shown]
        print(json.dumps(as_json, indent=2))
        return 0

    color = _color_on(sys.stdout)

    for f in fields:
        cur = config_mod.get(cfg, f.path)
        changed = "" if cur == f.default else f"   (default {json.dumps(f.default)})"
        bounded = f.min is not None and f.max is not None
        rng = f" [{number(f.min)}..{number(f.max)}]" if bounded else ""
        source = f"  [{f.source}]" if f.source else ""
        print(f"{paint(f.path, '1', color)} = {json.dumps(cur)}{changed}")
        print(f"    {f.label}{rng}. {f.description}".rstrip() + source)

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


def _add_analyze(cmds, sub, setting) -> None:
    a = sub(
        cmds,
        "analyze",
        [setting],
        help="analyze log files",
        description="Analyze log files: syslog such as auth.log, Apache/Nginx access logs, application "
        "logs or JSON lines,\nplain or gzip-compressed. A directory means every log file in it. "
        "Use - to read standard input.\nEach file is analyzed on its own, unless --correlate "
        "names logs of the same server to analyze together.",
        epilog=_examples(
            "mazlog analyze /var/log/auth.log",
            "mazlog analyze /var/log/apache2/ --min-level HIGH",
            "mazlog analyze access.log --correlate auth.log syslog",
            "mazlog analyze auth.log --json -o report.json",
            "mazlog analyze access.log --navigator -o layer.json --fail-on HIGH",
            "zcat access.log.*.gz | mazlog analyze - --name access.log",
        ),
    )
    a.add_argument(
        "paths", nargs="*", metavar="PATH", help="log file, directory, or - for standard input"
    )
    a.add_argument(
        "--name", help="file name to report (and to guess the log type from), e.g. with stdin"
    )
    a.add_argument(
        "--correlate",
        nargs="+",
        action="append",
        metavar="PATH",
        help="more logs of the same server: all the logs are analyzed and reported together, so that "
        "an incident holds what each log shows of it (the web shell in the access log, the "
        "privilege escalation in auth.log)",
    )
    out = a.add_argument_group("output")
    fmt = out.add_mutually_exclusive_group()
    fmt.add_argument(
        "--json",
        dest="format",
        action="store_const",
        const="json",
        help="print the full report as JSON instead of the terminal report: incidents, findings, "
        "evidence lines and the Verifier audit",
    )
    fmt.add_argument(
        "--ecs",
        dest="format",
        action="store_const",
        const="ecs",
        help="print one JSON line per finding with Elastic Common Schema fields, for Elastic or "
        "OpenSearch",
    )
    fmt.add_argument(
        "--navigator",
        dest="format",
        action="store_const",
        const="navigator",
        help="print a MITRE ATT&CK Navigator layer with the techniques found, scored by severity",
    )
    out.add_argument(
        "-o", "--output", metavar="FILE", help="write what would be printed to FILE instead"
    )
    out.add_argument(
        "-a",
        "--all",
        action="store_true",
        help="also list the other activity: related findings that are not an incident",
    )
    out.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="no terminal report and no progress line (use with the exit code)",
    )
    out.add_argument(
        "--trace",
        action="store_true",
        help="print every agent message to stderr, and add the "
        "messages and the settings in effect to the JSON report",
    )
    flt = a.add_argument_group("filters")
    flt.add_argument(
        "--min-level",
        type=str.upper,
        choices=SEVERITY_ORDER,
        metavar="LEVEL",
        help="keep only findings of this severity or higher: LOW, MEDIUM, HIGH or CRITICAL",
    )
    flt.add_argument(
        "--from",
        dest="time_from",
        metavar="TIME",
        help="analyze only events at or after this ISO time, e.g. 2026-11-17T14:00 (in the time "
        "zone of the logs, normalizer.timezone) or 2026-11-17T14:00:00+01:00",
    )
    flt.add_argument(
        "--to",
        dest="time_to",
        metavar="TIME",
        help="analyze only events at or before this ISO time",
    )
    ex = a.add_argument_group("exit code")
    fo = ex.add_mutually_exclusive_group()
    fo.add_argument(
        "--fail-on",
        type=str.upper,
        choices=SEVERITY_ORDER,
        metavar="LEVEL",
        help="exit with 1 when there is an incident of this severity or higher",
    )
    fo.add_argument(
        "--fail-on-incident",
        dest="fail_on",
        action="store_const",
        const=SEVERITY_ORDER[0],
        help="exit with 1 when there is any incident (same as --fail-on LOW)",
    )
    a.set_defaults(func=cmd_analyze, parser_analyze=a)


def _add_explain(cmds, sub, setting) -> None:
    e = sub(
        cmds,
        "explain",
        [setting],
        help="show how single log lines are parsed and which rules they concern",
        description="For each line: the log type, the fields mazlog reads from it, and the rules of that "
        "log type.\nA rule that decides on one event either matches the line or not. A rule "
        "that needs several events\n(a threshold, a time window, statistics) says what it needs. "
        "Lines are read from the arguments,\nfrom --input, or from standard input.",
        epilog=_examples(
            "mazlog explain '203.0.113.9 - - [17/Nov/2026:14:20:14 +0000] \"GET /?q=1%27+OR+1=1-- "
            "HTTP/1.1\" 200 512'",
            "mazlog explain -i suspicious-lines.log",
            "grep sshd /var/log/auth.log | head | mazlog explain",
        ),
    )
    e.add_argument("line", nargs="*", help="a log line, quoted")
    e.add_argument(
        "-i", "--input", metavar="FILE", help="read the lines from FILE (- for standard input)"
    )
    e.set_defaults(func=cmd_explain, parser_explain=e)


def _add_rules(cmds, sub, setting) -> None:
    r = sub(
        cmds,
        "rules",
        help="list, show or test the detection rules",
        epilog=_examples(
            "mazlog rules list",
            "mazlog rules list --min-level HIGH",
            "mazlog rules show syslog_ssh_brute_force",
            "mazlog rules test",
        ),
    )
    rsub = r.add_subparsers(dest="action", metavar="COMMAND", title="commands")
    rl = sub(
        rsub,
        "list",
        [setting],
        help="every rule: id, title, level, enabled, ATT&CK tags",
        epilog=_examples(
            "mazlog rules list web", "mazlog rules list t1110", "mazlog rules list --json"
        ),
    )
    rl.add_argument("filter", nargs="?", help="show only the rules whose row contains this text")
    rl.add_argument(
        "--min-level",
        type=str.upper,
        choices=SEVERITY_ORDER,
        metavar="LEVEL",
        help="show only rules of this level or higher",
    )
    rl.add_argument("--json", action="store_true", help="print the rules as JSON")
    rl.set_defaults(func=cmd_rules_list)
    rs = sub(
        rsub,
        "show",
        [setting],
        help="the rule file and the rule's settings in effect",
        epilog=_examples("mazlog rules show web_sql_injection"),
    )
    rs.add_argument("id", help="rule id, e.g. web_sql_injection")
    rs.set_defaults(func=cmd_rules_show)
    rt = sub(
        rsub,
        "test",
        help="run the fixtures of one rule, or of every rule",
        description="A fixture is a log with the findings the rule must produce on it: "
        "<rule-id>/<case>.log and\n<rule-id>/<case>.json. mazlog looks for the <rule-id>/ "
        "directory in rules.d/ next to the config file,\nthen in ./tests/rules/. "
        "Exit code 1 when a case fails.",
        epilog=_examples("mazlog rules test", "mazlog rules test web_xss --fixtures my-fixtures/"),
    )
    rt.add_argument("id", nargs="?", help="rule id (default: every rule that has fixtures)")
    rt.add_argument("--fixtures", metavar="DIR", help="look for <rule-id>/ in DIR only")
    rt.set_defaults(func=cmd_rules_test)

    def show_help(args) -> int:
        r.print_help()
        return 0

    r.set_defaults(func=show_help)


def _add_config(cmds, sub, setting) -> None:
    c = sub(
        cmds,
        "config",
        help="show, describe or change settings",
        description="Without a command: the settings in effect, as JSON (same as 'mazlog config show').",
        epilog=_examples(
            "mazlog config list ssh",
            "mazlog config get rules.web_scan_404.threshold",
            "mazlog config set rules.web_scan_404.threshold=40 relator.correlation_window_s=900",
            "mazlog config init",
        ),
    )
    csub = c.add_subparsers(dest="action", metavar="COMMAND", title="commands")
    cs = sub(csub, "show", [setting], help="all settings in effect, as JSON")
    cs.set_defaults(func=cmd_config_show)
    cl = sub(
        csub,
        "list",
        [setting],
        help="every setting with its value and description",
        epilog=_examples(
            "mazlog config list", "mazlog config list brute_force", "mazlog config list --json"
        ),
    )
    cl.add_argument(
        "filter", nargs="?", help="show only the settings whose path or label contains this text"
    )
    cl.add_argument("--json", action="store_true", help="print the settings as JSON")
    cl.set_defaults(func=cmd_config_list)
    cg = sub(
        csub,
        "get",
        [setting],
        help="print the value of settings",
        epilog=_examples("mazlog config get rules.web_scan_404.threshold"),
    )
    cg.add_argument("paths", nargs="+", metavar="PATH")
    cg.set_defaults(func=cmd_config_get)
    cset = sub(
        csub,
        "set",
        help="change settings and save them to the config file",
        epilog=_examples(
            "mazlog config set rules.web_scan_404.threshold=40",
            "mazlog config set 'rules.syslog_unknown_ip_login.allowlist=[\"10.0.0.0/8\"]'",
        ),
    )
    cset.add_argument("assignments", nargs="+", metavar="PATH=VALUE")
    cset.set_defaults(func=cmd_config_set)
    ci = sub(csub, "init", help="create a config file without overrides")
    ci.add_argument(
        "-f", "--force", action="store_true", help="reset an existing file to the defaults"
    )
    ci.set_defaults(func=cmd_config_init)
    c.set_defaults(func=cmd_config_show)


def build_parser() -> Parser:
    common = Parser(add_help=False)
    common.add_argument(
        "--config",
        metavar="FILE",
        default=argparse.SUPPRESS,
        help=f"configuration JSON (default: ./{config_mod.DEFAULT_CONFIG_FILE} if present, "
        "else built-in defaults)",
    )
    common.add_argument(
        "--color",
        choices=("auto", "always", "never"),
        default=argparse.SUPPRESS,
        help="colour the output: auto (on a terminal, unless NO_COLOR is set), always or never",
    )
    setting = Parser(add_help=False)
    setting.add_argument(
        "--set",
        action="append",
        metavar="PATH=VALUE",
        help="override one setting for this run (repeatable), e.g. "
        "--set rules.web_scan_404.threshold=40",
    )

    def sub(group, name, parents=(), **kw):
        kw.setdefault("formatter_class", argparse.RawDescriptionHelpFormatter)
        return group.add_parser(name, parents=[common, *parents], **kw)

    ap = Parser(
        prog="mazlog",
        parents=[common],
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Multi-agent security log analyzer.",
        epilog=EXAMPLES + "\nSettings: 'mazlog config list'. Exit codes: 0 done; 1 there is an "
        "incident (with --fail-on)\nor a rule test failed; 2 bad input or configuration.",
    )
    ap.add_argument("-V", "--version", action="version", version=f"mazlog {__version__}")
    cmds = ap.add_subparsers(dest="cmd", metavar="COMMAND", title="commands")

    for add in (_add_analyze, _add_explain, _add_rules, _add_config):
        add(cmds, sub, setting)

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
    except SystemExit as stop:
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
        return fail(
            f"configuration: {err}",
            "see 'mazlog config list'" if "unknown setting" in str(err) else None,
        )
    except KeyError as err:
        return fail(config_mod.unknown_setting(str(err).strip("'")), "see 'mazlog config list'")


if __name__ == "__main__":
    sys.exit(main())
