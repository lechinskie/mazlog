# mazlog

A multi-agent security log analyzer. Give it a log file. It reports what happened, which IPs and
accounts were involved and how sure it is. Every finding in the JSON report quotes the log lines it is
based on.

It supports these log types:

| Log | Examples | What it looks for |
|---|---|---|
| Syslog | `/var/log/auth.log`, `/var/log/secure` | SSH brute force, a login after failures, sudo abuse, service account escalation, off-hours logins, unknown IPs, crashes |
| Web access (Apache/Nginx combined or common) | `access.log`, `ssl_access_log` | SQL injection, XSS, path traversal, command injection, scanners, web shells, exposure of `.env`/`.git`, large downloads, login brute force, 5xx bursts |
| Application logs | `2026-11-17 10:00:01,123 ERROR ...` | errors and exceptions, with their stack traces |
| JSON lines | one JSON object per line | the same as application logs |

Every log type is also checked for event rate spikes and for sources with far more events than the others.

mazlog needs Python 3.11 or later and no other package.

## Install

```bash
uv venv && uv pip install -e .        # or: python -m venv .venv && .venv/bin/pip install -e .
```

## Analyze a log

```bash
mazlog analyze /var/log/auth.log
mazlog analyze ssl_access_log --json report.json
zcat access.log.2.gz | mazlog analyze - --name access.log
```

Standard input is copied to a temporary file first, because the log is read more than once.

Sample output:

```
access.log: 1 incident(s) detected, 5 not detected (--all lists them)

INC-001  HIGH  2026-11-17T14:02:00+00:00 .. 2026-11-17T14:25:46+00:00  192.0.2.77
  web_login_brute_force: 6 refused web login(s) from 192.0.2.77 on /api/auth/login (peak 6 in 60s), followed by 1 successful login(s).
  web_sensitive_file: 2 successful download(s) of sensitive path(s) by 192.0.2.77 (94.2 MB): /.env, /storage/logs/laravel.log.
  web_sql_injection: 2 request(s) from 192.0.2.77 carrying SQL Injection payloads; HTTP [200]: server answered with success.
  ...
```

- Each incident shows its id, severity, time window, the IPs and accounts involved, and one line per
  finding: the rule and what happened.
- An incident is **detected** when its severity is HIGH or CRITICAL and the Verifier did not reject any of
  its findings. Only detected incidents are listed; `--all` lists the others too.
- The evidence, the log lines each finding is based on, is in the JSON report.

| Option | Effect |
|---|---|
| `--json FILE` | write the full report as JSON |
| `--ecs FILE` | write one JSON line per finding, with Elastic Common Schema fields |
| `--navigator FILE` | write a MITRE ATT&CK Navigator layer |
| `--min-level LEVEL` | show and write only findings of this severity or higher: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `--from TIME`, `--to TIME` | analyze only the events inside this time window |
| `--set PATH=VALUE` | override a setting for this run only (repeatable) |
| `--all` | list every incident, not only detected ones |
| `-q` | print nothing |
| `--fail-on-incident` | exit with 1 when an incident is detected (for cron or CI) |
| `--trace` | print every agent message to stderr, and add the messages and the settings to the JSON report |

Exit codes:
- 0: the command finished;
- 1: an incident was detected (only with `--fail-on-incident`), or a case of `mazlog rules test` failed;
- 2: bad input or configuration.

Example for a nightly job:

```bash
mazlog analyze /var/log/auth.log --json /srv/reports/auth-$(date +%F).json --fail-on-incident > /tmp/mazlog.txt \
  || mail -s "mazlog: incident on $(hostname)" secops@example.org < /tmp/mazlog.txt
```

### Output formats

`FILE` can be `-` in one of the three options: that output goes to standard output and the terminal report
is not printed.

- `--json FILE`: the full report.
  - `run`: file name, log type, line count, time of the first and last event, and the filters used.
  - `summary`: counts of events, findings, incidents and Verifier outcomes.
  - `incidents`: each with its findings, and each finding with its evidence lines (line number and text).
  - `audit`: what the Verifier checked and changed for every finding.
  - `narrative`: the LLM summary, when enabled.
  - `config`, `trace`: the settings in effect and the messages the agents exchanged, only with `--trace`.
- `--ecs FILE`: one JSON object per line and per finding, for Elastic or OpenSearch.
  - `@timestamp`, `event.start`, `event.end`: first and last event of the finding.
  - `event.kind` is `alert`; `event.severity` is 1 (LOW) to 4 (CRITICAL).
  - `rule.id`, `rule.name`, `message`, `log.file.path`.
  - `threat.framework`, `threat.technique.id`/`name`/`reference`, and `threat.technique.subtechnique.*` for
    sub-techniques such as T1110.001.
  - `source.ip` and `user.name` when the finding has exactly one; `related.ip` and `related.user` list all.
  - `url.path` when every evidence line requests the same path.
  - `mazlog.incident_id`, `mazlog.incident_detected`, `mazlog.finding_id`, `mazlog.tier`, `mazlog.confidence`.
- `--navigator FILE`: a layer for the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
  (layer format 4.5, domain `enterprise-attack`). Each technique found is scored by the highest severity of
  its findings, 1 (LOW) to 4 (CRITICAL), and its comment names the rules.

```bash
mazlog analyze access.log -q --ecs findings.ndjson --navigator layer.json
mazlog analyze access.log --min-level HIGH --ecs -        # ECS lines on standard output
```

### Filters

- `--min-level LEVEL` removes the findings below that severity, and the incidents left without a finding,
  from the terminal report and from every written file. An incident that loses findings keeps its id.
  The `audit` section of the JSON report still covers every finding. `--fail-on-incident` counts only the
  incidents that remain.
- `--from TIME` and `--to TIME` restrict the analysis to the events inside the window; both bounds are
  inclusive. Events outside it are not analyzed at all, so thresholds and statistics see only the window.
  - `TIME` is ISO 8601: `2026-11-17`, `2026-11-17T14:00` or `2026-11-17T14:00:00+01:00`. A date alone means
    00:00 of that day.
  - A time without a UTC offset is compared with the time as written in the log. A time with an offset
    (or `Z`) is compared as an instant; log times without an offset are then read as UTC.
    Give both bounds in the same form.
  - A line without a time of its own, such as a stack-trace line, follows the line before it.
  - Evidence keeps the line numbers of the original file.
  - The window is applied to a temporary copy of the log, which needs as much disk space as the log.

## Explain a line

`mazlog explain` shows how mazlog reads single lines: the log type, the fields parsed from the line, and
the rules of that log type. Give the lines as arguments, with `--file FILE`, or on standard input.

```
$ mazlog explain 'Nov 17 02:10:05 web01 sshd[4242]: Failed password for invalid user admin from 203.0.113.45 port 4022 ssh2'
line 1: Nov 17 02:10:05 web01 sshd[4242]: Failed password for invalid user admin from 203.0.113.45 port 4022 ssh2
  log type: syslog
  event: auth_failure
  time: 2026-11-17T02:10:05
  severity: WARN
  source_ip: 203.0.113.45
  user: admin
  rules:
    syslog_ssh_brute_force: needs more events: a failed SSH login; the rule needs 5 failed SSH logins from one IP within 60s
    syslog_sudo_after_failures: needs more events: a failed authentication; the rule needs 3 by one user, then a successful sudo within 300s
    any_rate_spike: needs more events: the rule compares the number of events per 60s window across the log
    any_source_outlier: needs more events: the rule compares the number of events per source IP across the log
    no match: syslog_service_account_escalation, syslog_off_hours_login, syslog_unknown_ip_login, syslog_process_crash
```

- Each line is taken on its own, with the settings in effect (`--set` works as in `analyze`).
- `match`: a rule that decides on one event matched the line; the outcome tier, severity and description
  follow.
- `needs more events`: the rule counts this line, but it needs a threshold, a sequence or statistics over
  more events. `mazlog explain` never reports such a rule as a match; run `mazlog analyze` on the log.
- `no match`: the other enabled rules of that log type. `disabled`: rules switched off in the settings.

## Configure

Settings are read from `./mazlog.config.json` if it exists, or from the file given with `--config FILE`.
The file holds only the settings that differ from the defaults; `mazlog config set` writes it that way.
A key that is not a setting is named in a warning and ignored. An invalid value stops mazlog.

```bash
mazlog config list                     # every setting: value, default if changed, description
mazlog config list brute_force         # filter
mazlog config get rules.web_login_brute_force.threshold
mazlog config set rules.web_login_brute_force.threshold=10 rules.syslog_off_hours_login.start=07:00
mazlog config set 'rules.syslog_unknown_ip_login.allowlist=["10.0.0.0/8","192.168.0.0/16"]'
mazlog config set rules.web_scan_404.enabled=false
mazlog config show                     # all settings in effect, as JSON
mazlog config init                     # create an empty config file
```

Values can be written as JSON (numbers, `true`/`false`, lists) or as plain text. Invalid values are refused
with a message, for example a threshold of 0, an invalid CIDR, a regex that doesn't compile, or business
hours that end before they start.

Each rule has `rules.<rule-id>.enabled` and one setting per parameter, `rules.<rule-id>.<parameter>`.

The settings you will most likely tune:

| Setting | Default | Meaning |
|---|---|---|
| `rules.syslog_ssh_brute_force.threshold` / `.window_s` | 5 / 60 | SSH failures from one IP that count as brute force |
| `rules.web_login_brute_force.threshold` / `.window_s` | 5 / 60 | the same for refused web logins |
| `rules.syslog_off_hours_login.start` / `.end` / `.weekdays` | 08:00 / 18:00 / Mon–Fri | business hours |
| `rules.syslog_unknown_ip_login.allowlist` | empty (rule inactive) | networks that count as known |
| `rules.web_sensitive_file.patterns` | `.env`, `.git/`, `*.sql`, ... | paths that must never be served |
| `rules.any_rate_spike.z_threshold` / `rules.any_source_outlier.z_threshold` | 3.0 | how unusual a window or a source must be |
| `relator.correlation_window_s` | 600 | findings closer than this, sharing an IP or user, form one incident |
| `coordinator.max_file_mb` | 10240 | largest accepted file; it may be larger than the memory of the machine |
| `normalizer.workers` | 0 | processes that parse a log of more than 100,000 lines: 0 = one per CPU, at most 8; 1 = none |

## Rules

Every detection is a rule with a stable id. Each finding in a report names its rule in the `rule` field.

```bash
mazlog rules list                      # id, title, level, enabled, ATT&CK tags
mazlog rules list brute_force          # filter on any column
mazlog rules show web_sql_injection    # the rule file and the rule's settings in effect
mazlog rules test                      # run the fixtures of every rule
mazlog rules test web_sql_injection    # of one rule
```

A rule is one TOML file, `src/mazlog/rules/<logsource>/<id>.toml`, where the logsource is `syslog`, `web`,
`app`, or `any` for rules that work on every log type; the id starts with the logsource.

| Log source | Rules |
|---|---|
| syslog | `syslog_ssh_brute_force`, `syslog_sudo_after_failures`, `syslog_service_account_escalation`, `syslog_off_hours_login`, `syslog_unknown_ip_login`, `syslog_process_crash` |
| web | `web_scan_404`, `web_scanner_user_agent`, `web_sql_injection`, `web_xss`, `web_path_traversal`, `web_command_injection`, `web_sensitive_file`, `web_shell`, `web_large_response`, `web_login_brute_force`, `web_error_burst`, `web_server_error` |
| app | `app_exception` |
| any | `any_rate_spike`, `any_source_outlier` |

A rule file:

```toml
id = "web_scan_404"
title = "Web scanning (404 burst)"
status = "stable"                      # stable | test | experimental
description = "Many 404 responses for one IP: content discovery or scanning without a clear payload."
level = "medium"                       # the highest severity the rule assigns
tags = ["attack.reconnaissance", "attack.t1595.003"]              # MITRE ATT&CK tactic and technique
references = [
    "Le et al., iCMR 2026, arXiv:2611.10612, Fig. 9-b",
    "https://attack.mitre.org/techniques/T1595/003/",
]
logsource = "web"
falsepositives = ["Crawlers following broken links"]

[detection]
detector = "http_404_burst"            # the detector that implements the rule
threshold = 20                         # default value of each parameter of that detector
window_s = 60
```

`tags`, `references` and `falsepositives` are optional. The builtin rules reference the ATT&CK page of each
technique in their tags. The detectors are in `src/mazlog/detectors/`; each
declares its parameters with their type and range. The rule file sets their defaults and the configuration
overrides them:

```bash
mazlog config list web_scan_404                    # the rule's settings
mazlog config set rules.web_scan_404.threshold=40  # saved to mazlog.config.json
mazlog analyze access.log --set rules.web_scan_404.threshold=40     # this run only
```

### Your own rules

Put rule files in `rules.d/` next to the config file: `./rules.d/` by default, or `/etc/mazlog/rules.d/`
with `--config /etc/mazlog/mazlog.config.json`. They use the same format and the builtin detectors.

- The file is named `<id>.toml` and the id starts with its logsource, e.g. `rules.d/web_template_injection.toml`.
- A file whose id is a builtin rule's id replaces that rule. To change more than a parameter of a builtin
  rule, copy its file from `src/mazlog/rules/` into `rules.d/` and edit the copy.
- Your rules get settings like the builtin ones (`rules.<id>.enabled`, `rules.<id>.<parameter>`) and appear
  in `mazlog config list`.
- An invalid file stops mazlog with the file name and the reason.

```toml
# rules.d/web_template_injection.toml
id = "web_template_injection"
title = "Web template injection"
status = "experimental"
description = "Template expressions in the request target."
level = "high"
tags = ["attack.initial_access", "attack.t1190"]
logsource = "web"

[detection]
detector = "url_payload"
category = "Template Injection"
blocked_statuses = [403, 406, 429, 444]
patterns = ['\{\{.*\}\}', '\$\{.*\}']
```

### Rule fixtures

A fixture is a log with the findings the rule must produce on it. The fixtures of a rule are in a directory
named after its id, with two files per case:

```
<rule-id>/<case>.log     the log to analyze
<rule-id>/<case>.json    {"config": {...}, "findings": [...]}
```

- The log is analyzed with the default settings plus the case's `config`. Your config file is not used, so
  a case gives the same result on every machine.
- Each entry of `findings` holds `category`, `tier`, `severity`, `confidence`, `mitre`, `entities` and
  `evidence_lines` (line numbers). A case passes when the rule's findings equal the list; an empty list
  means the rule must stay silent.
- `mazlog rules test` looks for the `<rule-id>/` directory in `rules.d/` next to the config file, then in
  `./tests/rules/`, which holds the fixtures of the builtin rules in a checkout of this repository. They
  are not installed with the package. `--fixtures DIR` looks in `DIR` only.

Fixtures of your own rule go next to it:

```
rules.d/web_template_injection.toml
rules.d/web_template_injection/expression.log
rules.d/web_template_injection/expression.json
```

```
$ mazlog rules test web_template_injection
web_template_injection  (rules.d/web_template_injection)
  pass  expression
1 case(s) for 1 rule(s): 1 passed, 0 failed
```

## How it works

Six agents run concurrently. They talk only through FIPA-ACL messages on an asyncio bus. A message has the
ACL parameters performative (`REQUEST`, `INFORM` or `FAILURE`), sender, receiver, content, language (`json`),
ontology (`mazlog-log-analysis`), protocol, conversation id, reply-with and in-reply-to. One analysis is one
conversation; the Coordinator's requests to the Normalizer follow the `fipa-request` protocol.

The Coordinator sends the log to the Normalizer in blocks, twice. In the first round the Normalizer builds a
profile of the whole log (events per time window and per source, response sizes) and sends it to the
detectors. In the second round it sends the events, and each rule reads them once, keeping counters, time
windows and its first evidence lines instead of the events.

| Agent | Role | Corresponds to |
|---|---|---|
| 1. Coordinator | validates input, detects the log type, reads the file block by block and sends each block | Hmimou Task Dispatcher, Le Log Segmenter |
| 2. Normalizer | parses lines into events (ISO 8601 time, severity, IP, user, line number), profiles the log | Le Header/Body/Tail Formatters |
| 3. Signature Detector | runs the rules: known attacks and errors, mapped to MITRE ATT&CK | Hmimou Suricata/RegEx stage, Le Forensic Security Analysis |
| 4. Anomaly Detector | runs the statistical rules: z-scores over time windows and sources | Hmimou Fig. 4 |
| 5. Verifier | checks evidence word for word, caps confidence, enforces domain isolation, aligns severity | Le Hallucination Guard |
| 6. Relator | correlates findings by entity and time into incidents, decides which are detected, builds the report | Hmimou Contextual Recommendation, Le Aggregator + Reporting |

Use from Python:

```python
from pathlib import Path
from mazlog.pipeline import analyze_sync

cfg = {"rules": {"syslog_ssh_brute_force": {"threshold": 10}}}
report = analyze_sync(Path("auth.log"), cfg=cfg)
for inc in report["incidents"]:
    print(inc["id"], inc["severity"], inc["incident_detected"], inc["entities"])
```

The log is a `Path`, or its content as `bytes` or `str`.

`analyze()`, the async version, also accepts an `observer` callback that receives every agent message as it
is sent. `mazlog.report.to_json(report)` gives the report as `--json` writes it. To use your own rules from Python, call `mazlog.config.use_rules("rules.d")` first.

### Confidence and detection

Every finding has an outcome tier and a confidence. The tiers and the Verifier's checks follow Le et al.
(Fig. 9-b and Fig. 13); the limits are the `verifier.*` settings.

| Tier | Meaning | Confidence |
|---|---|---|
| CONFIRMED | the attack succeeded, e.g. HTTP 200 after an SQL injection | above 95% |
| CONTAINED | the attack was blocked or failed | at most 92% |
| SUSPICIOUS | scanning or unusual behaviour without a clear outcome | 60–84% |
| LOW | inconclusive | below 60% |

The Verifier checks every finding before it reaches the report:

- the evidence must match the log character for character, otherwise the finding is rejected;
- a finding with a single evidence line is capped at 95%, and no finding reaches 100%;
- an agent may only report on its own domain;
- CRITICAL requires evidence of a crash, data corruption or an outage.

An incident is detected when its severity is HIGH or CRITICAL and none of its findings was rejected.

### Speed and memory

Measured on a 16-core laptop with Python 3.12 (`bench/bench.py`): time and peak memory of `mazlog analyze`,
for the main process and for all processes together.

| Log | Lines | Size | Time | Memory (main / all) | With `normalizer.workers=1` |
|---|---|---|---|---|---|
| AIT V1.1 Apache access log | 148,534 | 36 MB | 1.5 s | 45 / 179 MB | 2.5 s, 55 MB |
| Loghub SSH.log | 655,146 | 70 MB | 5.1 s | 195 / 357 MB | 10.9 s, 167 MB |

- The file is never loaded as a whole. Memory depends on the block size (at most 50,000 lines), on the
  number of distinct IPs, paths and response sizes, and on the evidence lines of the findings, not on the
  number of lines. The AIT log repeated 40 times (5.9 million lines, 1.4 GB) takes 17 s and 320 MB in the
  main process, about 1 GB with the 8 workers. The Verifier and the report read original lines back from
  the file.
- A log up to 100,000 lines is parsed once in the main process. A larger one is parsed in both rounds by
  worker processes (`normalizer.workers`), which pass on only the events that a rule uses.
- Rules that depend on the order of events get them sorted by time. Lines that are out of order are held
  back until no earlier one can follow, so a log whose timestamps jump back far needs more memory: for
  example a syslog file that runs from December into January, which has no year and is read as one year.
- The file must not change during the analysis.

### LLM narrative

Set `relator.llm.enabled=true` to have a local Ollama model summarize the verified findings. The summary is
written to the JSON report as `narrative`, not to the terminal. If the model is unreachable, `llm_error`
says so and the report is otherwise unchanged.

## Development

```bash
uv pip install -e '.[dev]'
.venv/bin/python -m pytest              # unit, rule, golden and end-to-end tests
.venv/bin/python tests/scenarios.py     # precision / recall / F1 on the synthetic scenarios
.venv/bin/python tests/real_datasets.py # scores on the public datasets in datasets/, when present
```

```
src/mazlog/
  cli.py  config.py  pipeline.py    command line, settings, one analysis run
  bus.py                            ACL messages and the message bus
  agents/                           the six agents
  source.py                         the log file, read in blocks and by line number
  parsers.py  events.py             log lines -> events
  profile.py                        what rules need to know about the whole log
  rules/<logsource>/<id>.toml       the rules
  detectors/                        the Python logic the rules select
  governance.py                     confidence tiers and the Verifier's audit
  report.py  formats.py             the terminal and JSON reports; ECS lines and the Navigator layer
  timewindow.py                     the --from / --to filter
  explain.py  ruletest.py           mazlog explain; the rule fixtures behind mazlog rules test
tests/
  rules/<rule-id>/<case>.log, .json one fixture directory per rule
  golden/                           expected results of the synthetic scenarios
bench/bench.py                      time and peak memory on the public datasets
```

- **Rule tests.** `tests/rules/` holds the fixtures of the builtin rules (see Rule fixtures). The test suite
  and `mazlog rules test` run them. Every rule needs a case where it fires and one where it stays silent.
- **Golden tests.** `tests/test_golden.py` compares the detection results on the synthetic scenarios with
  `tests/golden/*.json`, and on the AIT V2 logs with a local, git-ignored golden when the dataset is present.
- After an intended change, review the difference and regenerate both with
  `MAZLOG_UPDATE_GOLDEN=1 .venv/bin/python -m pytest`.

`tests/scenarios.py` generates synthetic logs with ground truth: SSH compromise, web attack, application
errors, and a benign log. It scores mazlog against them with the metrics of Hmimou Table 4.

`web-demo/` is a browser demo that shows the agents exchanging messages live; see `web-demo/README.md`.

## References

- Y. Hmimou, M. Tabaa, A. Khiat, Z. Hidila. A Multi-Agent System for Cybersecurity Threat Detection and
  Correlation Using Large Language Models. IEEE Access 13, 2025. doi:10.1109/ACCESS.2025.3602681
- N.-S. Le, H.-H. Mac Nguyen, N. H. Tran. An Agentic Multi-Agent Framework for System Log Anomaly Detection.
  iCMR 2026. arXiv:2611.10612

Both papers are in `papers/`.
