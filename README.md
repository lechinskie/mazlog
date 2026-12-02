# mazlog

A multi-agent security log analyzer. Give it a log file, or the logs of one server together. It reports
the incidents: what happened and in which order, which IPs and accounts were involved and how sure it is.
Every finding in the JSON report quotes the log lines it is based on.

It supports these log types:

| Log | Examples | What it looks for |
|---|---|---|
| Syslog | `/var/log/auth.log`, `/var/log/secure` | SSH and mail/FTP brute force, password spraying, a login after failures, sudo abuse, service account escalation, new accounts, privileged group and password changes, off-hours logins, unknown IPs, crashes |
| Web access (Apache/Nginx combined or common) | `access.log`, `ssl_access_log` | SQL injection, XSS, path traversal, command and code injection, file inclusion, template and JNDI injection, scanners, web shells, exposure of `.env`/`.git`, large downloads, login brute force, 5xx bursts |
| Application logs | `2026-11-17 10:00:01,123 ERROR ...` | errors and exceptions, with their stack traces |
| JSON lines | one JSON object per line | the same as application logs |

Every log type is also checked for event rate spikes and for sources with far more events than the others.
Web logs are also checked for sources that behave unlike the rest of the log, by a model trained on the log
itself (see [Behaviour outliers](#behaviour-outliers)).

mazlog needs Python 3.11 or later and no other package.

## Install

```bash
uv venv && uv pip install -e .        # or: python -m venv .venv && .venv/bin/pip install -e .
```

## Analyze logs

```bash
mazlog analyze /var/log/auth.log
mazlog analyze access.log.2.gz                     # gzip-compressed logs are read directly
mazlog analyze /var/log/apache2/ auth.log          # several files; a directory means every log file in it
mazlog analyze access.log --correlate auth.log     # the logs of one server, as one report
mazlog analyze ssl_access_log --json -o report.json
zcat access.log.*.gz | mazlog analyze - --name access.log
```

- Each file is analyzed on its own; with several files, the terminal report ends with the total.
  With `--correlate`, the logs are reported together: see [Logs of one server](#logs-of-one-server).
- In a directory, mazlog takes the files whose extension is accepted (`coordinator.allowed_extensions`,
  also when compressed with gzip), in every subdirectory, and skips hidden files.
- Standard input is copied to a temporary file first, because the log is read more than once; a gzip file
  is decompressed to one.
- On a terminal, a progress line shows on stderr while a large file is analyzed.

Sample output:

```
access.log: 1 incident, other activity in 5 groups (--all lists them)

INC-001  HIGH  2026-11-17 14:02:00 .. 14:25:46 UTC
  who:  192.0.2.77

  14:02:00  Credential Access
    web_login_brute_force: 6 refused web logins from 192.0.2.77 on /api/auth/login (peak 6 in 60s), followed by 1 successful login.
  14:05:00  Credential Access
    web_sensitive_file: 2 successful requests by 192.0.2.77 for 2 paths (94.2 MB): /.env, /storage/logs/laravel.log.
  14:25:31  Initial Access
    web_sql_injection: 2 requests from 192.0.2.77 carrying SQL Injection payloads; HTTP [200]: server answered with success.
  ...
```

- Findings that share an IP or an account and are close in time form a group. A group is an **incident**
  when its severity is HIGH or CRITICAL and the Verifier rejected none of its findings. The other groups
  are **other activity**, such as a scan that found nothing; `--all` lists them too.
- An incident shows its id, severity, time span, and the IPs and accounts involved. Then its findings in
  the order they happened, each with its time, the stage of the attack (the MITRE ATT&CK tactic of the
  rule) and, on the next line, the rule and what happened.
- Every time is in UTC. See [Times](#times).
- The evidence, the log lines each finding is based on, is in the JSON report.

| Option | Effect |
|---|---|
| `--json`, `--ecs`, `--navigator` | print that format instead of the terminal report (one of them) |
| `-o FILE`, `--output FILE` | write what would be printed to FILE instead |
| `--min-level LEVEL` | show and write only findings of this severity or higher: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` |
| `--from TIME`, `--to TIME` | analyze only the events inside this time window |
| `--set PATH=VALUE` | override a setting for this run only (repeatable) |
| `--name NAME` | the file name to report, e.g. with standard input (one input only) |
| `--correlate PATH ...` | more logs of the same server; all the logs are analyzed and reported together |
| `-a`, `--all` | also list the other activity |
| `-q`, `--quiet` | no terminal report and no progress line (use with the exit code) |
| `--fail-on LEVEL` | exit with 1 when there is an incident of this severity or higher (for cron or CI) |
| `--fail-on-incident` | exit with 1 when there is any incident (same as `--fail-on LOW`) |
| `--trace` | print every agent message to stderr, and add the messages and the settings to the JSON report |

Options common to every command, before or after it:

| Option | Effect |
|---|---|
| `--config FILE` | the configuration file (see [Configure](#configure)) |
| `--color WHEN` | `auto` (default: colours on a terminal, unless `NO_COLOR` is set or `TERM=dumb`), `always` or `never` |
| `-h`, `--help` | the command's options and examples |

Exit codes:
- 0: the command finished;
- 1: there is an incident at or above `--fail-on`, or a case of `mazlog rules test` failed;
- 2: bad input or configuration. With several files, a file that cannot be read is reported and skipped,
  the others are analyzed, and the exit code is 2.

Errors go to stderr as `mazlog: error: ...`, followed by a `hint:` line when there is a likely fix (such as a
close command, rule or setting name).

Example for a nightly job:

```bash
mazlog analyze /var/log/auth.log --json -o /srv/reports/auth-$(date +%F).json
mazlog analyze /var/log/auth.log --fail-on HIGH > /tmp/mazlog.txt \
  || mail -s "mazlog: incident on $(hostname)" secops@example.org < /tmp/mazlog.txt
```

### Logs of one server

An attack usually leaves traces in more than one log: the web shell in the access log, the privilege
escalation in `auth.log`. `--correlate` analyzes the logs together and reports each incident once, with
what every log shows of it.

```
$ mazlog analyze access.log --correlate auth.log
2 logs (access.log, auth.log): 1 incident, other activity in 2 groups (--all lists them)

INC-001  HIGH  2022-01-24 03:57:01 .. 04:38:06 UTC
  who:  172.19.131.174, jhall, www-data
  logs: access.log, auth.log

  03:57:01  access.log  Reconnaissance
    web_scan_404: 7619 HTTP 404 responses for 172.19.131.174 (peak 7613 in 60s): content discovery / scanning without a clear payload.
  03:58:23  access.log  Persistence
    web_shell: 33 successful requests by 172.19.131.174 to the script /wp-content/uploads/2022/01/ekmkimzkps-1642996700.9285.php, ...
  04:37:40  auth.log    Privilege Escalation
    syslog_service_account_escalation: Service account 'www-data' switched (su) to 'jhall'; then 'jhall' ran 2 sudo commands as ['root']: list; /bin/cat /etc/shadow.
```

- Give every log after `--correlate`, or some before it: `mazlog analyze access.log --correlate auth.log syslog`.
  The logs must be of the same server. A directory means every log file in it.
- Findings of different logs belong together when they share an IP or an account and are at most
  `relator.correlation_window_s` apart, as inside one log.
- A request and the process it starts on the server share neither, so there is one more link: a web
  shell or an injected command that worked, then an account of the web server (`relator.web_accounts`:
  `www-data`, `apache`, `nginx`, ...) acting in a system log. The activity must start during the requests
  or at most `relator.session_timeout_s` (125 s) after them. When several clients ran code, it goes to
  the one whose requests came last before it, or to all those whose requests were still going on then.
- The logs must agree on the time. Set `normalizer.timezone` when some of them write local time; mazlog
  warns when logs of different kinds are far apart in time. See [Times](#times).
- Classic syslog lines have no year. Unless `normalizer.default_year` is set, mazlog takes the year the
  other logs write.
- `--json`, `--ecs` and `--navigator` give one report for all the logs. In the JSON report `run.logs` lists
  the logs, every finding and audit record has a `log` field, and the evidence line numbers are those of
  that log.

The groups follow Valeur et al., "A Comprehensive Approach to Intrusion Detection Alert Correlation"
(IEEE TDSC, 2004): findings with the same source or target that are close in time form an attack thread,
and a network alert followed by a host alert on the same service forms an attack session. The incident
criteria follow NIST SP 800-61r3, where an incident is declared when adverse events meet defined criteria.

### Times

- Every time in a report is in UTC.
- A log time written with a UTC offset (access logs, ISO 8601 times with `Z` or `+01:00`) is converted.
- A log time written without one (classic syslog, most application logs) is read in
  `normalizer.timezone`: `UTC` by default, an IANA name such as `America/Sao_Paulo`, or a fixed offset
  such as `-03:00`.
- The business hours of `syslog_off_hours_login` are compared with the time as written in the log.

```bash
mazlog analyze access.log --correlate auth.log --set normalizer.timezone=America/Sao_Paulo
mazlog config set normalizer.timezone=America/Sao_Paulo      # for every run
```

### Output formats

With several files, `--json` gives `{"summary": ..., "reports": [...]}`: the totals, then the report of each
file as described below. The ECS lines of all files follow each other, and one Navigator layer covers them all.

- `--json`: the full report.
  - `run`: file name, log type, line count, time of the first and last event, and the filters used.
  - `summary`: counts of events, findings, incidents, groups of other activity and Verifier outcomes.
  - `incidents`: each with its findings in time order, and each finding with its rule, ATT&CK techniques
    and tactics, and evidence lines (line number and text).
  - `other_activity`: the groups of findings that are not an incident, in the same form.
  - `audit`: what the Verifier checked and changed for every finding.
  - `config`, `trace`: the settings in effect and the messages the agents exchanged, only with `--trace`.
- `--ecs`: one JSON object per line and per finding, for Elastic or OpenSearch.
  - `@timestamp`, `event.start`, `event.end`: first and last event of the finding.
  - `event.kind` is `alert`; `event.severity` is 1 (LOW) to 4 (CRITICAL).
  - `rule.id`, `rule.name`, `message`, `log.file.path`.
  - `threat.framework`, `threat.tactic.id`/`name`, `threat.technique.id`/`name`/`reference`, and
    `threat.technique.subtechnique.*` for sub-techniques such as T1110.001.
  - `source.ip` and `user.name` when the finding has exactly one; `related.ip` and `related.user` list all.
  - `url.path` when every evidence line requests the same path.
  - `mazlog.incident_id`, or `mazlog.activity_id` for a finding of other activity; `mazlog.finding_id`,
    `mazlog.tier`, `mazlog.confidence`.
- `--navigator`: a layer for the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
  (layer format 4.5, domain `enterprise-attack`). Each technique found is scored by the highest severity of
  its findings, 1 (LOW) to 4 (CRITICAL), and its comment names the rules.

```bash
mazlog analyze access.log --ecs -o findings.ndjson
mazlog analyze access.log --navigator -o layer.json
mazlog analyze access.log --min-level HIGH --ecs          # ECS lines on standard output
```

### Filters

- `--min-level LEVEL` removes the findings below that severity, and the incidents and other groups left
  without a finding, from the terminal report and from every written file. An incident that loses
  findings keeps its id.
  The `audit` section of the JSON report still covers every finding. `--fail-on` counts only the incidents
  that remain.
- `--from TIME` and `--to TIME` restrict the analysis to the events inside the window; both bounds are
  inclusive. Events outside it are not analyzed at all, so thresholds and statistics see only the window.
  - `TIME` is ISO 8601: `2026-11-17`, `2026-11-17T14:00` or `2026-11-17T14:00:00+01:00`. A date alone means
    00:00 of that day.
  - A time without a UTC offset is a time of `normalizer.timezone`, like the log times written without
    one. See [Times](#times).
  - A line without a time of its own, such as a stack-trace line, follows the line before it.
  - Evidence keeps the line numbers of the original file.
  - The window is applied to a temporary copy of the log, which needs as much disk space as the log.

## Explain a line

`mazlog explain` shows how mazlog reads single lines: the log type, the fields parsed from the line, and
the rules of that log type. Give the lines as arguments, with `-i FILE` (`--input`), or on standard input.

```
$ mazlog explain 'Nov 17 02:10:05 web01 sshd[4242]: Failed password for invalid user admin from 203.0.113.45 port 4022 ssh2'
line 1: Nov 17 02:10:05 web01 sshd[4242]: Failed password for invalid user admin from 203.0.113.45 port 4022 ssh2
  log type: syslog
  event: auth_failure
  time: 2026-11-17T02:10:05+00:00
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
mazlog config list brute_force         # filter; --json for scripts
mazlog config get rules.web_login_brute_force.threshold
mazlog config set rules.web_login_brute_force.threshold=10 rules.syslog_off_hours_login.start=07:00
mazlog config set 'rules.syslog_unknown_ip_login.allowlist=["10.0.0.0/8","192.168.0.0/16"]'
mazlog config set rules.web_scan_404.enabled=false
mazlog config show                     # all settings in effect, as JSON
mazlog config init                     # create an empty config file (-f resets an existing one)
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
| `rules.web_behaviour_outlier.score_threshold` / `.window_s` / `.min_events` | 0.7 / 300 / 10 | how unusual the requests of a source in a time window must be, the length of the window and the requests a source needs in it |
| `relator.correlation_window_s` | 600 | findings closer than this, sharing an IP or user, belong together |
| `relator.session_timeout_s` / `relator.web_accounts` | 125 / `www-data`, `apache`, ... | with `--correlate`: how long after a web shell request the activity of a web server account still belongs to it, and which accounts those are |
| `normalizer.timezone` | UTC | the zone of log times written without a UTC offset |
| `coordinator.max_file_mb` | 10240 | largest accepted file; it may be larger than the memory of the machine |
| `normalizer.workers` | 0 | processes that parse a log of more than 100,000 lines: 0 = one per CPU, at most 8; 1 = none |

## Rules

Every detection is a rule with a stable id. Each finding in a report names its rule in the `rule` field.

```bash
mazlog rules list                      # id, title, level, enabled, ATT&CK tags
mazlog rules list brute_force          # filter on any column
mazlog rules list --min-level HIGH     # rules of this level or higher; --json for scripts
mazlog rules show web_sql_injection    # the rule file and the rule's settings in effect
mazlog rules test                      # run the fixtures of every rule
mazlog rules test web_sql_injection    # of one rule
```

A rule is one TOML file, `src/mazlog/rules/<logsource>/<id>.toml`, where the logsource is `syslog`, `web`,
`app`, or `any` for rules that work on every log type; the id starts with the logsource.

| Log source | Rules |
|---|---|
| syslog | `syslog_ssh_brute_force`, `syslog_service_brute_force`, `syslog_sudo_after_failures`, `syslog_service_account_escalation`, `syslog_account_created`, `syslog_privileged_group_add`, `syslog_password_change`, `syslog_off_hours_login`, `syslog_unknown_ip_login`, `syslog_process_crash` |
| web | `web_scan_404`, `web_scanner_user_agent`, `web_sql_injection`, `web_xss`, `web_path_traversal`, `web_command_injection`, `web_file_inclusion`, `web_code_injection`, `web_template_injection`, `web_jndi_injection`, `web_sensitive_file`, `web_shell`, `web_shell_known_name`, `web_large_response`, `web_login_brute_force`, `web_error_burst`, `web_server_error`, `web_behaviour_outlier` |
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

`tags`, `references` and `falsepositives` are optional. A tag names an ATT&CK technique (`attack.t1190`) or
tactic (`attack.initial_access`); any other tag is an error. The builtin rules reference the ATT&CK page of each
technique in their tags and, where one exists, the OWASP Core Rule Set file or the Sigma rule that detects the
same attack. The first tactic in the tags is the stage shown for the rule's
findings in the terminal report. The rules that report faults instead of attacks (`web_server_error`, `app_exception`,
`syslog_process_crash`) have no technique. The detectors are in `src/mazlog/detectors/`; each
declares its parameters with their type and range. The rule file sets their defaults and the configuration
overrides them:

```bash
mazlog config list web_scan_404                    # the rule's settings
mazlog config set rules.web_scan_404.threshold=40  # saved to mazlog.config.json
mazlog analyze access.log --set rules.web_scan_404.threshold=40     # this run only
```

### Behaviour outliers

`web_behaviour_outlier` is the one rule that learns. It trains an Isolation Forest (Liu, Ting and Zhou,
"Isolation Forest", IEEE ICDM 2008) on the log being analyzed and needs no labeled data.

- A sample is one source IP in one time window of 300 seconds with at least 10 requests. It is described by
  nine numbers: the requests, the distinct paths, the share of the most requested path, the shares of POST,
  of 4xx and of 5xx answers and of requests with a query string, the response size and the user agents.
- The forest separates the samples with random splits. A sample that few splits separate from the others
  differs from the rest of the log and gets a score close to 1; around 0.5 or below is ordinary.
- A score of 0.7 or more is a finding. It names the three numbers furthest from the median of the log, for
  example `100% of the requests for one path (median 17%), 2 distinct paths (median 16)`.
- A log with fewer than 256 samples is not scored: with few samples every window looks unusual.
- The trees are random, with a fixed seed, so a log always gives the same findings.

What it does not do:

- It says that a source is unusual, not that it is hostile. Its findings are SUSPICIOUS and MEDIUM, so
  they never make an incident on their own. They add a step to an incident that other rules raised, or
  they are other activity.
- On the two AIT V1.1 web logs it finds the Hydra password guessing that no other rule reports in one of
  them, and also reports 8 windows of ordinary use (a busy user, the internal requests of Apache). The
  threshold was chosen on these logs.
- On a log of 148,000 lines it adds about a second and 90 MB. The memory grows with the number of
  sources, windows and distinct paths.

### Your own rules

Put rule files in `rules.d/` next to the config file: `./rules.d/` by default, or `/etc/mazlog/rules.d/`
with `--config /etc/mazlog/mazlog.config.json`. They use the same format and the builtin detectors.

- The file is named `<id>.toml` and the id starts with its logsource, e.g. `rules.d/web_nosql_injection.toml`.
- A file whose id is a builtin rule's id replaces that rule. To change more than a parameter of a builtin
  rule, copy its file from `src/mazlog/rules/` into `rules.d/` and edit the copy.
- Your rules get settings like the builtin ones (`rules.<id>.enabled`, `rules.<id>.<parameter>`) and appear
  in `mazlog config list`.
- An invalid file stops mazlog with the file name and the reason.

```toml
# rules.d/web_nosql_injection.toml
id = "web_nosql_injection"
title = "Web NoSQL injection"
status = "experimental"
description = "MongoDB query operators in the request parameters."
level = "high"
tags = ["attack.initial_access", "attack.t1190"]
references = ["https://attack.mitre.org/techniques/T1190/"]
logsource = "web"

[detection]
detector = "url_payload"
category = "NoSQL Injection"
blocked_statuses = [403, 406, 429, 444]
patterns = ['\[\$(?:ne|gt|lt|regex|where)\]']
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
rules.d/web_nosql_injection.toml
rules.d/web_nosql_injection/operator.log
rules.d/web_nosql_injection/operator.json
```

```
$ mazlog rules test web_nosql_injection
web_nosql_injection  (rules.d/web_nosql_injection)
  pass  operator
1 case for 1 rule: 1 passed, 0 failed
```

## How it works

Six agents run concurrently. They talk only through FIPA-ACL messages on an asyncio bus. A message has the
ACL parameters performative (`REQUEST`, `INFORM` or `FAILURE`), sender, receiver, content, language (`json`),
ontology (`mazlog-log-analysis`), protocol, conversation id, reply-with and in-reply-to. One analysis is one
conversation; the Coordinator's requests to the Normalizer follow the `fipa-request` protocol.

The Coordinator sends the log to the Normalizer in blocks, twice. In the first round the Normalizer builds a
profile of the whole log (events per time window and per source, response sizes, what each source requested
per time window) and sends it to the detectors. In the second round it sends the events, and each rule reads
them once, keeping counters, time windows and its first evidence lines instead of the events.

| Agent | Role | Corresponds to |
|---|---|---|
| 1. Coordinator | validates input, detects the log type, reads the file block by block and sends each block | Hmimou Task Dispatcher, Le Log Segmenter |
| 2. Normalizer | parses lines into events (time in UTC, severity, IP, user, line number), profiles the log | Le Header/Body/Tail Formatters |
| 3. Signature Detector | runs the rules: known attacks and errors, mapped to MITRE ATT&CK | Hmimou Suricata/RegEx stage, Le Forensic Security Analysis |
| 4. Anomaly Detector | runs the statistical rules: z-scores over time windows and sources, and an Isolation Forest trained on each log over the behaviour of its sources | Hmimou Fig. 4, Liu et al. 2008 |
| 5. Verifier | checks evidence word for word, caps confidence, enforces domain isolation, aligns severity | Le Hallucination Guard |
| 6. Relator | groups related findings by entity and time, decides which groups are incidents, builds the report | Hmimou Contextual Recommendation, Le Aggregator + Reporting |

Use from Python:

```python
from pathlib import Path
from mazlog.pipeline import analyze_sync

cfg = {"rules": {"syslog_ssh_brute_force": {"threshold": 10}}}
report = analyze_sync(Path("auth.log"), cfg=cfg)
for inc in report["incidents"]:
    print(inc["id"], inc["severity"], inc["entities"], [f["rule"] for f in inc["findings"]])
```

The log is a `Path`, or its content as `bytes` or `str`. The logs of one server together, as with
`--correlate`:

```python
from mazlog.pipeline import correlate_sync

report = correlate_sync(
    [Path("access.log"), Path("auth.log")], {"normalizer": {"timezone": "America/Sao_Paulo"}}
)
```

`analyze()`, the async version, also accepts an `observer` callback that receives every agent message as it
is sent. `mazlog.report.to_json(report)` gives the report as `--json` prints it. To use your own rules from Python, call `mazlog.config.use_rules("rules.d")` first.

### Confidence and incidents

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

Related findings are an incident when their severity is HIGH or CRITICAL and none of them was rejected.

## Development

```bash
uv pip install -e '.[dev]' && python -m pytest       # the tests
ruff check . && ruff format .                        # lint and format
python tools/datasets.py                             # download the public datasets into ./datasets
python tools/evaluate.py                             # score mazlog on them, one log at a time and correlated
python tools/bench.py                                # wall time and peak memory
```
