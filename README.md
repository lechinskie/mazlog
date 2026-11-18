# mazlog

A multi-agent security log analyzer. Give it a log file. It reports what happened, which IPs and
accounts were involved and how sure it is. Every claim in the report quotes the log lines it is based on.

It is based on Hmimou et al. (IEEE Access, 2025) and Le et al. (iCMR 2026). Both papers are in `papers/`.

It supports these log types:

| Log | Examples | What it looks for |
|---|---|---|
| Syslog | `/var/log/auth.log`, `/var/log/secure` | SSH brute force, a login after failures, sudo abuse, off-hours logins, unknown IPs |
| Web access (Apache/Nginx combined or common) | `access.log`, `ssl_access_log` | SQLi, XSS, path traversal, command injection, scanners, exposure of `.env`/`.git`, data dumps, login attacks, 5xx bursts |
| Application logs | `2026-11-17 10:00:01,123 ERROR ...` | repeated exceptions, crashes, timeouts |
| JSON lines | one JSON object per line | as above, depending on the fields |

The core uses only the Python standard library (Python 3.11 or later).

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

Sample output:

```
access.log: 1 incident(s) detected, 5 not detected (--all lists them)

INC-001  HIGH  2026-11-17T14:02:00+00:00 .. 2026-11-17T14:25:46+00:00  192.0.2.77
  web_login_brute_force: 6 refused web login(s) from 192.0.2.77 on /api/auth/login (peak 6 in 60s), followed by 1 successful login(s).
    lines 29, 32-35, 37-38
    29: 192.0.2.77 - - [17/Nov/2026:14:02:00 +0000] "POST /api/auth/login HTTP/1.1" 422 120 "-" "curl/8.4.0"
    32: 192.0.2.77 - - [17/Nov/2026:14:02:03 +0000] "POST /api/auth/login HTTP/1.1" 422 120 "-" "curl/8.4.0"
    38: 192.0.2.77 - - [17/Nov/2026:14:02:26 +0000] "POST /api/auth/login HTTP/1.1" 200 640 "-" "curl/8.4.0"
  web_sensitive_file: 2 successful download(s) of sensitive path(s) by 192.0.2.77 (94.2 MB): /.env, /storage/logs/laravel.log.
    85: 192.0.2.77 - - [17/Nov/2026:14:05:00 +0000] "GET /.env HTTP/1.1" 200 3314 "-" "curl/8.4.0"
    88: 192.0.2.77 - - [17/Nov/2026:14:05:04 +0000] "GET /storage/logs/laravel.log HTTP/1.1" 200 98807795 "-" "curl/8.4.0"
  ...
```

- Each incident shows its severity, time window, the IPs and accounts involved, and one entry per finding:
  the rule, what happened, and the log lines it is based on (line number and text).
- An incident is **detected** when its severity is HIGH or CRITICAL and the Verifier did not reject any of
  its findings. Only detected incidents are listed; `--all` lists the others too.
- `--json FILE` writes the complete report: every incident and finding, all evidence lines, the Verifier's
  audit, the MITRE ATT&CK techniques and the messages exchanged by the agents.

| Option | Effect |
|---|---|
| `--json FILE` | write the complete report as JSON |
| `--set PATH=VALUE` | override a setting for this run only (repeatable) |
| `--all` | list every incident, not only detected ones |
| `-q` | print nothing |
| `--fail-on-incident` | exit with 1 when an incident is detected (for cron or CI) |
| `--trace` | print every agent message to stderr |

Exit codes:
- 0: the analysis finished;
- 1: an incident was detected (only with `--fail-on-incident`);
- 2: bad input or configuration.

Example for a nightly job:

```bash
mazlog analyze /var/log/auth.log --json /srv/reports/auth-$(date +%F).json --fail-on-incident > /tmp/mazlog.txt \
  || mail -s "mazlog: incident on $(hostname)" secops@example.org < /tmp/mazlog.txt
```

## Configure

Settings are read from `./mazlog.config.json` if it exists, or from the file given with `--config FILE`.
The file holds only the settings that differ from the defaults; `mazlog config set` writes it that way.
A key that is not a setting is reported as a warning and ignored. An invalid value stops mazlog.

```bash
mazlog config list                     # every setting: current value, default, description, source
mazlog config list brute_force         # filter
mazlog config get rules.web_login_brute_force.threshold
mazlog config set rules.web_login_brute_force.threshold=10 rules.syslog_off_hours_login.start=07:00
mazlog config set 'rules.syslog_unknown_ip_login.allowlist=["10.0.0.0/8","192.168.0.0/16"]'
mazlog config set rules.web_scan_404.enabled=false
mazlog config show                     # the effective settings as JSON
mazlog config init                     # create an empty config file
```

Values can be written as JSON (numbers, `true`/`false`, lists) or as plain text. Invalid values are refused
with a message, for example a threshold of 0, an invalid CIDR, a regex that doesn't compile, or business
hours that end before they start.

There are two kinds of settings:

- `rules.<rule-id>.enabled` and `rules.<rule-id>.<parameter>`: one group per rule (next section);
- everything else (`coordinator.*`, `normalizer.*`, `signatures.*`, `anomaly.*`, `verifier.*`, `relator.*`).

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
| `coordinator.max_file_mb` | 500 | largest accepted file (it needs about 15x the file size in RAM) |

## Rules

Every detection is a rule with a stable id. Each finding in a report names its rule in the `rule` field.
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
tags = ["attack.reconnaissance", "attack.t1595.003"]
references = ["Le2026 Fig. 9-b"]       # where the definition comes from
logsource = "web"
falsepositives = ["Crawlers following broken links"]

[detection]
detector = "http_404_burst"            # the builtin detector that implements the rule
threshold = 20                         # default of each parameter of that detector
window_s = 60
```

The metadata fields use the Sigma names. The logic of a rule is a detector written in Python
(`src/mazlog/detectors/`), because most rules count over sliding windows, follow sequences or compare with a
baseline. A detector declares its parameters with their type and range; the rule file sets their defaults
and the configuration overrides them:

```bash
mazlog config list web_scan_404                    # the rule's settings, their defaults and sources
mazlog config set rules.web_scan_404.threshold=40  # saved to mazlog.config.json
mazlog analyze access.log --set rules.web_scan_404.threshold=40     # this run only
```

Rule files are validated when mazlog starts: unknown fields, a missing parameter, a wrong type, a value out
of range or a regular expression that does not compile stop it with the file name and the reason.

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

## How it works

Six agents run concurrently. They talk only through FIPA-ACL messages on an asyncio bus. A message has the
ACL parameters performative (`REQUEST`, `INFORM` or `FAILURE`), sender, receiver, content, language (`json`),
ontology (`mazlog-log-analysis`), protocol, conversation id, reply-with and in-reply-to. One analysis is one
conversation; the Coordinator's requests to the Normalizer follow the `fipa-request` protocol.

| Agent | Role | Based on |
|---|---|---|
| 1. Coordinator | validates input, detects the log type, splits the file into blocks, keeps the original lines | Hmimou Task Dispatcher, Le Log Segmenter |
| 2. Normalizer | parses lines into events (ISO 8601 time, severity, IP, user, line number) | Le Header/Body/Tail Formatters |
| 3. Signature Detector | runs the rules: known attacks and errors, mapped to MITRE ATT&CK | Hmimou Suricata/RegEx stage, Le Forensic Security Analysis |
| 4. Anomaly Detector | runs the statistical rules: z-scores over time windows and sources | Hmimou "unusual patterns over time" |
| 5. Verifier | checks evidence word for word, caps confidence, enforces domain isolation, aligns severity | Le Hallucination Guard |
| 6. Relator | correlates findings by entity and time, decides Incident_Detected, writes the report | Hmimou Contextual Recommendation, Le Aggregator + Reporting |

Use from Python:

```python
from mazlog.pipeline import analyze_sync
cfg = {"rules": {"syslog_ssh_brute_force": {"threshold": 10}}}
report = analyze_sync(open("auth.log", "rb").read(), "auth.log", cfg)
for inc in report["incidents"]:
    print(inc["id"], inc["severity"], inc["incident_detected"], inc["entities"])
```

`analyze()`, the async version, also accepts an `observer` callback that receives every agent message as it is sent.

### Where the security definitions come from

Every setting names its source in `mazlog config list`, and every rule file names its sources in
`references`. `Le2026` and `Hmimou2025` mean the paper defines it. `mazlog` means it is a project default
the papers do not specify.

- **Confidence tiers** (Le Fig. 9-b): CONFIRMED >95%, CONTAINED capped at 92%, SUSPICIOUS 60–84%, LOW <60%.
- **Verifier** (Le Fig. 13):
  - evidence must match the log character for character;
  - a finding with a single evidence line is capped at 95%;
  - no finding reaches 100%;
  - each agent may diagnose only its own domain;
  - CRITICAL requires evidence of a crash, data corruption or an outage.
- **Incident_Detected** (Le Aggregator): severity HIGH or CRITICAL, and the audit did not FAIL.
- **What to look for** (Hmimou Fig. 4): repeated failed logins, unknown IPs, out-of-hours access, bursts,
  500 errors and segfaults, known signatures, and a successful sudo after failures.
- **Project defaults:**
  - brute force: 5 failures in 60 s;
  - privilege escalation: 3 failures in 300 s;
  - scan: 20 404s in 60 s;
  - anomalies: z ≥ 3 with at least 5 samples and 10 events;
  - correlation window: 600 s;
  - business hours: 08:00–18:00 Mon–Fri;
  - regexes for SQLi, XSS, path traversal, command injection and scanner user agents.
- **Web rules added by user decision** after a real incident whose attack left no payload in URLs:
  - sensitive file exposure (T1552.001);
  - large responses (T1213);
  - web login attacks (T1110 + T1078);
  - 5xx bursts per endpoint (T1190).

  Le's rule that a 200 response to an attack payload means CONFIRMED is kept as is.

### Optional LLM narrative

Set `relator.llm.enabled=true` to have a local Ollama model write the narrative from the verified findings
only. If the model is unreachable, the deterministic narrative is kept and the error is noted in the report.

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
  parsers.py                        log lines -> events
  rules/<logsource>/<id>.toml       the rules
  detectors/                        the Python logic the rules select
  governance.py                     confidence tiers and the Verifier's audit
tests/
  rules/<rule-id>/<case>.log, .json one fixture directory per rule
  golden/                           expected results of the synthetic scenarios
```

- **Rule tests.** `tests/rules/<rule-id>/<case>.log` is analyzed with the `config` of `<case>.json`, and the
  findings of that rule must equal its `findings`. Every rule needs a case where it fires and one where it
  stays silent.
- **Golden tests.** `tests/test_golden.py` compares the detection results on the synthetic scenarios with
  `tests/golden/*.json`, and on the AIT V2 logs with a local, git-ignored golden when the dataset is present.
- After an intended change, review the difference and regenerate both with
  `MAZLOG_UPDATE_GOLDEN=1 .venv/bin/python -m pytest`.

`tests/scenarios.py` generates synthetic logs with ground truth: SSH compromise, web attack, application
errors, and a benign log. It scores mazlog against them with the metrics of Hmimou Table 4.

`web-demo/` is a separate browser demo that shows the agents exchanging messages live. It is not part of
the product; see `web-demo/README.md`.
