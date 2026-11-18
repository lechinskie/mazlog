# mazlog

A multi-agent security log analyzer. Give it a log file. It reports what happened, which IPs and
accounts were involved, how sure it is, and what to do next. Every claim in the report quotes the
log lines it is based on.

It is based on Hmimou et al. (IEEE Access, 2025) and Le et al. (iCMR 2026). Both papers are in `papers/`.

It supports these log types:

| Log | Examples | What it looks for |
|---|---|---|
| Linux auth / syslog | `/var/log/auth.log`, `/var/log/secure` | SSH brute force, a login after failures, sudo abuse, off-hours logins, unknown IPs |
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
mazlog analyze ssl_access_log --md report.md --json report.json
zcat access.log.2.gz | mazlog analyze - --name access.log
```

Sample output:

```
mazlog 0.1.0  access.log  (web, 545 lines, 545 events, 0.0298s)
findings 19 (18 verified, 1 corrected by the Verifier, 0 rejected)  ->  6 incident(s), 1 detected

INC-001  HIGH      99%  DETECTED  2026-11-17T14:02:00+00:00 .. 2026-11-17T14:25:46+00:00  192.0.2.77
     SIG-013  Brute Force              CONFIRMED   99%  6 refused web login(s) from 192.0.2.77 on /api/auth/login ...
     SIG-010  Sensitive Data Exposure  CONFIRMED   97%  2 successful download(s) of sensitive path(s) by 192.0.2.77 ...
     SIG-012  Large Data Transfer      SUSPICIOUS  62%  1 response(s) of up to 28.2 MB on /admin/export/users.php ...
     SIG-014  Injection Probing        SUSPICIOUS  80%  12 HTTP 5xx on /admin/services/loadEvents.php for 192.0.2.77 ...
     ...
```

- An incident is **DETECTED** when its severity is HIGH or CRITICAL and the Verifier did not reject any of its findings.
- By default only detected incidents are listed. Use `--all` to see the rest, or read the full `--md` / `--json` report.
- The JSON report contains every finding, the evidence lines (with line numbers), the Verifier's audit, the
  MITRE ATT&CK techniques and the full message trace between the agents.

| Option | Effect |
|---|---|
| `--md FILE` / `--json FILE` | write the full report |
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
mazlog analyze /var/log/auth.log -q --md /srv/reports/auth-$(date +%F).md --fail-on-incident \
  || mail -s "mazlog: incident on $(hostname)" secops@example.org < /srv/reports/auth-$(date +%F).md
```

## Configure

Settings are read from `./mazlog.config.json` if it exists, or from the file given with `--config FILE`.
Settings missing from the file use their defaults, so the file only needs the values you change.

```bash
mazlog config list                     # every setting: current value, default, description, source
mazlog config list brute_force         # filter
mazlog config get signatures.web_login.threshold
mazlog config set signatures.web_login.threshold=10 signatures.off_hours.start=07:00
mazlog config set 'signatures.unknown_ip.allowlist=["10.0.0.0/8","192.168.0.0/16"]'
mazlog config show                     # the effective settings as JSON
mazlog config init                     # write every default to the file
```

Values can be written as JSON (numbers, `true`/`false`, lists) or as plain text. Invalid values are refused
with a message, for example a threshold of 0, an invalid CIDR, a regex that doesn't compile, or business
hours that end before they start.

The settings you will most likely tune:

| Setting | Default | Meaning |
|---|---|---|
| `signatures.brute_force.threshold` / `.window_s` | 5 / 60 | SSH failures from one IP that count as brute force |
| `signatures.web_login.threshold` / `.window_s` | 5 / 60 | the same for refused web logins |
| `signatures.off_hours.start` / `.end` / `.weekdays` | 08:00 / 18:00 / Mon–Fri | business hours |
| `signatures.unknown_ip.allowlist` | private ranges | networks that count as known |
| `signatures.sensitive_files.patterns` | `.env`, `.git/`, `*.sql`, ... | paths that must never be served |
| `anomaly.z_threshold` | 3.0 | how unusual a spike must be |
| `relator.correlation_window_s` | 600 | findings closer than this, sharing an IP or user, form one incident |
| `coordinator.max_file_mb` | 500 | largest accepted file (it needs about 15x the file size in RAM) |

## How it works

Six agents run concurrently. They talk only through FIPA-ACL style messages (`REQUEST`, `INFORM`,
`FAILURE`) on an asyncio bus:

| Agent | Role | Based on |
|---|---|---|
| 1. Coordinator | validates input, detects the log type, splits the file into blocks, keeps the original lines | Hmimou Task Dispatcher, Le Log Segmenter |
| 2. Normalizer | parses lines into events (ISO 8601 time, severity, IP, user, line number) | Le Header/Body/Tail Formatters |
| 3. Signature Detector | known attacks and errors, mapped to MITRE ATT&CK | Hmimou Suricata/RegEx stage, Le Forensic Security Analysis |
| 4. Anomaly Detector | z-scores over time windows and sources | Hmimou "unusual patterns over time" |
| 5. Verifier | checks evidence word for word, caps confidence, enforces domain isolation, aligns severity | Le Hallucination Guard |
| 6. Relator | correlates findings by entity and time, decides Incident_Detected, writes the report | Hmimou Contextual Recommendation, Le Aggregator + Reporting |

Use from Python:

```python
from mazlog.pipeline import analyze_sync
report = analyze_sync(open("auth.log", "rb").read(), "auth.log", {"signatures": {"brute_force": {"threshold": 10}}})
for inc in report["incidents"]:
    print(inc["id"], inc["severity"], inc["incident_detected"], inc["entities"])
```

`analyze()`, the async version, also accepts an `observer` callback that receives every agent message as it is sent.

### Where the security definitions come from

Every setting names its source in `mazlog config list`. `Le2026` and `Hmimou2025` mean the paper defines
the value. `mazlog` means it is a project default the papers do not specify.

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
.venv/bin/python -m pytest              # unit + end-to-end tests
.venv/bin/python tests/scenarios.py     # precision / recall / F1 on the synthetic scenarios
```

`tests/scenarios.py` generates synthetic logs with ground truth: SSH compromise, web attack, application
errors, and a benign log. It scores mazlog against them with the metrics of Hmimou Table 4.

`web-demo/` is a separate browser demo that shows the agents exchanging messages live. It is not part of
the product; see `web-demo/README.md`.
