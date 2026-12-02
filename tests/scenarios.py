"""Synthetic scenarios with ground truth, used by the test suite and to score mazlog with the
metrics of Hmimou et al. 2025, Table 4.

Regenerate the files and print the scores with:  python tests/scenarios.py [--out DIR]

Each scenario writes <name>.log and <name>.expected.json:
    required   findings that must be produced (recall)
    optional   findings that are acceptable but not required
    incidents  expected number of incidents
Any produced finding that matches neither list counts as a false positive.
A matcher is {"rule": ..., "entity": ip-or-user (optional), "contains": text in description (optional)}.
"""

from __future__ import annotations

import json
import random
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from mazlog import config as config_mod
from mazlog.pipeline import analyze_sync

DAY = datetime(2026, 11, 17)
CFG = {"normalizer": {"default_year": 2026}}


def _syslog(t: datetime, proc: str, pid: int | None, msg: str, host: str = "web01") -> str:
    p = f"{proc}[{pid}]" if pid else proc
    return f"{t:%b} {t.day:>2} {t:%H:%M:%S} {host} {p}: {msg}"


def _auth_background(
    rng: random.Random, lines: list[tuple[datetime, str]], benign_only: bool = False
) -> None:
    users = {
        "alice": "10.0.0.11",
        "bob": "10.0.0.12",
        "carol": "10.0.0.13",
        "dave": "10.0.0.14",
        "erin": "10.0.0.15",
    }

    for user, ip in users.items():
        for _ in range(3):
            t = DAY.replace(
                hour=rng.randint(8, 16), minute=rng.randint(0, 59), second=rng.randint(0, 59)
            )
            pid = rng.randint(2000, 9000)
            lines.append(
                (
                    t,
                    _syslog(
                        t,
                        "sshd",
                        pid,
                        f"Accepted publickey for {user} from {ip} port "
                        f"{rng.randint(40000, 65000)} ssh2: ED25519 SHA256:abc{pid}",
                    ),
                )
            )
            lines.append(
                (
                    t + timedelta(seconds=1),
                    _syslog(
                        t + timedelta(seconds=1),
                        "sshd",
                        pid,
                        f"pam_unix(sshd:session): session opened for user {user}(uid=1001) by (uid=0)",
                    ),
                )
            )
            end = t + timedelta(minutes=rng.randint(5, 50))
            lines.append(
                (
                    end,
                    _syslog(
                        end, "sshd", pid, f"pam_unix(sshd:session): session closed for user {user}"
                    ),
                )
            )

    t = DAY.replace(hour=9, minute=2, second=10)
    lines.append(
        (t, _syslog(t, "sshd", 3111, "Failed password for bob from 10.0.0.12 port 51122 ssh2"))
    )
    t2 = t + timedelta(seconds=6)
    lines.append(
        (t2, _syslog(t2, "sshd", 3111, "Accepted password for bob from 10.0.0.12 port 51122 ssh2"))
    )
    t = DAY.replace(hour=10, minute=30, second=0)
    lines.append(
        (
            t,
            _syslog(
                t,
                "sudo",
                None,
                "   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; "
                "COMMAND=/usr/bin/systemctl restart nginx",
            ),
        )
    )
    t = DAY.replace(hour=15, minute=12, second=3)
    lines.append(
        (
            t,
            _syslog(
                t,
                "sudo",
                None,
                "pam_unix(sudo:auth): authentication failure; logname=carol "
                "uid=1003 euid=0 tty=/dev/pts/2 ruser=carol rhost=  user=carol",
            ),
        )
    )
    t2 = t + timedelta(seconds=9)
    lines.append(
        (
            t2,
            _syslog(
                t2,
                "sudo",
                None,
                "   carol : TTY=pts/2 ; PWD=/home/carol ; USER=root ; COMMAND=/usr/bin/apt update",
            ),
        )
    )
    t = DAY.replace(hour=14, minute=0, second=5)
    lines.append(
        (
            t,
            _syslog(
                t,
                "sshd",
                7001,
                "Accepted publickey for deploy from 10.0.0.50 port 40100 ssh2: ED25519 SHA256:ci",
            ),
        )
    )

    for h in range(24):
        t = DAY.replace(hour=h, minute=17, second=1)
        lines.append(
            (
                t,
                _syslog(
                    t,
                    "CRON",
                    1000 + h,
                    "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)",
                ),
            )
        )

    if not benign_only:
        for i in range(3):
            t = DAY.replace(hour=11, minute=5 + i * 7, second=40)
            lines.append(
                (
                    t,
                    _syslog(
                        t,
                        "sshd",
                        4400 + i,
                        f"Failed password for root from 198.51.100.7 port {50000 + i} ssh2",
                    ),
                )
            )


def ssh_compromise(rng: random.Random) -> tuple[str, dict]:
    lines: list[tuple[datetime, str]] = []
    _auth_background(rng, lines)
    ip = "203.0.113.45"
    t = DAY.replace(hour=2, minute=10, second=5)
    targets = ["deploy"] * 10 + ["admin", "test", "oracle", "deploy"]
    rng.shuffle(targets)

    for i, user in enumerate(targets):
        pid = 9100 + i

        if user != "deploy":
            lines.append(
                (t, _syslog(t, "sshd", pid, f"Invalid user {user} from {ip} port {41000 + i}"))
            )
            lines.append(
                (
                    t,
                    _syslog(
                        t,
                        "sshd",
                        pid,
                        f"Failed password for invalid user {user} from {ip} port {41000 + i} ssh2",
                    ),
                )
            )
        else:
            lines.append(
                (
                    t,
                    _syslog(
                        t,
                        "sshd",
                        pid,
                        f"Failed password for deploy from {ip} port {41000 + i} ssh2",
                    ),
                )
            )

        t += timedelta(seconds=rng.randint(2, 4))

    t += timedelta(seconds=5)
    lines.append(
        (t, _syslog(t, "sshd", 9200, f"Accepted password for deploy from {ip} port 41999 ssh2"))
    )
    lines.append(
        (
            t,
            _syslog(
                t,
                "sshd",
                9200,
                "pam_unix(sshd:session): session opened for user deploy(uid=1050) by (uid=0)",
            ),
        )
    )
    t += timedelta(seconds=90)

    for _ in range(2):
        lines.append(
            (
                t,
                _syslog(
                    t,
                    "sudo",
                    None,
                    "pam_unix(sudo:auth): authentication failure; logname=deploy "
                    "uid=1050 euid=0 tty=/dev/pts/1 ruser=deploy rhost=  user=deploy",
                ),
            )
        )
        t += timedelta(seconds=7)

    lines.append(
        (
            t,
            _syslog(
                t,
                "sudo",
                None,
                "  deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; "
                "COMMAND=/bin/cat /etc/shadow",
            ),
        )
    )
    t += timedelta(seconds=20)
    lines.append(
        (
            t,
            _syslog(
                t,
                "sudo",
                None,
                "  deploy : TTY=pts/1 ; PWD=/home/deploy ; USER=root ; "
                "COMMAND=/usr/bin/useradd -m -s /bin/bash sysupdate",
            ),
        )
    )
    lines.sort(key=lambda x: x[0])
    expected = {
        "description": "SSH brute force against 'deploy' at 02:10 succeeds, followed by sudo to root after "
        "failed sudo attempts. Daytime noise includes a 3-attempt slow scanner, one password "
        "typo, one sudo typo and a CI login with the same 'deploy' account.",
        "config": CFG,
        "required": [
            {"rule": "syslog_ssh_brute_force", "entity": ip, "contains": "successful login"},
            {"rule": "syslog_sudo_after_failures", "entity": "deploy"},
            {"rule": "syslog_off_hours_login", "entity": "deploy"},
        ],
        "optional": [
            {"rule": "any_rate_spike", "entity": ip},
            {"rule": "any_source_outlier", "entity": ip},
        ],
        "incidents": 1,
    }
    return "\n".join(s for _, s in lines) + "\n", expected


def benign_auth(rng: random.Random) -> tuple[str, dict]:
    lines: list[tuple[datetime, str]] = []
    _auth_background(rng, lines, benign_only=True)
    lines.sort(key=lambda x: x[0])
    return "\n".join(s for _, s in lines) + "\n", {
        "description": "Only legitimate activity during business hours (false-positive check).",
        "config": CFG,
        "required": [],
        "optional": [],
        "incidents": 0,
    }


def _web(
    ip: str, t: datetime, method: str, path: str, status: int, size: int, ua: str, ref: str = "-"
) -> str:
    return f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S} +0000] "{method} {path} HTTP/1.1" {status} {size} "{ref}" "{ua}"'


def web_attack(rng: random.Random) -> tuple[str, dict]:
    start = DAY.replace(hour=14)
    browsers = [
        "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
    ]
    pages = [
        "/",
        "/products",
        "/products?id=12",
        "/products?id=7",
        "/cart",
        "/about",
        "/static/app.js",
        "/static/style.css",
        "/search?q=blue+shoes",
        "/account",
    ]
    lines: list[tuple[datetime, str]] = []
    clients = [f"198.18.0.{i}" for i in range(2, 14)]
    for ip in clients:
        ua = rng.choice(browsers)

        for _ in range(rng.randint(30, 36)):
            t = start + timedelta(seconds=rng.randint(0, 1800))
            path = rng.choice(pages)
            status = rng.choice([200] * 12 + [304, 404])
            lines.append((t, _web(ip, t, "GET", path, status, rng.randint(300, 9000), ua)))

    t = start + timedelta(minutes=12)
    lines.append((t, _web("198.18.0.5", t, "POST", "/checkout", 500, 312, browsers[0])))
    scanner, nikto = "198.51.100.23", "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000{n})"
    probes = [
        "/admin/",
        "/phpmyadmin/",
        "/.git/HEAD",
        "/backup.zip",
        "/wp-login.php",
        "/.env",
        "/server-status",
        "/config.php.bak",
        "/db.sql",
        "/test/",
        "/cgi-bin/test.cgi",
        "/old/",
        "/web.config",
        "/.htpasswd",
    ]
    t = start + timedelta(minutes=20)

    for n in range(48):
        path = probes[n % len(probes)] + ("" if n < len(probes) else f"?n={n}")
        lines.append((t, _web(scanner, t, "GET", path, 404, 196, nikto.format(n=n))))
        t += timedelta(milliseconds=rng.randint(400, 900))

    lines.append(
        (
            t,
            _web(
                scanner,
                t,
                "GET",
                "/index.php?page=../../../../etc/passwd",
                404,
                196,
                nikto.format(n=90),
            ),
        )
    )
    lines.append(
        (
            t,
            _web(
                scanner,
                t,
                "GET",
                "/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
                404,
                196,
                nikto.format(n=91),
            ),
        )
    )
    sqli, curl = "192.0.2.77", "curl/8.4.0"
    t = start + timedelta(minutes=25)

    for path, status in [
        ("/products?id=12%27", 200),
        ("/products?id=12%27%20AND%20SLEEP(5)--%20-", 500),
        ("/login?user=admin%27--", 403),
        ("/products?id=12%27%20OR%20%271%27=%271", 200),
        ("/products?id=-1%20UNION%20SELECT%20username,password%20FROM%20users--%20-", 200),
    ]:
        lines.append((t, _web(sqli, t, "GET", path, status, rng.randint(500, 4000), curl)))
        t += timedelta(seconds=rng.randint(8, 20))

    t = start + timedelta(minutes=2)

    for _ in range(6):
        lines.append((t, _web(sqli, t, "POST", "/api/auth/login", 422, 120, curl)))
        t += timedelta(seconds=rng.randint(3, 6))

    lines.append((t, _web(sqli, t, "POST", "/api/auth/login", 200, 640, curl)))
    t = start + timedelta(minutes=5)
    lines.append((t, _web(sqli, t, "GET", "/.env", 200, 3314, curl)))
    lines.append(
        (
            t + timedelta(seconds=4),
            _web(
                sqli,
                t + timedelta(seconds=4),
                "GET",
                "/storage/logs/laravel.log",
                200,
                98807795,
                curl,
            ),
        )
    )

    for i in range(8):
        ti = start + timedelta(minutes=1 + i)
        lines.append(
            (
                ti,
                _web(
                    clients[i],
                    ti,
                    "POST",
                    "/admin/export/users.php",
                    200,
                    rng.randint(80, 300),
                    browsers[1],
                ),
            )
        )

    t = start + timedelta(minutes=8)
    lines.append((t, _web(sqli, t, "GET", "/admin/export/users.php", 200, 29606761, curl)))
    t = start + timedelta(minutes=15)

    for _ in range(12):
        lines.append((t, _web(sqli, t, "POST", "/admin/services/loadEvents.php", 500, 0, curl)))
        t += timedelta(seconds=rng.randint(5, 20))

    for i in range(60):
        ti = start + timedelta(seconds=rng.randint(0, 1800))
        lines.append(
            (
                ti,
                _web(
                    rng.choice(clients), ti, "GET", f"/app/event/{1000 + i}", 200, 6920, browsers[0]
                ),
            )
        )

    t = start + timedelta(minutes=21)
    lines.append((t, _web(scanner, t, "GET", "/app/.git/config", 200, 6920, nikto.format(n=99))))
    t = start + timedelta(minutes=27)
    lines.append(
        (
            t,
            _web(
                "203.0.113.99",
                t,
                "GET",
                "/cgi-bin/ping?host=127.0.0.1;cat%20/etc/passwd",
                403,
                199,
                "python-requests/2.32.3",
            ),
        )
    )
    lines.sort(key=lambda x: x[0])
    expected = {
        "description": "Normal browsing on a single-page app, one genuine 500, a Nikto scan (including a "
        "/.git/config request answered by the app shell), and one attacker who brute-forces the "
        "API login, downloads .env and laravel.log, dumps the users export, probes an endpoint "
        "into 5xx and runs a successful SQL injection; plus a WAF-blocked command injection.",
        "config": CFG,
        "required": [
            {"rule": "web_scan_404", "entity": scanner},
            {"rule": "web_scanner_user_agent", "entity": scanner},
            {"rule": "web_xss", "entity": scanner},
            {"rule": "web_path_traversal", "entity": scanner},
            {
                "rule": "web_sql_injection",
                "entity": sqli,
                "contains": "server answered with success",
            },
            {"rule": "web_sql_injection", "entity": sqli, "contains": "request was blocked"},
            {"rule": "web_sql_injection", "entity": sqli, "contains": "no evidence of success"},
            {"rule": "web_server_error", "contains": "/products"},
            {"rule": "web_server_error", "contains": "loadEvents.php"},
            {"rule": "web_server_error", "contains": "/checkout"},
            {"rule": "web_command_injection", "entity": "203.0.113.99"},
            {"rule": "web_login_brute_force", "entity": sqli, "contains": "successful login"},
            {"rule": "web_sensitive_file", "entity": sqli, "contains": "/.env"},
            {"rule": "web_large_response", "entity": sqli, "contains": "/admin/export/users.php"},
            {"rule": "web_error_burst", "entity": sqli, "contains": "loadEvents.php"},
        ],
        "optional": [
            {"rule": "web_path_traversal", "entity": "203.0.113.99"},
            {"rule": "web_large_response", "entity": sqli, "contains": "laravel.log"},
            {"rule": "any_rate_spike", "entity": scanner},
            {"rule": "any_source_outlier", "entity": scanner},
        ],
        "incidents": 1,
    }
    return "\n".join(s for _, s in lines) + "\n", expected


def app_errors(rng: random.Random) -> tuple[str, dict]:
    t = DAY.replace(hour=9)
    out: list[str] = []

    def log(level: str, msg: str, thread: str = "main") -> None:
        nonlocal t
        t += timedelta(seconds=rng.randint(1, 40), milliseconds=rng.randint(0, 999))
        out.append(f"{t:%Y-%m-%d %H:%M:%S},{t.microsecond // 1000:03d} {level} [{thread}] {msg}")

    for i in range(60):
        log("INFO", f"OrderService - order {1000 + i} created for customer {rng.randint(1, 400)}")

        if i % 5 == 0:
            log("DEBUG", f"CacheManager - hit ratio 0.{rng.randint(70, 99)}")

        if i in (11, 27, 44):
            log("ERROR", "OrderService - Failed to reserve inventory", "http-nio-8080-exec-3")
            out.append(
                'java.lang.NullPointerException: Cannot invoke "Item.getSku()" because "item" is null'
            )
            out.append("\tat com.shop.order.OrderService.reserveInventory(OrderService.java:142)")
            out.append("\tat com.shop.order.OrderController.create(OrderController.java:58)")
            out.append("\t... 42 more")

        if i in (19, 38):
            log("WARN", f"PaymentClient - retrying request {rng.randint(1, 3)}/3")
            log("ERROR", "PaymentClient - Payment gateway did not answer in time")

        if i == 50:
            log("CRITICAL", "DataSource - Database connection pool at 100%, requests are queueing")

    log("FATAL", "Application - java.lang.OutOfMemoryError: Java heap space - shutting down")
    expected = {
        "description": "Application log with a repeated NullPointerException (stack trace), a payment timeout "
        "without diagnostics, a CRITICAL without crash evidence (guard must downgrade) and a "
        "fatal OutOfMemoryError (real crash).",
        "config": CFG,
        "required": [
            {"rule": "app_exception", "contains": "Failed to reserve inventory"},
            {"rule": "app_exception", "contains": "Payment gateway"},
            {"rule": "app_exception", "contains": "connection pool"},
            {"rule": "app_exception", "contains": "OutOfMemoryError"},
        ],
        "optional": [],
        "incidents": 3,
    }
    return "\n".join(out) + "\n", expected


SCENARIOS = {
    "ssh_compromise.log": ssh_compromise,
    "web_attack.log": web_attack,
    "app_errors.log": app_errors,
    "benign_auth.log": benign_auth,
}


def generate(out_dir: str | Path, seed: int = 42) -> list[Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []

    for name, fn in SCENARIOS.items():
        text, expected = fn(random.Random(f"{seed}-{name}"))
        (out / name).write_text(text)
        (out / name.replace(".log", ".expected.json")).write_text(
            json.dumps(expected, indent=2) + "\n"
        )
        written.append(out / name)

    return written


def _deep_merge(base: dict, over: dict) -> dict:
    out = dict(base)

    for k, v in over.items():
        out[k] = (
            _deep_merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
        )

    return out


def matches(f: dict, m: dict) -> bool:
    if f["rule"] != m["rule"]:
        return False

    ent = m.get("entity")
    if ent and ent not in f["entities"]["ips"] and ent not in f["entities"]["users"]:
        return False

    text = m.get("contains")
    return not text or text in f["description"] or text == f.get("category")


def score(report: dict, expected: dict) -> dict[str, Any]:
    findings = [
        f for key in ("incidents", "other_activity") for grp in report[key] for f in grp["findings"]
    ]
    required, optional = expected.get("required", []), expected.get("optional", [])
    found_req = [m for m in required if any(matches(f, m) for f in findings)]
    missed = [m for m in required if m not in found_req]
    fps = [f for f in findings if not any(matches(f, m) for m in required + optional)]
    tp_findings = len(findings) - len(fps)
    precision = tp_findings / len(findings) if findings else (1.0 if not required else 0.0)
    recall = len(found_req) / len(required) if required else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    det = report["summary"]["incidents"]
    return {
        "findings": len(findings),
        "true_positive_findings": tp_findings,
        "false_positives": len(fps),
        "required": len(required),
        "required_found": len(found_req),
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
        "incidents": det,
        "incidents_expected": expected.get("incidents"),
        "incidents_ok": det == expected.get("incidents"),
        "missed": missed,
        "false_positive_findings": [
            {"id": f["id"], "rule": f["rule"], "description": f["description"]} for f in fps
        ],
        "guard": {k: report["summary"][k] for k in ("verified", "corrected", "rejected")},
    }


def evaluate_dir(directory: str | Path, base_cfg: dict | None = None) -> dict[str, Any]:
    d = Path(directory)
    results = {}

    for exp_path in sorted(d.glob("*.expected.json")):
        log_path = exp_path.with_name(exp_path.name.replace(".expected.json", ".log"))
        if not log_path.exists():
            continue

        expected = json.loads(exp_path.read_text())
        cfg = config_mod.validate(
            _deep_merge(base_cfg or config_mod.defaults(), expected.get("config", {}))
        )
        report = analyze_sync(log_path.read_bytes(), log_path.name, cfg)
        results[log_path.name] = score(report, expected)

    tot_f = sum(r["findings"] for r in results.values())
    tot_tp = sum(r["true_positive_findings"] for r in results.values())
    tot_req = sum(r["required"] for r in results.values())
    tot_found = sum(r["required_found"] for r in results.values())
    p = tot_tp / tot_f if tot_f else 1.0
    r = tot_found / tot_req if tot_req else 1.0
    overall = {
        "precision": round(p, 3),
        "recall": round(r, 3),
        "f1": round(2 * p * r / (p + r), 3) if p + r else 0.0,
        "scenarios": len(results),
        "incident_accuracy": round(
            sum(x["incidents_ok"] for x in results.values()) / len(results), 3
        )
        if results
        else None,
    }
    return {"overall": overall, "scenarios": results}


def main() -> None:
    import argparse
    import tempfile

    ap = argparse.ArgumentParser(description="Generate the scenarios and score mazlog against them")
    ap.add_argument("--out", help="keep the generated logs here (default: a temp dir)")
    ap.add_argument("--config", help="mazlog config JSON to evaluate")
    args = ap.parse_args()
    out = Path(args.out) if args.out else Path(tempfile.mkdtemp(prefix="mazlog-scenarios-"))
    generate(out)
    res = evaluate_dir(out, config_mod.load(args.config) if args.config else None)
    print(
        f"{'scenario':<24}{'findings':>9}{'FP':>4}{'req':>6}{'P':>7}{'R':>7}{'F1':>7}  incidents  guard(p/c/r)"
    )

    for name, r in res["scenarios"].items():
        inc = f"{r['incidents']}/{r['incidents_expected']}" + ("" if r["incidents_ok"] else " !")
        gd = r["guard"]
        print(
            f"{name:<24}{r['findings']:>9}{r['false_positives']:>4}{r['required_found']:>3}/{r['required']:<2}"
            f"{r['precision']:>7}{r['recall']:>7}{r['f1']:>7}  {inc:<9}  "
            f"{gd['verified']}/{gd['corrected']}/{gd['rejected']}"
        )

        for m in r["missed"]:
            print(f"    missed: {m}")

        for f in r["false_positive_findings"]:
            print(f"    false positive: {f['id']} {f['rule']}: {f['description'][:80]}")

    o = res["overall"]
    print(
        f"\noverall  precision {o['precision']}  recall {o['recall']}  F1 {o['f1']}  "
        f"incident accuracy {o['incident_accuracy']}   (logs in {out})"
    )


if __name__ == "__main__":
    main()
