"""Reading in blocks, parsing blocks apart and analyzing in worker processes must not change any
result."""

import io
import json
import multiprocessing
import os
import random
import subprocess
import sys
from concurrent.futures import ProcessPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

import pytest

from mazlog import config as C
from mazlog import parsers as P
from mazlog import source as source_mod
from mazlog.agents import normalizer
from mazlog.cli import main as cli
from mazlog.pipeline import analyze_sync
from mazlog.source import LogSource
from scenarios import generate

WEB_LINE = '{ip} - - [{ts}] "GET {path} HTTP/1.1" {status} 512 "-" "curl/8.4.0"'


@pytest.fixture(scope="module")
def samples(tmp_path_factory):
    d = tmp_path_factory.mktemp("streaming")
    generate(d)
    return d


@pytest.mark.parametrize("piece", [1, 3, 64, 1 << 16])
def test_source_splits_like_splitlines(tmp_path, monkeypatch, piece):
    monkeypatch.setattr(source_mod, "PIECE", piece)
    monkeypatch.setattr(source_mod, "LONG_LINE", 16)
    rng = random.Random(piece)
    parts = ["a", "bc", "\n", "\n", "\r\n", "\r", "é", " ", "\x0b", "\x85", "漢", " ", "\n\n"]

    for trial in range(60):
        text = "".join(rng.choice(parts) for _ in range(rng.randint(1, 300)))
        data = text.encode() if trial % 3 else text.encode() + b"\xff tail\r\nlast\x85"
        want = data.decode("utf-8" if trial % 3 else "latin-1").splitlines()
        path = tmp_path / "log"
        path.write_bytes(data)

        for src in (LogSource(data), LogSource(path)):
            src.scan()
            assert len(src) == len(want) and src.encoding == ("utf-8" if trial % 3 else "latin-1")
            assert [line for block in src.blocks(7) for line in block] == want
            picks = rng.sample(range(len(want)), min(20, len(want)))
            assert [src[i] for i in picks] == [want[i] for i in picks]
            assert src.head(5) == want[:5]
            src.close()


def test_source_reports_a_log_that_changes(tmp_path):
    path = tmp_path / "a.log"
    path.write_text("one\ntwo\n")
    src = LogSource(path)
    src.scan()
    path.write_text("one\ntwo\nthree\n")

    with pytest.raises(OSError):
        list(src.blocks(10))


@pytest.mark.parametrize(
    "ts",
    [
        "17/Nov/2026:14:02:00 +0000",
        "29/Feb/2024:23:59:59 -0330",
        "01/Jan/1970:00:00:00 +1400",
        "29/Feb/2026:10:00:00 +0000",
        "17/Nov/2026:24:00:00 +0000",
        "17/Nov/2026:14:02:60 +0000",
        "17/nov/2026:14:02:00 +0000",
        "7/Nov/2026:14:02:00 +0000",
        "17/Nov/2026:14:02:00  +0000",
        "17/Nov/2026:14:02:00 +00:00",
        "17/Nov/2026:14:02:00 Z",
        "17/Nov/2026:14x02x00 +0000",
        "17/Nov/2026:14:02:00 +0060",
        "17/Nov/2026:14:02:00 +9900",
        "00/Nov/2026:14:02:00 +0000",
        "garbage",
    ],
)
def test_web_time_equals_strptime(ts):
    try:
        dt = datetime.strptime(ts, "%d/%b/%Y:%H:%M:%S %z")
        want = (
            dt.astimezone(UTC).isoformat(),
            dt.timestamp(),
            dt.strftime("%H:%M"),
            dt.weekday(),
        )
    except ValueError:
        want = None

    assert P._web_time(ts) == want


@pytest.mark.parametrize(
    "mon, day, time",
    [
        ("Nov", "17", "02:10:05"),
        ("Feb", "29", "23:59:59"),
        ("Jan", " 1", "00:00:00"),
        ("Feb", "30", "10:00:00"),
        ("Nov", "7", "24:00:00"),
        ("Xyz", "1", "10:00:00"),
        ("Mar", "3", "10:61:00"),
    ],
)
def test_syslog_time_equals_datetime(mon, day, time):
    for year in (2023, 2024):
        try:
            dt = datetime(year, P._MONTHS[mon], int(day), *map(int, time.split(":")))
            utc = dt.replace(tzinfo=UTC)
            want = (utc.isoformat(), utc.timestamp(), dt.strftime("%H:%M"), dt.weekday())
        except (KeyError, ValueError):
            want = None

        assert P._syslog_time(year, mon, day, time) == want


def test_times_without_an_offset_are_read_in_the_zone_of_the_logs():
    """Every event time is in UTC."""
    try:
        P.use_zone("America/Sao_Paulo")
        ev = P.parse_syslog(
            1,
            "Nov 16 22:30:05 host sshd[1]: Accepted password for ana from 10.0.0.9 port 1 ssh2",
            2026,
        )
        assert (ev.timestamp, ev.local_time, ev.weekday) == (
            "2026-11-17T01:30:05+00:00",
            "22:30",
            0,
        )
        app = P.parse_app(1, "2026-11-16 22:30:05,250 ERROR boom")
        assert app.timestamp == "2026-11-17T01:30:05.250000+00:00" and app.epoch == ev.epoch + 0.25
        assert (
            P.parse_app(1, "2026-11-16T22:30:05+02:00 ERROR boom").timestamp
            == "2026-11-16T20:30:05+00:00"
        )
        web = P.parse_web(1, '10.0.0.9 - - [16/Nov/2026:22:30:05 -0300] "GET / HTTP/1.1" 200 5')
        assert web.timestamp == "2026-11-17T01:30:05+00:00" and web.epoch == ev.epoch
        P.use_zone("+07:00")
        assert (
            P.parse_syslog(
                1, "Nov 17 08:30:05 host su: (to dvwa) www-data on pts/0", 2026
            ).timestamp
            == "2026-11-17T01:30:05+00:00"
        )
    finally:
        P.use_zone("UTC")

    for bad in ("Mars/Phobos", "+7", "", "+25:00", "-03:75"):
        with pytest.raises(ValueError, match="unknown time zone"):
            P.zone(bad)


def test_syslog_times_of_a_zone_with_clock_changes():
    """Each time is converted with the offset of its own minute, also on the days the clock changes."""
    try:
        P.use_zone("America/New_York")
        zone = P.zone("America/New_York")

        for mon, day in (("Mar", 8), ("Nov", 1), ("Jul", 4)):
            for time in ("00:00:00", "01:59:59", "02:30:07", "03:00:00", "12:34:56", "23:59:59"):
                h, m, s = map(int, time.split(":"))
                utc = datetime(2026, P._MONTHS[mon], day, h, m, s, tzinfo=zone).astimezone(UTC)

                for _ in range(2):
                    assert P._syslog_time(2026, mon, str(day), time)[:2] == (
                        utc.isoformat(),
                        utc.timestamp(),
                    )
    finally:
        P.use_zone("UTC")


def test_the_year_of_logs_analyzed_together_is_the_one_written():
    assert (
        P.written_year(["Nov 17 10:00:00 host sshd[1]: x", "2026-11-17 10:00:01,123 ERROR boom"])
        == 2026
    )
    assert P.written_year(["2025-12-31T23:59:58-03:00 ERROR boom"]) == 2025
    assert (
        P.written_year(['10.0.0.9 - - [01/Jan/2026:00:30:00 +0200] "GET / HTTP/1.1" 200 5']) == 2026
    )
    assert P.written_year(["Nov 17 10:00:00 host sshd[1]: x"]) is None


MIXED = """2026-11-17 10:00:01,123 ERROR [main] Payment failed: java.lang.IllegalStateException: boom
    at com.shop.Pay.run(Pay.java:10)
    at com.shop.Main.main(Main.java:5)
Caused by: java.io.IOException: disk
    ... 3 more
{"level": "error", "msg": "no time here", "user": "ana"}
  File "app.py", line 3
not a log line
2026-11-17 10:00:02,000 DEBUG noisy
    at dropped.With.debug(Debug.java:1)
{"timestamp": "2026-11-17T10:00:03Z", "level": "info", "message": "ok"}
Nov 17 10:00:04 host sshd[1]: Failed password for root from 1.2.3.4 port 1 ssh2
    at orphan.After.syslog(X.java:1)
2026-11-17T10:00:05 web01 app: started
""".splitlines()


def in_sequence(lines: list[str], drop_debug: bool) -> list:
    """The events of the lines parsed one after the other, as the Normalizer defined them
    originally."""
    out, prev, last_epoch = [], None, None

    for n, raw in enumerate(lines, 1):
        ev = P.parse_line(n, raw, 2026, prev)
        if ev is None:
            continue

        if ev.epoch is None and last_epoch is not None:
            ev = ev._replace(epoch=last_epoch)

        if ev.epoch is not None:
            last_epoch = ev.epoch

        prev = ev

        if not (drop_debug and ev.log_type != "web" and ev.severity == "DEBUG"):
            out.append(ev)

    return out


@pytest.mark.parametrize("lines", [MIXED, MIXED[5:], MIXED[1:]])
@pytest.mark.parametrize("drop_debug", [True, False])
def test_blocks_parsed_apart_join_into_the_same_events(lines, drop_debug):
    want = in_sequence(lines, drop_debug)

    for log_type in ("app", "syslog", "web", "unknown"):
        for size in range(1, len(lines) + 1):
            stitcher, got = P.Stitcher(drop_debug), []

            for start in range(0, len(lines), size):
                block = P.parse_block(
                    start + 1, lines[start : start + size], 2026, log_type, drop_debug, None, True
                )
                frames, events = stitcher.add(block)
                got += frames + events

            assert got == want, (log_type, size)
            assert stitcher.counts["events"] == len(want)
            assert stitcher.counts["events"] + stitcher.counts["debug_dropped"] + stitcher.counts[
                "unparsed"
            ] + stitcher.counts["empty"] == len(lines)


def shuffled_web_log(n: int = 1500) -> str:
    """Requests with scans, payloads and errors, written out of time order as access logs are."""
    rng = random.Random(7)
    rows = []

    for i in range(n):
        ip = f"10.0.{rng.randint(0, 3)}.{rng.randint(1, 40)}" if i % 9 else "203.0.113.9"
        path = rng.choice(
            [
                "/",
                "/index.html",
                "/api/items?id=1",
                "/login",
                "/a/../../etc/passwd",
                "/.env",
                "/search?q=%27+or+1%3D1--",
                f"/missing/{i}",
                "/api/report",
            ]
        )
        status = rng.choice([200, 200, 200, 404, 404, 500, 302, 403])
        second = i // 3 + rng.randint(-20, 0)
        ts = datetime.fromtimestamp(1794924000 + second, UTC).strftime("%d/%b/%Y:%H:%M:%S +0000")
        rows.append(WEB_LINE.format(ip=ip, ts=ts, path=path, status=status))

    return "\n".join(rows) + "\n"


LOOSE = {
    "coordinator": {"chunk_size": 40, "max_chunks": 1000},
    "rules": {
        "web_scan_404": {"threshold": 5},
        "web_error_burst": {"threshold": 3},
        "any_rate_spike": {"z_threshold": 1.5, "min_events": 2, "window_s": 30},
        "any_source_outlier": {"z_threshold": 1.5, "min_events": 2},
        "web_behaviour_outlier": {
            "window_s": 60,
            "score_threshold": 0.6,
            "min_samples": 20,
            "min_events": 2,
        },
    },
}


def detection(report: dict) -> dict:
    audit = sorted(report["audit"], key=lambda a: a["finding_id"])
    return {"incidents": report["incidents"], "audit": audit, "stages": report["run"]["stages"]}


@pytest.mark.parametrize(
    "name", ["web_attack.log", "ssh_compromise.log", "app_errors.log", "shuffled"]
)
def test_every_mode_gives_the_same_results(samples, tmp_path, monkeypatch, name):
    path = samples / name

    if name == "shuffled":
        path = tmp_path / "access.log"
        path.write_text(shuffled_web_log())

    cfg = {**LOOSE, "normalizer": {"default_year": 2026}}
    parsed_once = detection(analyze_sync(path.read_bytes(), path.name, cfg))
    assert parsed_once["incidents"]

    if name == "shuffled":
        assert any(a["rule"] == "web_behaviour_outlier" for a in parsed_once["audit"])

    assert detection(analyze_sync(path, cfg=cfg)) == parsed_once
    monkeypatch.setattr(normalizer, "SMALL_LOG_LINES", 0)

    for workers in (1, 2):
        report = analyze_sync(
            path, cfg={**cfg, "normalizer": {"default_year": 2026, "workers": workers}}
        )
        assert detection(report) == parsed_once, workers

    events = [
        m
        for m in report["trace"]
        if m["content"]["type"] == "events" and m["receiver"] == "signatures"
    ]
    assert len(events) == report["run"]["chunks"] and report["summary"]["events"] > 0


def test_worker_processes_pass_on_only_the_events_rules_use(tmp_path, monkeypatch):
    log = tmp_path / "access.log"
    lines = [
        WEB_LINE.format(ip="10.0.0.1", ts="17/Nov/2026:14:00:00 +0000", path="/", status=200)
    ] * 400
    lines[150] = WEB_LINE.format(
        ip="10.0.0.2", ts="17/Nov/2026:14:00:00 +0000", path="/.env", status=200
    )
    log.write_text("\n".join(lines) + "\n")
    monkeypatch.setattr(normalizer, "SMALL_LOG_LINES", 0)
    seen = []
    report = analyze_sync(
        log,
        cfg={
            "normalizer": {"workers": 2},
            "rules": {
                "any_rate_spike": {"enabled": False},
                "any_source_outlier": {"enabled": False},
            },
        },
        extra_findings=lambda events: seen.extend(events) or [],
    )
    (finding,) = [f for inc in report["incidents"] for f in inc["findings"]]
    assert finding["rule"] == "web_sensitive_file" and finding["evidence"] == [
        {"line": 151, "text": lines[150]}
    ]
    assert report["summary"]["events"] == 400 and [e["line"] for e in seen] == [1]
    sent = [
        m["content"]
        for m in report["trace"]
        if m["content"]["type"] == "events" and m["receiver"] == "signatures"
    ]
    assert sum(c["parsed"] for c in sent) == 400
    assert [c["events"] for c in sent] == [
        "[2 items]",
        "[1 items]",
    ]


def test_analysis_continues_in_process_when_the_workers_die(samples, monkeypatch):
    path, cfg = samples / "web_attack.log", {**LOOSE, "normalizer": {"workers": 2}}
    want = detection(analyze_sync(path, cfg=cfg))
    monkeypatch.setattr(normalizer, "SMALL_LOG_LINES", 0)

    def dying_pool(self, initializer=None, initargs=()):
        self.pool = ProcessPoolExecutor(2, multiprocessing.get_context("spawn"), os._exit, (1,))

    monkeypatch.setattr(normalizer.Normalizer, "_start_pool", dying_pool)
    assert detection(analyze_sync(path, cfg=cfg)) == want


def test_a_script_without_main_guard_runs_once(samples, tmp_path):
    script = tmp_path / "run.py"
    script.write_text(
        "import sys\n"
        "from pathlib import Path\n"
        "import mazlog.agents.normalizer as n\n"
        "from mazlog.pipeline import analyze_sync\n"
        "n.SMALL_LOG_LINES = 0\n"
        "report = analyze_sync(Path(sys.argv[1]), cfg={'normalizer': {'workers': 2}})\n"
        "print('analyzed', report['summary']['events'], report['summary']['incidents'])\n"
    )
    src = str(Path(normalizer.__file__).parents[2])
    done = subprocess.run(
        [sys.executable, str(script), str(samples / "web_attack.log")],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "PYTHONPATH": src},
    )
    assert done.returncode == 0 and done.stderr == ""
    assert done.stdout == "analyzed 545 1\n"


def test_block_size_is_capped_for_very_large_logs():
    from mazlog.agents.coordinator import MAX_BLOCK_LINES, block_size

    cfg = C.defaults()
    assert block_size(30_000, cfg) == 300 and block_size(100, cfg) == 200
    assert block_size(50_000_000, cfg) == MAX_BLOCK_LINES
    cfg["coordinator"]["chunk_size"] = 200_000
    assert block_size(50_000_000, cfg) == 200_000


def test_worker_count():
    assert normalizer.worker_count(C.validate({"normalizer": {"workers": 3}})) == 3
    assert 1 <= normalizer.worker_count(C.defaults()) <= normalizer.MAX_AUTO_WORKERS


def test_cli_reads_standard_input_through_a_temporary_file(samples, tmp_path, monkeypatch, capsys):
    data = (samples / "ssh_compromise.log").read_bytes()
    out = tmp_path / "r.json"
    monkeypatch.setattr(sys, "stdin", type("Stdin", (), {"buffer": io.BytesIO(data)})())
    monkeypatch.setattr("tempfile.tempdir", str(tmp_path))
    assert (
        cli(
            [
                "analyze",
                "-",
                "--name",
                "auth.log",
                "--set",
                "normalizer.default_year=2026",
                "--json",
                "-o",
                str(out),
            ]
        )
        == 0
    )
    report = json.loads(out.read_text())
    assert report["run"]["filename"] == "auth.log" and report["summary"]["incidents"] >= 1
    assert report["run"]["lines"] == len(data.splitlines())
    assert [p.name for p in tmp_path.iterdir()] == ["r.json"]
    capsys.readouterr()
