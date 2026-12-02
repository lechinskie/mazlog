"""mazlog web demo: analyze logs and watch the six agents exchange messages; see the result in every
output format; explain single lines; browse the rules and run their fixtures.

Not part of the mazlog product; it only calls the mazlog library and shows what it does.
Run from the repository root:

    uv pip install -e '.[demo]'
    .venv/bin/python demo/web/server.py [--port 8765] [--config mazlog.config.json]
"""

from __future__ import annotations

import argparse
import asyncio
import importlib.util
import json
import shlex
import shutil
import tempfile
import uuid
from contextlib import asynccontextmanager, suppress
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse

from mazlog import config as config_mod
from mazlog import governance as g
from mazlog import ruletest
from mazlog.agents import AGENT_ORDER, InputError
from mazlog.correlation import combine
from mazlog.explain import explain
from mazlog.formats import to_ecs, to_navigator
from mazlog.pipeline import analyze, with_common_year
from mazlog.report import to_json, to_text, with_min_level
from mazlog.timewindow import parse_time

HERE = Path(__file__).parent
REPO = HERE.parents[1]
AGENT_INFO = {
    "coordinator": {"title": "1. Coordinator", "role": "Validates input, detects log type, splits into blocks, "
                    "keeps original lines, tracks stages.", "papers": "Hmimou et al. 2025, Task Dispatcher; Le et al. 2026, Log Segmenter"},
    "normalizer": {"title": "2. Normalizer", "role": "Regex parsing into events: ISO 8601 time, severity, IP, "
                   "user, message, line.", "papers": "Le et al. 2026, Header/Body/Tail Formatters; Hmimou et al. 2025, ELK stage"},
    "signatures": {"title": "3. Signature Detector", "role": "Known attack and error patterns, mapped to MITRE ATT&CK.",
                   "papers": "Hmimou et al. 2025, Suricata/RegEx stage; Le et al. 2026, Forensic Security Analysis"},
    "anomaly": {"title": "4. Anomaly Detector", "role": "z-score over time windows and sources; an Isolation Forest, "
                "trained on each log, over the behaviour of its sources.",
                "papers": "Hmimou et al. 2025, Fig. 4; Liu et al. 2008, Isolation Forest"},
    "verifier": {"title": "5. Verifier", "role": "Verbatim evidence, confidence caps, domain isolation, severity alignment.",
                 "papers": "Le et al. 2026, Hallucination Guard"},
    "relator": {"title": "6. Relator", "role": "Correlates findings by entity and time into incidents, decides which are detected, builds the report.",
                "papers": "Hmimou et al. 2025, Contextual Recommendation System; Le et al. 2026, Aggregator and Reporting"},
}
MAX_LOGS = 6      # logs of one server analyzed together
KEEP_UPLOADS = 8  # uploads can be gigabytes; keep the last ones so a file can be analyzed again
EXPLAIN_LINES = 50
SAMPLES = {  # the scenarios of tests/scenarios.py
    "web_attack.log": "web access log: a login brute force, exposed files and SQL injection from one IP, and scanners",
    "ssh_compromise.log": "syslog: an SSH brute force that ends in a login, then sudo",
    "app_errors.log": "application log: errors and exceptions with stack traces",
    "benign_auth.log": "syslog: ordinary logins, nothing to report",
}


def write_samples(directory: Path) -> dict[str, dict]:
    """Generate the sample logs; none when the demo runs without the tests directory."""
    script = REPO / "tests" / "scenarios.py"
    if not script.is_file():
        return {}
    spec = importlib.util.spec_from_file_location("mazlog_demo_scenarios", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return {f"sample:{path.name}": {"path": path, "filename": path.name}
            for path in module.generate(directory) if path.name in SAMPLES}


def empty_warning(rep: dict, cfg: dict, windowed: bool) -> str | None:
    """Why a log gave no event; the cases `mazlog analyze` warns about."""
    if rep["summary"]["events"]:
        return None
    name = rep["run"]["filename"]
    if rep["run"]["log_type"] == "unknown":
        return (f"{name} was not understood: it is not a syslog, web access, application or JSON lines log, "
                "so nothing in it was analyzed.")
    if windowed:
        return f"{name} has no event inside the time window."
    return f"{name} has no event to analyze" + (
        ": DEBUG lines are dropped (normalizer.drop_debug)." if cfg["normalizer"]["drop_debug"] else ".")


def apart_warning(logs: list[dict]) -> str | None:
    """Logs of different kinds that are at least half an hour apart cannot show the same incident."""
    spans = [(log["log_type"], datetime.fromisoformat(log["start_ts"]), datetime.fromisoformat(log["end_ts"]))
             for log in logs if log["start_ts"]]
    gaps = [max(a[1], b[1]) - min(a[2], b[2]) for n, a in enumerate(spans) for b in spans[n + 1:] if a[0] != b[0]]
    if not gaps or min(gaps).total_seconds() < 1800:
        return None
    periods = "; ".join(f"{log['filename']} {log['start_ts']} .. {log['end_ts']}" for log in logs if log["start_ts"])
    return (f"The logs do not cover the same period ({periods}). If they should, some are written in local "
            "time: set normalizer.timezone.")


def set_options(cfg: dict, saved: dict) -> list[str]:
    """The --set options that turn the saved settings into the ones in use."""
    out = []
    for f in config_mod.SCHEMA:
        value = config_mod.get(cfg, f.path)
        if value != config_mod.get(saved, f.path):
            out += ["--set", f"{f.path}={value if isinstance(value, str) else json.dumps(value)}"]
    return out


def faulty_findings(events: list[dict]) -> list[dict]:
    """Three wrong findings about the first event, to show the Verifier catching them."""
    if not events:
        return []
    e = events[0]
    base = dict(agent="signatures", mitre=[], entities={"ips": ["6.6.6.6"], "users": []},
                first_epoch=e["epoch"], last_epoch=e["epoch"], first_ts=e["timestamp"],
                last_ts=e["timestamp"], event_count=1, injected=True)
    return [
        {**base, "id": "FAKE-001", "rule": "fake_fabricated_evidence", "category": "Brute Force",
         "domain": g.SECURITY, "tier": g.CONFIRMED, "severity": "HIGH", "confidence": 97,
         "description": "Fake finding: a root login quoted from a line that is not in the log.",
         "evidence": [{"line": e["line"], "text": "Accepted password for root from 6.6.6.6 port 22 ssh2"}]},
        {**base, "id": "FAKE-002", "rule": "fake_overconfident", "category": "Brute Force",
         "domain": g.SECURITY, "tier": g.CONTAINED, "severity": "CRITICAL", "confidence": 99,
         "description": "Fake finding: a blocked attack reported at 99% and CRITICAL.",
         "evidence": [{"line": e["line"], "text": e["raw"]}]},
        {**base, "id": "FAKE-003", "rule": "fake_out_of_domain", "category": "Disk Failure",
         "domain": g.HARDWARE, "tier": g.EXPLICIT, "severity": "HIGH", "confidence": 90,
         "description": "Fake finding: the Signature Detector diagnosing a disk failure.",
         "evidence": [{"line": e["line"], "text": e["raw"]}]},
    ]


def create_app(config_path: str | None = None) -> FastAPI:
    upload_dir = Path(tempfile.mkdtemp(prefix="mazlog-demo-"))

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        shutil.rmtree(upload_dir, ignore_errors=True)

    app = FastAPI(title="mazlog web demo", docs_url=None, redoc_url=None, lifespan=lifespan)
    cfg_file = Path(config_path) if config_path else Path(config_mod.DEFAULT_CONFIG_FILE)
    config_mod.use_rules(config_mod.user_rules_dir(cfg_file))
    state = {"cfg": config_mod.load(config_path, must_exist=False)}
    uploads: dict[str, dict] = {}
    samples = write_samples(upload_dir / "samples")
    fixture_roots = [config_mod.user_rules_dir(cfg_file), REPO / ruletest.REPO_FIXTURES]

    def saved_config() -> dict:
        return config_mod.load(cfg_file, must_exist=False) if cfg_file.exists() else config_mod.defaults()

    def command(*args: str) -> str:
        """The mazlog command that does the same with the settings in use."""
        options = ["--config", config_path] if config_path else []
        return shlex.join(["mazlog", *args, *options, *set_options(state["cfg"], saved_config())])

    def rule_or_404(rule_id: str):
        rule = config_mod.RULES.get(rule_id)
        if rule is None:
            raise HTTPException(404, f"unknown rule '{rule_id}'")
        return rule

    def fixture_logs(rule_id: str) -> list[Path]:
        directory = ruletest.fixture_dir(rule_id, fixture_roots)
        return sorted(directory.glob("*.log")) if directory else []

    def config_view() -> dict:
        saved = saved_config()
        return {"config": state["cfg"], "file": str(cfg_file.resolve()), "file_exists": cfg_file.exists(),
                "unsaved": config_mod.overrides(state["cfg"]) != config_mod.overrides(saved)}

    def checked(body: dict) -> dict:
        try:
            return config_mod.validate(body)
        except config_mod.ConfigError as e:
            raise HTTPException(400, str(e)) from None

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(HERE / "index.html")

    @app.get("/api/meta")
    def meta() -> dict:
        rules = [{"id": r.id, "title": r.title, "description": r.description, "level": r.level,
                  "logsource": r.logsource, "techniques": r.techniques, "tactics": r.tactics, "status": r.status,
                  "detector": r.detector, "references": list(r.references),
                  "falsepositives": list(r.falsepositives), "cases": [log.stem for log in fixture_logs(r.id)]}
                 for r in sorted(config_mod.RULES.values(), key=lambda r: r.id)]
        return {"agents": AGENT_ORDER, "agent_info": AGENT_INFO, "schema": config_mod.schema_json(), "rules": rules,
                "samples": [{"id": sid, "filename": s["filename"], "about": SAMPLES[s["filename"]]}
                            for sid, s in samples.items()], "max_logs": MAX_LOGS}

    @app.get("/api/rules/{rule_id}")
    def rule_file(rule_id: str) -> dict:
        """The rule file, as `mazlog rules show` prints it."""
        rule = rule_or_404(rule_id)
        path = rule.path.resolve()
        return {"path": str(path.relative_to(REPO) if path.is_relative_to(REPO) else path),
                "text": rule.path.read_text(encoding="utf-8").rstrip("\n")}

    @app.post("/api/rules/{rule_id}/test")
    def rule_test(rule_id: str) -> dict:
        """Run the fixtures of one rule, as `mazlog rules test ID` does."""
        rule_or_404(rule_id)
        return {"cases": [ruletest.run_case(rule_id, log) for log in fixture_logs(rule_id)]}

    @app.post("/api/explain")
    def explain_lines(body: dict) -> dict:
        """How mazlog reads single lines, as `mazlog explain` prints it."""
        text = body.get("text")
        lines = [line for line in text.splitlines() if line.strip()] if isinstance(text, str) else []
        if not lines:
            raise HTTPException(400, "No log line to explain.")
        if len(lines) > EXPLAIN_LINES:
            raise HTTPException(400, f"At most {EXPLAIN_LINES} lines; use mazlog analyze for a log.")
        shown = command("explain", lines[0]) if len(lines) == 1 else command("explain", "-i", "lines.log")
        return {"text": explain(lines, state["cfg"], config_mod.RULES), "command": shown}

    @app.get("/api/config")
    def get_config() -> dict:
        return config_view()

    @app.post("/api/config/validate")
    def validate_config(body: dict) -> dict:
        return checked(body)

    @app.put("/api/config")
    def put_config(body: dict, save: bool = False) -> dict:
        """Use these settings for the next runs; with save=true also write them to the config file."""
        state["cfg"] = checked(body)
        if save:
            config_mod.save(state["cfg"], cfg_file)
        return config_view()

    @app.post("/api/upload")
    async def upload(request: Request, filename: str = "upload.log") -> dict:
        """Stream the file to disk; the run then refers to it by id."""
        cfg = state["cfg"]
        limit = cfg["coordinator"]["max_file_mb"] * 1024 * 1024
        uid = uuid.uuid4().hex[:12]
        path = upload_dir / uid
        size = 0
        with path.open("wb") as fh:
            async for chunk in request.stream():
                size += len(chunk)
                if size > limit:
                    fh.close()
                    path.unlink(missing_ok=True)
                    raise HTTPException(413, f"The file is larger than {cfg['coordinator']['max_file_mb']} MB.")
                fh.write(chunk)
        uploads[uid] = {"path": path, "filename": Path(filename).name or "upload.log"}
        for old in list(uploads)[:-KEEP_UPLOADS]:
            uploads.pop(old)["path"].unlink(missing_ok=True)
        return {"upload_id": uid, "filename": uploads[uid]["filename"], "size": size}

    @app.websocket("/ws/run")
    async def ws_run(ws: WebSocket) -> None:
        await ws.accept()
        try:
            req = await ws.receive_json()
        except WebSocketDisconnect:
            return

        async def observer(ev: dict) -> None:
            if ev.get("type") != "report":  # the report of each log; the run ends with one "result" instead
                with suppress(Exception):
                    await ws.send_json(ev)

        async def run() -> None:
            try:
                await observer(await result(req, observer))
            except (InputError, ValueError) as e:
                await observer({"type": "error", "error": str(e)})
            except Exception as e:
                await observer({"type": "error", "error": f"{type(e).__name__}: {e}"})

        job = asyncio.create_task(run())
        stop = asyncio.create_task(ws.receive_text())  # any message, or closing the page, stops the run
        await asyncio.wait({job, stop}, return_when=asyncio.FIRST_COMPLETED)
        for t in (job, stop):
            t.cancel()
        await asyncio.gather(job, stop, return_exceptions=True)
        with suppress(Exception):
            await ws.close()

    async def result(req: dict, observer) -> dict:
        """Analyze the logs of a request, several together as `--correlate` does, and return the report
        with its other output formats, the warnings and the command that does the same."""
        cfg = state["cfg"]
        ids = req.get("inputs") or []
        logs = [samples.get(i) or uploads.get(i) for i in ids]
        if not logs or None in logs:
            raise ValueError("The upload expired; press Analyse again.")
        if len(logs) > MAX_LOGS:
            raise ValueError(f"At most {MAX_LOGS} logs can be analysed together.")
        names = [log["filename"] for log in logs]
        if len(set(names)) < len(names):
            raise ValueError("Two logs have the same name; the report tells the logs apart by name.")
        window, options = {}, []
        for bound in ("from", "to"):
            value = (req.get(bound) or "").strip()
            if value:
                try:
                    window[f"time_{bound}"] = parse_time(value, cfg["normalizer"]["timezone"])
                except ValueError:
                    raise ValueError(f"{bound.capitalize()}: '{value}' is not an ISO time; use e.g. "
                                     "2026-11-17T14:00 or 2026-11-17T14:00:00+01:00.") from None
                options += [f"--{bound}", value]
        if len(window) == 2 and window["time_from"] > window["time_to"]:
            raise ValueError("From is later than To.")
        level = req.get("min_level") or None
        if level and level not in g.SEVERITY_ORDER:
            raise ValueError(f"'{level}' is not a severity.")

        if len(logs) > 1:  # the logs must agree on the year before any is analyzed
            cfg = await asyncio.to_thread(with_common_year, cfg, [log["path"] for log in logs])
        reports, warnings = [], []
        for n, log in enumerate(logs):
            await observer({"type": "log_start", "index": n, "of": len(logs), "filename": log["filename"]})
            rep = await analyze(log["path"], log["filename"], cfg, observer=observer,
                                extra_findings=faulty_findings if req.get("inject") else None, **window)
            warnings.append(empty_warning(rep, cfg, bool(window)))
            reports.append(rep)
        rep = reports[0]
        if len(logs) > 1:
            rep = combine(reports, cfg)
            warnings.append(apart_warning(rep["run"]["logs"]))
        if level:
            rep = with_min_level(rep, level)
            options += ["--min-level", level]
        paths = [names[0], "--correlate", *names[1:]] if len(names) > 1 else names
        return {"type": "result", "report": to_json(rep), "warnings": [w for w in warnings if w],
                "command": command("analyze", *paths, *options),
                "formats": {"text": to_text(rep), "text_all": to_text(rep, True),
                            "ecs": to_ecs(rep, config_mod.RULES), "navigator": to_navigator(rep)}}

    return app


def main() -> None:
    import uvicorn

    ap = argparse.ArgumentParser(description="mazlog web demo")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--config", help=f"settings file (default: ./{config_mod.DEFAULT_CONFIG_FILE} if it exists)")
    args = ap.parse_args()
    print(f"mazlog web demo on http://{args.host}:{args.port}")
    uvicorn.run(create_app(args.config), host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
