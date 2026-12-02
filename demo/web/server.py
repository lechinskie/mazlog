"""mazlog web demo: analyze a log file and watch the six agents exchange messages.

Not part of the mazlog product; it only calls mazlog.pipeline.analyze() and shows what the agents do.
Run from the repository root:

    uv pip install -e '.[demo]'
    .venv/bin/python demo/web/server.py [--port 8765] [--config mazlog.config.json]
"""

from __future__ import annotations

import argparse
import asyncio
import shutil
import tempfile
import uuid
from contextlib import asynccontextmanager, suppress
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse

from mazlog import config as config_mod
from mazlog import governance as g
from mazlog.agents import AGENT_ORDER, InputError
from mazlog.pipeline import analyze

HERE = Path(__file__).parent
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
KEEP_UPLOADS = 2  # uploads can be gigabytes; keep the last two so a file can be analyzed again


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

    def config_view() -> dict:
        saved = config_mod.load(cfg_file, must_exist=False) if cfg_file.exists() else config_mod.defaults()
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
                  "logsource": r.logsource, "techniques": r.techniques} for r in config_mod.RULES.values()]
        return {"agents": AGENT_ORDER, "agent_info": AGENT_INFO, "schema": config_mod.schema_json(), "rules": rules}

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
        up = uploads.get(req.get("upload_id", ""))
        if up is None:
            await ws.send_json({"type": "error", "error": "The upload expired; choose the file again."})
            await ws.close()
            return

        async def observer(ev: dict) -> None:
            with suppress(Exception):
                await ws.send_json(ev)

        async def run() -> None:
            try:
                await analyze(up["path"], up["filename"], state["cfg"], observer=observer,
                              extra_findings=faulty_findings if req.get("inject") else None)
            except InputError as e:
                await observer({"type": "error", "error": f"Input rejected: {e}"})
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
