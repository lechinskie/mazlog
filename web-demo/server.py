"""mazlog web demo: upload a log, watch the six agents exchange messages, read the report.

Not part of the mazlog product; it only demonstrates the library. Run from the repository root:

    uv pip install -e '.[demo]'
    .venv/bin/python web-demo/server.py [--port 8765] [--config mazlog.config.json]
"""

from __future__ import annotations

import argparse
import asyncio
import shutil
import tempfile
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse

from mazlog import config as config_mod
from mazlog import governance as g
from mazlog.agents import AGENT_ORDER, InputError
from mazlog.pipeline import AGENT_INFO, analyze

HERE = Path(__file__).parent
HARD_UPLOAD_LIMIT = 8192 * 1024 * 1024  # the per-run limit is coordinator.max_file_mb
KEEP_UPLOADS = 5


def _count_lines(path: Path) -> int:
    n = 0
    with path.open("rb") as fh:
        while buf := fh.read(1 << 20):
            n += buf.count(b"\n")
    return n


def faulty_findings(events: list[dict]) -> list[dict]:
    """Three deliberately wrong findings, to show the Verifier (Le2026 Hallucination Guard) catching them."""
    if not events:
        return []
    e = events[0]
    base = dict(agent="signatures", mitre=[], entities={"ips": ["6.6.6.6"], "users": []},
                first_epoch=e["epoch"], last_epoch=e["epoch"], first_ts=e["timestamp"],
                last_ts=e["timestamp"], event_count=1, injected=True)
    return [
        {**base, "id": "DEMO-001", "rule": "injected_hallucination", "category": "Brute Force",
         "domain": g.SECURITY, "tier": g.CONFIRMED, "severity": "HIGH", "confidence": 97,
         "description": "INJECTED: claims a root login that never happened (fabricated evidence).",
         "evidence": [{"line": e["line"], "text": "Accepted password for root from 6.6.6.6 port 22 ssh2"}]},
        {**base, "id": "DEMO-002", "rule": "injected_overconfident", "category": "Brute Force",
         "domain": g.SECURITY, "tier": g.CONTAINED, "severity": "CRITICAL", "confidence": 99,
         "description": "INJECTED: real evidence, but a blocked attack reported at 99% and CRITICAL.",
         "evidence": [{"line": e["line"], "text": e["raw"]}]},
        {**base, "id": "DEMO-003", "rule": "injected_out_of_domain", "category": "Disk Failure",
         "domain": g.HARDWARE, "tier": g.EXPLICIT, "severity": "HIGH", "confidence": 90,
         "description": "INJECTED: signature agent diagnosing a hardware issue (outside its domain).",
         "evidence": [{"line": e["line"], "text": e["raw"]}]},
    ]


def create_app(config_path: str | None = None) -> FastAPI:
    upload_dir = Path(tempfile.mkdtemp(prefix="mazlog-uploads-"))

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        shutil.rmtree(upload_dir, ignore_errors=True)

    app = FastAPI(title="mazlog web demo", docs_url="/api/docs", lifespan=lifespan)
    cfg_file = Path(config_path) if config_path else Path(config_mod.DEFAULT_CONFIG_FILE)
    config_mod.use_rules(config_mod.user_rules_dir(cfg_file))
    state = {"cfg": config_mod.load(config_path, must_exist=False)}
    uploads: dict[str, dict] = {}

    @app.post("/api/upload")
    async def upload(request: Request, filename: str = "upload.log") -> dict:
        """Stream a (possibly large) log to a temp file; runs then refer to it by id."""
        uid = uuid.uuid4().hex[:12]
        path = upload_dir / uid
        size = 0
        with path.open("wb") as fh:
            async for chunk in request.stream():
                size += len(chunk)
                if size > HARD_UPLOAD_LIMIT:
                    fh.close()
                    path.unlink(missing_ok=True)
                    raise HTTPException(413, "File too large")
                fh.write(chunk)
        lines = await asyncio.to_thread(_count_lines, path)
        uploads[uid] = {"path": path, "filename": Path(filename).name or "upload.log", "size": size}
        for old in list(uploads)[:-KEEP_UPLOADS]:
            uploads.pop(old)["path"].unlink(missing_ok=True)
        return {"upload_id": uid, "filename": uploads[uid]["filename"], "size": size, "lines": lines}

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(HERE / "index.html")

    @app.get("/api/meta")
    def meta() -> dict:
        return {"schema": config_mod.schema_json(), "agents": AGENT_ORDER, "agent_info": AGENT_INFO,
                "config_file": str(cfg_file.resolve())}

    @app.get("/api/config")
    def get_config() -> dict:
        return state["cfg"]

    @app.put("/api/config")
    def put_config(body: dict) -> dict:
        try:
            cfg = config_mod.validate(body)
        except config_mod.ConfigError as e:
            raise HTTPException(400, str(e)) from None
        config_mod.save(cfg, cfg_file)
        state["cfg"] = cfg
        return cfg

    @app.post("/api/config/validate")
    def validate_config(body: dict) -> dict:
        try:
            return config_mod.validate(body)
        except config_mod.ConfigError as e:
            raise HTTPException(400, str(e)) from None

    @app.post("/api/config/reset")
    def reset_config() -> dict:
        cfg = config_mod.defaults()
        config_mod.save(cfg, cfg_file)
        state["cfg"] = cfg
        return cfg

    @app.websocket("/ws/run")
    async def ws_run(ws: WebSocket) -> None:
        await ws.accept()
        try:
            req = await ws.receive_json()
            try:
                cfg = config_mod.validate(req.get("config") or state["cfg"])
            except config_mod.ConfigError as e:
                await ws.send_json({"type": "error", "error": f"Configuration: {e}"})
                return

            async def observer(ev: dict) -> None:
                await ws.send_json(ev)

            try:
                if req.get("upload_id"):
                    up = uploads.get(req["upload_id"])
                    if up is None:
                        await ws.send_json({"type": "error", "error": "Upload expired; choose the file again."})
                        return
                    data, filename = await asyncio.to_thread(up["path"].read_bytes), up["filename"]
                else:
                    data, filename = req.get("text", ""), req.get("filename") or "input.log"
                await analyze(data, filename, cfg, observer=observer, delay_ms=int(req.get("delay_ms") or 0),
                              extra_findings=faulty_findings if req.get("inject") else None)
            except InputError as e:
                await ws.send_json({"type": "error", "error": f"Input rejected: {e}"})
            except Exception as e:  # surface agent failures to the UI
                await ws.send_json({"type": "error", "error": f"{type(e).__name__}: {e}"})
        except WebSocketDisconnect:
            return
        finally:
            try:
                await ws.close()
            except RuntimeError:
                pass

    return app


def main() -> None:
    import uvicorn

    ap = argparse.ArgumentParser(description="mazlog web demo")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--config", help=f"config JSON read and saved by the demo (default: ./{config_mod.DEFAULT_CONFIG_FILE})")
    args = ap.parse_args()
    print(f"mazlog web demo on http://{args.host}:{args.port}")
    uvicorn.run(create_app(args.config), host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
