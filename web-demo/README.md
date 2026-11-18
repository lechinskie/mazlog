# mazlog web demo

A browser demonstration of mazlog. It is **not part of the product**; the product is the `mazlog` command
and the `mazlog` Python package. The demo only calls `mazlog.pipeline.analyze()` and draws what the agents do.

```bash
uv pip install -e '.[demo]'                 # from the repository root: adds FastAPI + uvicorn
.venv/bin/python web-demo/server.py         # http://127.0.0.1:8765  (--port, --host, --config)
```

The demo has four tabs:

- **Run**: upload a log or paste lines, then watch the agents exchange messages, with a slider for the message delay.
  - "Add three wrong findings" feeds a fabricated, an overconfident and an out-of-domain finding to the Verifier, so you can see it reject and correct them.
- **Report**: the incidents, their evidence, the Verifier's audit, and Markdown/JSON downloads.
- **Configuration**: a form over the same settings as `mazlog config list`. Saving it writes `mazlog.config.json`, the same file the command line reads.
- **Agents & papers**: what each agent does and which paper it is based on.
