"""Regression baseline: detection results must not change unless a golden file is updated on
purpose.

Goldens for the real datasets live in tests/golden/real/ (git-ignored); those tests are skipped when
the log or its golden is missing. Regenerate with:
    MAZLOG_UPDATE_GOLDEN=1 python -m pytest tests/test_golden.py
"""

import json
import os
from pathlib import Path

import pytest

from mazlog.pipeline import analyze_sync
from mazlog.report import groups
from scenarios import SCENARIOS, generate

ROOT = Path(__file__).resolve().parent.parent
GOLDEN = Path(__file__).parent / "golden"
UPDATE = bool(os.environ.get("MAZLOG_UPDATE_GOLDEN"))
AIT2_LOGS = ROOT / "datasets/ait-lds-v2-russellmitchell/gather/intranet_server/logs"
REAL = {
    "ait2-auth": AIT2_LOGS / "auth.log",
    "ait2-web-access-2": AIT2_LOGS / "apache2/intranet.smith.russellmitchell.com-access.log.2",
}


def normalized(report: dict) -> dict:
    """The parts of a report that define what was detected (no run ids, timings or free text)."""
    return {
        "summary": {
            k: report["summary"][k]
            for k in (
                "findings_total",
                "verified",
                "corrected",
                "rejected",
                "incidents",
                "other_activity",
            )
        },
        "groups": [
            {
                "id": inc["id"],
                "rules": inc["rules"],
                "severity": inc["severity"],
                "findings": [
                    {
                        "rule": f["rule"],
                        "category": f["category"],
                        "tier": f["tier"],
                        "severity": f["severity"],
                        "confidence": f["confidence"],
                        "entities": f["entities"],
                        "evidence_lines": [e["line"] for e in f["evidence"]],
                    }
                    for f in inc["findings"]
                ],
            }
            for inc in groups(report)
        ],
    }


def check(name: str, golden: Path, report: dict) -> None:
    got = normalized(report)

    if UPDATE:
        golden.parent.mkdir(parents=True, exist_ok=True)
        golden.write_text(json.dumps(got, indent=1) + "\n")

    assert got == json.loads(golden.read_text()), f"{name}: detection results differ from {golden}"


@pytest.fixture(scope="module")
def scenario_dir(tmp_path_factory):
    d = tmp_path_factory.mktemp("golden-scenarios")
    generate(d)
    return d


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_scenario_matches_golden(scenario_dir, name):
    cfg = json.loads((scenario_dir / name.replace(".log", ".expected.json")).read_text())["config"]
    report = analyze_sync((scenario_dir / name).read_bytes(), name, cfg)
    check(name, GOLDEN / name.replace(".log", ".json"), report)


@pytest.mark.parametrize("name", sorted(REAL))
def test_real_dataset_matches_golden(name):
    log, golden = REAL[name], GOLDEN / "real" / f"{name}.json"
    if not log.is_file():
        pytest.skip(f"{log} not present")

    if not golden.is_file() and not UPDATE:
        pytest.skip(f"{golden} not generated")

    report = analyze_sync(log, cfg={"normalizer": {"default_year": 2022}})
    check(name, golden, report)
