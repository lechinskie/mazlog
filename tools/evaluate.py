"""Evaluate mazlog on the real public datasets in ./datasets (python tools/datasets.py).

    python tools/evaluate.py [--only NAME] [--config FILE]

Labeled sets (AIT Log Data Sets) are scored line by line against the dataset's own labels:
  - an incident is a true positive if any of its evidence lines is labeled as attack;
  - an incident with no attack line is a false alarm;
  - "steps found" lists which attack labels appear in the evidence of any incident.
Unlabeled sets (real Internet-facing servers) can only be counted: how many incidents mazlog raises
per 10k lines, and from which rules. Files that are not present are skipped.

The logs of one server are then analyzed together (mazlog analyze --correlate) on the sets that hold the
web and the system logs of the same attack: AIT V2, and the eight scenarios of the Multi-Attacker Web
Attack dataset, whose ground truth names the attacker behind each step. For each incident it prints the
logs it spans and the attackers in it.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "datasets"
sys.path.insert(0, str(ROOT / "src"))

from mazlog import config as config_mod  # noqa: E402
from mazlog.pipeline import analyze_sync, correlate_sync  # noqa: E402
from mazlog.report import groups  # noqa: E402

V2 = "ait-lds-v2-russellmitchell"
V2_LOGS = f"{V2}/gather/intranet_server/logs"
V2_LABELS = f"{V2}/labels/intranet_server/logs"
V2_WEB = "apache2/intranet.smith.russellmitchell.com-access.log"


@dataclass
class Dataset:
    name: str
    log: str                       # relative to datasets/
    labels: str | None = None      # relative to datasets/
    label_format: str | None = None  # "ait1" | "ait2" | "none" (labeled: no attack lines) | None (unlabeled)
    year: int = 0                  # for syslog lines without a year
    group: str = ""
    extra: dict = field(default_factory=dict)


DATASETS: list[Dataset] = [
    # --- AIT V2 (Landauer et al. 2023): one full attack, per-line labels
    Dataset("ait2-web-attack", f"{V2_LOGS}/{V2_WEB}.2", f"{V2_LABELS}/{V2_WEB}.2", "ait2", 2022, "AIT V2"),
    Dataset("ait2-auth-attack", f"{V2_LOGS}/auth.log", f"{V2_LABELS}/auth.log", "ait2", 2022, "AIT V2"),
    Dataset("ait2-web-benign-1", f"{V2_LOGS}/{V2_WEB}.1", None, "none", 2022, "AIT V2"),
    Dataset("ait2-web-benign-3", f"{V2_LOGS}/{V2_WEB}.3", None, "none", 2022, "AIT V2"),
    Dataset("ait2-web-benign-4", f"{V2_LOGS}/{V2_WEB}.4", None, "none", 2022, "AIT V2"),
    Dataset("ait2-auth-benign", f"{V2_LOGS}/auth.log.1", None, "none", 2022, "AIT V2"),
    # --- AIT V1.1 (Landauer et al. 2021): 6 days, attacks on day 5, per-line labels
    *[Dataset(f"ait1-{h}-{kind}", f"ait-lds-v1.1/data/mail.{h}.com/{path}",
              f"ait-lds-v1.1/labels/mail.{h}.com/{path}", "ait1", 2020, "AIT V1.1")
      for h in ("cup", "onion")
      for kind, path in (("web", f"apache2/mail.{h}.com-access.log"), ("auth", "auth.log"))],
    # --- unlabeled real servers
    Dataset("secrepo-auth", "secrepo/auth/auth.log", group="SecRepo"),
    *[Dataset(f"secrepo-web-01-0{d}", f"secrepo/weblogs/access.log.2017-01-0{d}", group="SecRepo")
      for d in range(1, 8)],
    Dataset("loghub-openssh-2k", "loghub/OpenSSH_2k.log", group="Loghub"),
    Dataset("loghub-linux-2k", "loghub/Linux_2k.log", group="Loghub"),
    Dataset("loghub-ssh-full", "loghub-full/SSH/SSH.log", group="Loghub"),
    Dataset("loghub-linux-full", "loghub-full/Linux/Linux.log", group="Loghub"),
    Dataset("orgx-auth", "webserver-log-dataset-2026/organization-x/log/auth.log", year=2025, group="Org X"),
    *[Dataset(f"orgx-web{s}", f"webserver-log-dataset-2026/organization-x/log/apache2/web-access.log{s}",
              year=2025, group="Org X")
      for s in [""] + [f".{i}" for i in range(1, 15)]],
]


def load_labels(ds: Dataset) -> dict[int, list[str]] | None:
    if ds.label_format is None:
        return None
    if ds.label_format == "none":
        return {}
    out: dict[int, list[str]] = {}
    path = DATA / ds.labels
    if ds.label_format == "ait2":
        for line in path.open():
            d = json.loads(line)
            out[d["line"]] = d["labels"]
    else:  # ait1: one "time_label,line_label" per log line, CRLF
        for i, line in enumerate(path.open(newline=""), 1):
            parts = line.strip().split(",")
            if len(parts) >= 2 and parts[1] not in ("0", ""):
                out[i] = [f"line_label_{parts[1]}"]
    return out


def evaluate(ds: Dataset, base_cfg: dict | None = None) -> dict | None:
    path = DATA / ds.log
    if not path.is_file() or (ds.labels and not (DATA / ds.labels).is_file()):
        return None
    cfg = config_mod.validate({**(base_cfg or {})})
    if ds.year:
        cfg["normalizer"]["default_year"] = ds.year
    if ds.label_format:  # keep every evidence line so the labels can be matched (report would show 10)
        cfg["signatures"]["max_evidence_lines"] = 1000
    rep = analyze_sync(path, cfg=cfg)
    labels = load_labels(ds)
    rules = Counter(r for i in rep["incidents"] for r in i["rules"])
    res = {"name": ds.name, "group": ds.group, "lines": rep["run"]["lines"], "log_type": rep["run"]["log_type"],
           "seconds": rep["run"]["elapsed_s"], "findings": rep["summary"]["findings_total"],
           "incidents": rep["summary"]["incidents"] + rep["summary"]["other_activity"],
           "detected": rep["summary"]["incidents"],
           "detected_rules": dict(rules.most_common()), "labeled": labels is not None}
    if labels is None:
        return res
    steps = Counter(x for v in labels.values() for x in v)
    found: set[str] = set()
    tp_det = fp_det = tp_find = n_find = 0
    false_alarms = []
    for inc in groups(rep):
        lines = {e["line"] for f in inc["findings"] for e in f["evidence"]}
        attack = any(ln in labels for ln in lines)
        found |= {x for ln in lines if ln in labels for x in labels[ln]}
        for f in inc["findings"]:
            n_find += 1
            tp_find += any(e["line"] in labels for e in f["evidence"])
        if inc["id"].startswith("INC-"):
            if attack:
                tp_det += 1
            else:
                fp_det += 1
                false_alarms.append(f"{inc['id']} {','.join(inc['rules'])} {','.join(inc['entities']['ips'][:2] + inc['entities']['users'][:2])}")
    res.update(attack_lines=len(labels), attack_detected=tp_det > 0 if labels else None,
               detected_true=tp_det, detected_false=fp_det, false_alarms=false_alarms,
               finding_precision=round(tp_find / n_find, 3) if n_find else None,
               steps={s: s in found for s in steps})
    return res


MAWA = ("sim-1", "sim-2-1", "sim-2-2", "sim-2-3", "sim-3-1", "sim-3-2", "sim-3-3", "sim-4")
# name, logs of one server (relative to datasets/), settings, ground truth with the attackers or None
SERVERS = [
    ("ait2-intranet", [f"{V2_LOGS}/{V2_WEB}.2", f"{V2_LOGS}/auth.log"], {}, None),
    *[(f"mawa-{sim}", [f"mawa/{sim}/{sim}/log/{log}" for log in ("apache2/access.log", "auth.log", "syslog")],
       {"normalizer": {"timezone": "+07:00"}}, f"mawa/{sim}/{sim}/ground-truth/high-level-ground-truth.csv")
      for sim in MAWA],
]


def attackers(path: Path) -> set[str]:
    """The addresses the ground truth of a MAWA scenario names as actors."""
    csv.field_size_limit(sys.maxsize)  # the last column lists every line of a step
    with open(path, newline="", encoding="utf-8") as f:
        actors = {a for row in csv.DictReader(f) for a in (row.get("actor") or "").split("|")}
    return {a for a in actors if a.count(".") == 3}


def correlated(only: str | None, base_cfg: dict | None) -> None:
    print("\nLogs of one server, analyzed together")
    for name, logs, settings, truth in SERVERS:
        paths = [DATA / log for log in logs]
        if (only and only not in name) or not all(p.is_file() for p in paths):
            continue
        cfg = config_mod.validate({**(base_cfg or {})})
        for section, values in settings.items():
            cfg[section].update(values)
        rep = correlate_sync(paths, cfg)
        known = attackers(DATA / truth) if truth else set()
        print(f"{name:<16} {len(rep['incidents'])} incidents, other activity in {len(rep['other_activity'])} groups"
              + (f"; attackers in the ground truth: {', '.join(sorted(known))}" if known else ""))
        for inc in rep["incidents"]:
            who = [ip for ip in inc["entities"]["ips"] if ip in known] if known else inc["entities"]["ips"]
            print(f"{'':<16}   {inc['id']} {', '.join(inc['logs'])}: {', '.join(who) or '-'}; "
                  f"{', '.join(inc['rules'])}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--only", help="substring of the dataset names to run")
    ap.add_argument("--config", help="mazlog config JSON to evaluate (default: built-in defaults)")
    ap.add_argument("--json", help="write all results here")
    args = ap.parse_args()
    base = config_mod.load(args.config) if args.config else None
    results = []
    for ds in DATASETS:
        if args.only and args.only not in ds.name:
            continue
        r = evaluate(ds, base)
        if r is None:
            print(f"{ds.name:<22} (missing, skipped)")
            continue
        results.append(r)
        per10k = 1e4 * r["detected"] / max(1, r["lines"])
        line = (f"{r['name']:<22} {r['log_type']:<6} {r['lines']:>8} lines  {r['findings']:>4} findings  "
                f"{r['detected']:>3} detected ({per10k:.1f}/10k lines)")
        if r["labeled"] and r["attack_lines"]:
            line += (f"  | attack {'FOUND' if r['attack_detected'] else 'MISSED'}, false alarms {r['detected_false']}, "
                     f"finding precision {r['finding_precision']}")
        elif r["labeled"]:
            line += f"  | benign: false alarms {r['detected_false']}"
        print(line)
        if r["detected_rules"]:
            print(f"{'':<22}   detected by: {r['detected_rules']}")
        if r.get("steps"):
            missed = [s for s, ok in r["steps"].items() if not ok]
            print(f"{'':<22}   attack steps missed: {missed or 'none'}")
        for fa in r.get("false_alarms", [])[:5]:
            print(f"{'':<22}   false alarm: {fa}")
    if args.json:
        Path(args.json).write_text(json.dumps(results, indent=2))
    correlated(args.only, base)


if __name__ == "__main__":
    main()
