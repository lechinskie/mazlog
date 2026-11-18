"""Wall time and peak memory of `mazlog analyze` on local logs.

    python bench/bench.py [FILE ...] [--repeat N] [--set PATH=VALUE ...]

Without FILE it runs on the public datasets below (see datasets/SOURCES.md); files that are missing are
skipped. Each run is a fresh process. The time is the best of N runs, the memory the largest peak RSS of
the main process and of any worker process.
"""

from __future__ import annotations

import argparse
import json
import resource
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FILES = [
    "datasets/ait-lds-v1.1/data/mail.cup.com/apache2/mail.cup.com-access.log",
    "datasets/loghub-full/SSH/SSH.log",
]
CHILD = """
import json, resource, sys, time
sys.path.insert(0, sys.argv[1])
from mazlog.cli import main
t0 = time.perf_counter()
code = main(["analyze", sys.argv[2], "-q", *sys.argv[3:]])
mb = lambda who: resource.getrusage(who).ru_maxrss / 1024
print(json.dumps({"code": code, "seconds": time.perf_counter() - t0,
                  "rss_mb": mb(resource.RUSAGE_SELF), "worker_rss_mb": mb(resource.RUSAGE_CHILDREN)}))
"""


def count_lines(path: Path) -> int:
    n = 0
    with path.open("rb") as fh:
        while buf := fh.read(1 << 20):
            n += buf.count(b"\n")
    return n


def run(path: Path, settings: list[str]) -> dict:
    args = [x for s in settings for x in ("--set", s)]
    out = subprocess.run([sys.executable, "-c", CHILD, str(ROOT / "src"), str(path), *args],
                         capture_output=True, text=True, check=True)
    return json.loads(out.stdout.strip().splitlines()[-1])


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("files", nargs="*", help="logs to analyze instead of the default datasets")
    ap.add_argument("--repeat", type=int, default=3)
    ap.add_argument("--set", action="append", default=[], metavar="PATH=VALUE", help="setting for every run")
    args = ap.parse_args()
    files = [Path(f) for f in args.files] or [ROOT / f for f in DEFAULT_FILES]
    print(f"{'file':<32} {'lines':>9} {'MB':>7} {'seconds':>8} {'lines/s':>9} {'RSS MB':>8} {'worker MB':>10}")
    for path in files:
        if not path.is_file():
            print(f"{path.name:<32} (missing, skipped)")
            continue
        lines, size = count_lines(path), path.stat().st_size / 1048576
        runs = [run(path, args.set) for _ in range(args.repeat)]
        best = min(r["seconds"] for r in runs)
        rss, worker = max(r["rss_mb"] for r in runs), max(r["worker_rss_mb"] for r in runs)
        print(f"{path.name[-32:]:<32} {lines:>9} {size:>7.1f} {best:>8.2f} {lines / best:>9.0f} {rss:>8.0f} "
              f"{worker:>10.0f}")


if __name__ == "__main__":
    main()
