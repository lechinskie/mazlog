"""Wall time and peak memory of `mazlog analyze` on local logs.

    python bench/bench.py [FILE ...] [--repeat N] [--set PATH=VALUE ...]

Without FILE it runs on the public datasets below (see datasets/SOURCES.md); files that are missing are
skipped. Each run is a fresh process. The time is the best of N runs. "RSS MB" is the peak resident memory
of the main process; "total MB" is the peak of the main process and its worker processes together (the
sum of their proportional set sizes, sampled from /proc, so Linux only).
"""

from __future__ import annotations

import argparse
import json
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
print(json.dumps({"seconds": time.perf_counter() - t0,
                  "rss_mb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024}))
sys.exit(code)
"""


def count_lines(path: Path) -> int:
    n = 0
    with path.open("rb") as fh:
        while buf := fh.read(1 << 20):
            n += buf.count(b"\n")
    return n


def tree_mb(root: int) -> float:
    """Memory of a process and its descendants in MB (proportional set size), 0 where /proc has none."""
    parents = {}
    for stat in Path("/proc").glob("[0-9]*/stat"):
        try:
            parents[int(stat.parent.name)] = int(stat.read_text().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            pass
    family = {root}
    while (more := {pid for pid, parent in parents.items() if parent in family} - family):
        family |= more
    kb = 0
    for pid in family:
        try:
            kb += sum(int(line.split()[1]) for line in Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines()
                      if line.startswith("Pss:"))
        except (OSError, ValueError):
            pass
    return kb / 1024


def run(path: Path, settings: list[str]) -> dict:
    args = [x for s in settings for x in ("--set", s)]
    proc = subprocess.Popen([sys.executable, "-c", CHILD, str(ROOT / "src"), str(path), *args],
                            stdout=subprocess.PIPE, text=True)
    total = 0.0
    while proc.poll() is None:
        total = max(total, tree_mb(proc.pid))
        time.sleep(0.05)
    if proc.returncode:
        raise SystemExit(f"mazlog failed on {path}")
    return {**json.loads(proc.stdout.read().strip().splitlines()[-1]), "total_mb": total}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("files", nargs="*", help="logs to analyze instead of the default datasets")
    ap.add_argument("--repeat", type=int, default=3)
    ap.add_argument("--set", action="append", default=[], metavar="PATH=VALUE", help="setting for every run")
    args = ap.parse_args()
    files = [Path(f) for f in args.files] or [ROOT / f for f in DEFAULT_FILES]
    print(f"{'file':<32} {'lines':>9} {'MB':>7} {'seconds':>8} {'lines/s':>9} {'RSS MB':>8} {'total MB':>9}")
    for path in files:
        if not path.is_file():
            print(f"{path.name:<32} (missing, skipped)")
            continue
        lines, size = count_lines(path), path.stat().st_size / 1048576
        runs = [run(path, args.set) for _ in range(args.repeat)]
        best = min(r["seconds"] for r in runs)
        rss, total = max(r["rss_mb"] for r in runs), max(r["total_mb"] for r in runs)
        print(f"{path.name[-32:]:<32} {lines:>9} {size:>7.1f} {best:>8.2f} {lines / best:>9.0f} {rss:>8.0f} "
              f"{total:>9.0f}")


if __name__ == "__main__":
    main()
