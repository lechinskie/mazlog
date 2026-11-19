"""Download the public log datasets used by tools/evaluate.py, tests/test_golden.py and tools/bench.py.

    python tools/datasets.py [--only NAME ...] [--dir DIR]

Creates DIR (default: ./datasets) with a .gitignore that keeps it out of git. Files that are already there
are skipped. Only the Python standard library is used. From the large AIT archives only the needed members
are read, with HTTP range requests.
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import shutil
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
ZENODO = "https://zenodo.org/api/records/{}/files/{}/content"
LOGHUB = "https://raw.githubusercontent.com/logpai/loghub/master/"
UA = {"User-Agent": "mazlog-fetch-datasets"}


# ------------------------------------------------------------------ helpers
def _open(url: str, headers: dict | None = None):
    return urllib.request.urlopen(urllib.request.Request(url, headers={**UA, **(headers or {})}), timeout=120)


def _safe(base: Path, name: str) -> Path:
    """`base/name`, without absolute or `..` components."""
    parts = [p for p in PurePosixPath(name).parts if p not in ("", ".", "..", "/")]
    return base.joinpath(*parts)


def _write(dest: Path, src) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")
    with open(tmp, "wb") as f:
        shutil.copyfileobj(src, f, 1 << 20)
    tmp.replace(dest)


def download(url: str, dest: Path) -> None:
    if dest.exists():
        return
    print(f"  {dest}")
    with _open(url) as r:
        _write(dest, r)


def download_gunzip(url: str, dest: Path) -> None:
    if dest.exists():
        return
    print(f"  {dest}")
    with _open(url) as r, gzip.GzipFile(fileobj=r) as g:
        _write(dest, g)


class RangeFile(io.RawIOBase):
    """A remote file read with HTTP range requests, so zipfile can pull single members of a large archive."""

    def __init__(self, url: str):
        self.url, self.pos = url, 0
        with _open(url, {"Range": "bytes=0-0"}) as r:
            self.size = int(r.headers["Content-Range"].rsplit("/", 1)[1])

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.pos

    def seek(self, off: int, whence: int = 0) -> int:
        self.pos = {0: off, 1: self.pos + off, 2: self.size + off}[whence]
        return self.pos

    def readinto(self, buf) -> int:
        if not len(buf) or self.pos >= self.size:
            return 0
        end = min(self.size, self.pos + len(buf)) - 1
        with _open(self.url, {"Range": f"bytes={self.pos}-{end}"}) as r:
            data = r.read()
        buf[:len(data)] = data
        self.pos += len(data)
        return len(data)


def zip_members(url: str, members: list[str], base: Path) -> None:
    """Extract the named members of a remote zip into `base`, keeping their paths."""
    todo = [m for m in members if not _safe(base, m).exists()]
    if not todo:
        return
    with zipfile.ZipFile(io.BufferedReader(RangeFile(url), 1 << 20)) as z:
        for m in todo:
            dest = _safe(base, m)
            print(f"  {dest}")
            with z.open(m) as src:
                _write(dest, src)


def unzip_all(url: str, base: Path) -> None:
    with _open(url) as r:
        data = io.BytesIO(r.read())
    with zipfile.ZipFile(data) as z:
        for info in z.infolist():
            dest = _safe(base, info.filename)
            if info.is_dir() or dest.exists():
                continue
            print(f"  {dest}")
            with z.open(info) as src:
                _write(dest, src)


def untar_all(url: str, base: Path) -> None:
    with _open(url) as r, tarfile.open(fileobj=r, mode="r|gz") as t:
        for info in t:
            dest = _safe(base, info.name)
            if not info.isfile() or dest.exists():
                continue
            print(f"  {dest}")
            _write(dest, t.extractfile(info))


# ------------------------------------------------------------------ datasets
def ait_v1(d: Path) -> None:
    """AIT Log Data Set V1.1, mail.cup.com and mail.onion.com. Zenodo 4264796, CC BY-NC-SA 4.0."""
    files = [f"{kind}/{host}/{log}"
             for kind in ("data", "labels")
             for host in ("mail.cup.com", "mail.onion.com")
             for log in (f"apache2/{host}-access.log", f"apache2/{host}-error.log",
                         "auth.log", "syslog", "daemon.log")]
    files += [f"data/user-{n}/attackLog.txt" for n in (4, 5, 6, 7)]
    zip_members(ZENODO.format(4264796, "AIT-LDS-v1_1.zip"), files, d / "ait-lds-v1.1")


def ait_v2(d: Path) -> None:
    """AIT Log Data Set V2.0, russellmitchell, intranet_server. Zenodo 5789064, CC BY-NC-SA 4.0."""
    logs = "intranet_server/logs"
    site = "apache2/intranet.smith.russellmitchell.com"
    files = [f"gather/{logs}/apache2/error.log.{n}" for n in (1, 2, 3, 4)]
    files += [f"gather/{logs}/{site}-access.log.{n}" for n in (1, 2, 3, 4)]
    files += [f"gather/{logs}/{site}-error.log.{n}" for n in (1, 2, 3)]
    files += [f"gather/{logs}/auth.log", f"gather/{logs}/auth.log.1"]
    files += [f"gather/{logs}/syslog.{n}" for n in (1, 2, 3, 4)]
    files += [f"labels/{logs}/auth.log", f"labels/{logs}/{site}-access.log.2", f"labels/{logs}/{site}-error.log.2"]
    files += ["gather/attacker_0/logs/attacks.log", "dataset.yaml", "processing/config/servers.yaml",
              "processing/config/attacker/foothold.yaml", "processing/config/attacker/escalate.yaml",
              "rules/apache.yaml", "rules/0_auth.yaml"]
    zip_members(ZENODO.format(5789064, "russellmitchell.zip"), files, d / "ait-lds-v2-russellmitchell")


def organization_x(d: Path) -> None:
    """Web Server Log Dataset, Organization X. Zenodo 20001206, MIT. Rotated .gz logs are decompressed."""
    base = d / "webserver-log-dataset-2026"
    if not (base / "organization-x/ground-truth/organization-x.yaml").exists():
        unzip_all(ZENODO.format(20001206, "organization-x.zip"), base)
    for gz in sorted((base / "organization-x").rglob("*.gz")):
        print(f"  {gz.with_suffix('')}")
        with gzip.open(gz) as src:
            _write(gz.with_suffix(""), src)
        gz.unlink()


def secrepo(d: Path) -> None:
    """SecRepo auth.log and its own web server logs, https://www.secrepo.com. CC BY 4.0."""
    download_gunzip("https://secrepo.com/auth.log/auth.log.gz", d / "secrepo/auth/auth.log")
    for day in range(1, 8):
        name = f"access.log.2017-01-0{day}"
        download_gunzip(f"https://secrepo.com/self.logs/{name}.gz", d / "secrepo/weblogs" / name)


def loghub(d: Path) -> None:
    """Loghub 2k samples, https://github.com/logpai/loghub. Research use; cite the Loghub paper."""
    download(LOGHUB + "LICENSE", d / "loghub/LICENSE")
    for sys_, name in (("OpenSSH", "OpenSSH_2k"), ("Linux", "Linux_2k"), ("Apache", "Apache_2k")):
        for suffix in (".log", ".log_structured.csv"):
            download(f"{LOGHUB}{sys_}/{name}{suffix}", d / "loghub" / (name + suffix))


def loghub_full(d: Path) -> None:
    """Loghub full SSH, Linux, Zookeeper and Hadoop sets. Zenodo 8196385, CC BY 4.0."""
    base = d / "loghub-full"
    for name in ("SSH", "Linux", "Zookeeper"):
        if not (base / name / f"{name}.log").exists():
            untar_all(ZENODO.format(8196385, f"{name}.tar.gz"), base / name)
    if not (base / "Hadoop/abnormal_label.txt").exists():
        unzip_all(ZENODO.format(8196385, "Hadoop.zip"), base / "Hadoop")


def cyberlab(d: Path) -> None:
    """CyberLab honeynet (Cowrie), 2019-05-15. Zenodo 3687527, CC BY 4.0.
    The events are also written one JSON object per line, in `.events.json`."""
    base = d / "cyberlab-cowrie"
    gz = base / "cyberlab_2019-05-15.json.gz"
    download(ZENODO.format(3687527, gz.name), gz)
    out = base / "cyberlab_2019-05-15.events.json"
    if out.exists():
        return
    print(f"  {out}")
    with gzip.open(gz, "rt", encoding="utf-8") as f:
        sessions = json.load(f)
    tmp = out.with_name(out.name + ".part")
    with open(tmp, "w", encoding="utf-8") as f:
        for session in sessions:
            for events in session.values():
                for ev in events:
                    f.write(json.dumps(ev, separators=(",", ":")) + "\n")
    tmp.replace(out)


def mawa(d: Path) -> None:
    """Multi-Attacker Web Attack Log Dataset: eight scenarios, each with the access, auth and system logs
    of one server and a ground truth per attacker. Zenodo 23308212, CC BY 4.0."""
    for sim in ("sim-1", "sim-2-1", "sim-2-2", "sim-2-3", "sim-3-1", "sim-3-2", "sim-3-3", "sim-4"):
        if not (d / "mawa" / sim / sim / "log/auth.log").exists():
            unzip_all(ZENODO.format(23308212, f"{sim}.zip"), d / "mawa" / sim)


def database_samples(d: Path) -> None:
    """MySQL, MariaDB and PostgreSQL server logs: the brute force samples of the CrowdSec hub tests
    (https://github.com/crowdsecurity/hub, MIT) and the server logs of the Filebeat module tests
    (https://github.com/elastic/beats, Apache 2.0)."""
    hub = "https://raw.githubusercontent.com/crowdsecurity/hub/master/.tests/"
    for test in ("mysql-bf", "mariadb-bf", "mysql-logs", "pgsql-logs", "pgsql-user-enum"):
        download(f"{hub}{test}/{test}.log", d / "crowdsec-hub" / test / f"{test}.log")
    beats = "https://raw.githubusercontent.com/elastic/beats/main/filebeat/module/"
    for name in ("error", "mariadb-10.4.8", "mysql-ubuntu-5.5.53", "mysql-ubuntu-8.0.15", "mysql-darwin-brew-5.7.10"):
        download(f"{beats}mysql/error/test/{name}.log", d / "filebeat/mysql" / f"{name}.log")
    for name in ("10-default", "12-default", "13-log-statement-all", "ubuntu-9.5", "9.6-debian-with-slowlog", "11.4"):
        download(f"{beats}postgresql/log/test/postgresql-{name}.log", d / "filebeat/postgresql" / f"postgresql-{name}.log")


DATASETS = {
    "ait-v1": ait_v1,
    "ait-v2": ait_v2,
    "mawa": mawa,
    "database-samples": database_samples,
    "organization-x": organization_x,
    "secrepo": secrepo,
    "loghub": loghub,
    "loghub-full": loghub_full,
    "cyberlab": cyberlab,
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--only", nargs="+", choices=list(DATASETS), help="fetch only these datasets")
    ap.add_argument("--dir", type=Path, default=ROOT / "datasets", help="target directory (default: ./datasets)")
    args = ap.parse_args()

    args.dir.mkdir(parents=True, exist_ok=True)
    (args.dir / ".gitignore").write_text("*\n")
    failed = []
    for name in args.only or DATASETS:
        print(name)
        try:
            DATASETS[name](args.dir)
        except Exception as e:
            print(f"  failed: {type(e).__name__}: {e}", file=sys.stderr)
            failed.append(name)
    if failed:
        print(f"failed: {', '.join(failed)}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
