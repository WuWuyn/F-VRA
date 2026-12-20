"""Build the Zenodo package: the files of git at HEAD and the data outside git that the results need.

  python tools/zenodo.py --out <folder>

Writes <folder>/fvra.zip and <folder>/fvra.zip.sha256. The archive holds one folder, fvra/, laid out as this
repository. The data outside git are the files listed in tools/zenodo-data.txt; they must be present here
(tools/link_data.py). Unpacked, the package re-runs every table and figure (tools/check_golden.py rerun).
"""

from __future__ import annotations

import argparse
import hashlib
import subprocess
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
LIST = REPO / "tools/zenodo-data.txt"
PREFIX = "fvra/"
PACKED = {".gz", ".zip", ".zst", ".png", ".whl"}  # already compressed: stored as they are


def outside_files() -> list[Path]:
    files = []
    for line in LIST.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        path = REPO / line
        if line.endswith("/"):
            if not path.is_dir():
                raise SystemExit(f"missing folder {line}")
            files += sorted(item for item in path.rglob("*") if item.is_file() and "__pycache__" not in item.parts)
        elif path.is_file():
            files.append(path)
        else:
            raise SystemExit(f"missing file {line}")
    return files


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    target = args.out / "fvra.zip"
    files = outside_files()
    subprocess.run(["git", "archive", "--format=zip", f"--prefix={PREFIX}", "-o", str(target), "HEAD"],
                   cwd=REPO, check=True)
    with zipfile.ZipFile(target, "a", allowZip64=True) as archive:
        for path in files:
            method = zipfile.ZIP_STORED if path.suffix in PACKED else zipfile.ZIP_DEFLATED
            archive.write(path, PREFIX + path.relative_to(REPO).as_posix(), compress_type=method)
    digest = hashlib.sha256()
    with target.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    (args.out / "fvra.zip.sha256").write_text(f"{digest.hexdigest()}  fvra.zip\n", encoding="utf-8")
    print(f"{target}: {target.stat().st_size / 1e9:.2f} GB, {len(files)} files outside git, sha256 {digest.hexdigest()}")


if __name__ == "__main__":
    main()
