"""Build the Zenodo package: the files of git at HEAD and the data outside git that the results need.

  python tools/zenodo.py --out <folder>

Writes <folder>/fvra.zip and <folder>/fvra.zip.sha256. The archive holds one folder, fvra/, laid out as this
repository. The data outside git are the files listed in tools/zenodo-data.txt; they must be present here
(tools/link_data.py). Unpacked, the package re-runs every table and figure (tools/check_golden.py rerun).

The copies in the archive are anonymized; the files here are not touched. Some files outside git name the
machine or the scanner account of the study: the temporary folder in the skipped files of some call graphs,
and the Snyk organization and Semgrep deployment in the SCA scan reports. SCRUB rewrites them, inside .gz
files too. No script reads those fields.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import re
import subprocess
import zipfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
LIST = REPO / "tools/zenodo-data.txt"
PREFIX = "fvra/"
SCRUB = (
    (re.compile(rb"C:(\\+)Users\1lwh4i\1AppData\1Local\1Temp"), b"%TEMP%"),  # any level of JSON escaping
    (re.compile(rb"wuwuyn", re.IGNORECASE), b"anonymous"),
)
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


def scrubbed(path: Path) -> bytes | None:
    """The bytes of path with SCRUB applied, or None when nothing changes."""
    data = path.read_bytes()
    packed = path.suffix == ".gz"
    try:
        text = gzip.decompress(data) if packed else data
    except gzip.BadGzipFile:
        return None
    clean = text
    for pattern, replacement in SCRUB:
        clean = pattern.sub(replacement, clean)
    if clean == text:
        return None
    return gzip.compress(clean, mtime=0) if packed else clean


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    target = args.out / "fvra.zip"
    files = outside_files()
    subprocess.run(["git", "archive", "--format=zip", f"--prefix={PREFIX}", "-o", str(target), "HEAD"],
                   cwd=REPO, check=True)
    changed = 0
    with zipfile.ZipFile(target, "a", allowZip64=True) as archive:
        for path in files:
            method = zipfile.ZIP_STORED if path.suffix in PACKED else zipfile.ZIP_DEFLATED
            name = PREFIX + path.relative_to(REPO).as_posix()
            clean = scrubbed(path) if path.suffix != ".zip" else None
            if clean is None:
                archive.write(path, name, compress_type=method)
            else:
                changed += 1
                info = zipfile.ZipInfo.from_file(path, name)
                info.compress_type = method
                archive.writestr(info, clean)
    digest = hashlib.sha256()
    with target.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    (args.out / "fvra.zip.sha256").write_text(f"{digest.hexdigest()}  fvra.zip\n", encoding="utf-8")
    print(f"{target}: {target.stat().st_size / 1e9:.2f} GB, {len(files)} files outside git, {changed} anonymized, "
          f"sha256 {digest.hexdigest()}")


if __name__ == "__main__":
    main()
