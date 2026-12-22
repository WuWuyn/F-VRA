"""Download JARVIS as run in the study into vendor/pythonJaRvis/Jarvis/tool.

JARVIS (https://github.com/pythonJaRvis/pythonJaRvis.github.io) carries no licence, so its code is not
redistributed here. This script takes Jarvis/tool/Jarvis and Jarvis/tool/pycg from the pinned upstream
commit, unchanged, and checks every file against vendor/pythonJaRvis/SOURCES.json.

    python evaluation/fetch_jarvis.py
"""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
import urllib.request
from pathlib import Path

VENDOR = Path(__file__).resolve().parents[1] / "vendor/pythonJaRvis"


def main() -> None:
    sources = json.loads((VENDOR / "SOURCES.json").read_text(encoding="utf-8"))
    url = f"https://codeload.github.com/pythonJaRvis/pythonJaRvis.github.io/tar.gz/{sources['commit']}"
    with urllib.request.urlopen(url, timeout=300) as response:
        archive = tarfile.open(fileobj=io.BytesIO(response.read()), mode="r:gz")
    wanted = sources["files"]
    written = 0
    for member in archive.getmembers():
        relative = member.name.split("/", 1)[-1]
        if relative not in wanted or not member.isfile():
            continue
        data = archive.extractfile(member).read()
        if hashlib.sha256(data).hexdigest() != wanted[relative]:
            raise SystemExit(f"SHA-256 mismatch: {relative}")
        target = VENDOR / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        written += 1
    if written != len(wanted):
        raise SystemExit(f"wrote {written} of {len(wanted)} files")
    print(f"JARVIS {sources['commit'][:8]}: {written} files in {VENDOR / 'Jarvis'}")


if __name__ == "__main__":
    main()
