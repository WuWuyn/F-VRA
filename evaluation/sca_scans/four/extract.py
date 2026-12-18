"""Materialize regular files of the pinned snapshots in a Linux scratch volume."""
import hashlib
import json
import shutil
import tarfile
from pathlib import Path, PurePosixPath

out = Path("/runfiles")
rows = json.loads((out / "cohort.json").read_bytes())
receipts = []
for index, row in enumerate(rows):
    rid = row["repo_id"]
    assert rid.isdecimal()
    ref = row["source_archive"]
    archive = Path("/archives") / rid / (row["commit_sha"] + ".tar.gz")
    with archive.open("rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == ref["sha256"]
    root = Path("/sources") / f"{index // 12:03}" / rid
    root.mkdir(parents=True, exist_ok=True)
    files = links = size = 0
    prefix = None
    with tarfile.open(archive, "r|gz") as tar:
        for member in tar:
            name = PurePosixPath(member.name)
            if name.is_absolute() or ".." in name.parts or not name.parts:
                raise ValueError("invalid archive name")
            prefix = prefix or name.parts[0]
            assert name.parts[0] == prefix
            if not member.isfile():
                links += int(not member.isdir())
                continue
            path = root.joinpath(*name.parts[1:])
            path.parent.mkdir(parents=True, exist_ok=True)
            with tar.extractfile(member) as src, path.open("wb") as dest:
                shutil.copyfileobj(src, dest)
            files += 1
            size += member.size
    receipts.append(dict(repo_id=rid, group=root.parent.name, files=files, bytes=size,
                         skipped_links_or_special=links, sha256=ref["sha256"]))
    if (index+1) % 50 == 0:
        print(index+1, flush=True)
(out / "source-receipts.json").write_text(json.dumps(receipts, indent=2))
