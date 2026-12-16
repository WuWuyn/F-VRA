"""Pack a finished evaluation into one archive, with the SHA-256 of every file in it.

  $env:PYSHARE_DATASET = "v15"; python tools/snapshot_evaluation.py full
  $env:PYSHARE_DATASET = "v16"; python tools/snapshot_evaluation.py slice --skip eval/final eval/merged-try

The archive holds the inputs, labels, answers, the project files that name each package graph, the
reports and the code of the evaluation. The package graphs stay in the pyshare-build store: they are
kept by content and never overwritten. An existing archive is never replaced.
"""
from __future__ import annotations

import argparse
import hashlib
import subprocess
from zipfile import ZIP_DEFLATED, ZipFile

import build_reachability as build
import pyshare_eval as ev

HOME = build.REPO / "experiments/pyshare_evaluation"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("packages", choices=("full", "slice"), help="which project files the answers used")
    parser.add_argument("--skip", nargs="*", default=[], help="folders of the evaluation to leave out")
    args = parser.parse_args()
    target = build.RUNS / "snapshots" / f"evaluation-{build.DATASET}-{args.packages}.zip"
    if target.is_file():
        raise SystemExit(f"{target} exists already")
    store = build.RUNS / "pyshare-build" / build.engine_id()
    files = {f"evaluation/{path.relative_to(ev.OUT).as_posix()}": path for path in sorted(ev.OUT.rglob("*")) if path.is_file()
             and not any(path.relative_to(ev.OUT).as_posix().startswith(skip + "/") for skip in args.skip)}
    for row in ev.cases("eval", store, only_slice=args.packages == "slice").values():
        for path in (row["project"], row["project"].with_name(row["project"].name.replace(".json.gz", ".status.json"))):
            files[f"projects/{path.name}"] = path
    files |= {f"report/{path.relative_to(HOME).as_posix()}": path for path in sorted(HOME.rglob("*")) if path.is_file()}
    files |= {f"code/{path.relative_to(build.REPO).as_posix()}": path for pattern in ("pyshare_*.py", "build_reachability.py", "sca_baseline.py")
              for path in sorted((build.REPO / "tools").glob(pattern))}
    target.parent.mkdir(parents=True, exist_ok=True)
    partial, sums = target.with_suffix(".partial"), []
    with ZipFile(partial, "w", ZIP_DEFLATED) as archive:
        for name, path in files.items():
            data = path.read_bytes()
            sums.append(f"{hashlib.sha256(data).hexdigest()}  {name}")
            archive.writestr(name, data)
        commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=build.REPO, capture_output=True, text=True).stdout.strip()
        archive.writestr("SHA256SUMS", "\n".join(sums) + "\n")
        archive.writestr("ORIGIN", f"commit {commit} with uncommitted changes; engine {build.engine_id()}\n")
    with ZipFile(partial) as archive:
        if archive.testzip() or len(archive.namelist()) != len(files) + 2:
            raise SystemExit("the archive is damaged")
    partial.replace(target)
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    note = HOME / "snapshots.txt"
    with note.open("a", encoding="utf-8", newline="\n") as stream:
        stream.write(f"{digest}  {target.relative_to(build.REPO).as_posix()}  {len(files)} files\n")
    print(f"{target}: {len(files)} files, {target.stat().st_size / 1e6:.0f} MB, {digest}")


if __name__ == "__main__":
    main()
