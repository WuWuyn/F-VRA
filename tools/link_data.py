"""Let a second checkout, such as the refactor worktree, read the data that git does not hold.

  python tools/link_data.py --source ../F-VRA          make the links
  python tools/link_data.py --source ../F-VRA --check  list what is linked, missing or a real folder
  python tools/link_data.py --unlink                   remove the links, never what they point to

Each folder below is joined to the same folder of the source checkout: an NTFS junction on Windows,
a symbolic link elsewhere. The links are for reading. A command that writes below one of them writes
into the source checkout, so build steps (build_reachability.py wheels, facts, projects) must not run
through them; run those in the source checkout or with a --store of their own.

Remove the links with --unlink before git clean -x, git worktree remove or deleting the checkout:
those can follow a junction and delete the data of the source checkout.
"""

from __future__ import annotations

import argparse
import os
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
RUNS = "artifacts/pipeline_runs"

# Folders outside git that the v16 tools, the report scripts and check_golden.py read.
FOLDERS = (
    f"{RUNS}/pyshare-build/63fca8065776/graphs",
    f"{RUNS}/pyshare-build/facts-7",
    f"{RUNS}/reachability-v16",
    f"{RUNS}/evaluation-v16-20261214/eval/baselines/jarvis",
    f"{RUNS}/evaluation-v16-20261214/jarvis-env",
    f"{RUNS}/sca-coverage-v15",
    f"{RUNS}/sca-four-v15-20261213",
    f"{RUNS}/path-review-all",
    f"{RUNS}/path-review-v16",
    # v15 inputs that some v16 steps and sharing.py still read, and the PyCG and PyFlow environment.
    f"{RUNS}/reachability-v15",
    f"{RUNS}/evaluation-v15-20261214",
    f"{RUNS}/measurement-v15-20261213",
    f"{RUNS}/path-review-v15",
    "output-rq3",
)
FILES = (f"{RUNS}/protocol-v16.json",)  # small files are copied rather than linked


def link(target: Path, source: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(target), str(source)], check=True, capture_output=True)
    else:
        target.symlink_to(source, target_is_directory=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", type=Path, help="the checkout that holds the data")
    parser.add_argument("--check", action="store_true", help="only report")
    parser.add_argument("--unlink", action="store_true", help="remove the links this script made")
    args = parser.parse_args()
    if args.unlink:
        for name in FOLDERS:
            here = REPO / name
            if here.is_junction() or here.is_symlink():
                os.rmdir(here) if here.is_junction() else here.unlink()  # the link only
                print(f"unlinked          {name}")
        return
    if args.source is None:
        raise SystemExit("--source is needed to make or check the links.")
    source = args.source.resolve()
    if source == REPO:
        raise SystemExit("The source is this checkout.")
    for name in (*FOLDERS, *FILES):
        here, there = REPO / name, source / name
        if not there.exists():
            print(f"absent in source  {name}")
        elif here.is_junction() or here.is_symlink():
            print(f"linked            {name}")
        elif here.exists():
            print(f"real here         {name}")
        elif args.check:
            print(f"missing           {name}")
        elif name in FILES:
            here.write_bytes(there.read_bytes())
            print(f"copied            {name}")
        else:
            link(here, there)
            print(f"linked now        {name}")


if __name__ == "__main__":
    main()
