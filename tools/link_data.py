"""Bring the data that git does not hold into this checkout's layout.

  python tools/link_data.py --source ../F-VRA          link each folder below to the old checkout
  python tools/link_data.py --source ../F-VRA --check  list what is linked, missing or a real folder
  python tools/link_data.py --unlink                   remove the links, never what they point to
  python tools/link_data.py --source ../F-VRA --move   move the folders of the old checkout here

The large outputs of the experiments (the benchmark workspace, call graphs, facts, SCA scans, localization
runs and the baseline environments) stay outside git. LAYOUT lists where each one lives in this
checkout and where it lived in a checkout from before the refactor (tag pre-refactor-2026-12-18).

A link is an NTFS junction on Windows and a symbolic link elsewhere. Links are for reading: a command
that writes below one writes into the old checkout, so build steps (evaluation/build_store.py wheels,
facts, projects) must not run through them; give those a --store of their own.

Remove the links with --unlink before git clean -x, git worktree remove or deleting the checkout: those
can follow a junction and delete the data of the old checkout.

--move renames the folders instead (same disk only), so the old checkout loses them. Use it once,
when this layout replaces the old one; it refuses when the target exists.
"""

from __future__ import annotations

import argparse
import os
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
RUNS = "artifacts/pipeline_runs"

# This checkout                          the checkout before the refactor
LAYOUT = {
    "data/benchmark/workspace":            f"{RUNS}/reachability-v16",
    "data/benchmark/path_labels":          f"{RUNS}/path-review-v16",
    "data/benchmark/vf_labels":            f"{RUNS}/vf-review-v15",
    "data/benchmark/calibration":          f"{RUNS}/reachability-v14-caltry/calibration",
    "data/store/63fca8065776/graphs":      f"{RUNS}/pyshare-build/63fca8065776/graphs",
    "data/store/facts-7":                  f"{RUNS}/pyshare-build/facts-7",
    "data/evaluation/eval/baselines/jarvis": f"{RUNS}/evaluation-v16-20261214/eval/baselines/jarvis",
    "data/sca/scans/coverage":             f"{RUNS}/sca-coverage-v15",
    "data/sca/scans/four":                 f"{RUNS}/sca-four-v15-20261213",
    "data/sca/scans/projects":             f"{RUNS}/sca-projects-v15-20261213",
    "data/sca/scans/cve_to_vf":            f"{RUNS}/sca-cve-vf-v15",
    "data/localization/outputs":           "output-rq3",
    "envs/baseline-env":                   f"{RUNS}/evaluation-v15-20261214/baseline-env",
    "envs/jarvis-env":                     f"{RUNS}/evaluation-v16-20261214/jarvis-env",
}


def link(target: Path, source: Path) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(target), str(source)], check=True, capture_output=True)
    else:
        target.symlink_to(source, target_is_directory=True)


def is_link(path: Path) -> bool:
    return path.is_junction() or path.is_symlink()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--source", type=Path, help="the checkout from before the refactor that holds the data")
    parser.add_argument("--check", action="store_true", help="only report")
    parser.add_argument("--unlink", action="store_true", help="remove the links this script made")
    parser.add_argument("--move", action="store_true", help="move the folders from --source instead of linking")
    args = parser.parse_args()
    if args.unlink:
        for name in LAYOUT:
            here = REPO / name
            if is_link(here):
                os.rmdir(here) if here.is_junction() else here.unlink()  # the link only
                print(f"unlinked          {name}")
        return
    if args.source is None:
        raise SystemExit("--source is needed to link, check or move.")
    source = args.source.resolve()
    if source == REPO:
        raise SystemExit("The source is this checkout.")
    for name, old in LAYOUT.items():
        here, there = REPO / name, source / old
        if not there.exists():
            print(f"absent in source  {name}  ({old})")
        elif is_link(here):
            print(f"linked            {name}")
        elif here.exists():
            print(f"real here         {name}")
        elif args.check:
            print(f"missing           {name}")
        elif args.move:
            here.parent.mkdir(parents=True, exist_ok=True)
            there.rename(here)
            print(f"moved             {old} -> {name}")
        else:
            link(here, there)
            print(f"linked now        {name}")


if __name__ == "__main__":
    main()
