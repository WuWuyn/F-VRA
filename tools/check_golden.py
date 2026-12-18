"""Check that a change of the code leaves the v16 benchmark outputs as they were.

  python tools/check_golden.py hash --write   record the digest of every golden tree in docs/golden-sha256.txt
  python tools/check_golden.py hash           compare the golden trees with docs/golden-sha256.txt
  python tools/check_golden.py rerun          run the cheap report and scoring steps again, then compare
  python tools/check_golden.py t1             link a fixed sample of applications with T1 again, then compare
  python tools/check_golden.py facts          extract the facts of a fixed sample of sources again, then compare
  python tools/check_golden.py all            every check above except hash --write

Every check exits with status 1 when something differs. rerun writes the outputs in place, as the
scripts always do, and compares them with the git index: run it in a clean checkout, such as the refactor
worktree, and use git checkout to drop what it changed. t1 and facts write only to a temporary folder.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO / "src"), str(REPO / "evaluation")]
from pyshare import paths  # noqa: E402

EVAL = paths.EVAL
REPORT = paths.REPORT
STORE = paths.STORE
ENGINE = paths.ENGINE_PINNED
FACTS = paths.FACTS_FORMAT
DIGESTS = REPO / "docs/golden-sha256.txt"

# Trees whose bytes no refactor may change. Some are outside git: a checkout without them reports them
# as absent, and hash --write leaves their earlier digest in place.
GOLDEN = (
    "data/dataset/pyshare-reachability-v16",
    "data/benchmark/steps",
    "data/evaluation/inputs",
    "data/evaluation/eval/slice-2",
    "data/evaluation/eval/final",
    "data/evaluation/eval/ablation",
    "data/evaluation/eval/context",
    "data/evaluation/eval/baselines",
    "data/evaluation/reuse",
    f"data/store/{ENGINE}",
    f"data/store/{FACTS}",
    "data/sca/scans/coverage",
    "data/sca/scans/four",
    "data/sca/alerts",
    "data/rq3/inputs/vf-input-aa79242b904b7c68",
    "data/rq3/outputs",
    "report/results",
    "report/data",
)

# Steps that read frozen results only and finish in minutes: (working folder, command, outputs).
RERUN = (
    (REPO, ["evaluation/misses.py"], ["data/evaluation/misses.json"]),
    (REPORT, ["results_v16.py"], ["report/results"]),
    (REPORT, ["results_extra_v16.py"], ["report/results/extra.json"]),
    (REPORT, ["results_jarvis_v16.py"], ["report/results/rq1_jarvis.json"]),
    (REPORT, ["localization_stats.py"], ["report/data/localization_stats.json"]),
    (REPORT, ["targets_stats.py"], ["report/data/targets_stats_v16.json", "report/data/targets_moves_v16.json"]),
    (REPORT, ["rq2_errors.py"], ["report/results/rq2_errors.json"]),
    (REPORT, ["rq2_absent.py"], ["report/results/rq2_absent.json"]),
    (REPORT, ["reuse_scale.py"], ["report/data/reuse_scale.json"]),
    (REPO, ["evaluation/semgrep_answers.py"], ["data/evaluation/eval/baselines/semgrep"]),
    (REPO, ["evaluation/run_eval.py", "score", "--tag", "slice-2"], ["data/evaluation/eval/slice-2/scores.json"]),
)

# Fields of a linking result that measure the machine rather than the answer.
TIMING = {"seconds", "total_seconds", "load_seconds", "peak_gib"}


def environment() -> dict[str, str]:
    return os.environ | {"PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1"}


def tree_digest(root: Path) -> tuple[str, int]:
    """SHA-256 over the sorted (relative path, file SHA-256) pairs of every file below root."""
    digest, count = hashlib.sha256(), 0
    files = [root] if root.is_file() else sorted(path for path in root.rglob("*") if path.is_file())
    for path in files:
        name = path.name if path == root else path.relative_to(root).as_posix()
        file_hash = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1 << 20), b""):
                file_hash.update(block)
        digest.update(name.encode() + b"\0" + file_hash.digest())
        count += 1
    return digest.hexdigest(), count


def read_digests() -> dict[str, tuple[str, int]]:
    if not DIGESTS.is_file():
        return {}
    rows = {}
    for line in DIGESTS.read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            digest, count, name = line.split(maxsplit=2)
            rows[name] = (digest, int(count))
    return rows


def check_hash(write: bool, root: Path = REPO) -> bool:
    """Digest the golden trees below root, which may be another checkout holding the data outside git."""
    known, now, same = read_digests(), {}, True
    for name in GOLDEN:
        path = root / name
        if not path.exists():
            print(f"absent   {name}")
            if name in known:
                now[name] = known[name]
            continue
        now[name] = tree_digest(path)
        state = "same" if known.get(name) == now[name] else "new" if name not in known else "CHANGED"
        same &= state != "CHANGED"
        print(f"{state:8} {name} ({now[name][1]} files)")
    if write:
        lines = ["# SHA-256 over (relative path, file SHA-256) of every file in each tree; see tools/check_golden.py",
                 *(f"{digest} {count} {name}" for name, (digest, count) in now.items())]
        DIGESTS.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
        print(f"Wrote {DIGESTS.relative_to(REPO)}")
    return same


def unstaged(outputs: list[str]) -> str:
    """Lines of git status for outputs that differ from the index: staged changes count as the reference."""
    status = subprocess.run(["git", "status", "--porcelain", "--", *outputs], cwd=REPO,
                            capture_output=True, text=True, check=True).stdout
    return "\n".join(line for line in status.splitlines() if line[1] != " ")


def check_rerun() -> bool:
    outputs = [path for _folder, _command, paths in RERUN for path in paths]
    dirty = unstaged(outputs)
    if dirty.strip():
        raise SystemExit(f"The outputs differ from git before the run; commit or restore them first:\n{dirty}")
    ok = True
    for folder, command, _paths in RERUN:
        print(f"run      {' '.join(Path(part).name if part.endswith('.py') else part for part in command)}", flush=True)
        command = [str(REPO / part) if part.endswith(".py") and folder == REPO else part for part in command]
        done = subprocess.run([sys.executable, *command], cwd=folder, env=environment(),
                              capture_output=True, text=True, encoding="utf-8", errors="replace")
        if done.returncode:
            ok = False
            print(f"FAILED   exit {done.returncode}\n{done.stdout[-2000:]}{done.stderr[-4000:]}")
    # Scores written by an earlier run sit in the folder too; only tracked files count.
    for line in unstaged(outputs).splitlines():
        ok = False
        print(f"CHANGED  {line}")
    if ok:
        print("same     every re-run output")
    return ok


def sca_check() -> bool:
    """evaluation/sca_alerts.py again, into a temporary folder, against data/sca/alerts."""
    golden = paths.SCA_ALERTS
    with tempfile.TemporaryDirectory() as temporary:
        done = subprocess.run([sys.executable, str(REPO / "evaluation/sca_alerts.py"), "--out", temporary],
                              cwd=REPO, env=environment(), capture_output=True, text=True, errors="replace")
        if done.returncode:
            print(f"FAILED   sca_alerts.py exit {done.returncode}\n{done.stderr[-4000:]}")
            return False
        ok = True
        for path in sorted(golden.iterdir()):
            fresh = Path(temporary) / path.name
            same = fresh.is_file() and fresh.read_bytes() == path.read_bytes()
            ok &= same
            print(f"{'same' if same else 'CHANGED':8} sca/alerts/{path.name}")
        return ok


def strip(result: dict) -> dict:
    return {key: value for key, value in result.items() if key not in TIMING}


def check_t1(count: int) -> bool:
    """Link count applications of the main run with T1 again and compare everything but the timings."""
    golden = EVAL / "slice-2/T1"
    finished = sorted(path for path in golden.glob("*.json")
                      if (row := json.loads(path.read_bytes()))["status"] == "DONE" and row["total_seconds"] < 20)
    sample = random.Random(16).sample(finished, min(count, len(finished)))
    repos = [path.stem.replace("__", "/", 1) for path in sample]
    tag = "golden-check"
    folder = EVAL / tag
    if folder.exists():
        shutil.rmtree(folder)
    print(f"link     {len(repos)} applications with T1", flush=True)
    done = subprocess.run([sys.executable, str(REPO / "evaluation/run_eval.py"), "run", "--slice",
                           "--tag", tag, "--jobs", "3", "--configs", "T1", "--repo", *repos],
                          cwd=REPO, env=environment(), capture_output=True, text=True, errors="replace")
    ok = done.returncode == 0
    if not ok:
        print(f"FAILED   run_eval.py exit {done.returncode}\n{done.stdout[-2000:]}{done.stderr[-4000:]}")
    for path in sample:
        fresh = folder / "T1" / path.name
        same = fresh.is_file() and strip(json.loads(fresh.read_bytes())) == strip(json.loads(path.read_bytes()))
        ok &= same
        print(f"{'same' if same else 'CHANGED':8} T1 {path.stem}")
    shutil.rmtree(folder, ignore_errors=True)
    return ok


def check_facts(count: int) -> bool:
    """Extract the facts of count stored sources again and compare them with facts-7, without writing."""
    import gzip
    import warnings

    import build_store as build
    from pyshare.evaluation.reachability_run import _archive_sources
    from pyshare.fvra.facts import FACTS_FORMAT, facts_of

    if FACTS_FORMAT != FACTS:
        print(f"CHANGED  FACTS_FORMAT is {FACTS_FORMAT}, the results use {FACTS}")
        return False
    warnings.simplefilter("ignore")
    ledger = STORE / FACTS / "sources.txt"
    if not ledger.is_file():
        print(f"absent   {ledger.relative_to(REPO)}")
        return False
    sources = [line for line in ledger.read_text(encoding="utf-8").splitlines() if Path(line).exists()]
    ok, compared = True, 0
    for source in random.Random(7).sample(sources, min(count, len(sources))):
        path = Path(source)
        if source.endswith(".whl"):
            files = _archive_sources(path.read_bytes(), wheel=True)[0]
        else:
            files = {file.relative_to(path).as_posix(): file.read_bytes() for file in path.rglob("*.py")}
        for top, held in build.root_groups(files).items():
            stored = STORE / FACTS / f"{build.group_key(top, held)}.json.gz"
            if not stored.is_file():
                continue
            fresh = json.loads(json.dumps(facts_of(held), sort_keys=True))
            same = fresh == json.loads(gzip.decompress(stored.read_bytes()))
            ok &= same
            compared += 1
            if not same:
                print(f"CHANGED  facts of {top} in {path.name}")
    print(f"{'same' if ok else 'CHANGED':8} facts of {compared} import roots from {min(count, len(sources))} sources")
    return ok and compared > 0


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("check", choices=("hash", "rerun", "sca", "t1", "facts", "all"))
    parser.add_argument("--write", action="store_true", help="with hash: record the present digests")
    parser.add_argument("--apps", type=int, default=20, help="applications for t1")
    parser.add_argument("--sources", type=int, default=30, help="wheels or folders for facts")
    parser.add_argument("--root", type=Path, default=REPO, help="with hash: the checkout whose trees to digest")
    args = parser.parse_args()
    checks = {"hash": lambda: check_hash(args.write, args.root.resolve()), "rerun": check_rerun, "sca": sca_check,
              "t1": lambda: check_t1(args.apps), "facts": lambda: check_facts(args.sources)}
    chosen = ["hash", "rerun", "sca", "t1", "facts"] if args.check == "all" else [args.check]
    failed = [name for name in chosen if not checks[name]()]
    print("All checks passed." if not failed else f"Failed: {', '.join(failed)}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
