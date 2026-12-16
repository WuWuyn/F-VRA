"""What T1 needs to be built: the syntax facts alone, timed package by package and application by application.

  python tools/pyshare_facts_cost.py --jobs 4

T1 never reads a package graph (tools/pyshare_link.py, resolved=False), so its build cost is
the time to unpack a wheel and write the facts of its import roots, not the time of the wheels
step, which also builds the graphs that N and S0-S4 use. Every wheel and application of the
v15 and v16 evaluations is timed again from its archive, and the facts it gives are compared
with the stored ones. It writes nothing to the store; the timings go to facts_seconds.json in
the store, and a run resumes from it.
"""
from __future__ import annotations

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import subprocess
import sys
import time

import build_reachability as build

STORE = build.RUNS / "pyshare-build"


def listing() -> dict:
    """In its own process, because the data set is fixed when the tools are imported."""
    import pyshare_eval as ev

    store = STORE / build.engine_id()
    scopes = {row["scope_id"]: row for row in build.lines(build.INPUTS / "source_scopes.jsonl")}
    refs = {ref["sha256"]: str(build.DATA["workspace"] / ref["path"]) for scope in scopes.values() for ref in scope["wheels"]}
    wheels, apps = {}, {}
    for only_slice, merged in ((False, False), (True, False), (False, True)):
        try:
            cases = ev.cases("eval", store, only_slice=only_slice, merged=merged)
        except (FileNotFoundError, KeyError):
            continue
        for case in cases.values():
            if case["project"].is_file():
                project = build.read_json(case["project"])
                wheels |= {sha: refs[sha] for sha in project["wheels"]}
                scope = scopes[project["scope_id"]]
                apps[project["application"]] = [scope["project_archive"], scope["application_prefix"], str(build.DATA["workspace"])]
    return {"wheels": wheels, "apps": apps}


def measure(task: tuple) -> tuple[str, dict]:
    """Time one wheel or application from its archive and compare its facts with the stored ones."""
    import warnings

    from pyshare.evaluation.reachability_run import Artifact
    from pyshare.evaluation.reachability_run import _archive_sources, _artifact_bytes
    from pyshare_facts import FACTS_FORMAT, facts_of

    name, kind, source, facts_folder = task
    warnings.simplefilter("ignore")
    try:
        started = time.perf_counter()
        if kind == "wheel":
            files = _archive_sources(Path(source).read_bytes(), wheel=True)[0]
            groups = {build.group_key(top, held): held for top, held in build.root_groups(files).items()}
        else:
            archive, prefix, workspace = source
            groups = {name[4:]: _archive_sources(_artifact_bytes(Path(workspace), Artifact.model_validate(archive)), prefix)[0]}
        facts = {key: facts_of(held) for key, held in groups.items()}
        seconds = time.perf_counter() - started
        same = []
        for key, value in facts.items():
            stored = Path(facts_folder) / FACTS_FORMAT / f"{key}.json.gz"
            if stored.is_file():
                same.append(json.loads(json.dumps(value)) == build.read_json(stored))
        return name, {"seconds": round(seconds, 3), "roots": len(facts), "files": sum(map(len, groups.values())),
                      "compared": len(same), "same": sum(same)}
    except Exception as error:  # reported with the unit; the others go on
        return name, {"error": repr(error)[:300]}


def main() -> None:
    if sys.argv[1:2] == ["_list"]:
        print("RESULT " + json.dumps(listing()))
        return
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--limit", type=int, help="time at most this many units now")
    args = parser.parse_args()
    wheels, apps = {}, {}
    for dataset in ("v15", "v16"):
        environment = os.environ | {"PYSHARE_DATASET": dataset, "PYTHONUTF8": "1"}
        done = subprocess.run([sys.executable, __file__, "_list"], env=environment, capture_output=True, encoding="utf-8")
        if done.returncode:
            raise SystemExit(done.stderr)
        found = json.loads(next(line[7:] for line in done.stdout.splitlines() if line.startswith("RESULT ")))
        wheels |= found["wheels"]
        apps |= found["apps"]
    output = STORE / build.engine_id() / "facts_seconds.json"
    held = build.read_json(output) if output.is_file() else {}
    tasks = [(sha, "wheel", path, str(STORE)) for sha, path in wheels.items()]
    tasks += [("app:" + key, "app", source, str(STORE)) for key, source in apps.items()]
    waiting = sorted((task for task in tasks if task[0] not in held or "error" in held[task[0]]),
                     key=lambda task: task[1] == "wheel" and Path(task[2]).stat().st_size)[:args.limit]
    print(f"{len(wheels)} wheels and {len(apps)} applications, {len(waiting)} to time with {args.jobs} jobs", flush=True)
    from multiprocessing import Pool

    started = time.perf_counter()
    with closing(Pool(args.jobs, maxtasksperchild=50)) as pool:
        for number, (name, row) in enumerate(pool.imap_unordered(measure, waiting), 1):
            held[name] = row
            if "error" in row:
                print(name, row["error"], flush=True)
            if number % 200 == 0 or number == len(waiting):
                build.write_json(output, held)
                print(f"{number}/{len(waiting)} {build.clock(time.perf_counter() - started)}", flush=True)
    rows = [row for row in held.values() if "seconds" in row]
    print(f"Timed {len(rows)}, failed {len(held) - len(rows)}; facts equal to the stored ones "
          f"{sum(row['same'] for row in rows)}/{sum(row['compared'] for row in rows)}; "
          f"{sum(row['seconds'] for row in rows) / 3600:.2f} hours in all. Written to {output}", flush=True)


if __name__ == "__main__":
    main()
