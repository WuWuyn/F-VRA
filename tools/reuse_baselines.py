"""Carry PyCG and PyFlow results from v15 to v16 for repositories whose input did not change.

  $env:PYSHARE_DATASET = "v16"; python tools/reuse_baselines.py

A result is carried over only when the application, its entry files, the sliced packages and the
targets are equal, and entry points that differ lie in packages outside the slice, which neither
tool gets to see. The remaining repositories are left for tools/pyshare_baselines.py.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from zipfile import ZipFile

import build_reachability as build
import pyshare_baselines
import pyshare_eval


def inputs(name: str) -> dict[str, dict]:
    data = build.DATASETS[name]
    projects, _wheels = build.load(argparse.Namespace(
        inputs=data["inputs"], workspace=data["workspace"], entry_points=data["entry_points"], slice=True))
    starts = {row["repo_id"]: row for row in build.lines(data["entry_points"])}
    targets = defaultdict(dict)
    for row in build.lines(data["inputs"] / "queries.jsonl"):
        if row["status"] == "READY_FOR_REVIEW":
            targets[row["repo_id"]][row["cve_id"], row["distribution"], row["version"]] = {
                item["qualified_name"] for item in row["vf_anchors"]}
    return {project["repo_id"]: {
        "repo": project["repo"], "wheels": project["wheels"], "targets": targets[project["repo_id"]],
        "files": starts[project["repo_id"]]["root_files"], "roots": starts[project["repo_id"]]["package_roots"],
        "entry_points": set(project["entry_points"]),
        "application": (project["scope"]["project_archive"]["sha256"], project["scope"]["application_prefix"]),
        "paths": {ref["sha256"]: data["workspace"] / ref["path"] for ref in project["scope"]["wheels"]},
    } for project in projects}


def change(old: dict | None, new: dict, files) -> str:
    """Why a result cannot be carried over, or nothing."""
    if old is None:
        return "new repository"
    for key in ("application", "files", "wheels", "targets"):
        if old[key] != new[key]:
            return f"other {key}"
    moved = {name for name in old["roots"].keys() | new["roots"].keys() if old["roots"].get(name) != new["roots"].get(name)}
    if (old["entry_points"] ^ new["entry_points"]) - moved:
        return "other entry_points"
    seen = set().union(*(files(new["paths"][sha]) for sha in new["wheels"]))
    if any(row[name]["file"] in seen for name in moved for row in (old["roots"], new["roots"]) if name in row):
        return "other entry points in the slice"
    return ""


def main() -> None:
    if build.DATASET != "v16":
        raise SystemExit("Set PYSHARE_DATASET=v16")
    cache = {}

    def files(path):
        if path.name not in cache:
            with ZipFile(path) as archive:
                cache[path.name] = set(archive.namelist())
        return cache[path.name]

    old, new = inputs("v15"), inputs("v16")
    reasons = {row["repo"]: change(old.get(key), row, files) for key, row in new.items()}
    print(dict(Counter(reason or "unchanged" for reason in reasons.values())))
    cases = pyshare_eval.cases("eval", build.RUNS / "pyshare-build" / build.engine_id(), only_slice=True)
    for tool in ("pyflow", "pycg"):
        source, target = (build.DATASETS[name]["out"] / "eval/baselines" / tool for name in ("v15", "v16"))
        counts = Counter()
        for repo in sorted(repo for repo, reason in reasons.items() if not reason):
            name = f"{repo.replace('/', '__')}.json"
            if (target / name).is_file() or not (source / name).is_file():
                counts["present" if (target / name).is_file() else "not run in v15"] += 1
                continue
            result = build.read_json(source / name)
            result["answers"] = pyshare_baselines.answers(result, cases[repo]["queries"])
            build.write_json(target / name, result | {"carried_from": "v15"})
            counts[result["status"]] += 1
        print(tool, dict(counts))


if __name__ == "__main__":
    main()
