"""Put the earlier 873-record benchmark in the build store, as development data.

  python tools/pyshare_dev.py packages
  python tools/pyshare_dev.py projects

Settings are chosen on these 28 applications so that the 350 evaluated ones are
not used for it. An application that also appears there is left out.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
from pathlib import Path

import build_reachability as build

OLD = build.REPO.parent / "pyshare"
SCOPES = OLD / "artifacts/research/reachability/project_graph_inputs_873_v1/projects"
SOURCES = [OLD / "data/raw/reachability" / name for name in (
    "installed_sources_project_scope_873", "installed_sources_873", "installed_sources_cve_dependency_873_v1",
    "installed_sources_395")]
TARGETS = OLD / "data/processed/reachability/vf_cve_operation_review_873_v2/records.jsonl"


def folder_of(project: str, name: str, version: str) -> Path | None:
    for source in SOURCES:
        # The prefix lifts the Windows limit of 260 characters on a path.
        base = Path(f"\\\\?\\{source}") if build.os.name == "nt" else source
        for spelled in {name.lower().replace("-", "_").replace(".", "_"), name, name.lower()}:
            folder = base / project / spelled / version / "tree"
            if folder.is_dir():
                return folder
    return None


def scopes() -> dict[str, dict]:
    evaluated = {row["repo"].lower().replace("/", "__") for row in build.lines(build.INPUTS / "queries.jsonl")
                 if row["status"] == "READY_FOR_REVIEW"}
    found = {}
    for path in sorted(SCOPES.glob("*.json")):
        if path.stem.lower() not in evaluated:
            found[path.stem] = build.read_json(path)
    return found


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("packages", "facts", "projects"))
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=900)
    parser.add_argument("--memory-gib", type=float, default=10)
    parser.add_argument("--free-gib", type=float, default=4)
    parser.add_argument("--repo", nargs="*", help="only these projects")
    parser.add_argument("--retry", action="store_true")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--store", type=Path, default=build.RUNS / "pyshare-build")
    args = parser.parse_args()
    store = args.store.resolve() / build.engine_id()
    units, seen, absent = [], {}, defaultdict(list)
    for project, scope in scopes().items():
        if args.repo and project not in args.repo:
            continue
        folders = []
        for package in scope["dependency_scope"]["packages"]:
            if not package["has_python"]:
                continue
            folder = folder_of(project, package["name"], package["version"])
            if folder is None:
                absent[project].append(package["name"])
                continue
            folders.append(str(folder))
            seen.setdefault(package["source_hash"], (package, folder))
        if args.action == "projects":
            units.append({"label": project, "weight": 1, "big": False,
                          "ledger": store / "dev" / f"{project}.status.json",
                          "request": {"kind": "dev", "engine": store.name, "store": str(store),
                                      "application": scope["application_source_path"], "folders": folders,
                                      "entry_points": scope["root_scope"]["root_symbols"],
                                      "package_roots": [str(item.get("analysis_symbol", "")) if isinstance(item, dict)
                                                        else item for item in
                                                        scope["root_scope"]["dependency_entry_roots"]],
                                      "repo": project, "output": str(store / "dev" / f"{project}.json.gz")}})
    if args.action == "packages":
        for digest, (package, folder) in seen.items():
            size = sum(file.stat().st_size for file in folder.rglob("*.py"))
            units.append({"label": f"{package['name']} {package['version']}", "weight": size + 100_000,
                          "big": size >= build.BIG_BYTES,
                          "ledger": store / "dev-packages" / f"{hashlib.sha256(digest.encode()).hexdigest()}.json",
                          "request": {"kind": "folder", "engine": store.name, "store": str(store),
                                      "folder": str(folder)}})
        units.sort(key=lambda unit: unit["weight"])
    if args.action == "facts":
        return build.backfill([str(folder) for _package, folder in seen.values()], store, args.jobs)
    if absent:
        print("Packages without sources:", {key: len(value) for key, value in absent.items()})
    build.run_units(units, args)


if __name__ == "__main__":
    main()
