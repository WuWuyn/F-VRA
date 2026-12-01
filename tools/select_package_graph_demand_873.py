"""Derive package fact work only from one completed, source-bound app run."""

from __future__ import annotations

import argparse
from collections import defaultdict, deque
import hashlib
import json
from pathlib import Path


BASE = Path(__file__).resolve().parents[1]
INPUTS = BASE / "artifacts/research/reachability/project_graph_inputs_873_v1/projects"
OUTPUT = BASE / "artifacts/research/reachability/project_package_demand_873_v3"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def render(run_path: Path) -> dict:
    run = json.loads(run_path.read_text(encoding="utf-8"))
    pid = run["project_id"]
    scope = json.loads((INPUTS / f"{pid}.json").read_text(encoding="utf-8"))
    spec_path = run_path.parent / "run_spec.json"
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    if (run["schema"] != "pyshare.reachability.project_app_run.2"
            or not run["complete"] or run["run_id"] != spec["run_id"]
            or run["run_spec_sha256"] != sha(spec_path)
            or spec["project_scope_sha256"] != scope["project_scope_sha256"]
            or run["selected_root_count"] != len(scope["root_scope"]["root_symbols"])
            or run["attempted_root_count"] != run["selected_root_count"]):
        raise ValueError("APPLICATION_RUN_INCOMPLETE_OR_SCOPE_DRIFT")
    packages = {row["name"]: row for row in scope["dependency_scope"]["packages"]}
    by_import: dict[str, set[str]] = defaultdict(set)
    for name, package in packages.items():
        for root in package["import_roots"]:
            by_import[root].add(name)
    reasons: dict[str, set[str]] = defaultdict(set)
    fact_hashes = {}
    frontier_count = 0
    for row in run["root_runs"]:
        if row["status"] != "BUILT" or not row["converged"]:
            raise ValueError("APPLICATION_ROOT_FACT_INCOMPLETE")
        path = run_path.parent / row["fact_path"]
        fact = json.loads(path.read_text(encoding="utf-8"))
        if (sha(path) != row["fact_sha256"] or fact["run_id"] != run["run_id"]
                or fact["root_symbol"] != row["root_symbol"]
                or fact["run_spec_sha256"] != run["run_spec_sha256"]):
            raise ValueError("APPLICATION_ROOT_FACT_DRIFT")
        fact_hashes[row["root_symbol"]] = sha(path)
        raw = fact["raw"]
        frontier_count += len(raw["unresolved_frontier"])
        for edge in raw["transitions"]:
            callee = edge.get("callee", "")
            for name in by_import.get(callee.split(".", 1)[0], ()):
                reasons[name].add(f"app_transition:{row['root_symbol']}:{edge.get('source_fact_id', '')}")
    if set(fact_hashes) != set(scope["root_scope"]["root_symbols"]):
        raise ValueError("APPLICATION_ROOT_SET_DRIFT")
    for entry in scope["root_scope"]["dependency_entry_roots"]:
        if entry["distribution"] not in packages:
            raise ValueError("DEPENDENCY_ENTRY_ROOT_OUTSIDE_CLOSURE")
        reasons[entry["distribution"]].add(
            f"registered_dependency_entry:{entry['url_path']}:{entry['registered_class']}:{entry['handler_symbol']}")
    seeds = sorted(reasons)
    by_parent: dict[str, set[str]] = defaultdict(set)
    for edge in scope["dependency_scope"]["edges"]:
        if edge["parent"] in packages and edge["child"] in packages:
            by_parent[edge["parent"]].add(edge["child"])
    queue = deque(seeds)
    while queue:
        parent = queue.popleft()
        for child in sorted(by_parent.get(parent, ())):
            if child not in reasons:
                queue.append(child)
            reasons[child].add(f"installed_requires_dist:{parent}")
    return {"schema": "pyshare.reachability.project_package_demand.2",
            "project_id": pid, "app_run_id": run["run_id"],
            "app_run_sha256": sha(run_path), "run_spec_sha256": sha(spec_path),
            "project_scope_sha256": scope["project_scope_sha256"],
            "app_root_fact_sha256": fact_hashes,
            "seed_packages": seeds,
            "package_fact_worklist": [{"name": name, "version": packages[name]["version"],
                                       "import_roots": packages[name]["import_roots"],
                                       "reasons": sorted(reasons[name])} for name in sorted(reasons)],
            "unresolved_app_frontier_count": frontier_count,
            "absence_is_proof": False, "stitching_performed": False}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("build", "verify"))
    parser.add_argument("--app-run", required=True, type=Path)
    args = parser.parse_args()
    run_path = args.app_run.resolve()
    result = render(run_path)
    destination = OUTPUT / result["project_id"] / f"{result['app_run_id']}.json"
    content = json.dumps(result, sort_keys=True, indent=2) + "\n"
    if args.mode == "verify":
        if not destination.is_file() or destination.read_text(encoding="utf-8") != content:
            raise ValueError("PACKAGE_DEMAND_REPLAY_MISMATCH")
    else:
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.is_file() and destination.read_text(encoding="utf-8") != content:
            raise ValueError("REFUSING_TO_OVERWRITE_PACKAGE_DEMAND")
        destination.write_text(content, encoding="utf-8")
    print(json.dumps({"project_id": result["project_id"],
                      "app_run_id": result["app_run_id"],
                      "seeds": len(result["seed_packages"]),
                      "package_worklist": len(result["package_fact_worklist"]),
                      "frontiers": result["unresolved_app_frontier_count"],
                      "output": str(destination)}, sort_keys=True))


if __name__ == "__main__":
    main()
