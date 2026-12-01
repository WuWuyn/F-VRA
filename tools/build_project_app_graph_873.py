"""Replayable PyFlow application facts for the canonical 873-record population."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

BASE = Path(__file__).resolve().parents[1]
BENCHMARK = BASE / "data/benchmarks/pyshare_project_cve_eval.jsonl"
INPUTS = BASE / "artifacts/research/reachability/project_graph_inputs_873_v1"
GRAPH = BASE / "data/processed/reachability/project_graph_sources_873_v2"
ENVS = BASE / "artifacts/dependency_build/current/environments.json"
OUTPUT = BASE / "artifacts/research/reachability/project_app_callgraphs_873_v3"
BENCHMARK_SHA = "0db4808667c52ab0599f93acbfcaf2b0b3a2ee07839c74946d3028c5536fd5f5"
MODEL_ID = "project-graph-cs1-v1"


def encoded(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode()


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha(path: Path) -> str:
    return sha_bytes(path.read_bytes())


def atomic_write(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".pending-", delete=False) as handle:
        temp = Path(handle.name)
        handle.write(content)
    try:
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)


def population() -> dict[str, int]:
    if sha(BENCHMARK) != BENCHMARK_SHA:
        raise ValueError("CANONICAL_BENCHMARK_DRIFT")
    ids = [json.loads(line)["record_id"] for line in BENCHMARK.read_text(encoding="utf-8").splitlines()]
    rows = [json.loads(line) for line in (INPUTS / "rows.jsonl").read_text(encoding="utf-8").splitlines()]
    if len(ids) != 873 or len(set(ids)) != 873 or ids != [row["record_id"] for row in rows]:
        raise ValueError("CANONICAL_ROW_POPULATION_DRIFT")
    counts = Counter(row["project_id"] for row in rows)
    if len(counts) != 28 or any(row["project_id"] != row["record_id"].split("::", 1)[0] for row in rows):
        raise ValueError("CANONICAL_PROJECT_POPULATION_DRIFT")
    return dict(counts)


def spec_for(pid: str, budget: dict) -> dict:
    sys.path[:0] = [str(BASE / "src"), str(BASE / "vendor/pyflow/engine/src")]
    from pyshare.engine.facts.pyflow_raw_adapter import selected_source_identity
    from pyshare.engine.facts.source_inventory import digest as inventory_digest

    scope_path = INPUTS / "projects" / f"{pid}.json"
    graph_path = GRAPH / pid / "manifest.json"
    scope = json.loads(scope_path.read_text(encoding="utf-8"))
    graph = json.loads(graph_path.read_text(encoding="utf-8"))
    env = next((row for row in json.loads(ENVS.read_text(encoding="utf-8"))
                if row["project_id"] == pid), None)
    if not env or env["env_id"] != scope["dependency_scope"]["env_id"] \
            or env["docker_image_digest"] != scope["dependency_scope"]["docker_image_digest"]:
        raise ValueError(f"PROJECT_ENV_DRIFT:{pid}")
    if (graph["project_id"] != pid or graph["root_symbols"] != scope["root_scope"]["root_symbols"]
            or not graph["root_symbols"] or graph["parse_failures"]):
        raise ValueError(f"PROJECT_GRAPH_ROOT_OR_PARSE_DRIFT:{pid}")
    inventory_source_identity = inventory_digest([
        {"file": f"application/{row['graph_path']}", "sha256": row["sha256"]}
        for row in sorted(graph["source_files"], key=lambda row: row["graph_path"])])
    code = [BASE / "tools/build_project_app_graph_873.py"]
    code += sorted((BASE / "src/pyshare/engine").rglob("*.py"))
    core = {"schema": "pyshare.reachability.project_app_spec.1",
            "project_id": pid, "benchmark_sha256": BENCHMARK_SHA,
            "project_scope_sha256": scope["project_scope_sha256"],
            "project_scope_file_sha256": sha(scope_path),
            "graph_source_manifest_sha256": sha(graph_path),
            "application_source_identity": scope["application_source_identity"],
            "inventory_source_identity": inventory_source_identity,
            "root_symbols": graph["root_symbols"], "model_id": MODEL_ID,
            "solver_budget": budget,
            "selected_pyflow_source_identity": selected_source_identity(BASE),
            "pyflow_sources_manifest_sha256": sha(BASE / "vendor/pyflow/SOURCES.json"),
            "code_sha256": {path.relative_to(BASE).as_posix(): sha(path) for path in code},
            "controller_python": {"version": sys.version,
                                  "executable": str(Path(sys.executable).resolve()),
                                  "executable_sha256": sha(Path(sys.executable))},
            "target_environment": {"env_id": env["env_id"],
                                   "image_digest": env["docker_image_digest"],
                                   "python_version": env["python_version"],
                                   "installed_manifest_sha256": scope["dependency_scope"]["installed_manifest_sha256"]},
            "claim": "APPLICATION_FACTS_ONLY_NO_CVE_VERDICT"}
    return {**core, "run_id": sha_bytes(encoded(core))}


def root_path(folder: Path, symbol: str) -> Path:
    return folder / "roots" / f"{sha_bytes(symbol.encode())[:20]}.json"


def read_fact(path: Path, spec: dict, symbol: str, spec_sha: str) -> dict:
    fact = json.loads(path.read_text(encoding="utf-8"))
    if (fact.get("run_id") != spec["run_id"] or fact.get("root_symbol") != symbol
            or fact.get("run_spec_sha256") != spec_sha
            or fact.get("graph_source_manifest_sha256") != spec["graph_source_manifest_sha256"]
            or fact.get("solver_budget") != spec["solver_budget"]):
        raise ValueError(f"ROOT_FACT_IDENTITY_DRIFT:{symbol}")
    return fact


def worker(spec_path: Path, symbol: str, output: Path) -> None:
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    if symbol not in spec["root_symbols"] or spec_for(spec["project_id"], spec["solver_budget"]) != spec:
        raise ValueError("WORKER_RUN_SPEC_DRIFT")
    from pyshare.engine.facts.pyflow_raw_adapter import SolverBudget, produce_raw_facts
    from pyshare.engine.facts.source_inventory import QueryInput, SourceRoot, build_inventory

    base = (GRAPH / spec["project_id"] / "tree").resolve()
    query = QueryInput(f"{spec['project_id']}::project_graph::{symbol}",
                       (SourceRoot("application", str(base), ""),),
                       (symbol,), symbol, spec["model_id"])
    inventory = build_inventory(query)
    if inventory.disposition != "ELIGIBLE" or inventory.source_identity != spec["inventory_source_identity"]:
        raise ValueError(f"PROJECT_ROOT_INVENTORY:{inventory.reasons}")
    raw = produce_raw_facts(query, inventory, repo=BASE, budget=SolverBudget(**spec["solver_budget"]))
    fact = {"schema": "pyshare.reachability.project_app_root_facts.2",
            "project_id": spec["project_id"], "run_id": spec["run_id"],
            "run_spec_sha256": sha(spec_path), "root_symbol": symbol,
            "graph_source_manifest_sha256": spec["graph_source_manifest_sha256"],
            "source_identity": inventory.source_identity,
            "root_anchor": inventory.root_anchors[0].record(),
            "solver_budget": spec["solver_budget"], "raw": raw}
    if output.exists():
        raise ValueError("REFUSING_TO_OVERWRITE_ROOT_FACT")
    atomic_write(output, encoded(fact))


def fact_row(path: Path, spec: dict, symbol: str, spec_sha: str) -> dict:
    fact = read_fact(path, spec, symbol, spec_sha)
    raw = fact["raw"]
    converged = raw["solver"]["converged"]
    return {"root_symbol": symbol, "status": "BUILT" if converged else "NONCONVERGED",
            "fact_path": f"roots/{path.name}", "fact_sha256": sha(path),
            "converged": converged, "transitions": len(raw["transitions"]),
            "frontiers": len(raw["unresolved_frontier"])}


def run_project(pid: str, budget: dict, mode: str, max_roots: int) -> dict:
    spec = spec_for(pid, budget)
    folder = OUTPUT / pid / spec["run_id"]
    spec_path = folder / "run_spec.json"
    if mode == "plan":
        return {"project_id": pid, "run_id": spec["run_id"],
                "roots": len(spec["root_symbols"]), "output": str(folder), "status": "PLANNED"}
    if mode == "build":
        if spec_path.exists() and spec_path.read_bytes() != encoded(spec):
            raise ValueError(f"RUN_SPEC_DRIFT:{pid}")
        if not spec_path.exists():
            atomic_write(spec_path, encoded(spec))
    elif not spec_path.is_file() or spec_path.read_bytes() != encoded(spec):
        raise ValueError(f"RUN_SPEC_MISSING_OR_DRIFTED:{pid}")
    spec_sha = sha(spec_path)
    symbols = spec["root_symbols"]
    selected = symbols[:max_roots] if max_roots else symbols
    rows = []
    for index, symbol in enumerate(selected, 1):
        path = root_path(folder, symbol)
        if path.is_file():
            row = fact_row(path, spec, symbol, spec_sha)
        elif mode == "verify":
            row = {"root_symbol": symbol, "status": "MISSING"}
        else:
            cmd = [sys.executable, str(Path(__file__).resolve()), "worker", "--spec", str(spec_path),
                   "--root-symbol", symbol, "--output", str(path)]
            try:
                attempt = subprocess.run(cmd, cwd=BASE, capture_output=True, text=True,
                                         timeout=budget["max_seconds"] + 45, check=False)
                row = (fact_row(path, spec, symbol, spec_sha) if attempt.returncode == 0 else
                       {"root_symbol": symbol, "status": "FAILED", "reason": attempt.stderr[-800:]})
            except subprocess.TimeoutExpired:
                row = {"root_symbol": symbol, "status": "PROCESS_TIMEOUT"}
        print(f"[{pid} {index}/{len(selected)}] {symbol}: {row['status']}", flush=True)
        rows.append(row)
    complete = max_roots == 0 and len(selected) == len(symbols) and all(
        row["status"] == "BUILT" for row in rows)
    report = {"schema": "pyshare.reachability.project_app_run.2",
              "project_id": pid, "run_id": spec["run_id"], "run_spec_sha256": spec_sha,
              "selected_root_count": len(symbols), "attempted_root_count": len(selected),
              "complete": complete, "root_runs": rows,
              "transition_count": sum(row.get("transitions", 0) for row in rows),
              "unresolved_frontier_count": sum(row.get("frontiers", 0) for row in rows),
              "next_stage": "DEPENDENCY_PACKAGE_FACTS" if complete else "RETRY_OR_INCREASE_BUDGET",
              "stitching_performed": False, "absence_is_proof": False}
    report_path = folder / ("smoke.json" if max_roots else "run.json")
    if mode == "build":
        if report_path.exists():
            existing = json.loads(report_path.read_text(encoding="utf-8"))
            if existing.get("complete") and report_path.read_bytes() != encoded(report):
                raise ValueError(f"REFUSING_TO_REWRITE_COMPLETED_RUN:{pid}")
        atomic_write(report_path, encoded(report))
    elif not report_path.is_file() or report_path.read_bytes() != encoded(report):
        raise ValueError(f"RUN_REPORT_DRIFT:{pid}")
    return {"project_id": pid, "run_id": spec["run_id"], "roots": len(symbols),
            "attempted": len(selected), "built": sum(row["status"] == "BUILT" for row in rows),
            "frontiers": report["unresolved_frontier_count"], "complete": complete,
            "output": str(report_path)}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("plan", "build", "verify", "worker"))
    target = parser.add_mutually_exclusive_group()
    target.add_argument("--project")
    target.add_argument("--all", action="store_true")
    parser.add_argument("--wall-seconds", type=float, default=30.0)
    parser.add_argument("--max-iterations", type=int, default=50000)
    parser.add_argument("--max-values-per-binding", type=int, default=64)
    parser.add_argument("--max-contexts-per-scope", type=int, default=32)
    parser.add_argument("--max-roots", type=int, default=0, help="smoke only; never completes project")
    parser.add_argument("--spec", type=Path)
    parser.add_argument("--root-symbol")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.mode == "worker":
        if not args.spec or not args.root_symbol or not args.output:
            parser.error("worker needs --spec, --root-symbol, --output")
        worker(args.spec, args.root_symbol, args.output)
        return
    if not args.project and not args.all:
        parser.error("select --project or --all")
    if args.max_roots < 0 or min(args.wall_seconds, args.max_iterations,
                                 args.max_values_per_binding, args.max_contexts_per_scope) <= 0:
        parser.error("invalid solver bounds")
    preflight = subprocess.run(
        [sys.executable, str(BASE / "tools/publish_project_graph_inputs_873.py"), "verify"],
        cwd=BASE, capture_output=True, text=True, check=False)
    if preflight.returncode:
        raise ValueError(f"PROJECT_GRAPH_INPUT_PREFLIGHT_FAILED:{preflight.stderr[-1500:]}")
    counts = population()
    if args.project:
        if args.project not in counts:
            parser.error("project outside canonical population")
        projects = [args.project]
    else:
        projects = sorted(counts, key=lambda pid: (len(json.loads((GRAPH / pid / "manifest.json").read_text(
            encoding="utf-8"))["root_symbols"]), pid))
    budget = {"max_seconds": args.wall_seconds, "max_iterations": args.max_iterations,
              "max_values_per_binding": args.max_values_per_binding,
              "max_contexts_per_scope": args.max_contexts_per_scope}
    results = []
    for pid in projects:
        try:
            result = run_project(pid, budget, args.mode, args.max_roots)
        except Exception as exc:
            result = {"project_id": pid, "complete": False,
                      "error": f"{type(exc).__name__}:{str(exc)[:500]}"}
        result["canonical_ids"] = counts[pid]
        print(json.dumps(result, sort_keys=True), flush=True)
        results.append(result)
    if args.mode != "plan" and not all(row.get("complete") for row in results):
        raise SystemExit(2)


if __name__ == "__main__":
    main()
