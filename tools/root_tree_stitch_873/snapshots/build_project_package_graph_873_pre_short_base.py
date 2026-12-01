"""Build replayable, version-pinned PyFlow package-only call facts for 873 inputs."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from extract_benchmark_vf_sources import verify_source
from select_package_graph_demand_873 import render as render_official_demand


BASE = Path(__file__).resolve().parents[1]
INPUTS = BASE / "artifacts/research/reachability/project_graph_inputs_873_v1"
PREWORK = BASE / "artifacts/research/reachability/project_package_prework_873_v1"
SOURCES = BASE / "data/raw/reachability/installed_sources_project_scope_873"
ENVS = BASE / "artifacts/dependency_build/current/environments.json"
OUTPUT = BASE / "artifacts/research/reachability/project_package_callgraphs_873_v2"
BENCHMARK = BASE / "data/benchmarks/pyshare_project_cve_eval.jsonl"
BENCHMARK_SHA = "0db4808667c52ab0599f93acbfcaf2b0b3a2ee07839c74946d3028c5536fd5f5"


def encoded(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha(path: Path) -> str:
    return sha(path.read_bytes())


def atomic_write(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".pending-", delete=False) as handle:
        temporary = Path(handle.name)
        handle.write(content)
    try:
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def preflight() -> None:
    if file_sha(BENCHMARK) != BENCHMARK_SHA:
        raise ValueError("BENCHMARK_DRIFT")
    frozen = json.loads((INPUTS / "receipt.json").read_text(encoding="utf-8"))
    if (frozen["benchmark_sha256"] != BENCHMARK_SHA
            or file_sha(INPUTS / "rows.jsonl") != frozen["output_sha256"]["rows.jsonl"]):
        raise ValueError("FROZEN_INPUT_RECEIPT_DRIFT")
    prework = json.loads((PREWORK / "receipt.json").read_text(encoding="utf-8"))
    for name in ("rows.jsonl", "prebuild_ready.jsonl", "summary.json"):
        if file_sha(PREWORK / name) != prework["output_sha256"][name]:
            raise ValueError(f"PREWORK_RECEIPT_DRIFT:{name}")
    frozen_ids = [json.loads(line)["record_id"] for line in (INPUTS / "rows.jsonl").read_text(encoding="utf-8").splitlines()]
    prework_ids = [json.loads(line)["record_id"] for line in (PREWORK / "rows.jsonl").read_text(encoding="utf-8").splitlines()]
    if len(frozen_ids) != 873 or frozen_ids != prework_ids:
        raise ValueError("PREWORK_ID_POPULATION_DRIFT")


def source_folder(pid: str, name: str, version: str) -> Path:
    return SOURCES / pid / name.replace("-", "_").replace(".", "_") / version


def common_identity() -> dict:
    sys.path[:0] = [str(BASE / "src"), str(BASE / "vendor/pyflow/engine/src")]
    from pyshare.engine.facts.pyflow_raw_adapter import selected_source_identity
    code = [Path(__file__).resolve(), BASE / "tools/pyflow_package_safe_873.py"]
    code += sorted((BASE / "src/pyshare/engine").rglob("*.py"))
    return {"selected_pyflow_source_identity": selected_source_identity(BASE),
            "pyflow_sources_manifest_sha256": file_sha(BASE / "vendor/pyflow/SOURCES.json"),
            "code_sha256": {path.relative_to(BASE).as_posix(): file_sha(path) for path in code},
            "controller_python": {"version": sys.version,
                                  "executable": str(Path(sys.executable).resolve()),
                                  "executable_sha256": file_sha(Path(sys.executable))}}


def spec_for(pid: str, name: str, budget: dict, common: dict) -> dict:
    scope_path = INPUTS / "projects" / f"{pid}.json"
    prework_path = PREWORK / "projects" / f"{pid}.json"
    frozen = json.loads((INPUTS / "receipt.json").read_text(encoding="utf-8"))
    prework_receipt = json.loads((PREWORK / "receipt.json").read_text(encoding="utf-8"))
    if (file_sha(scope_path) != frozen["output_sha256"][f"projects/{pid}.json"]
            or file_sha(prework_path) != prework_receipt["output_sha256"][f"projects/{pid}.json"]):
        raise ValueError(f"PROJECT_INPUT_RECEIPT_DRIFT:{pid}")
    scope = json.loads(scope_path.read_text(encoding="utf-8"))
    prework = json.loads(prework_path.read_text(encoding="utf-8"))
    if (scope["project_scope_sha256"] != prework["project_scope_sha256"]
            or scope["dependency_scope"]["docker_image_digest"] != prework["docker_image_digest"]
            or scope["dependency_scope"]["installed_manifest_sha256"] != prework["installed_manifest_sha256"]):
        raise ValueError(f"PROJECT_SCOPE_OR_IMAGE_DRIFT:{pid}")
    packages = {row["name"]: row for row in scope["dependency_scope"]["packages"]}
    preliminary = {row["name"]: row for row in prework["packages"]}
    if name not in packages or name not in preliminary:
        raise ValueError(f"PACKAGE_OUTSIDE_FROZEN_CLOSURE:{pid}:{name}")
    package = packages[name]
    planned = preliminary[name]
    if (planned["version"] != package["version"]
            or planned["source_hash"] != package["source_hash"]
            or planned["wheel_hash"] != package["wheel_hash"]):
        raise ValueError(f"PACKAGE_VERSION_OR_METADATA_DRIFT:{pid}:{name}")
    if any(row.get("code") == "INSTALLED_VERSION_CONFLICT" for row in scope["dependency_scope"]["obligations"]):
        raise ValueError(f"PROJECT_INSTALLED_VERSION_CONFLICT:{pid}")
    image = scope["dependency_scope"]["docker_image_digest"]
    folder = source_folder(pid, name, package["version"])
    manifest = verify_source(folder, project=pid, package=name,
                             version=package["version"], image_id=image)
    if (planned["source"]["status"] == "SOURCE_VERIFIED"
            and file_sha(folder / "manifest.json") != planned["source"]["manifest_sha256"]):
        raise ValueError(f"PACKAGE_SOURCE_MANIFEST_DRIFT:{pid}:{name}")
    if (planned["source"]["status"] == "SOURCE_VERIFIED"
            and sha(encoded(manifest["files"])) != planned["source"]["file_map_sha256"]):
        raise ValueError(f"PACKAGE_FILE_MAP_DRIFT:{pid}:{name}")
    env = next((e for e in json.loads(ENVS.read_text(encoding="utf-8")) if e["project_id"] == pid), None)
    if (not env or env["env_id"] != scope["dependency_scope"]["env_id"]
            or env["docker_image_digest"] != image):
        raise ValueError(f"PROJECT_ENV_DRIFT:{pid}")
    core = {"schema": "pyshare.reachability.project_package_spec.1",
            "project_id": pid, "distribution": name, "version": package["version"],
            "package_metadata": package,
            "benchmark_sha256": BENCHMARK_SHA,
            "project_scope_sha256": scope["project_scope_sha256"],
            "project_scope_file_sha256": file_sha(scope_path),
            "source_manifest_sha256": file_sha(folder / "manifest.json"),
            "source_file_map_sha256": sha(encoded(manifest["files"])),
            "source_file_count": manifest["file_count"],
            "source_path": str((folder / "tree").resolve()),
            "target_environment": {"env_id": env["env_id"], "image_digest": image,
                                   "python_version": env["python_version"],
                                   "installed_manifest_sha256": scope["dependency_scope"]["installed_manifest_sha256"]},
            "model_id": "PF-P1-SYMBOLIC-3/CS1/package-only/native-boundary",
            "solver_budget": budget, **common,
            "claim": "PACKAGE_RAW_CALL_FACTS_ONLY_NO_STITCH_OR_CVE_VERDICT"}
    return {**core, "run_id": sha(encoded(core))}


def validate_raw(path: Path, spec: dict) -> dict:
    raw = json.loads(path.read_text(encoding="utf-8"))
    manifest = json.loads((Path(spec["source_path"]).parent / "manifest.json").read_text(encoding="utf-8"))
    observed = {row["path"]: row["sha256"] for row in raw.get("source_files", [])}
    if (raw.get("adapter_id") != "PF-P1-SYMBOLIC-3"
            or raw.get("context_policy") != "CS1"
            or observed != manifest["files"]
            or raw.get("options") != {"max_values_per_binding": spec["solver_budget"]["max_values_per_binding"],
                                      "max_contexts_per_scope": spec["solver_budget"]["max_contexts_per_scope"],
                                      "iteration_limit": spec["solver_budget"]["max_iterations"],
                                      "max_seconds": spec["solver_budget"]["wall_seconds"]}
            or not isinstance(raw.get("adjacency"), dict)
            or not isinstance(raw.get("transitions"), list)
            or not isinstance(raw.get("unresolved_frontier"), list)):
        raise ValueError("PACKAGE_RAW_FACT_IDENTITY_OR_SHAPE_DRIFT")
    return raw


def build_raw(folder: Path, spec: dict, timeout_grace: float) -> None:
    path = folder / "raw.json"
    if path.exists():
        return
    command = [sys.executable, str(BASE / "tools/pyflow_package_safe_873.py"),
               "--source", spec["source_path"], "--output", str(path),
               "--context-sensitive", "--package-only", "--native-boundary",
               "--max-iterations", str(spec["solver_budget"]["max_iterations"]),
               "--max-values-per-binding", str(spec["solver_budget"]["max_values_per_binding"]),
               "--max-contexts-per-scope", str(spec["solver_budget"]["max_contexts_per_scope"])]
    wall_seconds = spec["solver_budget"]["wall_seconds"]
    command += (["--no-time-limit"] if wall_seconds is None else
                ["--max-seconds", str(wall_seconds)])
    environment = os.environ.copy()
    environment["PYTHONPATH"] = os.pathsep.join(filter(None, (
        str(BASE / "src"), str(BASE / "vendor/pyflow/engine/src"),
        environment.get("PYTHONPATH", ""))))
    attempt = subprocess.run(command, cwd=BASE, env=environment, capture_output=True,
                             text=True, timeout=None if wall_seconds is None else wall_seconds + timeout_grace,
                             check=False)
    if attempt.returncode:
        path.unlink(missing_ok=True)
        raise RuntimeError(f"PACKAGE_SOLVER_EXIT_{attempt.returncode}:{attempt.stderr[-1000:]}")


def run_one(pid: str, name: str, budget: dict, common: dict, mode: str,
            timeout_grace: float) -> dict:
    spec = spec_for(pid, name, budget, common)
    folder = OUTPUT / pid / name / spec["run_id"]
    spec_path, raw_path, report_path = (folder / file for file in ("run_spec.json", "raw.json", "run.json"))
    if mode == "plan":
        return {"project_id": pid, "distribution": name, "version": spec["version"],
                "run_id": spec["run_id"], "status": "PLANNED", "output": str(folder)}
    expected_spec = encoded(spec)
    if mode == "build" and not spec_path.exists():
        atomic_write(spec_path, expected_spec)
    if not spec_path.is_file() or spec_path.read_bytes() != expected_spec:
        raise ValueError(f"PACKAGE_RUN_SPEC_MISSING_OR_DRIFT:{pid}:{name}")
    if mode == "build":
        build_raw(folder, spec, timeout_grace)
    if not raw_path.is_file():
        raise ValueError(f"PACKAGE_RAW_FACT_MISSING:{pid}:{name}")
    raw = validate_raw(raw_path, spec)
    converged = raw.get("converged") is True
    report = {"schema": "pyshare.reachability.project_package_run.1",
              "project_id": pid, "distribution": name, "version": spec["version"],
              "run_id": spec["run_id"], "run_spec_sha256": file_sha(spec_path),
              "raw_sha256": file_sha(raw_path), "source_manifest_sha256": spec["source_manifest_sha256"],
              "project_scope_sha256": spec["project_scope_sha256"],
              "converged": converged, "termination_reason": raw.get("termination_reason"),
              "source_files": len(raw["source_files"]),
              "transitions": len(raw["transitions"]),
              "adjacency_nodes": len(raw["adjacency"]),
              "unresolved_frontiers": len(raw["unresolved_frontier"]),
              "status": "BUILT" if converged else "NONCONVERGED",
              "stitching_performed": False, "absence_is_proof": False}
    content = encoded(report)
    if mode == "build":
        if report_path.exists() and report_path.read_bytes() != content and json.loads(
                report_path.read_text(encoding="utf-8")).get("status") == "BUILT":
            raise ValueError("REFUSING_TO_REWRITE_COMPLETED_PACKAGE_RUN")
        atomic_write(report_path, content)
    elif not report_path.is_file() or report_path.read_bytes() != content:
        raise ValueError("PACKAGE_RUN_REPORT_DRIFT")
    return {"project_id": pid, "distribution": name, "version": spec["version"],
            "run_id": spec["run_id"], "status": report["status"],
            "transitions": report["transitions"], "frontiers": report["unresolved_frontiers"],
            "output": str(report_path)}


def selections(project: str | None, packages: list[str] | None, all_ready: bool,
               official_path: Path | None) -> list[tuple[str, str]]:
    if official_path:
        demand = json.loads(official_path.read_text(encoding="utf-8"))
        pid, run_id = demand["project_id"], demand["app_run_id"]
        canonical = BASE / "artifacts/research/reachability/project_package_demand_873_v3" / pid / f"{run_id}.json"
        app_run = BASE / "artifacts/research/reachability/project_app_callgraphs_873_v3" / pid / run_id / "run.json"
        if official_path.resolve() != canonical.resolve() or demand != render_official_demand(app_run):
            raise ValueError("OFFICIAL_DEMAND_REPLAY_MISMATCH")
        return [(pid, row["name"]) for row in demand["package_fact_worklist"]]
    if all_ready:
        ready = [json.loads(line) for line in (PREWORK / "prebuild_ready.jsonl").read_text(
            encoding="utf-8").splitlines()]
        pairs = [(row["project_id"], row["name"]) for row in ready]
        if len(pairs) != len(set(pairs)):
            raise ValueError("DUPLICATE_PREBUILD_READY_PAIR")
        return pairs
    if not project or not packages:
        raise ValueError("SELECT_PROJECT_AND_PACKAGE_OR_ALL_READY")
    if len(packages) != len(set(packages)):
        raise ValueError("DUPLICATE_SELECTED_PACKAGE")
    return [(project, name) for name in packages]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("plan", "build", "verify"))
    parser.add_argument("--project")
    parser.add_argument("--package", action="append")
    parser.add_argument("--all-ready", action="store_true")
    parser.add_argument("--official-demand", type=Path)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--wall-seconds", type=float, default=30.0)
    parser.add_argument("--no-time-limit", action="store_true")
    parser.add_argument("--max-iterations", type=int, default=50000)
    parser.add_argument("--max-values-per-binding", type=int, default=64)
    parser.add_argument("--max-contexts-per-scope", type=int, default=32)
    parser.add_argument("--timeout-grace", type=float, default=45.0)
    args = parser.parse_args()
    if sum((bool(args.all_ready), bool(args.official_demand), bool(args.project or args.package))) != 1:
        parser.error("select --all-ready, --official-demand, or --project with --package")
    if (min(args.workers, args.max_iterations, args.max_values_per_binding,
            args.max_contexts_per_scope, args.timeout_grace) <= 0
            or (not args.no_time_limit and args.wall_seconds <= 0)):
        parser.error("invalid workers or solver bounds")
    preflight()
    pairs = selections(args.project, args.package, args.all_ready, args.official_demand)
    common = common_identity()
    budget = {"wall_seconds": None if args.no_time_limit else args.wall_seconds,
              "max_iterations": args.max_iterations,
              "max_values_per_binding": args.max_values_per_binding,
              "max_contexts_per_scope": args.max_contexts_per_scope}
    results = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        pending = {pool.submit(run_one, pid, name, budget, common, args.mode,
                               args.timeout_grace): (pid, name) for pid, name in pairs}
        for future in as_completed(pending):
            pid, name = pending[future]
            try:
                result = future.result()
            except Exception as exc:
                result = {"project_id": pid, "distribution": name,
                          "status": "FAILED", "reason": f"{type(exc).__name__}:{str(exc)[:1000]}"}
            print(json.dumps(result, sort_keys=True), flush=True)
            results.append(result)
    if args.mode != "plan" and any(row["status"] != "BUILT" for row in results):
        raise SystemExit(2)
    if args.mode == "plan" and any(row["status"] == "FAILED" for row in results):
        raise SystemExit(2)


if __name__ == "__main__":
    main()
