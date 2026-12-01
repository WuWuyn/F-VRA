"""Plan and run a bounded first wave of CVE target package facts.

The worklist is based on the frozen query distribution, never on labels or
installed dependency edges. A package dependency is not treated as a call.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import subprocess
import sys


WORKTREE = Path(__file__).resolve().parents[1]
OUTPUT = WORKTREE / "artifacts/research/reachability/cve_target_package_batch_873_v1"
BENCHMARK_SHA = "0db4808667c52ab0599f93acbfcaf2b0b3a2ee07839c74946d3028c5536fd5f5"


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def records(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def source_folder(repo: Path, project: str, name: str, version: str) -> Path:
    encoded_name = name.replace("-", "_").replace(".", "_")
    return repo / "data/raw/reachability/installed_sources_project_scope_873" / project / encoded_name / version


def existing_fact(repo: Path, project: str, package: dict, scope: dict) -> dict | None:
    root = repo / "artifacts/research/reachability/project_package_callgraphs_873_v2" / project / package["name"]
    for path in sorted(root.glob("*/run.json")):
        try:
            report = read(path)
            spec_path, raw_path = path.parent / "run_spec.json", path.parent / "raw.json"
            if not spec_path.is_file() or not raw_path.is_file():
                continue
            spec = read(spec_path)
            folder = source_folder(repo, project, package["name"], package["version"])
            if (report.get("status") != "BUILT" or report.get("converged") is not True
                    or report.get("project_id") != project
                    or report.get("distribution") != package["name"]
                    or report.get("version") != package["version"]
                    or report.get("project_scope_sha256") != scope["project_scope_sha256"]
                    or spec.get("run_id") != report.get("run_id")
                    or spec.get("target_environment", {}).get("image_digest")
                    != scope["dependency_scope"]["docker_image_digest"]
                    or digest(spec_path) != report.get("run_spec_sha256")
                    or digest(raw_path) != report.get("raw_sha256")
                    or not (folder / "manifest.json").is_file()
                    or digest(folder / "manifest.json") != report.get("source_manifest_sha256")):
                continue
            return {"run_id": report["run_id"], "raw_sha256": report["raw_sha256"]}
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            continue
    return None


def prior_failures() -> dict[tuple[str, str], dict]:
    latest: dict[tuple[str, str], dict] = {}
    journals = sorted(OUTPUT.glob("*/batch_events.jsonl"),
                      key=lambda path: (path.stat().st_mtime_ns, str(path)))
    for journal in journals:
        for event in records(journal):
            pair = (event["project_id"], event["distribution"])
            if event["status"] == "FAILED":
                latest[pair] = event
            elif event["status"] in ("BUILT", "SKIP_BUILT"):
                latest.pop(pair, None)
    return latest


def plan(repo: Path, max_files: int, max_bytes: int) -> Path:
    benchmark = repo / "data/benchmarks/pyshare_project_cve_eval.jsonl"
    vf_path = repo / "data/processed/reachability/vf_cve_adjudication_873_v1/records.jsonl"
    if digest(benchmark) != BENCHMARK_SHA:
        raise ValueError("BENCHMARK_DRIFT")
    queries, vf_rows = records(benchmark), records(vf_path)
    if len(queries) != 873 or len(vf_rows) != 873:
        raise ValueError("QUERY_COUNT_DRIFT")
    query_ids = [row["record_id"] for row in queries]
    vf = {row["record_id"]: row for row in vf_rows}
    if len(set(query_ids)) != 873 or set(query_ids) != set(vf):
        raise ValueError("QUERY_ID_DRIFT")
    scopes_root = repo / "artifacts/research/reachability/project_graph_inputs_873_v1/projects"
    pairs: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for query_id in query_ids:
        row = vf[query_id]
        pairs[(row["project_id"], row["distribution"])].append(row)
    if len({project for project, _ in pairs}) != 28:
        raise ValueError("PROJECT_COUNT_DRIFT")

    sys.path.insert(0, str(repo / "tools"))
    from extract_benchmark_vf_sources import verify_source
    failures = prior_failures()

    output_rows = []
    for project, name in sorted(pairs):
        scope = read(scopes_root / f"{project}.json")
        package = next((row for row in scope["dependency_scope"]["packages"]
                        if row["name"] == name), None)
        vf_items = pairs[(project, name)]
        row = {"project_id": project, "distribution": name,
               "query_count": len(vf_items),
               "record_ids": sorted(item["record_id"] for item in vf_items),
               "target_review_statuses": sorted({item["target_review_status"] for item in vf_items}),
               "selected_target_count": sum(len(item["target_set"]) for item in vf_items),
               "project_scope_sha256": scope["project_scope_sha256"]}
        if package is None:
            row["status"] = "OUTSIDE_FROZEN_CLOSURE"
        else:
            row["version"] = package["version"]
            if not package["has_python"]:
                row["status"] = "NO_PYTHON_SOURCE"
            elif not any(item["target_set"] for item in vf_items):
                row["status"] = "NO_SELECTED_VF_TARGET"
            elif fact := existing_fact(repo, project, package, scope):
                row.update(status="BUILT", existing_fact=fact)
            elif any(item.get("code") == "INSTALLED_VERSION_CONFLICT"
                     for item in scope["dependency_scope"]["obligations"]):
                row["status"] = "PROJECT_VERSION_CONFLICT"
            elif failure := failures.get((project, name)):
                row.update(status=("DEFER_TIMEOUT" if "TimeoutExpired" in
                                   failure.get("stdout_tail", "") else "DEFER_PRIOR_FAILURE"),
                           prior_failure={"index": failure["index"],
                                          "reason": failure.get("stdout_tail", "")[-500:]})
            else:
                folder = source_folder(repo, project, name, package["version"])
                try:
                    source = verify_source(folder, project=project, package=name,
                                           version=package["version"],
                                           image_id=scope["dependency_scope"]["docker_image_digest"])
                except ValueError as exc:
                    row.update(status="SOURCE_MISSING_OR_INVALID", reason=str(exc)[:300])
                else:
                    size = sum((folder / "tree" / relative).stat().st_size
                               for relative in source["files"])
                    seconds = (120 if source["file_count"] <= 95 and size <= 8_000_000
                               else 300 if source["file_count"] <= 300 and size <= 8_000_000
                               else 600)
                    row.update(source_files=source["file_count"], source_bytes=size,
                               wall_seconds=seconds,
                               source_manifest_sha256=digest(folder / "manifest.json"),
                               status=("READY" if source["file_count"] <= max_files
                                       and size <= max_bytes else "DEFER_LARGE"))
        output_rows.append(row)

    ready = sorted((row for row in output_rows if row["status"] == "READY"),
                   key=lambda row: (row["wall_seconds"], row["source_bytes"], row["source_files"],
                                    -row["query_count"], row["project_id"], row["distribution"]))
    other = sorted((row for row in output_rows if row["status"] != "READY"),
                   key=lambda row: (row["status"], row["project_id"], row["distribution"]))
    builder_path = repo / "tools/build_project_package_graph_873.py"
    identity = {"benchmark_sha256": BENCHMARK_SHA, "vf_sha256": digest(vf_path),
                "planner_sha256": digest(Path(__file__)),
                "package_builder_sha256": digest(builder_path),
                "repository": str(repo), "max_source_files": max_files,
                "max_source_bytes": max_bytes, "rows": output_rows}
    plan_id = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
    folder = OUTPUT / plan_id
    folder.mkdir(parents=True, exist_ok=True)
    for filename, rows in (("worklist.jsonl", ready), ("other.jsonl", other)):
        content = "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows)
        path = folder / filename
        if path.exists() and path.read_text(encoding="utf-8") != content:
            raise ValueError(f"PLAN_OUTPUT_DRIFT:{path}")
        path.write_text(content, encoding="utf-8")
    manifest = {"schema": "pyshare.reachability.cve_target_package_batch.1",
                "plan_id": plan_id, "repository": str(repo),
                "benchmark_sha256": BENCHMARK_SHA, "vf_sha256": digest(vf_path),
                "planner_sha256": identity["planner_sha256"],
                "package_builder_sha256": identity["package_builder_sha256"],
                "max_source_files": max_files, "max_source_bytes": max_bytes,
                "pairs": len(output_rows), "queries": len(query_ids),
                "statuses": dict(sorted(Counter(row["status"] for row in output_rows).items())),
                "ready_query_count": sum(row["query_count"] for row in ready),
                "worklist_sha256": digest(folder / "worklist.jsonl"),
                "other_sha256": digest(folder / "other.jsonl"),
                "source_order": "budget_seconds, source_bytes, file_count, descending_query_count, project, distribution",
                "budget_policy": "120s <=95 files and <=8MB; 300s <=300 files and <=8MB; otherwise 600s",
                "labels_used_for_selection": False,
                "dependency_edges_used_for_selection": False,
                "reachability_claimed": False}
    (folder / "manifest.json").write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n",
                                          encoding="utf-8")
    print(json.dumps({"manifest": str(folder / "manifest.json"), **manifest}, sort_keys=True))
    return folder


def build(folder: Path, dry_run: bool) -> None:
    manifest = read(folder / "manifest.json")
    worklist_path = folder / "worklist.jsonl"
    if digest(worklist_path) != manifest["worklist_sha256"]:
        raise ValueError("WORKLIST_DRIFT")
    repo = Path(manifest["repository"])
    if digest(repo / "data/benchmarks/pyshare_project_cve_eval.jsonl") != manifest["benchmark_sha256"]:
        raise ValueError("BENCHMARK_DRIFT")
    if digest(repo / "data/processed/reachability/vf_cve_adjudication_873_v1/records.jsonl") != manifest["vf_sha256"]:
        raise ValueError("VF_REVIEW_DRIFT")
    if digest(Path(__file__)) != manifest["planner_sha256"]:
        raise ValueError("PLANNER_DRIFT")
    worklist = records(worklist_path)
    python = repo / ".venv-rq3/Scripts/python.exe"
    runner = repo / "tools/build_project_package_graph_873.py"
    if not python.is_file() or not runner.is_file():
        raise ValueError("PACKAGE_BUILDER_MISSING")
    if digest(runner) != manifest["package_builder_sha256"]:
        raise ValueError("PACKAGE_BUILDER_DRIFT")
    journal = folder / "batch_events.jsonl"
    counts: Counter[str] = Counter()
    for index, row in enumerate(worklist, 1):
        project, name = row["project_id"], row["distribution"]
        scope = read(repo / "artifacts/research/reachability/project_graph_inputs_873_v1/projects"
                     / f"{project}.json")
        package = next((item for item in scope["dependency_scope"]["packages"]
                        if item["name"] == name), None)
        if (package is None or package["version"] != row["version"]
                or scope["project_scope_sha256"] != row["project_scope_sha256"]
                or any(item.get("code") == "INSTALLED_VERSION_CONFLICT"
                       for item in scope["dependency_scope"]["obligations"])):
            raise ValueError(f"PACKAGE_SCOPE_DRIFT:{project}:{name}")
        prior = existing_fact(repo, project, package, scope)
        command = [str(python), str(runner), "build", "--project", project,
                   "--package", name, "--workers", "1", "--wall-seconds", str(row["wall_seconds"]),
                   "--timeout-grace", "10", "--max-iterations", "50000"]
        if dry_run:
            print(json.dumps({"index": index, "total": len(worklist),
                              "project_id": project, "distribution": name,
                              "source_files": row["source_files"],
                              "action": "SKIP_BUILT" if prior else "BUILD",
                              "command": command}, sort_keys=True), flush=True)
            continue
        if prior:
            event = {"index": index, "project_id": project, "distribution": name,
                     "status": "SKIP_BUILT", "existing_fact": prior}
        else:
            print(f"[{index}/{len(worklist)}] {project}/{name} "
                  f"({row['source_files']} files, {row['query_count']} queries)", flush=True)
            try:
                result = subprocess.run(command, cwd=repo, capture_output=True, text=True)
                event = {"index": index, "project_id": project, "distribution": name,
                         "status": "BUILT" if result.returncode == 0 else "FAILED",
                         "exit_code": result.returncode,
                         "stdout_tail": result.stdout[-2000:], "stderr_tail": result.stderr[-2000:]}
            except OSError as exc:
                event = {"index": index, "project_id": project, "distribution": name,
                         "status": "FAILED", "reason": f"{type(exc).__name__}:{exc}"}
        counts[event["status"]] += 1
        with journal.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(event, sort_keys=True) + "\n")
        print(json.dumps(event, sort_keys=True), flush=True)
    if not dry_run:
        print(json.dumps({"summary": dict(sorted(counts.items())),
                          "journal": str(journal)}, sort_keys=True), flush=True)
        if counts["FAILED"]:
            raise SystemExit(2)


def main() -> None:
    parser = argparse.ArgumentParser()
    subcommands = parser.add_subparsers(dest="mode", required=True)
    planning = subcommands.add_parser("plan")
    planning.add_argument("--repository", required=True, type=Path)
    planning.add_argument("--max-source-files", type=int, default=120)
    planning.add_argument("--max-source-bytes", type=int, default=8_000_000)
    building = subcommands.add_parser("build")
    building.add_argument("--plan", required=True, type=Path)
    building.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    if args.mode == "plan":
        if args.max_source_files <= 0 or args.max_source_bytes <= 0:
            parser.error("source limits must be positive")
        plan(args.repository.resolve(), args.max_source_files, args.max_source_bytes)
    else:
        build(args.plan.resolve(), args.dry_run)


if __name__ == "__main__":
    main()
