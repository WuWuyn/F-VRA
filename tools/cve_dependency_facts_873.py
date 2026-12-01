"""Plan and run package facts from CVE packages and installed dependency trees.

Selection does not consult application/package call graphs or B1 demand.
Facts produced by this campaign live under one output root. Existing compatible
facts are materialized there by hardlink (copy fallback), with a reuse receipt.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from basic_project_graph_root_873 import BENCHMARK, BENCHMARK_SHA, FROZEN
import build_project_package_graph_873 as builder
from extract_benchmark_vf_sources import verify_source
from run_b1_v4_reachable_demand_873 import read, rows, sha, write_once
from run_cve_target_package_reuse_873 import contains_project_path


BASE = Path(__file__).resolve().parents[1]
OUT = BASE / "artifacts/research/reachability/cve_dependency_facts_873_v1"
NEW_SOURCES = BASE / "data/raw/reachability/installed_sources_cve_dependency_873_v1"
SCOPE_SOURCES = BASE / "data/raw/reachability/installed_sources_project_scope_873"
VF_SOURCES = BASE / "data/raw/reachability/installed_sources_873"
LEGACY_FACT_ROOTS = (
    BASE / "artifacts/research/reachability/project_package_callgraphs_873_v2",
    BASE / "artifacts/research/reachability/docker_cve_target_callgraphs_873_v1",
)
FACTS = OUT / "facts"
MODEL = "PF-P1-SYMBOLIC-3/CS1/package-only/native-boundary"


def encoded(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()


def digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True,
                                    separators=(",", ":")).encode()).hexdigest()


def environment(row: dict) -> dict:
    target = default_environment()
    version = row["python_version"]
    target.update(sys_platform="linux", os_name="posix", platform_system="Linux",
                  platform_machine="x86_64", python_version=".".join(version.split(".")[:2]),
                  python_full_version=version, implementation_name="cpython",
                  implementation_version=version,
                  platform_python_implementation="CPython")
    return target


def dependency_graph(packages: dict[str, dict], target: dict) -> tuple[dict, dict, list]:
    children: dict[str, set[str]] = defaultdict(set)
    parents: dict[str, set[str]] = defaultdict(set)
    obligations = []
    # Extras are tracked per package. Start with the base installation and
    # follow extras requested by an active parent requirement.
    queue = deque((name, frozenset()) for name in sorted(packages))
    seen = set()
    while queue:
        name, extras = queue.popleft()
        if (name, extras) in seen:
            continue
        seen.add((name, extras))
        for spec in packages[name].get("requires_dist", []):
            try:
                requirement = Requirement(spec)
                active = extras or frozenset({""})
                if requirement.marker and not any(requirement.marker.evaluate(
                        {**target, "extra": extra}) for extra in active):
                    continue
                child = canonicalize_name(requirement.name)
                installed = packages.get(child)
                if installed is None:
                    obligations.append({"parent": name, "child": child,
                                        "code": "REQUIRED_DISTRIBUTION_NOT_INSTALLED",
                                        "requirement": spec})
                    continue
                if requirement.specifier and Version(installed["version"]) not in requirement.specifier:
                    obligations.append({"parent": name, "child": child,
                                        "code": "INSTALLED_VERSION_CONFLICT",
                                        "requirement": spec,
                                        "installed_version": installed["version"]})
                children[name].add(child)
                parents[child].add(name)
                state = (child, frozenset(requirement.extras))
                if state not in seen:
                    queue.append(state)
            except Exception as exc:
                obligations.append({"parent": name, "code": "REQUIREMENT_PARSE_FAILED",
                                    "requirement": spec,
                                    "reason": f"{type(exc).__name__}:{exc}"[:200]})
    return children, parents, obligations


def descendants(seeds: set[str], edges: dict[str, set[str]]) -> set[str]:
    reached = set(seeds)
    queue = deque(sorted(seeds))
    while queue:
        for child in sorted(edges.get(queue.popleft(), ())):
            if child not in reached:
                reached.add(child)
                queue.append(child)
    return reached


def ancestor_paths(targets: set[str], project_roots: set[str],
                   parents: dict[str, set[str]]) -> tuple[set[str], set[str]]:
    # Traverse reverse installed dependencies, then retain only ancestors on
    # a path from a declared project root to a CVE package.
    reverse = descendants(targets, parents)
    return reverse, reverse & project_roots


def sources_for(project: str, name: str, version: str) -> list[Path]:
    encoded_name = name.replace("-", "_").replace(".", "_")
    return [SCOPE_SOURCES / project / encoded_name / version,
            VF_SOURCES / project / encoded_name / version,
            NEW_SOURCES / project / encoded_name / version]


def source_status(row: dict) -> dict:
    if not row["has_python"]:
        return {"source_status": "NO_PYTHON_SOURCE"}
    invalid = []
    for folder in sources_for(row["project_id"], row["distribution"], row["version"]):
        if not folder.exists():
            continue
        try:
            manifest = verify_source(folder, project=row["project_id"],
                                     package=row["distribution"], version=row["version"],
                                     image_id=row["image_id"])
            return {"source_status": "VERIFIED", "source_path": str(folder),
                    "source_manifest_sha256": sha(folder / "manifest.json"),
                    "source_file_map_sha256": builder.sha(builder.encoded(manifest["files"])),
                    "source_files": manifest["file_count"]}
        except (OSError, ValueError, KeyError) as exc:
            invalid.append({"path": str(folder),
                            "reason": f"{type(exc).__name__}:{exc}"[:240]})
    return {"source_status": "SOURCE_INVALID" if invalid else "SOURCE_MISSING",
            "invalid_sources": invalid}


def plan() -> Path:
    if sha(BENCHMARK) != BENCHMARK_SHA:
        raise ValueError("BENCHMARK_DRIFT")
    benchmark = rows(BENCHMARK)
    if len(benchmark) != 873 or len({row["record_id"] for row in benchmark}) != 873:
        raise ValueError("BENCHMARK_POPULATION_DRIFT")
    installed_rows = read(BASE / "artifacts/dependency_build/current/packages.json")
    installed_by_project: dict[str, dict[str, dict]] = defaultdict(dict)
    for row in installed_rows:
        name = canonicalize_name(row["name"])
        project = row["project_id"]
        if name in installed_by_project[project]:
            raise ValueError(f"DUPLICATE_INSTALLED_PACKAGE:{project}:{name}")
        installed_by_project[project][name] = row
    envs = {row["project_id"]: row for row in
            read(BASE / "artifacts/dependency_build/current/environments.json")}
    targets: dict[str, set[str]] = defaultdict(set)
    target_records: dict[tuple[str, str], list[str]] = defaultdict(list)
    for row in benchmark:
        project, _, name = row["record_id"].split("::")
        name = canonicalize_name(name)
        package = installed_by_project[project].get(name)
        if package is None or package["version"] != str(row["cve_package_version"]):
            raise ValueError(f"CVE_PACKAGE_NOT_INSTALLED_AT_PINNED_VERSION:{row['record_id']}")
        targets[project].add(name)
        target_records[(project, name)].append(row["record_id"])
    if len(target_records) != 250 or len(targets) != 28:
        raise ValueError("CVE_PACKAGE_POPULATION_DRIFT")
    output = []
    project_receipts = []
    for project in sorted(targets):
        scope = read(FROZEN / "projects" / f"{project}.json")
        env = envs[project]
        if env["docker_image_digest"] != scope["dependency_scope"]["docker_image_digest"]:
            raise ValueError(f"PROJECT_IMAGE_DRIFT:{project}")
        packages = installed_by_project[project]
        children, parents, obligations = dependency_graph(packages, environment(env))
        direct = {edge["child"] for edge in scope["dependency_scope"]["edges"]
                  if edge["parent"] in {"PROJECT_METADATA", "SOURCE_IMPORT"}}
        direct &= set(packages)
        vf_targets = targets[project]
        downward = descendants(vf_targets, children)
        reverse, connected_roots = ancestor_paths(vf_targets, direct, parents)
        project_closure = {item["name"] for item in
                           scope["dependency_scope"]["packages"]}
        if any(name not in packages or packages[name]["version"] != next(
                item["version"] for item in scope["dependency_scope"]["packages"]
                if item["name"] == name) for name in project_closure):
            raise ValueError(f"PROJECT_DEPENDENCY_VERSION_DRIFT:{project}")
        connecting = reverse & project_closure
        # Include every package in the frozen project dependency closure,
        # then add CVE packages and their installed Requires-Dist descendants.
        # No PyFlow graph or B1 demand is consulted for this selection.
        selected = project_closure | downward
        image = env["docker_image_digest"]
        for name in sorted(selected):
            package = packages[name]
            row = {"project_id": project, "distribution": name,
                   "version": package["version"], "image_id": image,
                   "env_id": env["env_id"], "python_version": env["python_version"],
                   "installed_manifest_sha256": scope["dependency_scope"]["installed_manifest_sha256"],
                   "project_scope_sha256": scope["project_scope_sha256"],
                   "has_python": package["has_python"],
                   "has_native": package["has_native"],
                   "cve_target": name in vf_targets,
                   "target_record_ids": target_records.get((project, name), []),
                   "target_dependency": name in downward,
                   "project_dependency_closure": name in project_closure,
                   "project_to_target_ancestor": name in connecting,
                   "installed_package_metadata": package}
            row.update(source_status(row))
            output.append(row)
        project_receipts.append({"project_id": project,
                                 "cve_target_packages": len(vf_targets),
                                 "direct_project_dependencies": len(direct),
                                 "targets_with_project_dependency_path":
                                 len(vf_targets & descendants(direct, children)),
                                 "selected_packages": len(selected),
                                 "target_dependency_packages": len(downward),
                                 "project_dependency_packages": len(project_closure),
                                 "project_to_target_ancestors": len(connecting),
                                 "dependency_obligations": obligations,
                                 "image_id": image})
        print(json.dumps({"project_id": project, "cve_targets": len(vf_targets),
                          "selected_packages": len(selected),
                          "source_verified": sum(row["source_status"] == "VERIFIED"
                                                 for row in output if row["project_id"] == project)},
                         sort_keys=True), flush=True)
    if len({(row["project_id"], row["distribution"]) for row in output}) != len(output):
        raise ValueError("DUPLICATE_SELECTED_PAIR")
    identity = {"schema": "pyshare.reachability.cve_dependency_plan.1",
                "benchmark_sha256": BENCHMARK_SHA,
                "installed_packages_sha256": sha(BASE / "artifacts/dependency_build/current/packages.json"),
                "environments_sha256": sha(BASE / "artifacts/dependency_build/current/environments.json"),
                "frozen_receipt_sha256": sha(FROZEN / "receipt.json"),
                "planner_sha256": sha(Path(__file__)), "pairs": output,
                "projects": project_receipts}
    plan_id = digest(identity)
    folder = OUT / "plans" / plan_id
    write_once(folder / "pairs.jsonl", "".join(json.dumps(row, sort_keys=True) + "\n"
                                                for row in output))
    write_once(folder / "projects.json", json.dumps(project_receipts,
                                                     sort_keys=True, indent=2) + "\n")
    summary = {key: value for key, value in identity.items()
               if key not in {"pairs", "projects"}}
    summary.update(plan_id=plan_id, project_count=len(project_receipts),
                   pair_count=len(output), cve_target_pairs=len(target_records),
                   status_counts=dict(sorted(Counter(row["source_status"]
                                                    for row in output).items())),
                   pairs_sha256=sha(folder / "pairs.jsonl"),
                   projects_sha256=sha(folder / "projects.json"),
                   selection="CVE_TARGETS_PLUS_REQUIRES_DIST_DESCENDANTS_AND_PROJECT_TO_TARGET_ANCESTORS",
                   graph_demand_used=False, labels_used=False)
    write_once(folder / "summary.json", json.dumps(summary, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"plan_dir": str(folder), "pair_count": len(output),
                      "status_counts": summary["status_counts"]}, sort_keys=True), flush=True)
    return folder


def selected_plan(folder: Path) -> list[dict]:
    summary = read(folder / "summary.json")
    if (summary["schema"] != "pyshare.reachability.cve_dependency_plan.1"
            or summary["planner_sha256"] != sha(Path(__file__))
            or summary["benchmark_sha256"] != BENCHMARK_SHA
            or summary["installed_packages_sha256"] != sha(
                BASE / "artifacts/dependency_build/current/packages.json")
            or summary["pairs_sha256"] != sha(folder / "pairs.jsonl")
            or summary["projects_sha256"] != sha(folder / "projects.json")):
        raise ValueError("PLAN_DRIFT")
    pairs = rows(folder / "pairs.jsonl")
    identity = {key: summary[key] for key in (
        "schema", "benchmark_sha256", "installed_packages_sha256",
        "environments_sha256", "frozen_receipt_sha256", "planner_sha256")}
    identity.update(pairs=pairs, projects=read(folder / "projects.json"))
    if digest(identity) != summary["plan_id"] or folder.name != summary["plan_id"]:
        raise ValueError("PLAN_CONTENT_DRIFT")
    return pairs


def stage_project(project: str, selected: list[dict]) -> list[dict]:
    image = selected[0]["image_id"]
    rows_to_extract = []
    events = []
    for row in selected:
        current = source_status(row)
        if current["source_status"] == "VERIFIED":
            events.append({"project_id": project, "distribution": row["distribution"],
                           "status": "SKIP_STAGED"})
        elif current["source_status"] == "SOURCE_INVALID":
            events.append({"project_id": project, "distribution": row["distribution"],
                           "status": "SOURCE_INVALID_REVIEW_REQUIRED"})
        elif current["source_status"] == "SOURCE_MISSING":
            folder = NEW_SOURCES / project / row["distribution"].replace("-", "_").replace(".", "_") / row["version"]
            if folder.exists():
                events.append({"project_id": project, "distribution": row["distribution"],
                               "status": "DESTINATION_EXISTS_REVIEW_REQUIRED"})
            else:
                rows_to_extract.append({"name": row["distribution"], "version": row["version"]})
    if not rows_to_extract:
        return events
    inspected = subprocess.run(["docker", "image", "inspect", image,
                                "--format", "{{json .Config.Env}}"],
                               capture_output=True, text=True, timeout=45, check=True)
    variables = dict(item.split("=", 1) for item in json.loads(inspected.stdout)
                     if "=" in item)
    NEW_SOURCES.mkdir(parents=True, exist_ok=True)
    for index in range(0, len(rows_to_extract), 80):
        chunk = rows_to_extract[index:index + 80]
        cmd = ["docker", "run", "--rm", "--network", "none",
               "--mount", f"type=bind,source={BASE / 'tools'},target=/tools,readonly",
               "--mount", f"type=bind,source={NEW_SOURCES},target=/output",
               "--entrypoint", variables["PYSHARE_TARGET_PYTHON"], image,
               "/tools/reachability_extract_packages_in_image.py", project, image,
               json.dumps(chunk, separators=(",", ":"))]
        attempt = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
        for row in selected:
            if not any(item["name"] == row["distribution"] for item in chunk):
                continue
            checked = source_status(row)
            events.append({"project_id": project, "distribution": row["distribution"],
                           "status": "STAGED" if checked["source_status"] == "VERIFIED"
                           else "STAGE_FAILED", "docker_exit_code": attempt.returncode,
                           "source_status": checked["source_status"],
                           "stderr_tail": attempt.stderr[-300:]})
    return events


def stage(pairs: list[dict], workers: int, journal: Path) -> None:
    by_project: dict[str, list[dict]] = defaultdict(list)
    for row in pairs:
        if row["source_status"] in {"SOURCE_MISSING", "SOURCE_INVALID"}:
            by_project[row["project_id"]].append(row)
    journal.parent.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(max_workers=workers) as pool, journal.open("a", encoding="utf-8") as stream:
        futures = {pool.submit(stage_project, project, selected): project
                   for project, selected in sorted(by_project.items())}
        for future in as_completed(futures):
            project = futures[future]
            try:
                events = future.result()
            except Exception as exc:
                events = [{"project_id": project, "status": "STAGE_FAILED",
                           "reason": f"{type(exc).__name__}:{exc}"[:700]}]
            for event in events:
                stream.write(json.dumps(event, sort_keys=True) + "\n")
                stream.flush()
                print(json.dumps(event, sort_keys=True), flush=True)


def valid_fact(path: Path, row: dict, common: dict | None = None) -> tuple[dict, dict] | None:
    try:
        report = read(path)
        spec_path, raw_path = path.with_name("run_spec.json"), path.with_name("raw.json")
        spec = read(spec_path)
        source = source_status(row)
        if (source["source_status"] != "VERIFIED"
                or report.get("status") != "BUILT" or report.get("converged") is not True
                or report.get("project_id") != row["project_id"]
                or report.get("distribution") != row["distribution"]
                or report.get("version") != row["version"]
                or report.get("run_id") != spec.get("run_id")
                or spec.get("model_id") != MODEL
                or spec.get("source_file_map_sha256") != source["source_file_map_sha256"]
                or report.get("source_manifest_sha256") != source["source_manifest_sha256"]
                or spec.get("target_environment", {}).get("image_digest") != row["image_id"]
                or sha(spec_path) != report.get("run_spec_sha256")
                or sha(raw_path) != report.get("raw_sha256")):
            return None
        if common is not None and any(spec.get(key) != value
                                      for key, value in common.items()):
            return None
        builder.validate_raw(raw_path, spec)
        return spec, report
    except (OSError, ValueError, KeyError, json.JSONDecodeError):
        return None


def current_fact(row: dict, common: dict) -> Path | None:
    base = FACTS / row["project_id"] / row["distribution"]
    for path in sorted(base.glob("*/run.json")):
        if valid_fact(path, row, common):
            return path
    return None


def materialize(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        if sha(destination) != sha(source):
            raise ValueError(f"CENTRAL_FACT_COLLISION:{destination}")
        return
    try:
        os.link(source, destination)
    except OSError:
        shutil.copyfile(source, destination)


def adopt_legacy(row: dict, common: dict) -> dict | None:
    for root in LEGACY_FACT_ROOTS:
        base = root / row["project_id"] / row["distribution"]
        for path in sorted(base.glob("*/run.json")):
            result = valid_fact(path, row, common)
            if result is None:
                continue
            spec, report = result
            destination = FACTS / row["project_id"] / row["distribution"] / spec["run_id"]
            for name in ("run_spec.json", "raw.json", "run.json"):
                materialize(path.with_name(name), destination / name)
            receipt = {"schema": "pyshare.reachability.central_fact_adoption.1",
                       "source_run": str(path), "source_run_spec_sha256": report["run_spec_sha256"],
                       "source_raw_sha256": report["raw_sha256"],
                       "claim": "VERIFIED_SOURCE_IMAGE_AND_PRODUCER_IDENTITY"}
            write_once(destination / "adoption.json",
                       json.dumps(receipt, sort_keys=True, indent=2) + "\n")
            return {"project_id": row["project_id"], "distribution": row["distribution"],
                    "status": "ADOPTED", "run_id": spec["run_id"],
                    "central_run": str(destination / "run.json")}
    return None


def new_spec(row: dict, source: dict, budget: dict, common: dict) -> dict:
    folder = Path(source["source_path"])
    source_tree = (folder / "tree").resolve()
    source_tree_path = ("\\\\?\\" + str(source_tree)) if sys.platform == "win32" else str(source_tree)
    core = {"schema": "pyshare.reachability.cve_dependency_package_spec.1",
            "project_id": row["project_id"], "distribution": row["distribution"],
            "version": row["version"], "benchmark_sha256": BENCHMARK_SHA,
            "project_scope_sha256": row["project_scope_sha256"],
            "package_metadata": row["installed_package_metadata"],
            "source_manifest_sha256": source["source_manifest_sha256"],
            "source_file_map_sha256": source["source_file_map_sha256"],
            "source_file_count": source["source_files"],
            "source_path": source_tree_path,
            "target_environment": {"env_id": row["env_id"],
                                   "image_digest": row["image_id"],
                                   "python_version": row["python_version"],
                                   "installed_manifest_sha256":
                                   row["installed_manifest_sha256"]},
            "model_id": MODEL, "solver_budget": budget,
            "campaign_tool_sha256": sha(Path(__file__)), **common,
            "claim": "CVE_DEPENDENCY_PACKAGE_RAW_FACTS_NO_REACHABILITY_VERDICT"}
    return {**core, "run_id": builder.sha(builder.encoded(core))}


def reusable_raw(row: dict, source: dict, budget: dict,
                 common: dict) -> tuple[Path, dict] | None:
    for root in (FACTS, *LEGACY_FACT_ROOTS):
        for report_path in sorted(root.glob(
                f"*/{row['distribution']}/*/run.json")):
            try:
                report = read(report_path)
                spec = read(report_path.with_name("run_spec.json"))
                raw = report_path.with_name("raw.json")
                donor_source = read(Path(spec["source_path"]).parent / "manifest.json")
                if (report.get("status") != "BUILT" or report.get("converged") is not True
                        or spec.get("distribution") != row["distribution"]
                        or spec.get("version") != row["version"]
                        or spec.get("model_id") != MODEL
                        or spec.get("solver_budget") != budget
                        or spec.get("source_file_map_sha256") != source["source_file_map_sha256"]
                        or donor_source["files"] != read(
                            Path(source["source_path"]) / "manifest.json")["files"]
                        or any(spec.get(key) != value for key, value in common.items())
                        or sha(raw) != report["raw_sha256"]
                        or sha(report_path.with_name("run_spec.json")) != report["run_spec_sha256"]
                        or contains_project_path(raw, spec["project_id"])):
                    continue
                builder.validate_raw(raw, spec)
                return raw, spec
            except (OSError, ValueError, KeyError, json.JSONDecodeError):
                continue
    return None


def build_one(row: dict, budget: dict, common: dict) -> dict:
    project, name = row["project_id"], row["distribution"]
    if not row["has_python"]:
        return {"project_id": project, "distribution": name,
                "status": "NO_PYTHON_SOURCE"}
    source = source_status(row)
    if source["source_status"] != "VERIFIED":
        return {"project_id": project, "distribution": name,
                "status": source["source_status"]}
    if path := current_fact(row, common):
        return {"project_id": project, "distribution": name,
                "status": "SKIP_BUILT", "central_run": str(path)}
    if adopted := adopt_legacy(row, common):
        return adopted
    spec = new_spec(row, source, budget, common)
    folder = FACTS / project / name / spec["run_id"]
    spec_path, raw_path, report_path = (folder / filename for filename in
                                        ("run_spec.json", "raw.json", "run.json"))
    expected = builder.encoded(spec)
    if spec_path.is_file() and spec_path.read_bytes() != expected:
        raise ValueError("RUN_SPEC_DRIFT")
    if not spec_path.is_file():
        builder.atomic_write(spec_path, expected)
    donor = reusable_raw(row, source, budget, common) if not raw_path.exists() else None
    if donor:
        materialize(donor[0], raw_path)
        write_once(folder / "reuse.json", json.dumps({
            "schema": "pyshare.reachability.central_raw_reuse.1",
            "source_run_id": donor[1]["run_id"],
            "source_project_id": donor[1]["project_id"],
            "raw_sha256": sha(donor[0]),
            "claim": "EXACT_SOURCE_MAP_SOLVER_BUDGET_AND_PRODUCER_IDENTITY"},
            sort_keys=True, indent=2) + "\n")
    builder.build_raw(folder, spec, 45.0)
    raw = builder.validate_raw(raw_path, spec)
    converged = raw.get("converged") is True
    report = {"schema": "pyshare.reachability.cve_dependency_package_run.1",
              "project_id": project, "distribution": name, "version": row["version"],
              "run_id": spec["run_id"], "run_spec_sha256": sha(spec_path),
              "raw_sha256": sha(raw_path),
              "source_manifest_sha256": source["source_manifest_sha256"],
              "project_scope_sha256": row["project_scope_sha256"],
              "docker_image_digest": row["image_id"],
              "converged": converged,
              "termination_reason": raw.get("termination_reason"),
              "source_files": len(raw["source_files"]),
              "transitions": len(raw["transitions"]),
              "unresolved_frontiers": len(raw["unresolved_frontier"]),
              "status": "BUILT" if converged else "NONCONVERGED",
              "stitching_performed": False, "absence_is_proof": False}
    if report_path.is_file() and read(report_path) != report:
        raise ValueError("RUN_REPORT_DRIFT")
    builder.atomic_write(report_path, builder.encoded(report))
    return {"project_id": project, "distribution": name, "version": row["version"],
            "status": report["status"], "run_id": spec["run_id"],
            "central_run": str(report_path),
            "reused_from": donor[1]["project_id"] if donor else None}


def build(pairs: list[dict], workers: int, budget: dict, journal: Path) -> None:
    builder.preflight()
    common = builder.common_identity()
    # Group equal distribution/version/source maps so a finished raw fact is
    # immediately available as a donor to the next project in that group.
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for row in pairs:
        key = (row["distribution"], row["version"],
               row.get("source_file_map_sha256") or row["project_id"])
        groups[key].append(row)
    journal.parent.mkdir(parents=True, exist_ok=True)

    def work(group: list[dict]) -> list[dict]:
        events = []
        for row in group:
            try:
                events.append(build_one(row, budget, common))
            except subprocess.TimeoutExpired as exc:
                events.append({"project_id": row["project_id"],
                               "distribution": row["distribution"],
                               "status": "TIMEOUT", "seconds": exc.timeout})
            except Exception as exc:
                events.append({"project_id": row["project_id"],
                               "distribution": row["distribution"],
                               "status": "FAILED", "reason":
                               f"{type(exc).__name__}:{exc}"[:800]})
        return events

    completed = 0
    counts: Counter[str] = Counter()
    with ThreadPoolExecutor(max_workers=workers) as pool, journal.open("a", encoding="utf-8") as stream:
        futures = [pool.submit(work, group) for _, group in sorted(groups.items(),
                   key=lambda item: (sum(row.get("source_files", 100000)
                                             for row in item[1]), item[0]))]
        for future in as_completed(futures):
            for event in future.result():
                completed += 1
                counts[event["status"]] += 1
                event["progress"] = f"{completed}/{len(pairs)}"
                stream.write(json.dumps(event, sort_keys=True) + "\n")
                stream.flush()
                print(json.dumps(event, sort_keys=True), flush=True)
    print(json.dumps({"attempted": completed, "counts": dict(counts),
                      "journal": str(journal)}, sort_keys=True), flush=True)


def status(pairs: list[dict], journal: Path | None = None) -> dict:
    common = builder.common_identity()
    statuses: Counter[str] = Counter()
    pending = []
    latest = {}
    if journal is not None and journal.is_file():
        for event in rows(journal):
            if event.get("distribution"):
                latest[(event["project_id"], event["distribution"])] = event
    for index, row in enumerate(pairs, 1):
        if not row["has_python"]:
            state = "NO_PYTHON_SOURCE"
        elif current_fact(row, common):
            state = "BUILT"
        else:
            state = source_status(row)["source_status"]
            if state == "VERIFIED":
                prior = latest.get((row["project_id"], row["distribution"]), {})
                state = prior.get("status")
                if state not in {"NONCONVERGED", "TIMEOUT", "FAILED"}:
                    state = "FACT_MISSING"
        statuses[state] += 1
        if state not in {"BUILT", "NO_PYTHON_SOURCE"}:
            pending.append({"project_id": row["project_id"],
                            "distribution": row["distribution"], "status": state})
        if index % 100 == 0 or index == len(pairs):
            print(json.dumps({"phase": "status", "checked": index,
                              "total": len(pairs), "counts": dict(statuses)},
                             sort_keys=True), flush=True)
    return {"total": len(pairs), "counts": dict(statuses), "pending": pending}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("plan", "stage", "build", "status", "run"))
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--wall-seconds", type=float, default=600)
    parser.add_argument("--max-iterations", type=int, default=50000)
    args = parser.parse_args()
    if args.workers < 1 or args.wall_seconds <= 0 or args.max_iterations < 1:
        parser.error("workers and solver limits must be positive")
    if args.mode == "plan":
        plan()
        return
    if args.mode == "run":
        initial = plan()
        stage(selected_plan(initial), args.workers, initial / "stage_events.jsonl")
        refreshed = plan()
        pairs = selected_plan(refreshed)
        budget = {"wall_seconds": args.wall_seconds,
                  "max_iterations": args.max_iterations,
                  "max_values_per_binding": 64, "max_contexts_per_scope": 32}
        journal = refreshed / "build_events.jsonl"
        build(pairs, args.workers, budget, journal)
        report = status(pairs, journal)
        path = refreshed / "status.json"
        path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n",
                        encoding="utf-8")
        print(json.dumps({"status_path": str(path), "counts": report["counts"]},
                         sort_keys=True), flush=True)
        return
    if args.plan is None:
        parser.error("--plan is required")
    folder = args.plan.resolve()
    pairs = selected_plan(folder)
    if args.mode == "stage":
        stage(pairs, args.workers, folder / "stage_events.jsonl")
    elif args.mode == "build":
        budget = {"wall_seconds": args.wall_seconds,
                  "max_iterations": args.max_iterations,
                  "max_values_per_binding": 64, "max_contexts_per_scope": 32}
        build(pairs, args.workers, budget, folder / "build_events.jsonl")
    else:
        report = status(pairs, folder / "build_events.jsonl")
        out_path = folder / "status.json"
        out_path.write_text(json.dumps(report, sort_keys=True, indent=2) + "\n",
                            encoding="utf-8")
        print(json.dumps({"status_path": str(out_path),
                          "counts": report["counts"]}, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
