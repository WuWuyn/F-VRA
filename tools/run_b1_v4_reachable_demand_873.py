"""Compose root-demanded facts and reviewed VF package definitions.

This runner never launches PyFlow. It reports graph witnesses as candidates;
absence of a path remains UNKNOWN because target completeness and unresolved
frontiers have not been certified for a negative proof.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict, deque
import gc
import hashlib
import importlib.metadata
import json
from pathlib import Path
import re
import sys
import time

BASE = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(BASE / "tools"), str(BASE / "src")]

from b1_raw_projection_873 import reduced_raw
from basic_project_graph_root_873 import BENCHMARK, BENCHMARK_SHA, FROZEN, sha
from extract_benchmark_vf_sources import verify_source
from basic_graph_stitch_873 import _abstract_candidates, compose, digest, node, package_owner
from pyshare.engine.facts.method_query import source_identity


VF = BASE / "data/processed/reachability/vf_cve_operation_review_873_v2/records.jsonl"
VF_FREEZE = VF.parent / "freeze_manifest.json"
OUT_NAME = "artifacts/research/reachability/b1_v4_reachable_demand_873_v1"
CENTRAL_FACTS = "artifacts/research/reachability/cve_dependency_facts_873_v1/facts"


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def write_once(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_text(encoding="utf-8") != content:
        raise ValueError(f"REFUSING_TO_OVERWRITE:{path}")
    if not path.exists():
        path.write_text(content, encoding="utf-8")


def selected_closure(fact_repo: Path, pid: str, name: str, version: str,
                     scope_sha: str, image: str) -> Path | None:
    roots = (fact_repo / CENTRAL_FACTS,
             fact_repo / "artifacts/research/reachability/project_package_callgraphs_873_v2")
    for root in roots:
        found = []
        for path in (root / pid / name).glob("*/run.json"):
            try:
                run = read(path)
                spec_path, raw_path = path.with_name("run_spec.json"), path.with_name("raw.json")
                if not spec_path.is_file() or not raw_path.is_file():
                    continue
                spec = read(spec_path)
                if (run.get("status") == "BUILT" and run.get("converged") is True
                        and run.get("project_id") == pid and run.get("distribution") == name
                        and run.get("version") == version
                        and run.get("project_scope_sha256") == scope_sha
                        and spec.get("target_environment", {}).get("image_digest") == image
                        and sha(spec_path) == run.get("run_spec_sha256")
                        and sha(raw_path) == run.get("raw_sha256")):
                    found.append(path)
            except (OSError, ValueError, KeyError, json.JSONDecodeError):
                continue
        if found:
            return sorted(found)[0]
    return None


def selected_supplemental(fact_repo: Path, pid: str, name: str, version: str,
                          image: str, scope_sha: str, source_manifest: str) -> Path | None:
    roots = (fact_repo / CENTRAL_FACTS,
             fact_repo / "artifacts/research/reachability/docker_cve_target_callgraphs_873_v1")
    for root in roots:
        found = []
        for path in (root / pid / name).glob("*/run.json"):
            try:
                run = read(path)
                spec_path, raw_path = path.with_name("run_spec.json"), path.with_name("raw.json")
                if not spec_path.is_file() or not raw_path.is_file():
                    continue
                spec = read(spec_path)
                project_scope = run.get("project_scope_sha256",
                                        run.get("frozen_project_scope_sha256"))
                if (run.get("status") != "BUILT" or run.get("converged") is not True
                        or run.get("project_id") != pid or run.get("distribution") != name
                        or run.get("version") != version or project_scope != scope_sha
                        or run.get("source_manifest_sha256") != source_manifest
                        or spec.get("target_environment", {}).get("image_digest") != image
                        or spec.get("source_manifest_sha256") != source_manifest
                        or sha(spec_path) != run.get("run_spec_sha256")
                        or sha(raw_path) != run.get("raw_sha256")):
                    continue
                found.append(path)
            except (OSError, ValueError, KeyError, json.JSONDecodeError):
                continue
        if found:
            return sorted(found)[0]
    return None


def installed_packages(fact_repo: Path) -> dict[tuple[str, str], dict]:
    index = {}
    for item in read(fact_repo / "artifacts/dependency_build/current/packages.json"):
        key = item["project_id"], canonical(item["name"])
        if key in index and index[key] != item:
            raise ValueError(f"DUPLICATE_DOCKER_PACKAGE:{key}")
        index[key] = item
    return index


def target_packages(vf: list[dict]) -> dict[str, dict[str, dict]]:
    by_project: dict[str, dict[str, dict]] = defaultdict(dict)
    for row in vf:
        if not row.get("target_set"):
            continue
        pid, name = row["project_id"], row["distribution"]
        identity = {key: row[key] for key in
                    ("installed_version", "image_id", "source_manifest_sha256")}
        prior_identity = by_project[pid].get(name)
        if prior_identity is not None and prior_identity != identity:
            raise ValueError(f"VF_PACKAGE_IDENTITY_CONFLICT:{pid}:{name}")
        by_project[pid][name] = identity
    return by_project


def selected_app(fact_repo: Path, pid: str, frozen: dict,
                 preferred: dict[str, str]) -> tuple[Path, dict] | None:
    source = Path(frozen["application_source_path"])
    if source_identity(source) != frozen["application_source_identity"]:
        raise ValueError(f"APPLICATION_SOURCE_DRIFT:{pid}")
    root = fact_repo / "artifacts/research/reachability/project_app_callgraphs_873_v3" / pid
    candidates = sorted(root.glob("*/run.json"))
    preferred_id = preferred.get(pid)
    candidates.sort(key=lambda path: (path.parent.name != preferred_id, path.parent.name))
    for path in candidates:
        try:
            run = read(path)
            spec_path = path.with_name("run_spec.json")
            spec = read(spec_path)
            if (run.get("complete") is True
                    and run.get("run_id") == spec.get("run_id") == path.parent.name
                    and run.get("project_id") == pid
                    and run.get("run_spec_sha256") == sha(spec_path)
                    and spec.get("project_scope_sha256") == frozen["project_scope_sha256"]
                    and {root["root_symbol"] for root in run["root_runs"]}
                    == set(frozen["root_scope"]["root_symbols"])):
                return path, run
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            continue
    return None


def compact_application_facts(app_path: Path, app: dict,
                              source_root: Path) -> tuple[dict, dict]:
    """Union identical root facts while evaluating root-local symbolic values.

    A candidate is extracted against its own PyFlow root raw before the raw is
    discarded. This keeps scope inputs from one root out of another root's
    symbolic calls. Only byte-equivalent serialized fact rows are deduplicated.
    """
    fields: dict[str, dict[str, dict]] = {name: {} for name in (
        "transitions", "unresolved_frontier", "analyzed_scope_contexts",
        "source_files")}
    source_by_path: dict[str, str] = {}
    seen_count = Counter()
    generated_candidates = 0

    def add(field: str, row: dict) -> None:
        seen_count[field] += 1
        fields[field].setdefault(json.dumps(row, sort_keys=True,
                                           separators=(",", ":")), row)

    for root in app["root_runs"]:
        path = app_path.parent / root["fact_path"]
        if (root["status"] != "BUILT" or root.get("converged") is not True
                or sha(path) != root["fact_sha256"]):
            raise ValueError(f"APPLICATION_FACT_DRIFT:{app['project_id']}:{root['root_symbol']}")
        raw = read(path)["raw"]
        for source in raw["source_files"]:
            prior = source_by_path.setdefault(source["path"], source["sha256"])
            if prior != source["sha256"]:
                raise ValueError("APPLICATION_SOURCE_FILE_CONFLICT")
        for field in fields:
            for row in raw[field]:
                add(field, row)
        for transition in raw["transitions"]:
            if "[unknown_callable]" not in transition.get("callee", ""):
                continue
            for target, provenance in _abstract_candidates(
                    raw, transition, source_root, package=False):
                generated_candidates += 1
                add("transitions", {**transition, "callee": target,
                                    "source_fact_id": digest({
                                        "unknown": transition.get("source_fact_id"),
                                        "target": target, "provenance": provenance}),
                                    "candidate_rule": "EXACT_PYFLOW_ABSTRACT_VALUE",
                                    "candidate_provenance": provenance,
                                    "possible_targets_complete": False})
        del raw
    compact = {field: list(rows.values()) for field, rows in fields.items()}
    compact["scope_inputs"] = []
    compact["module_bindings"] = {}
    counts = {"root_fact_files": len(app["root_runs"]),
              "original_rows": dict(seen_count),
              "unique_rows": {field: len(rows) for field, rows in fields.items()},
              "root_local_generated_candidates": generated_candidates}
    return compact, counts


def load_project(pid: str, frozen: dict, app_path: Path, app: dict,
                 targets: dict[str, dict], installed: dict[tuple[str, str], dict],
                 fact_repo: Path) -> tuple[dict, dict]:
    if {root["root_symbol"] for root in app["root_runs"]} != set(
            frozen["root_scope"]["root_symbols"]):
        raise ValueError(f"APPLICATION_ROOT_SET_DRIFT:{pid}")
    app_raw, app_projection = compact_application_facts(
        app_path, app, Path(frozen["application_source_path"]))
    app_facts = [app_raw]
    closure = {row["name"]: row for row in frozen["dependency_scope"]["packages"]}
    universe = set(closure) | set(targets)
    metadata_by_name = {}
    by_import_root: dict[str, set[str]] = defaultdict(set)
    image = frozen["dependency_scope"]["docker_image_digest"]
    for name in sorted(universe):
        package, target = closure.get(name), targets.get(name)
        version = package["version"] if package else target["installed_version"]
        if target and (target["installed_version"] != version or target["image_id"] != image):
            raise ValueError(f"VF_DOCKER_VERSION_OR_IMAGE_DRIFT:{pid}:{name}")
        metadata = package or installed.get((pid, canonical(name)))
        if target and (metadata is None or metadata["version"] != version):
            raise ValueError(f"VF_DOCKER_PACKAGE_METADATA_DRIFT:{pid}:{name}")
        metadata_by_name[name] = metadata
        if metadata is not None and metadata["version"] == version:
            for root in metadata.get("import_roots", []):
                by_import_root[root].add(name)
    loaded, missing, bindings = {}, {}, {}
    attempted: set[str] = set()

    def load_one(name: str) -> None:
        package = closure.get(name)
        target = targets.get(name)
        version = package["version"] if package else target["installed_version"]
        metadata = metadata_by_name[name]
        if metadata is None or metadata["version"] != version:
            missing[name] = {"reason": "DOCKER_PACKAGE_METADATA_MISSING",
                             "version": version, "import_roots": []}
            return
        run_path = (selected_closure(fact_repo, pid, name, version,
                                     frozen["project_scope_sha256"], image)
                    if package else None)
        origin = "FROZEN_CLOSURE" if run_path else "DOCKER_TARGET_SUPPLEMENT"
        if run_path is None and target:
            run_path = selected_supplemental(fact_repo, pid, name, version, image,
                                             frozen["project_scope_sha256"],
                                             target["source_manifest_sha256"])
        if run_path is None:
            missing[name] = {"reason": "PACKAGE_GRAPH_MISSING",
                             "version": version, "import_roots": metadata.get("import_roots", [])}
            return
        report, spec = read(run_path), read(run_path.with_name("run_spec.json"))
        raw_path = run_path.with_name("raw.json")
        if (report["status"] != "BUILT" or report["converged"] is not True
                or spec["target_environment"]["image_digest"] != image
                or spec.get("model_id") != "PF-P1-SYMBOLIC-3/CS1/package-only/native-boundary"
                or sha(spec_path := run_path.with_name("run_spec.json")) != report["run_spec_sha256"]
                or sha(raw_path) != report["raw_sha256"]):
            raise ValueError(f"PACKAGE_FACT_DRIFT:{pid}:{name}")
        source_root = Path(spec["source_path"])
        source = verify_source(source_root.parent, project=pid, package=name,
                               version=version, image_id=image)
        raw = reduced_raw(raw_path)
        if ({item["path"]: item["sha256"] for item in raw["source_files"]}
                != source["files"] or sha(source_root.parent / "manifest.json")
                != report["source_manifest_sha256"]):
            raise ValueError(f"PACKAGE_SOURCE_DRIFT:{pid}:{name}")
        loaded[name] = {"version": version,
                        "import_roots": metadata.get("import_roots", []),
                        "source_files": source["files"], "raw": raw,
                        "source_root": source_root}
        bindings[name] = {"origin": origin, "run_id": report["run_id"],
                          "raw_sha256": report["raw_sha256"],
                          "run_spec_sha256": report["run_spec_sha256"]}

    entry_packages = {entry["distribution"] for entry in
                      frozen["root_scope"]["dependency_entry_roots"]}
    # Target loading supplies definitions for each reviewed query. It does not
    # make a VF an entry root or create a call edge to it.
    vf_packages = set(targets)
    pending = entry_packages | vf_packages
    if not pending <= universe:
        raise ValueError(f"DEPENDENCY_ENTRY_ROOT_OUTSIDE_UNIVERSE:{pid}")
    passes = 0
    while True:
        for name in sorted(pending - attempted):
            attempted.add(name)
            load_one(name)
        graph = compose(project_id=pid,
                        application_roots=frozen["root_scope"]["root_symbols"],
                        dependency_roots=frozen["root_scope"]["dependency_entry_roots"],
                        application_facts=app_facts, packages=loaded,
                        missing_packages=missing,
                        application_source_root=Path(frozen["application_source_path"]))
        graph["abstract_candidate_count"] += app_projection["root_local_generated_candidates"]
        passes += 1
        reached = set(graph["reachable_nodes"])
        next_pending: set[str] = set()
        for frontier in graph["unresolved"]:
            caller, callee = frontier.get("caller"), frontier.get("callee")
            if (caller and callee and
                    node(frontier["owner"], caller) in reached):
                next_pending.update(by_import_root.get(callee.split(".", 1)[0], ()))
        next_pending -= attempted
        if not next_pending:
            break
        pending = next_pending
    graph["loaded_packages"] = {name: {"version": item["version"],
                                       "source_files": item["source_files"]}
                                for name, item in loaded.items()}
    graph["attempted_packages"] = sorted(attempted)
    receipt = {"app_run_id": app["run_id"], "app_run_sha256": sha(app_path),
               "app_fact_projection": app_projection,
               "package_bindings": bindings, "missing_packages": missing,
               "selection_rule": "ENTRY_AND_REVIEWED_VF_PACKAGES_THEN_REACHABLE_UNRESOLVED_CALLEE_IMPORT_ROOT_FIXPOINT",
               "entry_seed_packages": sorted(entry_packages),
               "vf_target_seed_packages": sorted(vf_packages),
               "reachable_call_expansion_packages": sorted(attempted - entry_packages - vf_packages),
               "fact_universe_packages": len(universe),
               "reachable_call_demand_packages": sorted(attempted),
               "not_demanded_packages": len(universe - attempted),
               "composition_passes": passes,
               "composed_edges_all_loaded_scopes": len(graph["edges"]),
               "root_reachable_edges": len(graph["reachable_edge_ids"]),
               "candidate_edges": sum("candidate_rule" in row for row in graph["edges"]),
               "body_missing_stitched_edges": graph["body_missing_stitched_edges"],
               "reachable_unresolved_records": graph["reachable_unresolved_records"]}
    return graph, receipt


def witness_index(graph: dict) -> tuple[dict[str, int], dict[str, tuple[str, dict]]]:
    """Index all roots once; later target lookups only reconstruct a path."""
    adjacency: dict[str, list[dict]] = defaultdict(list)
    for edge in graph["edges"]:
        adjacency[edge["caller_node"]].append(edge)
    for edges in adjacency.values():
        edges.sort(key=lambda item: item["edge_id"])
    order = list(graph["roots"])
    seen = set(order)
    parent: dict[str, tuple[str, dict]] = {}
    queue = deque(order)
    while queue:
        current = queue.popleft()
        for edge in adjacency.get(current, ()):
            child = edge["callee_node"]
            if child not in seen:
                seen.add(child)
                parent[child] = current, edge
                order.append(child)
                queue.append(child)
    return {item: offset for offset, item in enumerate(order)}, parent


def indexed_witness(index: tuple[dict[str, int], dict[str, tuple[str, dict]]],
                    target_nodes: set[str]) -> dict | None:
    positions, parent = index
    target = min((item for item in target_nodes if item in positions),
                 key=positions.__getitem__, default=None)
    if target is None:
        return None
    path = []
    cursor = target
    while cursor in parent:
        previous, edge = parent[cursor]
        path.append(edge)
        cursor = previous
    return {"root_node": cursor, "edges": list(reversed(path))}


def query(record_id: str, target: dict, graph: dict,
          index: tuple[dict[str, int], dict[str, tuple[str, dict]]]) -> dict:
    pid, name = target["project_id"], target["distribution"]
    result = {"record_id": record_id, "project_id": pid, "distribution": name,
              "operation_review_status": target["operation_review_status"],
              "target_review_status": target["target_review_status"],
              "eligibility": target["eligibility"], "graph_observation": None,
              "disposition": None, "candidate_witness": None,
              "proof_status": "NOT_AUDITED", "negative_closure_claimed": False}
    if not target.get("target_set"):
        result["disposition"] = target["target_review_status"]
        return result
    package = graph["loaded_packages"].get(name)
    if package is None:
        if name in graph["attempted_packages"]:
            result["disposition"] = "VF_PACKAGE_GRAPH_MISSING"
        elif graph["missing_packages"]:
            # A missing reachable package can conceal a later call to this VF.
            # This is a project-level blocker, not a proved target-specific path.
            result["disposition"] = "UNKNOWN_NO_PATH_OPEN_PACKAGE_FRONTIERS"
            result["project_missing_reachable_package_facts"] = sorted(
                graph["missing_packages"])
        else:
            result["disposition"] = "UNKNOWN_TARGET_NOT_DEMANDED_OPEN_FRONTIERS"
        return result
    identities = [item["source_identity"] for item in target["target_set"]]
    if any(package["source_files"].get(item["source_file"]) != item["file_sha256"]
           for item in identities):
        result["disposition"] = "VF_SOURCE_HASH_MISMATCH"
        return result
    owner = package_owner(name, package["version"])
    symbols = {item["symbol"] for item in identities}
    matched = symbols & set(graph["definitions"][owner])
    if not matched:
        result["disposition"] = "VF_BODY_NOT_ANALYZED"
        return result
    result["matched_target_symbols"] = sorted(matched)
    path = indexed_witness(index, {node(owner, symbol) for symbol in matched})
    if path is not None:
        result["graph_observation"] = "REACHABLE_IN_GRAPH"
        result["candidate_witness"] = path
    else:
        result["disposition"] = "UNKNOWN_NO_PATH_OPEN_FRONTIERS"
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--projects", nargs="*", help="Optional development subset")
    parser.add_argument("--persist-graphs", action="store_true",
                        help="Persist each composed project graph for replay and Neo4j projection")
    parser.add_argument("--fact-repository", required=True, type=Path,
                        help="Checkout containing the completed Docker and package facts")
    args = parser.parse_args()
    fact_repo = args.fact_repository.resolve()
    freeze = read(VF_FREEZE)
    if (sha(BENCHMARK) != BENCHMARK_SHA
            or freeze["canonical_benchmark"]["sha256"] != BENCHMARK_SHA
            or sha(VF) != freeze["reviewed_vf_overlay"]["sha256"]):
        raise ValueError("FROZEN_QUERY_OR_VF_DRIFT")
    if (sha(fact_repo / "data/benchmarks/pyshare_project_cve_eval.jsonl") != BENCHMARK_SHA
            or sha(fact_repo / "data/processed/reachability/vf_cve_operation_review_873_v2/records.jsonl")
            != sha(VF)
            or sha(fact_repo / "artifacts/research/reachability/project_graph_inputs_873_v1/receipt.json")
            != sha(FROZEN / "receipt.json")):
        raise ValueError("FACT_REPOSITORY_INPUT_DRIFT")
    benchmark_ids = [row["record_id"] for row in rows(BENCHMARK)]
    vf_rows = rows(VF)
    vf = {row["record_id"]: row for row in vf_rows}
    if (len(benchmark_ids) != 873 or len(vf_rows) != 873
            or list(vf) != benchmark_ids or len(set(benchmark_ids)) != 873):
        raise ValueError("QUERY_POPULATION_DRIFT")
    all_projects = {row["project_id"] for row in vf_rows}
    selected = set(args.projects) if args.projects else all_projects
    if not selected <= all_projects:
        raise ValueError("UNKNOWN_PROJECT")
    by_project = target_packages(vf_rows)
    installed = installed_packages(fact_repo)
    old_cohort = read(BASE / "data/processed/reachability/basic_graph_baseline_873_v1/cohort.json")
    preferred = {row["project_id"]: row["app_run_id"] for row in old_cohort["projects"]}
    observations, receipts = {}, {}
    for pid in sorted(selected):
        project_started = time.perf_counter()
        frozen = read(FROZEN / "projects" / f"{pid}.json")
        selected_app_run = selected_app(fact_repo, pid, frozen, preferred)
        if selected_app_run is None:
            receipts[pid] = {"status": "APPLICATION_FACTS_INCOMPLETE"}
            for record_id in benchmark_ids:
                if record_id.startswith(pid + "::"):
                    observations[record_id] = {"record_id": record_id, "project_id": pid,
                                               "graph_observation": None,
                                               "disposition": "APPLICATION_FACTS_INCOMPLETE",
                                               "proof_status": "NOT_AUDITED",
                                               "negative_closure_claimed": False}
            print(json.dumps({"project": pid, "status": "APPLICATION_FACTS_INCOMPLETE"}), flush=True)
            continue
        app_path, app = selected_app_run
        graph, receipt = load_project(pid, frozen, app_path, app, by_project.get(pid, {}),
                                      installed, fact_repo)
        if args.persist_graphs:
            graph_content = json.dumps(graph, sort_keys=True, separators=(",", ":")) + "\n"
            graph_sha = hashlib.sha256(graph_content.encode("utf-8")).hexdigest()
            graph_path = (fact_repo / "artifacts/research/reachability/"
                          "project_graph_snapshots_873_v1" / pid / f"{graph_sha}.json")
            graph_path.parent.mkdir(parents=True, exist_ok=True)
            if graph_path.exists() and graph_path.read_text(encoding="utf-8") != graph_content:
                raise ValueError(f"GRAPH_SNAPSHOT_COLLISION:{graph_path}")
            if not graph_path.exists() or sha(graph_path) != graph_sha:
                graph_path.write_bytes(graph_content.encode("utf-8"))
            receipt["graph_path"] = str(graph_path)
            receipt["graph_sha256"] = graph_sha
        loaded_seconds = time.perf_counter() - project_started
        index = witness_index(graph)
        indexed_seconds = time.perf_counter() - project_started - loaded_seconds
        receipts[pid] = {"status": "COMPOSED", **receipt}
        for record_id in benchmark_ids:
            if record_id.startswith(pid + "::"):
                observations[record_id] = query(record_id, vf[record_id], graph, index)
        print(json.dumps({"project": pid, "status": "COMPOSED",
                          "project_composed_edges_all_loaded_scopes":
                          receipt["composed_edges_all_loaded_scopes"],
                          "project_root_reachable_edges": receipt["root_reachable_edges"],
                          "project_fact_universe_packages": receipt["fact_universe_packages"],
                          "project_root_reachable_demand_packages":
                          len(receipt["reachable_call_demand_packages"]),
                          "project_available_demand_facts": len(receipt["package_bindings"]),
                          "project_unavailable_demand_facts": len(receipt["missing_packages"]),
                          "composition_passes": receipt["composition_passes"],
                          "project_stitched_body_missing_edges_all_loaded_scopes":
                          receipt["body_missing_stitched_edges"],
                          "project_load_and_compose_seconds": round(loaded_seconds, 3),
                          "project_index_seconds": round(indexed_seconds, 3),
                          "project_all_queries_seconds": round(
                              time.perf_counter() - project_started
                              - loaded_seconds - indexed_seconds, 3)},
                         sort_keys=True), flush=True)
        del graph
        del index
        gc.collect()
    for record_id in benchmark_ids:
        if record_id not in observations:
            observations[record_id] = {"record_id": record_id,
                                       "project_id": record_id.split("::", 1)[0],
                                       "graph_observation": None,
                                       "disposition": "PROJECT_NOT_SELECTED",
                                       "proof_status": "NOT_AUDITED",
                                       "negative_closure_claimed": False}
    code = {name: sha(BASE / name) for name in (
        "tools/run_b1_v4_reachable_demand_873.py",
        "tools/b1_raw_projection_873.py",
        "tools/basic_project_graph_root_873.py",
        "tools/extract_benchmark_vf_sources.py",
        "src/pyshare/engine/facts/method_query.py",
        "tools/basic_graph_stitch_873.py")}
    ijson_version = importlib.metadata.version("ijson")
    run_id = hashlib.sha256(json.dumps({"benchmark_sha256": BENCHMARK_SHA,
                                        "vf_sha256": sha(VF), "code": code,
                                        "ijson_version": ijson_version,
                                        "fact_repository": str(fact_repo),
                                        "projects": receipts}, sort_keys=True).encode()).hexdigest()
    folder = fact_repo / OUT_NAME / run_id
    path = folder / "observations.jsonl"
    write_once(path, "".join(json.dumps(observations[record_id], sort_keys=True) + "\n"
                             for record_id in benchmark_ids))
    counts = Counter(row.get("graph_observation") or row["disposition"]
                     for row in observations.values())
    receipt = {"schema": "pyshare.reachability.b1_v4_reachable_demand_873.1",
               "run_id": run_id, "record_count": 873,
               "benchmark_sha256": BENCHMARK_SHA, "vf_sha256": sha(VF),
               "fact_repository": str(fact_repo),
               "code_sha256": code, "project_receipts": receipts,
               "ijson_version": ijson_version,
               "observations_sha256": sha(path), "counts": dict(counts),
               "pyflow_rerun": False, "labels_used_for_prediction": False,
               "negative_closure_claimed": False, "proof_audited": False}
    write_once(folder / "receipt.json", json.dumps(receipt, sort_keys=True, indent=2) + "\n")
    print(json.dumps({"run_dir": str(folder), "record_count": 873,
                      "counts": dict(counts)}, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
