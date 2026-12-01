"""Build, query and evaluate the frozen five-project basic graph baseline.

Uses completed project facts and version-pinned package facts. No PyFlow
rerun, context substitution, same-name method matching or negative proof.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict, deque
from functools import lru_cache
import hashlib
import importlib.metadata
import ijson
import json
from pathlib import Path
import sys


BASE = Path(__file__).absolute().parents[1]
sys.path[:0] = [str(BASE / "tools"), str(BASE / "src")]

from extract_benchmark_vf_sources import verify_source
from build_project_package_graph_873 import common_identity as package_common_identity
from select_package_graph_demand_873 import render as render_demand
from pyshare.engine.facts.method_query import source_identity
from pyshare.engine.facts.pyflow_native_validation import validate_relation


COHORT = BASE / "data/processed/reachability/basic_graph_baseline_873_v1/cohort.json"
FROZEN = BASE / "artifacts/research/reachability/project_graph_inputs_873_v1"
DEMAND = BASE / "artifacts/research/reachability/project_package_demand_873_v3"
APP = BASE / "artifacts/research/reachability/project_app_callgraphs_873_v3"
PACKAGE = BASE / "artifacts/research/reachability/project_package_callgraphs_873_v2"
VF = BASE / "data/processed/reachability/vf_cve_adjudication_873_v1/records.jsonl"
BENCHMARK = BASE / "data/benchmarks/pyshare_project_cve_eval.jsonl"
OUT = BASE / "artifacts/research/reachability/basic_graph_baseline_873_v1"
BENCHMARK_SHA = "0db4808667c52ab0599f93acbfcaf2b0b3a2ee07839c74946d3028c5536fd5f5"


def sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def identity(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def streamed_items(path: Path, prefix: str):
    with path.open("rb") as stream:
        yield from ijson.items(stream, prefix, use_float=True)


def local_data_path(recorded_path: str) -> Path:
    """Locate the same source bytes in this worktree using the short junction."""
    parts = Path(recorded_path).parts
    if "data" not in parts:
        raise ValueError(f"SOURCE_OUTSIDE_DATA:{recorded_path}")
    local = BASE.joinpath(*parts[parts.index("data"):])
    if not local.is_dir():
        raise ValueError(f"LOCAL_SOURCE_MISSING:{local}")
    return Path("\\\\?\\" + str(local)) if sys.platform == "win32" else local


def write_exact(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_text(encoding="utf-8") != content:
        raise ValueError(f"REFUSING_TO_OVERWRITE_FROZEN_OUTPUT:{path}")
    path.write_text(content, encoding="utf-8")


def encoded(value: object) -> str:
    return json.dumps(value, sort_keys=True, indent=2) + "\n"


def cohort() -> dict:
    selected = read(COHORT)
    if (selected["schema"] != "pyshare.reachability.basic_graph_cohort.1"
            or selected["canonical_benchmark_sha256"] != BENCHMARK_SHA
            or len(selected["projects"]) != 5
            or len({row["project_id"] for row in selected["projects"]}) != 5
            or sha(BENCHMARK) != BENCHMARK_SHA):
        raise ValueError("BASELINE_COHORT_OR_BENCHMARK_DRIFT")
    return selected


def project_inputs(selection: dict) -> tuple[dict, Path, dict, dict]:
    pid, run_id = selection["project_id"], selection["app_run_id"]
    frozen = read(FROZEN / "projects" / f"{pid}.json")
    if source_identity(local_data_path(frozen["application_source_path"])) != frozen["application_source_identity"]:
        raise ValueError(f"APPLICATION_SOURCE_DRIFT:{pid}")
    app_path = APP / pid / run_id / "run.json"
    app = read(app_path)
    if (app.get("complete") is not True or app["run_id"] != run_id
            or app["selected_root_count"] != len(frozen["root_scope"]["root_symbols"])):
        raise ValueError(f"APPLICATION_RUN_INCOMPLETE:{pid}")
    demand = render_demand(app_path)
    demand_path = DEMAND / pid / f"{run_id}.json"
    if not demand_path.is_file() or read(demand_path) != demand:
        raise ValueError(f"OFFICIAL_DEMAND_NOT_BUILT_OR_DRIFT:{pid}")
    return frozen, app_path, app, demand


@lru_cache(maxsize=1)
def package_code_hashes() -> dict[str, dict[str, str]]:
    current = package_common_identity()["code_sha256"]
    snapshots = BASE / "tools/root_tree_stitch_873/snapshots"
    current_with_composition = dict(current)
    current = dict(current)
    # B1 adds a composition module after these package facts were generated.
    current.pop("src/pyshare/engine/composition/basic_graph_stitch.py", None)
    pre_short_base = dict(current)
    pre_short_base["tools/build_project_package_graph_873.py"] = sha(
        snapshots / "build_project_package_graph_873_pre_short_base.py")
    legacy = dict(current)
    legacy["tools/build_project_package_graph_873.py"] = sha(
        snapshots / "build_project_package_graph_873.py")
    legacy["src/pyshare/engine/facts/pyflow_symbolic_package.py"] = sha(
        snapshots / "pyflow_symbolic_package.py")
    legacy["src/pyshare/engine/facts/package_boundary.py"] = sha(
        snapshots / "package_boundary_corrected.py")
    prior = dict(legacy)
    prior["src/pyshare/engine/facts/package_boundary.py"] = sha(
        snapshots / "package_boundary_prior.py")
    # Match the complete frozen producer identity, not just package/version.
    return {"current_with_composition": current_with_composition,
            "current": current, "pre_short_base": pre_short_base,
            "corrected": legacy, "prior_guard": prior}


def package_run(pid: str, package: dict, scope_sha: str) -> Path | None:
    found = []
    for path in (PACKAGE / pid / package["name"]).glob("*/run.json"):
        run = read(path)
        if (run.get("status") == "BUILT" and run.get("converged") is True
                and run.get("project_scope_sha256") == scope_sha
                and run.get("version") == package["version"]):
            raw_path, spec_path = path.parent / "raw.json", path.parent / "run_spec.json"
            if raw_path.is_file() and spec_path.is_file():
                spec = read(spec_path)
                revisions = package_code_hashes()
                revision = next((index for index, key in enumerate(revisions)
                                 if spec.get("code_sha256") == revisions[key]), None)
                if (sha(raw_path) == run["raw_sha256"]
                        and sha(spec_path) == run["run_spec_sha256"]
                        and revision is not None):
                    found.append((revision, path))
    return sorted(found)[0][1] if found else None


def preflight() -> None:
    selected = cohort()
    if read(FROZEN / "receipt.json")["benchmark_sha256"] != BENCHMARK_SHA:
        raise ValueError("FROZEN_INPUT_DRIFT")
    result = []
    for item in selected["projects"]:
        frozen, app_path, app, demand = project_inputs(item)
        packages = {row["name"]: row for row in frozen["dependency_scope"]["packages"]}
        built = [row["name"] for row in demand["package_fact_worklist"]
                 if package_run(item["project_id"], packages[row["name"]],
                                frozen["project_scope_sha256"])]
        result.append({"project_id": item["project_id"],
                       "app_run_id": item["app_run_id"],
                       "root_count": app["selected_root_count"],
                       "demanded_packages": len(demand["package_fact_worklist"]),
                       "built_packages": len(built),
                       "missing_packages": len(demand["package_fact_worklist"]) - len(built),
                       "demand_path": str(DEMAND / item["project_id"] /
                                          f"{item['app_run_id']}.json")})
    print(json.dumps({"projects": result, "cohort_sha256": sha(COHORT)}, sort_keys=True))


def add_edge(edges: dict[str, dict], row: dict) -> None:
    caller, callee = row["caller"], row["callee"]
    if (not caller or not callee
            or caller.startswith(("<dynamic>", "__pyshare_symbolic__"))
            or callee.startswith(("<dynamic>", "__pyshare_symbolic__"))):
        return
    row["edge_id"] = identity(row)
    edges[row["edge_id"]] = row


def add_bound_module_exports(edges: dict[str, dict], defined_callers: set[str],
                             bindings: list[dict], source_files: dict,
                             distribution: str, run_id: str) -> None:
    """Use exact PyFlow module bindings for exported bound methods.

    A module-level ``jwt.decode`` binding to a PyJWT method is a solver fact,
    not a same-name guess or application-context receiver substitution.
    """
    for binding in bindings:
        values = binding.get("values", [])
        if len(values) != 1 or not values[0].startswith("bound_method:"):
            continue
        method, separator, receiver = values[0][len("bound_method:"):].partition("|")
        if not separator or not method.startswith(receiver + ".") or method not in defined_callers:
            continue
        module, public = binding["module"], binding["name"]
        prefix = module.replace(".", "/")
        source_path = next((path for path in (prefix + "/__init__.py", prefix + ".py")
                            if path in source_files), None)
        if source_path is None:
            continue
        add_edge(edges, {"caller": module + "." + public, "callee": method,
                         "origin": f"PYFLOW_PACKAGE_MODULE_BINDING:{distribution}",
                         "source_fact_id": identity({"package_run_id": run_id,
                                                     "native_module_binding": binding}),
                         "native_fact_kind": "pyflow_module_bound_method_binding",
                         "native_module_binding": binding,
                         "possible_targets_complete": False,
                         "callsite_id": None, "source_path": source_path,
                         "source_sha256": source_files[source_path]})


def compose_project(item: dict, extra_packages: tuple[str, ...] = ()) -> dict:
    pid = item["project_id"]
    frozen, app_path, app, demand = project_inputs(item)
    packages = {row["name"]: row for row in frozen["dependency_scope"]["packages"]}
    edges: dict[str, dict] = {}
    app_frontiers = 0
    for root in app["root_runs"]:
        if root["status"] != "BUILT" or not root["converged"]:
            raise ValueError(f"APPLICATION_ROOT_NOT_BUILT:{pid}:{root['root_symbol']}")
        fact_path = app_path.parent / root["fact_path"]
        fact = read(fact_path)
        if sha(fact_path) != root["fact_sha256"]:
            raise ValueError(f"APPLICATION_ROOT_FACT_DRIFT:{pid}:{root['root_symbol']}")
        raw = fact["raw"]
        app_frontiers += len(raw["unresolved_frontier"])
        for transition in raw["transitions"]:
            add_edge(edges, {"caller": transition["caller"],
                             "callee": transition["callee"],
                             "origin": "PYFLOW_APPLICATION",
                             "source_fact_id": transition["source_fact_id"],
                             "callsite_id": transition["callsite_id"],
                             "source_path": transition["source_path"],
                             "source_sha256": transition["source_sha256"]})
    official_names = {row["name"] for row in demand["package_fact_worklist"]}
    supplemental = sorted(set(extra_packages) - official_names)
    if set(supplemental) - set(packages):
        raise ValueError(f"SUPPLEMENTAL_PACKAGE_OUTSIDE_FROZEN_CLOSURE:{pid}")
    selected = list(demand["package_fact_worklist"])
    selected += [{"name": name} for name in supplemental]
    loaded, missing = {}, {}
    package_frontiers = 0
    streamed_any = False
    for wanted in selected:
        name = wanted["name"]
        run_path = package_run(pid, packages[name], frozen["project_scope_sha256"])
        if run_path is None:
            missing[name] = "PACKAGE_GRAPH_MISSING"
            continue
        run, spec = read(run_path), read(run_path.parent / "run_spec.json")
        raw_path = run_path.parent / "raw.json"
        streaming = raw_path.stat().st_size >= 128 * 1024 * 1024
        streamed_any |= streaming
        raw = None if streaming else read(raw_path)
        source_root = local_data_path(spec["source_path"])
        source = verify_source(source_root.parent, project=pid, package=name,
                               version=run["version"],
                               image_id=spec["target_environment"]["image_digest"])
        source_rows = (streamed_items(raw_path, "source_files.item") if streaming
                       else raw["source_files"])
        if ({row["path"]: row["sha256"] for row in source_rows}
                != source["files"] or sha(source_root.parent / "manifest.json")
                != run["source_manifest_sha256"]):
            raise ValueError(f"PACKAGE_SOURCE_OR_RAW_DRIFT:{pid}:{name}")
        revision = next(key for key, value in package_code_hashes().items()
                        if spec["code_sha256"] == value)
        loaded[name] = {"version": run["version"], "run_id": run["run_id"],
                        "run_sha256": sha(run_path),
                        "exporter_revision": revision,
                        "solver_budget": spec["solver_budget"],
                        "source_files": source["files"]}
        package_frontiers += run["unresolved_frontiers"] if streaming else len(raw["unresolved_frontier"])
        transitions = (streamed_items(raw_path, "transitions.item") if streaming
                       else raw["transitions"])
        defined_callers = set()
        for transition in transitions:
            defined_callers.add(transition["caller"])
            add_edge(edges, {"caller": transition["caller"],
                             "callee": transition["callee"],
                             "origin": f"PYFLOW_PACKAGE:{name}",
                             "source_fact_id": transition.get("source_fact_id") or
                                 identity(transition),
                             "callsite_id": transition["callsite_id"],
                             "source_path": transition["source_path"],
                             "source_sha256": transition["source_sha256"]})
        bindings = (list(streamed_items(raw_path, "solver_package_state.module_bindings.item"))
                    if streaming else raw.get("solver_package_state", {}).get("module_bindings", []))
        add_bound_module_exports(edges, defined_callers, bindings,
                                 source["files"], name, run["run_id"])
        # Re-export aliases only when the exact package solver and source
        # validate them. Other symbolic relations are intentionally unused.
        alias_raw = ({"solver_package_state": {"module_bindings": bindings}}
                     if streaming else raw)
        relations = (streamed_items(raw_path, "package_boundary_relations.item")
                     if streaming else raw.get("package_boundary_relations", []))
        for relation in relations:
            if relation.get("kind") != "import_alias":
                continue
            if streaming and (relation.get("native_fact_kind") != "pyflow_module_alias_binding"
                              or relation.get("seed_id") is not None):
                raise ValueError(f"STREAMED_ALIAS_REQUIRES_FULL_NATIVE_CONTEXT:{pid}:{name}")
            valid, _ = validate_relation(relation, alias_raw, source["files"], source_root)
            values = relation["solver_fact"]["values"]
            if valid and len(values) == 1 and values[0].startswith("func:"):
                add_edge(edges, {"caller": relation["owner"] + "." + relation["formal"],
                                 "callee": values[0][5:],
                                 "origin": f"PYFLOW_PACKAGE_ALIAS:{name}",
                                 "source_fact_id": relation["native_fact_id"],
                                 "callsite_id": None,
                                 "source_path": relation["source_path"],
                                 "source_sha256": relation["source_sha256"]})
    roots = sorted(set(frozen["root_scope"]["root_symbols"]) |
                   {row["handler_symbol"] for row in
                    frozen["root_scope"]["dependency_entry_roots"]})
    graph = {"schema": "pyshare.reachability.basic_project_graph.1",
             "project_id": pid, "project_scope_sha256": frozen["project_scope_sha256"],
             "app_run_id": app["run_id"], "app_run_sha256": sha(app_path),
             "demand_sha256": sha(DEMAND / pid / f"{app['run_id']}.json"),
             "roots": roots,
             "demanded_packages": {row["name"]: row["version"]
                                   for row in demand["package_fact_worklist"]},
             "loaded_packages": loaded, "missing_packages": missing,
             "app_frontier_records": app_frontiers,
             "package_frontier_records": package_frontiers,
             "edges": [edges[key] for key in sorted(edges)],
             "negative_closure_claimed": False}
    if supplemental:
        graph["supplemental_packages"] = {
            name: packages[name]["version"] for name in supplemental}
    if streamed_any:
        graph["stream_parser_version"] = importlib.metadata.version("ijson")
    return graph


def stitch() -> None:
    selected = cohort()
    graphs = {item["project_id"]: compose_project(item)
              for item in selected["projects"]}
    core = {"cohort_sha256": sha(COHORT), "code_sha256": sha(Path(__file__)),
            "graphs": {pid: identity(graph) for pid, graph in graphs.items()}}
    run_id = identity(core)
    folder = OUT / "runs" / run_id
    for pid, graph in graphs.items():
        write_exact(folder / "projects" / pid / "graph.json", encoded(graph))
    receipt = {"schema": "pyshare.reachability.basic_graph_run.1", "run_id": run_id,
               **core, "project_ids": list(graphs),
               "graph_sha256": {pid: sha(folder / "projects" / pid / "graph.json")
                                for pid in graphs}}
    write_exact(folder / "run.json", encoded(receipt))
    print(json.dumps({"run_dir": str(folder), "run_id": run_id,
                      "projects": len(graphs),
                      "complete_projects": sum(not graph["missing_packages"]
                                               for graph in graphs.values()),
                      "missing_packages": sum(len(graph["missing_packages"])
                                              for graph in graphs.values())}, sort_keys=True))


def verify_run(folder: Path) -> tuple[dict, dict[str, dict]]:
    run = read(folder / "run.json")
    if (run["schema"] != "pyshare.reachability.basic_graph_run.1"
            or run["cohort_sha256"] != sha(COHORT)
            or run["code_sha256"] != sha(Path(__file__))):
        raise ValueError("BASIC_GRAPH_RUN_DRIFT")
    graphs = {}
    for pid in run["project_ids"]:
        path = folder / "projects" / pid / "graph.json"
        if sha(path) != run["graph_sha256"][pid]:
            raise ValueError(f"PROJECT_GRAPH_DRIFT:{pid}")
        graphs[pid] = read(path)
    return run, graphs


def witness(graph: dict, targets: set[str]) -> tuple[bool, list[dict]]:
    adjacency: dict[str, list[dict]] = defaultdict(list)
    for edge in graph["edges"]:
        adjacency[edge["caller"]].append(edge)
    seen = set(graph["roots"])
    parent: dict[str, tuple[str, dict]] = {}
    queue = deque(sorted(graph["roots"]))
    while queue:
        node = queue.popleft()
        if node in targets:
            path = []
            while node in parent:
                predecessor, edge = parent[node]
                path.append(edge)
                node = predecessor
            return True, list(reversed(path))
        for edge in sorted(adjacency.get(node, []), key=lambda x: x["edge_id"]):
            child = edge["callee"]
            if child not in seen:
                seen.add(child)
                parent[child] = (node, edge)
                queue.append(child)
    return False, []


def query(folder: Path) -> None:
    selected = cohort()
    run, graphs = verify_run(folder)
    vf = {row["record_id"]: row for row in rows(VF)}
    selected_ids = {item["project_id"] for item in selected["projects"]}
    order = [row for row in rows(FROZEN / "rows.jsonl")
             if row["project_id"] in selected_ids]
    results = []
    for item in order:
        record_id, pid = item["record_id"], item["project_id"]
        target, graph = vf[record_id], graphs[pid]
        distribution = target["distribution"]
        result = {"record_id": record_id, "project_id": pid,
                  "distribution": distribution,
                  "vf_status": target["target_review_status"],
                  "prediction": None, "disposition": None,
                  "graph_complete": not graph["missing_packages"],
                  "candidate_witness": []}
        if target["target_review_status"] == "ADVISORY_SCOPE_CONFLICT":
            result["disposition"] = "ADVISORY_SCOPE_CONFLICT"
        elif not target["target_set"]:
            result["disposition"] = "VF_TARGET_UNBOUND"
        elif distribution not in graph["demanded_packages"]:
            result["disposition"] = "VF_PACKAGE_NOT_IN_APP_DEMAND"
        elif distribution not in graph["loaded_packages"]:
            result["disposition"] = "VF_PACKAGE_GRAPH_MISSING"
        else:
            file_map = graph["loaded_packages"][distribution]["source_files"]
            if any(file_map.get(entry["source_identity"]["source_file"])
                   != entry["source_identity"]["file_sha256"]
                   for entry in target["target_set"]):
                result["disposition"] = "VF_SOURCE_HASH_MISMATCH"
            else:
                symbols = {entry["source_identity"]["symbol"]
                           for entry in target["target_set"]}
                found, path = witness(graph, symbols)
                result["candidate_witness"] = path
                if found:
                    result["prediction"] = "REACHABLE_IN_GRAPH"
                elif graph["missing_packages"]:
                    result["disposition"] = "PARTIAL_GRAPH_NO_PATH"
                else:
                    result["prediction"] = "UNREACHABLE_IN_GRAPH"
        results.append(result)
    query_id = identity({"run_id": run["run_id"], "vf_sha256": sha(VF),
                         "code_sha256": sha(Path(__file__))})
    # Keep Windows paths below MAX_PATH in the default PowerShell 5.1 setup.
    query_dir = OUT / "queries" / query_id
    predictions = query_dir / "predictions.jsonl"
    write_exact(predictions, "".join(json.dumps(row, sort_keys=True) + "\n"
                                     for row in results))
    receipt = {"schema": "pyshare.reachability.basic_graph_queries.1",
               "query_id": query_id, "run_id": run["run_id"],
               "run_dir": str(folder.resolve()),
               "cohort_sha256": sha(COHORT), "vf_sha256": sha(VF),
               "code_sha256": sha(Path(__file__)),
               "predictions_sha256": sha(predictions),
               "record_count": len(results),
               "counts": dict(Counter(row["prediction"] or row["disposition"]
                                      for row in results)),
               "labels_read": False}
    write_exact(query_dir / "receipt.json", encoded(receipt))
    print(json.dumps({"query_dir": str(query_dir), "record_count": len(results),
                      "counts": receipt["counts"]}, sort_keys=True))


def evaluate(query_dir: Path) -> None:
    selected = cohort()
    receipt = read(query_dir / "receipt.json")
    predictions_path = query_dir / "predictions.jsonl"
    if (receipt["schema"] != "pyshare.reachability.basic_graph_queries.1"
            or receipt["cohort_sha256"] != sha(COHORT)
            or receipt["vf_sha256"] != sha(VF)
            or receipt["code_sha256"] != sha(Path(__file__))
            or receipt["predictions_sha256"] != sha(predictions_path)):
        raise ValueError("QUERY_FREEZE_DRIFT")
    run, _ = verify_run(Path(receipt["run_dir"]))
    if run["run_id"] != receipt["run_id"]:
        raise ValueError("QUERY_RUN_MISMATCH")
    canonical = rows(BENCHMARK)
    if (sha(BENCHMARK) != BENCHMARK_SHA or
            any(row["ground_truth"]["reachable"] not in ("true", "false")
                for row in canonical)):
        raise ValueError("BENCHMARK_LABEL_DRIFT")
    labels = {row["record_id"]: row["ground_truth"]["reachable"] == "true"
              for row in canonical}
    predictions = rows(predictions_path)
    selected_ids = {item["project_id"] for item in selected["projects"]}
    expected_ids = {row["record_id"] for row in canonical
                    if row["record_id"].split("::", 1)[0] in selected_ids}
    predicted_ids = [row["record_id"] for row in predictions]
    if len(predicted_ids) != len(expected_ids) or set(predicted_ids) != expected_ids:
        raise ValueError("QUERY_POPULATION_DRIFT")
    scored = Counter()
    by_disposition: dict[str, Counter] = defaultdict(Counter)
    for row in predictions:
        label = labels[row["record_id"]]
        decision = row["prediction"]
        by_disposition[decision or row["disposition"]]["positive" if label else "negative"] += 1
        if decision in ("REACHABLE_IN_GRAPH", "UNREACHABLE_IN_GRAPH"):
            scored[(label, decision)] += 1
    tp = scored[(True, "REACHABLE_IN_GRAPH")]
    fp = scored[(False, "REACHABLE_IN_GRAPH")]
    fn = scored[(True, "UNREACHABLE_IN_GRAPH")]
    tn = scored[(False, "UNREACHABLE_IN_GRAPH")]
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision is not None and recall is not None and precision + recall
          else None)
    result = {"schema": "pyshare.reachability.basic_graph_evaluation.1",
              "query_id": receipt["query_id"], "prediction_sha256": receipt["predictions_sha256"],
              "projects": len(selected["projects"]), "records": len(predictions),
              "scored": tp + fp + fn + tn,
              "analysis_coverage": (tp + fp + fn + tn) / len(predictions),
              "tp": tp, "fp": fp, "fn": fn, "tn": tn,
              "precision": precision, "recall": recall, "f1": f1,
              "dispositions_by_label": {key: dict(count)
                                        for key, count in sorted(by_disposition.items())},
              "unreachable_under_model_claimed": False,
              "development_cohort_not_holdout": True}
    write_exact(query_dir / "evaluation.json", encoded(result))
    print(json.dumps(result, sort_keys=True))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("preflight", "stitch", "query", "evaluate"))
    parser.add_argument("--run-dir", type=Path)
    parser.add_argument("--query-dir", type=Path)
    args = parser.parse_args()
    if args.mode == "preflight":
        preflight()
    elif args.mode == "stitch":
        stitch()
    elif args.mode == "query":
        if not args.run_dir:
            parser.error("query requires --run-dir")
        query(args.run_dir)
    else:
        if not args.query_dir:
            parser.error("evaluate requires --query-dir")
        evaluate(args.query_dir)


if __name__ == "__main__":
    main()
