"""Re-stitch the 30-case frozen baseline without launching PyFlow."""

from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
import gzip
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import sys
from time import perf_counter

import ijson
from ijson.backends import python as ijson_python

import run_bounded_stitch_50000_873 as baseline
from basic_graph_stitch_873 import digest, node, package_owner
from contextual_stitch_50000 import (
    SignalRegistry, Sources, abstract_target, fact_key, formal_call, frontier_slice,
    frontier_support, site_key, traversal, witness,
)


SOURCE = baseline.ART / "bounded_stitch_50000_30_cases_v1"
DESTINATION = baseline.ART / "contextual_stitch_50000_30_cases_v4"
BASE = baseline.BASE
read = baseline.b1.read
check = baseline.checked
file_sha = baseline.campaign.sha
emit = baseline.progress


def raw_array(path, *fields):
    """Read saved JSON arrays, including JSON strings with isolated Unicode escapes."""
    if path.stat().st_size < 64 * 1024 * 1024:
        value = json.loads(path.read_bytes())
        for field in fields:
            value = value.get(field, [] if field == fields[-1] else {})
        yield from value
        return
    prefix = ".".join((*fields, "item"))
    # All callers deduplicate streamed rows by their content or semantic key.
    try:
        with path.open("rb") as stream:
            yield from ijson.items(stream, prefix, use_float=True)
    except UnicodeDecodeError:
        with path.open("rb") as stream:
            yield from ijson_python.items(stream, prefix, use_float=True)


def run_plan():
    path = SOURCE / "plan.json"
    plan = read(path)
    result = read(SOURCE / "results.json")
    if (result["plan_sha256"] != file_sha(path) or result["case_count"] != 30
            or result["errors"] or plan["max_iterations"] != 50_000):
        raise ValueError("INVALID_BASELINE")
    for relative, expected in plan["input_sha256"].items():
        check(BASE / relative, expected)
    return {"baseline_plan_sha256": file_sha(path), "baseline_results_sha256": file_sha(SOURCE / "results.json"),
            "baseline_project_receipts": {project: file_sha(SOURCE / "projects" / (project + ".json"))
                                          for project in plan["projects"]},
            "stitcher_sha256": file_sha(Path(__file__).with_name("contextual_stitch_50000.py")),
            "runner_sha256": file_sha(Path(__file__)), "max_iterations": 50_000,
            "project_cases": plan["projects"], "pyflow_invoked": False, "benchmark_labels_used": False}


def get_frozen_inputs(project, receipt):
    frozen_dir = baseline.b1.FROZEN
    relative = f"projects/{project}.json"
    frozen = read(check(frozen_dir / relative, read(frozen_dir / "receipt.json")["output_sha256"][relative]))
    app_path = (baseline.ART / "project_app_callgraphs_873_v3" / project / receipt["app_run_id"] / "run.json")
    app = read(check(app_path, receipt["app_receipt_sha256"]))
    app_spec = read(check(app_path.with_name("run_spec.json"), app["run_spec_sha256"]))
    if (app_spec["solver_budget"]["max_iterations"] != 50_000
            or set(frozen["root_scope"]["root_symbols"]) != {row["root_symbol"] for row in app["root_runs"]}):
        raise ValueError(f"APPLICATION_INPUT_DRIFT:{project}")
    roots = {"application": Path(frozen["application_source_path"])}
    file_hashes, raw_paths = {}, {}
    for package, row in receipt["package_bindings"].items():
        path = Path(row["path"])
        pkg = read(path)
        spec = read(check(path.with_name("run_spec.json"), row["run_spec_sha256"]))
        if (spec["solver_budget"]["max_iterations"] != 50_000 or row["status"] not in {"BUILT", "NONCONVERGED"}
                or (pkg["raw_sha256"], pkg["status"], pkg["project_id"], pkg["distribution"], pkg["version"])
                != (row["raw_sha256"], row["status"], project, package, row["version"])
                or spec["target_environment"]["image_digest"] != frozen["dependency_scope"]["docker_image_digest"]):
            raise ValueError(f"PACKAGE_INPUT_DRIFT:{project}:{package}")
        owner = package_owner(package, row["version"])
        roots[owner] = Path(spec["source_path"])
        manifest = read(check(roots[owner].parent / "manifest.json", pkg["source_manifest_sha256"]))
        file_hashes[owner] = manifest["files"]
        raw_paths[owner] = check(path.with_name("raw.json"), row["raw_sha256"])
    return Sources(roots, file_hashes), raw_paths, app_path, app


def atoms(capture, required):
    return [f"{value['kind']}:{value['name']}" for value in capture or []
            if value.get("kind") in required and value.get("closure_context") is None]


def captured_formals(sources, edge, capture):
    _, _, function = sources.definition(edge["target_owner"], edge["callee"])
    if function is None or function.decorator_list:
        return {}
    args = function.args
    positional = [arg.arg for arg in (*args.posonlyargs, *args.args)]
    eligible_keywords = {arg.arg for arg in (*args.args, *args.kwonlyargs)}
    if positional and positional[0] == "self":
        return {}  # There is no verified external descriptor binding here.
    formals = {}
    for index, argument in enumerate(capture.get("positional_arguments", [])):
        if argument.get("kind") != "positional" or index >= len(positional):
            return {}
        formals[positional[index]] = atoms(argument.get("values"), {"func", "instance"})
    for argument in capture.get("keyword_arguments", []):
        name = argument["name"]
        if name not in eligible_keywords or name in formals:
            return {}
        formals[name] = atoms(argument.get("values"), {"func", "instance"})
    return formals


def project_context(sources, raw_paths, app_path, app, edges, frontiers):
    relevant_sites = {site_key(row["owner"], row) for row in frontiers if row.get("callsite_id")}
    by_native = defaultdict(lambda: defaultdict(list))
    for edge in edges:
        if edge.get("callsite_id"):
            by_native[edge["owner"]][fact_key(edge["owner"], edge)].append(edge)
    attr, symbolic, bindings = defaultdict(set), defaultdict(dict), defaultdict(dict)
    examined_symbolic = set()

    def observe(owner, row, checked_sources):
        caller = row.get("caller")
        if not caller or row.get("source_sha256") != checked_sources.get(row.get("source_path")) or not row.get("source_sha256"):
            return
        key = site_key(owner, row)
        if key in relevant_sites:
            attr[key].add(caller)
            callee = row.get("callee") or ""
            signature = fact_key(owner, row)
            if (("[unknown_callable]" in callee or callee.startswith("__pyshare_symbolic__."))
                    and signature not in examined_symbolic):
                examined_symbolic.add(signature)
                relation = formal_call(sources, owner, row)
                if relation:
                    call = {key: row[key] for key in ("caller", "callee", "callsite_id", "source_path", "source_sha256")}
                    call["formal"], call["member"] = relation
                    call["owner"] = owner
                    call["native_transition_sha256"] = digest(row)
                    symbolic[node(owner, caller)][digest(call)] = call
        binding = row.get("binding_event")
        if not binding or not binding.get("bound_parameters"):
            return
        if not binding.get("callee_context"):
            return
        matches = by_native[owner].get(fact_key(owner, row), ())
        if not matches:
            return
        values = {name: [value for value in atoms if value.startswith(("func:", "instance:"))]
                  for name, atoms in binding["bound_parameters"].items()}
        if any(values.values()):
            evidence = {"kind": "SAME_ARTIFACT_NATIVE_PARAMETER_BINDING", "values": values,
                        "native_transition_sha256": digest(row), "caller_context": row.get("caller_context"),
                        "callee_context": binding["callee_context"]}
            for match in matches:
                if match["target_owner"] == owner and (not match.get("caller_context")
                                                        or match["caller_context"] == row.get("caller_context")):
                    bindings[match["edge_id"]][digest(evidence)] = evidence

    for owner, path in raw_paths.items():
        sources_hashes = sources.hashes[owner]
        for row in raw_array(path, "transitions"):
            observe(owner, row, sources_hashes)

    app_edges = [edge for matches in by_native["application"].values() for edge in matches]
    interesting = defaultdict(list)
    for edge in app_edges:
        if edge["callee_node"] in symbolic and edge["target_owner"] != "application":
            interesting[site_key("application", edge)].append(edge)
    capture_key = re.compile(rb'"caller_side_abstract_values"\s*:\s*\{')
    sources.hashes["application"] = {}
    captures_read = 0
    for root in app["root_runs"]:
        path = app_path.parent / root["fact_path"]
        payload = path.read_bytes()
        if sha256(payload).hexdigest() != root["fact_sha256"] or root["status"] != "BUILT":
            raise ValueError(f"ROOT_FACT_DRIFT:{path}")
        # Older application facts have no evaluated callsite capture. Avoid decoding their large solver snapshots.
        # Parse app roots with possible application callbacks as well as roots that carry capture values.
        if not capture_key.search(payload):
            continue
        raw = json.loads(payload)["raw"]
        source_hashes = {row["path"]: row["sha256"] for row in raw["source_files"]}
        for relative, sha in source_hashes.items():
            if sources.hashes["application"].setdefault(relative, sha) != sha:
                raise ValueError(f"APPLICATION_FILE_HASH_CONFLICT:{relative}")
        for row in raw["transitions"]:
            observe("application", row, source_hashes)
        for site in raw["callsites"]:
            capture = site.get("caller_side_abstract_values")
            if (not capture or capture["callsite_id"] != site["callsite_id"]
                    or capture["source_sha256"] != source_hashes.get(site["source_path"])
                    or capture["caller_context"] != site["caller_context"]):
                continue
            captures_read += 1
            for edge in interesting[site_key("application", site)]:
                if (edge["caller"] != site["caller"] or edge["callee"] not in site["candidate_targets"]
                        or (edge.get("caller_context") and edge["caller_context"] != site["caller_context"])):
                    continue
                evidence = {"kind": "APPLICATION_SAME_RUN_ACTUAL_VALUES", "values": captured_formals(sources, edge, capture),
                            "capture_sha256": digest(capture), "caller_context": site["caller_context"]}
                bindings[edge["edge_id"]][digest(evidence)] = evidence
    return attr, symbolic, bindings, captures_read


def variant_edges(sources, edges, symbolic, bindings, resolve):
    result = defaultdict(dict)
    for entry in edges:
        relations = symbolic.get(entry["callee_node"], {})
        if not relations:
            continue
        related_bindings = bindings.get(entry["edge_id"], {}).values()
        if not entry.get("caller_context") and len({digest(row["values"]) for row in related_bindings}) > 1:
            continue
        for evidence in related_bindings:
            for relation in relations.values():
                for value in evidence["values"].get(relation["formal"], []):
                    symbol = abstract_target(value, relation["member"])
                    target = resolve(symbol) if symbol else None
                    if not target:
                        continue
                    owner, target_owner = relation["owner"], target.partition("|")[0]
                    edge = {**relation, "callee": symbol, "caller_node": entry["callee_node"], "callee_node": target,
                            "target_owner": target_owner, "matching_rule": "BOUND_RECEIVER" if relation["member"] else "BOUND_CALLBACK",
                            "binding_provenance": {"entry_edge_id": entry["edge_id"], "abstract_value": value, **evidence},
                            "possible_targets_complete": False}
                    edge["edge_id"] = digest(edge)
                    result[entry["edge_id"]][edge["edge_id"]] = edge
    return {entry: list(rows.values()) for entry, rows in result.items()}


class NativeExtension:
    """Follow exact saved package transitions beyond the baseline's reached subgraph."""

    def __init__(self, sources, paths, by_symbol):
        self.sources = sources
        self.paths = paths
        self.by_symbol = by_symbol
        self.scopes = {}
        self.facts = {}

    def resolve(self, symbol):
        candidates = set(self.by_symbol[symbol])
        if not candidates:
            for owner, path in self.paths.items():
                if self.sources.definition(owner, symbol)[2] is None:
                    continue
                if owner not in self.scopes:
                    self.scopes[owner] = {row["scope"] for row in raw_array(path, "pre_projection", "analyzed_scope_contexts")}
                if symbol in self.scopes[owner]:
                    candidates.add(node(owner, symbol))
        if len(candidates) == 1:
            target = next(iter(candidates))
            return target
        return None

    def extend(self, seeds, existing):
        seen = set(existing)
        queue = deque(sorted(seeds - seen))
        new_edges, residual = {}, []
        while queue:
            caller_node = queue.popleft()
            if caller_node in seen:
                continue
            seen.add(caller_node)
            owner, _, caller = caller_node.partition("|")
            residual.append({"owner": owner, "caller": caller, "reason": "EXTENDED_BODY_COVERAGE_OPEN"})
            path = self.paths.get(owner)
            if path is None:
                continue
            if owner not in self.facts:
                calls = defaultdict(dict)
                for row in raw_array(path, "transitions"):
                    if (row.get("caller") and row.get("source_sha256")
                            and row["source_sha256"] == self.sources.hashes[owner].get(row.get("source_path"))):
                        facts = {key: row.get(key) for key in ("callee", "callsite_id", "source_path", "source_sha256")}
                        calls[row["caller"]][tuple(facts.values())] = facts
                self.facts[owner] = calls
            for row in self.facts[owner][caller].values():
                callee = row["callee"]
                if not callee or callee.startswith(("<dynamic>", "__pyshare_symbolic__")):
                    continue
                target = self.resolve(callee)
                if target is None:
                    continue
                edge = {**row, "owner": owner, "caller": caller, "caller_node": caller_node, "callee_node": target,
                        "target_owner": target.partition("|")[0], "matching_rule": "EXACT_SAVED_NATIVE_CONTINUATION",
                        "raw_transition_projection_sha256": digest([owner, caller, row]), "possible_targets_complete": False}
                edge["edge_id"] = digest(edge)
                new_edges[edge["edge_id"]] = edge
                if target not in seen:
                    queue.append(target)
        return list(new_edges.values()), residual


def run_project(project, out, plan):
    start = perf_counter()
    check(Path(__file__), plan["runner_sha256"])
    check(Path(__file__).with_name("contextual_stitch_50000.py"), plan["stitcher_sha256"])
    src = SOURCE / "projects" / (project + ".json")
    receipt = read(check(src, plan["baseline_project_receipts"][project]))
    with gzip.open(check(src.with_suffix(".graph.json.gz"), receipt["graph_sha256"]), "rt", encoding="utf-8") as stream:
        graph = json.load(stream)
    if graph["package_bindings"] != receipt["package_bindings"] or graph["max_iterations"] != 50_000:
        raise ValueError(f"BASELINE_GRAPH_INPUT_DRIFT:{project}")
    emit(project=project, stage="INPUT_FACTS", packages=len(receipt["package_bindings"]))
    sources, raw_paths, app_path, app = get_frozen_inputs(project, receipt)
    edges = graph["reachable_edges"]
    frontiers = graph["reachable_frontiers"]
    attributed, symbolic, bindings, captures = project_context(sources, raw_paths, app_path, app, edges, frontiers)
    emit(project=project, stage="CONTEXT_INDEX", relation_scopes=len(symbolic), binding_sites=len(bindings), captures=captures)
    reached_by_symbol = defaultdict(set)
    for key in {*graph["roots"], *(edge["caller_node"] for edge in edges), *(edge["callee_node"] for edge in edges)}:
        _, _, name = key.partition("|")
        reached_by_symbol[name].add(key)
    extension = NativeExtension(sources, raw_paths, reached_by_symbol)
    contextual = variant_edges(sources, edges, symbolic, bindings, extension.resolve)
    baseline_nodes = set().union(*reached_by_symbol.values())
    beyond = {row["callee_node"] for variants in contextual.values() for row in variants} - baseline_nodes
    if beyond:
        emit(project=project, stage="EXTEND_NATIVE_GRAPH", new_symbols=len(beyond))
        additions, new_frontiers = extension.extend(beyond, baseline_nodes)
        edges = [*edges, *additions]
        frontiers = [*frontiers, *new_frontiers]
    parents, used_edges, rejected, adjacency = traversal(graph["roots"], edges, contextual, SignalRegistry(sources))
    alternatives = [row["edge"] for row in rejected.values()]
    reached = {state[0] for state in parents}
    residual, reduction = frontier_slice(frontiers, reached, used_edges, rejected, attributed)
    owners = {key.partition("|")[0] for key in reached}
    partial = {package_owner(name, row["version"]) for name, row in receipt["package_bindings"].items()
               if row["status"] == "NONCONVERGED"}
    previous = {(row["stream"], row["record_id"]): row["arms"] for row in receipt["observations"]}
    observations = []
    supports = {}
    for case in plan["project_cases"][project]:
        record, stream = case["record_id"], case["stream"]
        owner = package_owner(case["distribution"], case["version"])
        for arm, targets in case["arms"].items():
            old = previous[stream, record][arm]
            matched = old["matched_target_symbols"]
            target_nodes = {node(owner, name) for name in matched}
            key = frozenset(target_nodes)
            if key not in supports:
                supports[key] = frontier_support(residual, used_edges, target_nodes, reached, alternatives)
            frontier_counts, proven_disjoint = supports[key]
            found = witness(parents, target_nodes)
            blockers = []
            if len(set(entry["symbol"] for entry in targets) - set(matched)):
                blockers.append("TARGET_BODY_OR_SOURCE_UNAVAILABLE")
            if graph["root_obligations"]:
                blockers.append("ROOT_OBLIGATIONS")
            if frontier_counts:
                blockers.append("VF_RELEVANT_OR_OPEN_FRONTIER")
            if partial & (owners | {owner}):
                blockers.append("RELEVANT_PACKAGE_ITERATION_LIMIT")
            disposition = "Reachable" if found else ("UNKNOWN" if blockers else "Unreachable")
            observations.append({"record_id": record, "stream": stream, "arm": arm, "project_id": project,
                                 "baseline_disposition": old["disposition"], "disposition": disposition,
                                 "baseline_path_observed": old["path_observed"], "path_observed": found is not None,
                                 "targets": matched, "witness": found, "blockers": blockers,
                                 "baseline_frontier_rows": sum(old["reachable_frontier_counts"].values()),
                                 "relevant_frontier_rows": sum(frontier_counts.values()), "frontier_counts": frontier_counts,
                                 "proven_vf_disjoint_frontier_rows": proven_disjoint})
    snapshot = {"roots": graph["roots"], "edges": used_edges, "receiver_rejections": list(rejected.values()),
                "contextual_arcs": [(list(state), list(destination)) for state, destinations in adjacency.items()
                                    for destination in sorted(destinations, key=str)],
                "package_bindings": receipt["package_bindings"], "max_iterations": 50_000,
                "relevant_frontiers_before_vf_filter": residual, "root_obligations": graph["root_obligations"]}
    output_path = out / "projects" / f"{project}.graph.json.gz"
    with gzip.open(output_path, "wt", encoding="utf-8", compresslevel=1) as stream:
        json.dump(snapshot, stream, sort_keys=True, separators=(",", ":"))
    old_sites = {(edge["caller_node"], edge["callsite_id"], edge["callee_node"]) for edge in graph["reachable_edges"]}
    new_sites = {(edge["caller_node"], edge["callsite_id"], edge["callee_node"], edge["matching_rule"])
                 for edge in used_edges.values() if edge["matching_rule"].startswith("BOUND_")
                 and (edge["caller_node"], edge["callsite_id"], edge["callee_node"]) not in old_sites}
    stats = {"project_id": project, "graph_sha256": file_sha(output_path), "app_run_id": receipt["app_run_id"],
             "baseline_graph_sha256": receipt["graph_sha256"], "observations": observations, "frontier_reduction": reduction,
             "symbolic_scopes": len(symbolic), "input_binding_sites": len(bindings), "captures_read": captures,
             "contextual_edges_reached": dict(Counter(row["matching_rule"] for row in used_edges.values()
                                                    if row["matching_rule"].startswith("BOUND_"))),
             "new_contextual_callsite_targets": dict(Counter(row[3] for row in new_sites)),
             "receiver_rejections": dict(Counter(row["rule"] for row in rejected.values())),
             "partial_package_bindings": len(partial), "seconds": round(perf_counter() - start, 2)}
    baseline.write(out / "projects" / f"{project}.json", stats)
    emit(project=project, stage="COMPLETE", arms=len(observations), seconds=stats["seconds"],
         paths=sum(row["path_observed"] for row in observations), rejections=stats["receiver_rejections"],
         new_edges=stats["contextual_edges_reached"])


def verify_and_report(out, plan):
    checked, projects = [], {}
    for name, cases in plan["project_cases"].items():
        record = read(out / "projects" / f"{name}.json")
        with gzip.open(check(out / "projects" / f"{name}.graph.json.gz", record["graph_sha256"]), "rt", encoding="utf-8") as f:
            graph = json.load(f)
        base = read(check(SOURCE / "projects" / f"{name}.json", plan["baseline_project_receipts"][name]))
        if graph["package_bindings"] != base["package_bindings"] or record["app_run_id"] != base["app_run_id"]:
            raise ValueError(f"COMPARISON_INPUT_DRIFT:{name}")
        arc_set = {(tuple(tuple(part) if isinstance(part, list) else part for part in left),
                    tuple(tuple(part) if isinstance(part, list) else part for part in right))
                   for left, right in graph["contextual_arcs"]}
        adjacency = defaultdict(set)
        for left, right in arc_set:
            adjacency[left].add(right)
        reached = {(root, None, None) for root in graph["roots"]}
        queue = list(reached)
        for state in queue:
            unseen = adjacency[state] - reached
            reached.update(unseen)
            queue.extend(unseen)
        reached_nodes = {state[0] for state in reached}
        expected = {(case["stream"], case["record_id"], arm): case for case in cases for arm in case["arms"]}
        actual = {(row["stream"], row["record_id"], row["arm"]) for row in record["observations"]}
        if expected.keys() != actual or len(actual) != len(record["observations"]):
            raise ValueError(f"QUERY_SET_DRIFT:{name}")
        supports = {}
        for row in record["observations"]:
            case = expected[row["stream"], row["record_id"], row["arm"]]
            owner = package_owner(case["distribution"], case["version"])
            targets = {node(owner, target) for target in row["targets"]}
            key = frozenset(targets)
            if key not in supports:
                supports[key] = frontier_support(graph["relevant_frontiers_before_vf_filter"], graph["edges"],
                                                 targets, reached_nodes,
                                                 (item["edge"] for item in graph["receiver_rejections"]))
            counts, disjoint = supports[key]
            if (dict(counts) != row["frontier_counts"] or sum(counts.values()) != row["relevant_frontier_rows"]
                    or disjoint != row["proven_vf_disjoint_frontier_rows"]):
                raise ValueError(f"FRONTIER_REPLAY_DRIFT:{row['record_id']}")
            path = row["witness"]
            if bool(targets & reached_nodes) != bool(path) or row["path_observed"] != bool(path):
                raise ValueError(f"PATH_REPLAY_DRIFT:{row['record_id']}")
            if path:
                states = [tuple(tuple(part) if isinstance(part, list) else part for part in state) for state in path["states"]]
                if (len(states) != len(path["edges"]) + 1 or states[0][0] not in graph["roots"]
                        or states[-1][0] not in targets):
                    raise ValueError(f"WITNESS_ENDPOINT_DRIFT:{row['record_id']}")
                for left, right, edge in zip(states, states[1:], path["edges"], strict=False):
                    if ((left, right) not in arc_set or graph["edges"][edge["edge_id"]] != edge
                            or edge["caller_node"] != left[0] or edge["callee_node"] != right[0]
                            or edge.get("binding_provenance", {}).get("entry_edge_id", left[2]) != left[2]):
                        raise ValueError(f"WITNESS_EDGE_DRIFT:{row['record_id']}")
            elif row["disposition"] != ("UNKNOWN" if row["blockers"] else "Unreachable"):
                raise ValueError(f"NEGATIVE_REPLAY_DRIFT:{row['record_id']}")
            checked.append(row)
        projects[name] = {key: value for key, value in record.items() if key != "observations"}
    if len(checked) != 37 or Counter(row["stream"] for row in checked) != {"RQ1": 23, "RQ3": 14}:
        raise ValueError("WORKLOAD_COUNT_DRIFT")
    transitions = Counter((row["stream"], row["arm"], row["baseline_disposition"], row["disposition"]) for row in checked)
    summary = {"cases": 30, "arms": len(checked), "pyflow_invoked": False, "independent_proof_claimed": False,
               "transitions": [{"stream": s, "arm": a, "baseline": old, "contextual": new, "count": v}
                               for (s, a, old, new), v in sorted(transitions.items())],
               "projects": projects, "observations": checked}
    baseline.write(out / "comparison.json", summary)
    with (out / "comparison.csv").open("w", encoding="utf-8", newline="") as stream:
        columns = ["project_id", "record_id", "stream", "arm", "baseline_disposition", "disposition",
                   "baseline_path_observed", "path_observed", "baseline_frontier_rows", "relevant_frontier_rows",
                   "proven_vf_disjoint_frontier_rows", "blockers"]
        writer = csv.DictWriter(stream, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(checked)
    emit(stage="COMPLETE", arms=37, transitions=summary["transitions"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=DESTINATION)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--project")
    options = parser.parse_args()
    out = options.out.resolve()
    if options.project:
        run_project(options.project, out, read(out / "plan.json"))
        return
    plan = run_plan()
    out.mkdir(parents=True, exist_ok=True)
    (out / "projects").mkdir(exist_ok=True)
    baseline.b1.write_once(out / "plan.json", baseline.campaign.encoded(plan).decode())
    selected = [name for name in plan["project_cases"] if not (out / "projects" / f"{name}.json").exists()]
    selected.sort(key=lambda name: (name != "Cinnamon__kotaemon", name != "eosphoros-ai__DB-GPT", name))
    def run(name):
        return subprocess.run([sys.executable, str(Path(__file__).resolve()), "--out", str(out), "--project", name], check=False)
    with ThreadPoolExecutor(max_workers=options.workers) as executor:
        jobs = {executor.submit(run, name): name for name in selected}
        failures = [jobs[job] for job in as_completed(jobs) if job.result().returncode]
    if failures:
        raise ValueError(f"PROJECT_FAILED:{failures}")
    verify_and_report(out, plan)


if __name__ == "__main__":
    main()
