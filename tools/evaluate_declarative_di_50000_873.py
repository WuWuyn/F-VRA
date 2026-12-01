"""Run the frozen project split with and without the declarative DI overlay."""

from __future__ import annotations

import argparse
from collections import defaultdict, deque
import csv
import gzip
import json
from pathlib import Path

import compare_verified_stitch_50000_873 as pair
from declarative_di_binding import APP, RULE, declarative_overlays
from pyshare.engine.facts.method_query import source_identity


OUT = pair.basic.ART / "declarative_di_binding_50000_v1"


def pinned_api(sources, bindings):
    """Validate the modeled wrapper contracts in the already-selected package sources."""
    checks = (
        ("dependency-injector", "dependency_injector/wiring.py",
         ("def inject(", "class Provide(_Marker)", "def _bind_injections(",
          "providers_map.resolve_provider(marker.provider, marker.modifier)", "patched_callable.add_injection(injection, provider)")),
        ("fastapi", "fastapi/params.py", ("class Depends:", "self.dependency = dependency")),
    )
    evidence = []
    for package, relative, markers in checks:
        if package not in bindings:
            return []
        owner = pair.package_owner(package, bindings[package]["version"])
        checksum = sources.hashes[owner].get(relative)
        if not checksum:
            return []
        content = pair.check(sources.roots[owner] / relative, checksum).read_text(encoding="utf-8")
        if not all(marker in content for marker in markers):
            return []
        evidence.append({"owner": owner, "source_path": relative, "source_sha256": checksum})
    return evidence


def walk(graph, overlays):
    native = defaultdict(list)
    entries = defaultdict(list)
    continuations = defaultdict(list)
    for edge in graph["edges"]:
        native[edge["caller_node"]].append(edge)
    for identity, overlay in overlays.items():
        entry = overlay["entry"]
        entries[entry["caller_node"]].append((identity, entry))
        for edge in overlay["continuation"]:
            continuations[identity, edge["caller_node"]].append(edge)
    parents = {(root, None): None for root in graph["roots"]}
    queue = deque(parents)
    reached_edges, context_arcs = {}, []
    while queue:
        state = queue.popleft()
        caller, identity = state
        outgoing = [(identity, edge) for edge in native[caller]]
        if parents[state] is None:
            outgoing.extend(entries[caller])
        if identity is not None:
            outgoing.extend((identity, edge) for edge in continuations[identity, caller])
        for child_identity, edge in outgoing:
            child = edge["callee_node"], child_identity
            reached_edges[edge["edge_id"]] = edge
            context_arcs.append((state, child))
            if child not in parents:
                parents[child] = (state, edge)
                queue.append(child)
    return parents, reached_edges, context_arcs


def witness(parents, targets, *, binding=None):
    current = next((state for state in parents
                    if state[0] in targets and (binding is None or state[1] == binding)), None)
    if current is None:
        return None
    chain = []
    while parents[current] is not None:
        current, edge = parents[current]
        chain.append(edge)
    return {"root_node": current[0], "edges": chain[::-1]}


def compose_for_overlay(project, sources, app_path, app, receipt, inventory, installed):
    frozen = pair.frozen_scope(project)
    root = sources.roots[APP]
    if source_identity(root) != frozen["application_source_identity"]:
        raise ValueError(f"APPLICATION_SOURCE_TREE_DRIFT:{project}")
    manifest = pair.read(root.parent / "manifest.json")
    manifest_hashes = {row["graph_path"]: row["sha256"] for row in manifest["source_files"]}
    actual_paths = {path.relative_to(root).as_posix() for path in root.rglob("*.py")}
    if actual_paths != set(manifest_hashes):
        raise ValueError(f"APPLICATION_MANIFEST_INCOMPLETE:{project}")
    sources.hashes[APP] = manifest_hashes
    app_raw, _ = pair.basic.b1.compact_application_facts(app_path, app, root)
    if any(manifest_hashes.get(row["path"]) != row["sha256"] for row in app_raw["source_files"]):
        raise ValueError(f"APPLICATION_FACT_SOURCE_DRIFT:{project}")
    metadata = pair.project_packages(project, frozen, installed)
    packages = {}
    for name, expected in receipt["package_bindings"].items():
        version = expected["version"]
        row = inventory[project, name, version]
        loaded, binding = pair.basic.load_package(row, project, frozen["dependency_scope"]["docker_image_digest"],
                                                  frozen["project_scope_sha256"], metadata[name])
        if binding != expected:
            raise ValueError(f"PACKAGE_COMPOSITION_INPUT_DRIFT:{project}:{name}")
        packages[name] = loaded
    scope = frozen["root_scope"]
    full = pair.compose(project_id=project, application_roots=scope["root_symbols"],
                        dependency_roots=scope["dependency_entry_roots"], application_facts=[app_raw], packages=packages,
                        missing_packages=receipt["missing_packages"], application_source_root=root)
    routes = {row["analysis_symbol"] for row in scope["roots"] if row["kind"] == "ROUTE"}
    return full, routes


def evaluate_project(out, project, folder, selected, inventory, installed):
    base = folder / "baseline" / "projects" / (project + ".json")
    receipt = pair.read(pair.check(base, selected["baseline_receipt_sha256"]))
    path = pair.check(base.with_suffix(".graph.json.gz"), receipt["graph_sha256"])
    with gzip.open(path, "rt", encoding="utf-8") as stream:
        snapshot = json.load(stream)
    if snapshot["package_bindings"] != receipt["package_bindings"] or snapshot["max_iterations"] != 50_000:
        raise ValueError(f"BASELINE_GRAPH_INPUT_DRIFT:{project}")

    reachable = snapshot["reachable_edges"]
    full = {"roots": snapshot["roots"], "edges": reachable}
    overlays, api = {}, []
    if {"dependency-injector", "fastapi"} <= receipt["package_bindings"].keys():
        sources, _, app_path, app = pair.contextual.get_frozen_inputs(project, receipt)
        api = pinned_api(sources, receipt["package_bindings"])
        if api:
            full, routes = compose_for_overlay(project, sources, app_path, app, receipt, inventory, installed)
            overlays = declarative_overlays(sources, full, api, routes)
            if set(full["reachable_edge_ids"]) != {edge["edge_id"] for edge in reachable}:
                raise ValueError(f"BASELINE_RECOMPOSE_DRIFT:{project}")

    old_parents, _, _ = walk({"roots": snapshot["roots"], "edges": reachable}, {})
    parents, edges, arcs = walk(full, overlays) if overlays else (old_parents, {}, [])
    cases = {case["record_id"]: case for case in pair.read(folder / "plan.json")["project_cases"][project]}
    observations = {}
    for item in receipt["observations"]:
        rid = item["record_id"]
        old = item["arms"]["verified"]
        case = cases[rid]
        owner = pair.package_owner(case["distribution"], case["version"])
        targets = {pair.node(owner, name) for name in old["matched_target_symbols"]}
        before = witness(old_parents, targets)
        after = witness(parents, targets)
        binding_witnesses = []
        for identity in overlays:
            if proof := witness(parents, targets, binding=identity):
                binding_witnesses.append({"binding_id": identity, **proof})
        if bool(before) != old["path_observed"]:
            raise ValueError(f"BASELINE_WITNESS_DRIFT:{rid}")
        if bool(before) and not after:
            raise ValueError(f"LOST_BASELINE_PATH:{rid}")
        if after and not before and not any(step["matching_rule"] == RULE for step in after["edges"]):
            raise ValueError(f"NEW_PATH_WITHOUT_DECLARATIVE_BINDING:{rid}")
        observed = not old["missing_target_symbols"] and bool(snapshot["roots"])
        observations[rid] = {
            "bounded_graph": ("Reachable" if after else "Unreachable") if observed else "UNKNOWN",
            "selective_graph": "Reachable" if after else ("UNKNOWN" if overlays else old["disposition"]),
            "found_path": bool(after), "witness": after,
            "depends_on_new_binding": bool(after) and not before,
            "binding_witnesses": binding_witnesses,
            "original_blockers": old["blockers"],
        }
    if observations.keys() != set(selected["record_ids"]):
        raise ValueError(f"QUERY_SPLIT_DRIFT:{project}")
    graph_path = None
    if overlays:
        graph_path = out / "projects" / (project + ".graph.json.gz")
        with gzip.open(graph_path, "wt", encoding="utf-8", compresslevel=1) as stream:
            json.dump({"roots": full["roots"], "edges": edges, "contextual_arcs": arcs, "overlays": overlays,
                       "unresolved_before_overlay": full["unresolved"], "package_bindings": receipt["package_bindings"],
                       "max_iterations": 50_000}, stream, sort_keys=True, separators=(",", ":"))
    state = {
        "project_id": project, "role": selected["role"], "observations": observations,
        "api_evidence": api, "receiver_candidates": len(overlays), "baseline_graph_sha256": receipt["graph_sha256"],
        "overlay_graph_sha256": pair.sha(graph_path) if graph_path else None,
        "package_bindings": len(receipt["package_bindings"]),
        "missing_packages": receipt["missing_packages"], "root_obligations": receipt["root_obligations"],
    }
    pair.write(out / "projects" / (project + ".json"), state)
    pair.basic.progress(project=project, role=selected["role"], arm_count=len(observations), candidates=len(overlays),
                        gained=sum(row["depends_on_new_binding"] for row in observations.values()))
    return state


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()
    out = args.out.resolve()
    (out / "projects").mkdir(parents=True, exist_ok=True)
    selection_path = out / "selection.json"
    selection = pair.read(selection_path)
    if selection["max_iterations"] != 50_000:
        raise ValueError("SELECTION_ITERATION_DRIFT")
    inventory, _, _ = pair.read_campaign()
    installed = pair.basic.b1.installed_packages(pair.BASE)
    records = []
    for name, campaign in selection["cohort"].items():
        folder = pair.basic.ART / name
        reference = pair.read(pair.check(folder / "comparison.json", campaign["comparison_sha256"]))
        pair.check(folder / "plan.json", campaign["plan_sha256"])
        for project, selected in campaign["projects"].items():
            evaluated = evaluate_project(out, project, folder, selected, inventory, installed)
            for row in reference["records"]:
                if row["project_id"] == project:
                    records.append({**row, "role": selected["role"], "di": evaluated["observations"][row["record_id"]],
                                    "package_or_root_gaps": bool(evaluated["missing_packages"] or evaluated["root_obligations"])})
    if len(records) != len({row["record_id"] for row in records}):
        raise ValueError("DUPLICATE_QUERY_IN_SPLIT")
    cohorts = {"development": [row for row in records if row["role"] == "development"],
               "held_out_for_this_rule": [row for row in records if row["role"] == "held_out_for_this_rule"]}
    cohorts["held_out_no_extra_gaps"] = [row for row in cohorts["held_out_for_this_rule"] if not row["package_or_root_gaps"]]
    metrics = {name: {view: {arm: pair.score(rows, arm, view) for arm in ("baseline", "di")}
                      for view in ("bounded_graph", "selective_graph")} for name, rows in cohorts.items()}
    pair.write(out / "comparison.json", {"records": records, "metrics": metrics, "pyflow_invoked": False,
               "negative_closure_claimed": False, "selection_sha256": pair.sha(selection_path),
               "code_sha256": {file: pair.sha(Path(__file__).with_name(file)) for file in
                               (Path(__file__).name, "declarative_di_binding.py")}})
    with (out / "comparison.csv").open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(["record_id", "reference_label", "role", "baseline_graph", "di_graph", "baseline_selective", "di_selective"])
        for row in records:
            writer.writerow([row["record_id"], row["label"], row["role"], row["baseline"]["bounded_graph"],
                             row["di"]["bounded_graph"], row["baseline"]["selective_graph"], row["di"]["selective_graph"]])
    pair.basic.progress(stage="COMPLETE", records=len(records), metrics=metrics)


if __name__ == "__main__":
    main()
