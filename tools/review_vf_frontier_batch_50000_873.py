"""Review VF-specific frontier evidence and replay justified repairs without PyFlow."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
import csv
import gzip
import json
from pathlib import Path
import subprocess
import sys

import audit_vf_frontiers_50000_873 as audit
import compare_verified_stitch_50000_873 as pair
from contextual_stitch_50000 import Sources
from declarative_di_binding import APP, Module, simple_calls
from index_vf_frontiers_50000_873 import BATCH, OUT, is_name, read_base
from replay_receiver_repairs_50000_873 import OUT as REVIEWED_PATHS


def pinned_source(project, receipt):
    frozen = pair.frozen_scope(project)
    root = Path(frozen["application_source_path"])
    manifest = pair.read(root.parent / "manifest.json")
    hashes = {APP: {row["graph_path"]: row["sha256"] for row in manifest["source_files"]}}
    roots = {APP: root}
    for package, item in receipt["package_bindings"].items():
        owner = pair.package_owner(package, item["version"])
        path = Path(item["path"])
        raw_receipt = pair.read(path)
        spec = pair.read(pair.check(path.with_name("run_spec.json"), item["run_spec_sha256"]))
        roots[owner] = Path(spec["source_path"])
        hashes[owner] = pair.read(pair.check(roots[owner].parent / "manifest.json",
                                            raw_receipt["source_manifest_sha256"]))["files"]
    return Sources(roots, hashes)


def named_graph(graph, index, target_nodes):
    scopes = defaultdict(set)
    for owner, symbols in index["scope_symbols"].items():
        for symbol in symbols:
            scopes[symbol].add(owner)
    reached_edges = {edge["edge_id"]: edge for edge in graph["baseline_reachable_edges"]}
    reached_edges.update(graph["di_reached_edges"])
    audit.named_nodes({"roots": graph["roots"], "edges": reached_edges}, scopes, target_nodes)
    native = {(row["owner"], row["caller"], row["callee"]): {
        **row, "origin": "PERSISTED_NATIVE_TRANSITION"} for row in index["named"]}
    reverse = audit.invert_named({"edges": reached_edges}, native, scopes)
    return scopes, reverse


def exact_site_candidates(sources, graph, reverse, scopes, target_nodes):
    """Recover stable application calls at exact source locations with an observed target."""
    wanted = set()
    for target in target_nodes:
        wanted.update(audit.reverse_toward(target, reverse))
    first_party = {state for state in graph["roots"] if state.startswith(APP + "|")}
    first_party.update(edge["callee_node"] for edge in graph["baseline_reachable_edges"] if edge["target_owner"] == APP)
    old_edges = {(edge["caller_node"], edge["callee_node"]) for edge in graph["baseline_reachable_edges"]}
    added = []
    for caller_node in sorted(first_party):
        caller = caller_node.partition("|")[2]
        relative, tree, function = sources.definition(APP, caller)
        if function is None:
            continue
        module = Module(audit.lexical_module(relative), relative, tree, sources.hashes[APP][relative])
        for call in simple_calls(function.body):
            callee = module.resolve(call.func, function)
            dst = audit.identify(scopes, APP, callee) if callee else None
            if dst not in wanted or (caller_node, dst) in old_edges:
                continue
            owner = dst.partition("|")[0]
            if sources.definition(owner, callee)[2] is None:
                continue
            site = f"{relative}:{call.lineno}:{call.col_offset}:source"
            candidate = {"owner": APP, "target_owner": owner, "caller": caller, "callee": callee,
                         "caller_node": caller_node, "callee_node": dst, "callsite_id": site,
                         **module.evidence(call), "origin": "EXACT_STATIC_APPLICATION_CALL"}
            if proof := audit.static_reference(sources, candidate):
                added.append({**candidate, "source_check": proof})
    return added


def recovered_routes(graph, reverse, candidates, sources, targets):
    base_edges = graph["baseline_reachable_edges"]
    prefix = pair.basic.b1.witness_index({"roots": graph["roots"], "edges": base_edges})
    base_pairs = {(edge["caller_node"], edge["callee_node"]) for edge in base_edges}
    new_by_dst = defaultdict(dict)
    for edge in candidates:
        new_by_dst[edge["callee_node"]][edge["caller_node"]] = edge
    verified = {}

    def checked(edge):
        if (edge["caller_node"], edge["callee_node"]) in base_pairs:
            # Keep the structurally replayed prefix separate from out-of-snapshot continuation.
            return None
        key = edge["caller_node"], edge["callee_node"], edge.get("callsite_id")
        if key not in verified:
            candidate = edge.get("source_check") or audit.static_reference(sources, edge)
            verified[key] = {**edge, "source_check": candidate} if candidate else None
        return verified[key]

    results = {}
    for target in sorted(targets):
        queue, suffix = deque([target]), {target: None}
        while queue:
            cursor = queue.popleft()
            if cursor in prefix[0] and suffix[cursor]:
                before = pair.basic.b1.indexed_witness(prefix, {cursor})
                after = audit.route_from(cursor, suffix)
                results[target] = {"root_node": before["root_node"], "target_node": target,
                                   "edges": before["edges"] + after, "new_edges": len(after),
                                   "qualification": "source-exact static continuation from a saved prefix"}
                break
            for caller, edge in (reverse.get(cursor, {}) | new_by_dst.get(cursor, {})).items():
                if caller not in suffix and (candidate := checked(edge)):
                    suffix[caller] = candidate
                    queue.append(caller)
    return results


def reviewed_repairs(project, receipt, graph, sources, repairs):
    cert = repairs.get(project)
    if not cert:
        return {}
    if (cert["app_run_id"] != receipt["app_run_id"] or cert["root_node"] not in graph["roots"]
            or not cert["graph_replay"]["path_after_repair"]
            or any(test["path_after_removal"] for test in cert["graph_replay"]["reviewed_bridge_ablations"])):
        raise ValueError(f"REVIEWED_REPLAY_DRIFT:{project}")
    before = {row["edge_id"] for row in graph["baseline_reachable_edges"]}
    old_bindings = cert["package_bindings"]
    used_owners = {owner for edge in cert["edges"] for owner in (edge["owner"], edge["callee_node"].partition("|")[0])}
    used_packages = {owner.removeprefix("package:").rpartition("@")[0] for owner in used_owners if owner != APP}
    supplemental = {name: old_bindings[name] for name in used_packages - receipt["package_bindings"].keys()}
    if supplemental:
        frozen = pair.frozen_scope(project)
        installed = pair.project_packages(project, frozen, pair.basic.b1.installed_packages(pair.BASE))
        for name, item in supplemental.items():
            if installed[name]["version"] != item["version"]:
                raise ValueError(f"REVIEWED_SUPPLEMENT_VERSION_DRIFT:{project}:{name}")
        augmented = {**receipt, "package_bindings": {**receipt["package_bindings"], **supplemental}}
        verified, _, _, _ = pair.contextual.get_frozen_inputs(project, augmented)
        sources.roots.update(verified.roots)
        sources.hashes.update(verified.hashes)
    available = receipt["package_bindings"] | supplemental
    current_node = cert["root_node"]
    for edge in cert["edges"]:
        if edge["caller_node"] != current_node:
            raise ValueError(f"REVIEWED_REPLAY_DISCONNECTED:{project}")
        current_node = edge["callee_node"]
        if edge["repair_origin"] == "PERSISTED_BASELINE_PREFIX" and edge["edge_id"] not in before:
            raise ValueError(f"REVIEWED_PREFIX_DRIFT:{project}")
        for owner in (edge["owner"], current_node.partition("|")[0]):
            if owner == APP:
                continue
            name = owner.removeprefix("package:").rpartition("@")[0]
            for field in ("version", "raw_sha256", "run_spec_sha256", "max_iterations"):
                if old_bindings[name][field] != available[name][field]:
                    raise ValueError(f"REVIEWED_PACKAGE_DRIFT:{project}:{name}")
        pair.check(sources.roots[edge["owner"]] / edge["source_path"], edge["source_sha256"])
    if current_node != cert["target_node"]:
        raise ValueError(f"REVIEWED_TARGET_DRIFT:{project}")
    for anchor in cert["premises"]:
        pair.check(sources.roots[anchor["owner"]] / anchor["path"], anchor["source_sha256"])
    return {current_node: {**cert, "supplemental_saved_package_bindings": supplemental,
                           "new_edges": sum(edge["repair_origin"] == "SOURCE_DERIVED_REVIEWED_BINDING" for edge in cert["edges"])}}


def classify(index, receipt, scopes):
    leaf_sites = {tuple(row) for row in index["native_leaf_sites"]}
    seen = set()
    callers_at_site = defaultdict(set)
    for row in index["reached_calls"]:
        callers_at_site[row["owner"], row["callsite_id"]].add(row["caller"])
    groups, opaque, harmless, missing = defaultdict(list), Counter(), Counter(), Counter()
    missing_by_import = defaultdict(set)
    for name, item in receipt["missing_packages"].items():
        for namespace in item["import_roots"]:
            missing_by_import[namespace].add(name)
    for row in index["frontiers"]:
        kind = row["kind"] or "UNSPECIFIED"
        value = row["callee"]
        known_callers = callers_at_site.get((row["owner"], row["callsite_id"]), ())
        if not row["caller"] and len(known_callers) == 1:
            row = {**row, "caller": next(iter(known_callers)), "caller_attributed_from_saved_site": True}
        site = row["owner"], row["caller"], row["callsite_id"], value
        key = *site, kind
        if key in seen:
            continue
        seen.add(key)
        if kind in audit.EXACT_BODY_REASONS and site in leaf_sites:
            harmless[kind] += 1
            continue
        endpoint = audit.identify(scopes, row["owner"], value) if is_name(value) else None
        if endpoint:
            groups[endpoint].append(row)
        else:
            opaque[kind] += 1
            if is_name(value):
                missing.update(missing_by_import[value.split(".", 1)[0]])
    return groups, opaque, harmless, missing


def recover_lexical_caller(row, sources, scopes, reached, memo):
    owner, site = row["owner"], row["callsite_id"]
    if row["caller"] or not site:
        return row
    key = owner, site
    if key not in memo:
        call, ancestors, _ = sources.at_site(owner, row)
        if call is None or not ancestors:
            memo[key] = None
        else:
            filename = site.rsplit(":", 3)[0]
            module = audit.lexical_module(filename)
            caller = ".".join((module, *(scope.name for scope in reversed(ancestors))))
            memo[key] = caller if owner in scopes.get(caller, ()) else None
    caller = memo[key]
    if not caller:
        return row
    return {**row, "lexical_caller": caller,
            "lexical_caller_in_reached_prefix": pair.node(owner, caller) in reached}


def reason_record(target, reverse, groups, sources, scopes, reached, memo):
    follow = audit.reverse_toward(target, reverse)
    direct = [recover_lexical_caller(row, sources, scopes, reached, memo) for row in groups.get(target, ())]
    predecessors = sorted((start for start in set(groups) & follow.keys() if start != target),
                          key=lambda start: (len(audit.route_from(start, follow)), start))
    suffixes = {start: [recover_lexical_caller(row, sources, scopes, reached, memo) for row in groups[start]]
                for start in predecessors}
    rows = direct + [row for start in predecessors for row in suffixes[start]]
    examples = [{"frontier": next((row for row in suffixes[start] if row["caller"] or row.get("lexical_caller")), suffixes[start][0]),
                 "saved_suffix": audit.route_from(start, follow)} for start in predecessors[:2]]
    anchored = sum(bool(row["caller"] or row.get("lexical_caller_in_reached_prefix")) for row in rows)
    return {"target": target, "direct_named_frontiers": len(direct), "direct_examples": direct[:2],
            "frontiers_with_named_suffix": sum(len(groups[start]) for start in predecessors),
            "named_vf_frontiers_with_reached_caller": anchored,
            "named_vf_frontiers_outside_reached_prefix": sum(row.get("lexical_caller_in_reached_prefix") is False for row in rows),
            "named_endpoints_with_saved_suffix": len(predecessors), "named_suffix_examples": examples}


def run_project(out, project, cohort, plan):
    old = {row["record_id"]: row for row in cohort["records"] if row["project_id"] == project and row["di"]["selective_graph"] == "UNKNOWN"}
    index_path = out / "projects" / f"{project}.index.json.gz"
    provenance = pair.read(index_path.with_suffix(".receipt.json"))
    project_receipt = BATCH / "projects" / f"{project}.json"
    receipt, graph = read_base(project, pair.read(pair.check(project_receipt, provenance["receipt_sha256"])))
    if provenance["graph_sha256"] != receipt["graph_sha256"]:
        raise ValueError(f"INDEX_BASELINE_DRIFT:{project}")
    with gzip.open(pair.check(index_path, provenance["index_sha256"]), "rt", encoding="utf-8") as stream:
        index = json.load(stream)
    cases = {r["record_id"]: r for stage in plan["stages"].values() for r in stage.get(project, [])}
    sources = pinned_source(project, receipt)
    targets = {rid: [pair.node(pair.package_owner(cases[rid]["distribution"], cases[rid]["version"]), sym)
                     for sym in row["matched_targets"]] for rid, row in old.items()}
    all_targets = {target for values in targets.values() for target in values}
    scopes, reverse = named_graph(graph, index, all_targets)
    groups, opaque, harmless, missing = classify(index, receipt, scopes)
    candidates = exact_site_candidates(sources, graph, reverse, scopes, all_targets)
    generic = recovered_routes(graph, reverse, candidates, sources, all_targets)
    reviewed = reviewed_repairs(project, receipt, graph, sources, pair.read(REVIEWED_PATHS / "comparison.json")["repairs"])
    reached = {*graph["roots"], *(edge["callee_node"] for edge in graph["baseline_reachable_edges"]),
               *(edge["callee_node"] for edge in graph["di_reached_edges"].values())}
    memo = {}
    reason_index = {key: reason_record(key, reverse, groups, sources, scopes, reached, memo) for key in all_targets}
    results = []
    for rid, row in old.items():
        following = [reason_index[node] for node in targets[rid]]
        if (paths := [generic[node] for node in targets[rid] if node in generic]):
            proof = min(paths, key=lambda path: len(path["edges"]))
            change = "GENERIC_STATIC_CALLSITE"
        elif (paths := [reviewed[node] for node in targets[rid] if node in reviewed]):
            proof, change = paths[0], "CASE_GUIDED_RECEIVER_REPLAY"
        else:
            proof, change = None, None
        named_support = any(item["direct_named_frontiers"] or item["frontiers_with_named_suffix"] for item in following)
        reached_caller_support = any(item["named_vf_frontiers_with_reached_caller"] for item in following)
        outside_caller_support = any(item["named_vf_frontiers_outside_reached_prefix"] for item in following)
        results.append({"record_id": rid, "project_id": project, "stage": row["stage"],
                        "previous_reasons": row["di"]["unknown_reasons"], "target_diagnostics": following,
                        "known_named_support": named_support, "named_support_with_reached_caller": reached_caller_support,
                        "named_support_outside_reached_prefix": outside_caller_support,
                        "opaque_frontier_kinds": dict(opaque),
                        "known_missing_frontier_packages": dict(missing), "exact_native_leafs_discharged": sum(harmless.values()),
                        "named_endpoints_without_saved_vf_suffix": len(set(groups) - set().union(*(
                            audit.reverse_toward(node, reverse).keys() for node in targets[rid]))),
                        "witness": proof, "resolution": change,
                        "new_decision": "Reachable" if proof else "UNKNOWN"})
    pair.write(out / "projects" / f"{project}.review.json", {"project": project, "records": results,
               "index_sha256": provenance["index_sha256"], "graph_sha256": receipt["graph_sha256"],
               "generic_static_candidates": len(candidates), "open_frontiers": sum(opaque.values()) + sum(map(len, groups.values()))})
    pair.basic.progress(project=project, phase="VF_REVIEW_DONE", queries=len(results),
                        new_paths=sum(row["witness"] is not None for row in results), exact_candidates=len(candidates))


def publish(out, cohort, selected):
    before = {row["record_id"]: row for row in cohort["records"]}
    reviews = []
    for project in selected:
        reviews.extend(pair.read(out / "projects" / f"{project}.review.json")["records"])
    unknown = {key for key, row in before.items() if row["project_id"] in selected and row["di"]["selective_graph"] == "UNKNOWN"}
    if {row["record_id"] for row in reviews} != unknown or len(reviews) != len(unknown):
        raise ValueError("UNKNOWN_REVIEW_MEMBERSHIP_DRIFT")
    indexed = {row["record_id"]: row for row in reviews}
    combined = []
    for rid, old in before.items():
        if old["project_id"] not in selected:
            continue
        old["refined"] = dict(old["di"])
        if rid in indexed and indexed[rid]["witness"]:
            old["refined"].update(bounded_graph="Reachable", selective_graph="Reachable", witness=indexed[rid]["witness"])
        combined.append(old)
    metrics = {view: {arm: pair.score(combined, arm, view) for arm in ("di", "refined")}
               for view in ("bounded_graph", "selective_graph")}
    path_type = Counter(row["resolution"] for row in reviews if row["resolution"])
    disposition = Counter("MISSING_VF_BODY_OR_IDENTITY" if not row["target_diagnostics"] else
                          "NAMED_ROUTE_WITH_REACHED_CALLER" if row["named_support_with_reached_caller"] else
                          "NAMED_ROUTE_WITH_CALLER_OUTSIDE_REACHED_PREFIX" if row["named_support_outside_reached_prefix"] else
                          "NAMED_ROUTE_WITHOUT_REACHED_CALLER" if row["known_named_support"] else "OPAQUE_OR_NO_NAMED_SUFFIX"
                          for row in reviews)
    name = "pooled" if len(combined) == 810 else combined[0]["stage"]
    pair.write(out / f"{name}.json", {"metrics": metrics, "reviewed_unknown_count": len(unknown),
               "named_frontier_triage": dict(disposition), "new_witness_types": dict(path_type),
               "new_witnesses": [{"record_id": row["record_id"], "resolution": row["resolution"], "witness": row["witness"]}
                                 for row in reviews if row["witness"]],
               "reviewer_sha256": pair.sha(Path(__file__)), "reviewed_receiver_input_sha256": pair.sha(REVIEWED_PATHS / "comparison.json"),
               "audited_negative_closure": 0, "pyflow_invoked": False, "max_iterations": 50_000})
    with (out / f"{name}.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["record_id", "project", "stage", "reference", "before", "after", "resolution",
                         "vfs_matched", "direct_named_frontiers", "frontiers_with_named_suffix", "named_with_reached_caller",
                         "named_caller_outside_reached_prefix", "opaque_frontier_rows", "named_endpoints_without_saved_vf_suffix", "reason_codes"])
        for row in reviews:
            old = before[row["record_id"]]
            writer.writerow([row["record_id"], row["project_id"], row["stage"], old["label"], "UNKNOWN",
                             row["new_decision"], row["resolution"], len(row["target_diagnostics"]),
                             sum(t["direct_named_frontiers"] for t in row["target_diagnostics"]),
                             sum(t["frontiers_with_named_suffix"] for t in row["target_diagnostics"]),
                             sum(t["named_vf_frontiers_with_reached_caller"] for t in row["target_diagnostics"]),
                             sum(t["named_vf_frontiers_outside_reached_prefix"] for t in row["target_diagnostics"]),
                             sum(row["opaque_frontier_kinds"].values()), row["named_endpoints_without_saved_vf_suffix"],
                             " | ".join(row["previous_reasons"])])
    pair.basic.progress(phase="SCORED", group=name, reviewed_unknown=len(unknown), metrics=metrics,
                        named_frontier_triage=disposition, path_changes=path_type)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--stage", choices=("complete", "open", "pooled"), required=True)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--project")
    args = parser.parse_args()
    out = args.out.resolve()
    frozen_plan = pair.read(out / "plan.json")
    cohort = pair.read(pair.check(BATCH / "pooled.json", frozen_plan["input_sha256"][
        (BATCH / "pooled.json").relative_to(pair.BASE).as_posix()]))
    baseline_plan = pair.read(BATCH / "plan.json")
    if args.project:
        run_project(out, args.project, cohort, baseline_plan)
        return
    selected = [pid for pid, status in frozen_plan["projects"].items()
                if args.stage == "pooled" or status["stage"] == args.stage]
    if args.stage != "pooled":
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            tasks = {pool.submit(subprocess.run, [sys.executable, "-u", str(Path(__file__)), "--out", str(out),
                                "--stage", args.stage, "--project", pid], check=False): pid for pid in selected}
            errors = [tasks[future] for future in as_completed(tasks) if future.result().returncode]
        if errors:
            raise ValueError(f"PROJECT_AUDIT_ERRORS:{errors}")
    publish(out, cohort, selected)


if __name__ == "__main__":
    main()
