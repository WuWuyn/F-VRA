"""Audit closure on the saved B1 prefix with the frozen VF and no solver runs."""

from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import csv
import gzip
import json
from pathlib import Path
from time import perf_counter

from pyshare.engine.facts.method_query import source_identity

import audit_vf_negative_closure_50000_873 as closure
import compare_verified_stitch_50000_873 as pair
from audit_vf_frontiers_50000_873 import EXACT_BODY_REASONS
from index_vf_frontiers_50000_873 import BATCH, LIMIT, OUT as REVIEW, is_name, read_base
from review_vf_frontier_batch_50000_873 import pinned_source
from verify_di_batch_50000_873 import replay_proof


OUT = pair.basic.ART / "b1_callsite_coverage_50000_v1"
BODY_GAP = "TARGET_BODY_OR_FACTS_UNAVAILABLE"
DEFERRED_BODIES = (*closure.FUNCTIONS, ast.Lambda)
RECONCILABLE = {"NATIVE_OPEN_CALLSITE", "unobserved_callsite"}


def explicit_calls(body):
    """Calls lexically executed in this body, including definition-time expressions."""
    pending = list(reversed(body.body))
    while pending:
        item = pending.pop()
        if isinstance(item, ast.Call):
            yield item
        # A nested function or lambda's body executes when that callable is reached.
        children = [child for field, value in ast.iter_fields(item)
                    if field != "body" or not isinstance(item, DEFERRED_BODIES)
                    for child in (value if isinstance(value, list) else [value]) if isinstance(child, ast.AST)]
        pending.extend(reversed(children))


def observation_index(index, sources, reached):
    sites, owner_frontiers, unlocated = defaultdict(list), Counter(), Counter()
    owners = {state.partition("|")[0] for state in reached}
    for row in index["reached_calls"]:
        owner = row["owner"]
        pos = closure.site_parts(row)
        if (pos and pair.node(owner, row["caller"]) in reached and row["source_path"] == pos[0]
                and sources.hashes.get(owner, {}).get(pos[0]) == row["source_sha256"]):
            sites[closure.stable_site(row)].append((True, row))
    for row in index["frontiers"]:
        owner, caller = row["owner"], row["caller"]
        if not caller:
            if owner in owners:
                owner_frontiers[owner] += 1
            continue
        if pair.node(owner, caller) not in reached:
            continue
        pos = closure.site_parts(row)
        if (not pos or (row.get("source_path") and row["source_path"] != pos[0])
                or (row.get("source_sha256") and sources.hashes.get(owner, {}).get(pos[0]) != row["source_sha256"])):
            unlocated[pair.node(owner, caller)] += 1
            continue
        # Synthetic unobserved markers and unresolved records are obligations.
        # They never establish that PyFlow observed an explicit call.
        sites[closure.stable_site(row)].append((False, row))
    return sites, owner_frontiers, unlocated


def grade_site(rows, edges, ambiguous):
    observed = any(native for native, _ in rows)
    known = {row["callee"] for native, row in rows if is_name(row["callee"])
             and (native or row["kind"] == "NATIVE_OPEN_CALLSITE")}
    if observed:
        known.update(edge["callee"] for edge in edges if is_name(edge["callee"]))
    if ambiguous:
        grade = "AMBIGUOUS_AST_COORDINATE"
    elif not observed:
        grade = "NO_SAVED_NATIVE_TRANSITION"
    elif known:
        grade = "OBSERVED_WITH_NAMED_TARGET"
    else:
        grade = "OBSERVED_WITHOUT_NAMED_TARGET"
    return grade, known


def audit_prefix(reached, edges, index, source):
    rows_by_site, owner_frontiers, unlocated = observation_index(index, source.sources, reached)
    edges_by_site = defaultdict(list)
    for edge in edges:
        if closure.site_parts(edge):
            edges_by_site[closure.stable_site(edge)].append(edge)
    counts, body_counts, shapes, unknown_by_caller, evidence = Counter(), Counter(), Counter(), defaultdict(set), []
    for state in sorted(reached):
        owner, mod, body = source.body(state)
        if body is None:
            body_counts["NO_PINNED_FUNCTION_AST"] += 1
            unknown_by_caller[state].add("NO_PINNED_FUNCTION_AST")
            continue
        body_counts["PINNED_FUNCTION_AST"] += 1
        formals = {arg.arg for arg in (*body.args.posonlyargs, *body.args.args, *body.args.kwonlyargs,
                                       body.args.vararg, body.args.kwarg) if arg is not None}
        positions = defaultdict(list)
        for call in explicit_calls(body):
            positions[call.lineno, call.col_offset].append(call)
        proven = {}
        body_sites = []
        callersym = state.partition("|")[2]
        for (line, column), calls in sorted(positions.items()):
            pos = (mod.path, line, column)
            key = (owner, callersym, pos)
            native_rows = rows_by_site.pop(key, [])
            stitched = edges_by_site[key]
            grade, known = grade_site(native_rows, stitched, len(calls) > 1)
            kinds = {row["kind"] or "UNSPECIFIED" for native, row in native_rows if not native}
            exact = source.direct(owner, mod, body, calls[0].func) if len(calls) == 1 else None
            proof = bool(exact and grade == "OBSERVED_WITH_NAMED_TARGET"
                         and exact == {edge["callee_node"] for edge in stitched}
                         and known == {callee.partition("|")[2] for callee in exact} and kinds <= RECONCILABLE)
            if proof:
                proven[state, *pos] = exact
            flags = set()
            if kinds & EXACT_BODY_REASONS:
                flags.add(BODY_GAP)
            if stitched and any(edge["target_owner"] != owner for edge in stitched):
                flags.add("CROSS_OWNER_STITCHED")
            for call in calls:
                shape = ("ATTRIBUTE_CALL" if isinstance(call.func, ast.Attribute) else
                         "FORMAL_NAME_CALL" if isinstance(call.func, ast.Name) and call.func.id in formals else
                         "OTHER_CALL")
                shapes[shape] += 1
                counts[grade] += 1
                body_sites.append({"caller": state, "path": mod.path, "source_sha256": mod.sha,
                                   "position": [line, column, call.end_lineno, call.end_col_offset],
                                   "observation": grade, "shape": shape, "frontier_kinds": sorted(kinds),
                                   "known_named_targets": sorted(known), "flags": set(flags),
                                   "lexical_candidates": sorted(exact or ()),
                                   "lexical_candidate_matches_saved_edges": proof})
        reason = source.body_closed(state, proven)
        if reason:
            body_counts[reason] += 1
            unknown_by_caller[state].add(reason)
        if any((state, mod.path, line, column) not in proven for line, column in positions):
            unknown_by_caller[state].add("EXPLICIT_TARGET_ENVELOPE_UNATTESTED")
        for item in body_sites:
            key = "TARGET_ENVELOPE_UNATTESTED" if reason or not item["lexical_candidate_matches_saved_edges"] else "SOURCE_MODEL_ENVELOPE"
            item["flags"].add(key)
            counts.update(item["flags"])
            item["flags"] = sorted(item["flags"])
        evidence.extend(body_sites)
    for (owner, caller, _), rows in rows_by_site.items():
        if any(not native for native, _ in rows):
            unknown_by_caller[pair.node(owner, caller)].add("FRONTIER_WITHOUT_MATCHED_AST_SITE")
            counts["UNMATCHED_FRONTIER_COORDINATES"] += 1
    for state in unlocated:
        unknown_by_caller[state].add("FRONTIER_WITHOUT_VERIFIED_COORDINATE")
    by_owner = {}
    for state in reversed(sorted(reached)):
        by_owner[state.partition("|")[0]] = state
    for owner in owner_frontiers:
        unknown_by_caller[by_owner[owner]].add("UNATTRIBUTED_REACHED_OWNER_FRONTIER")
    return (counts, body_counts, shapes, owner_frontiers, unlocated, unknown_by_caller, evidence)


def audit_project(project, cases, rows, spec, out):
    start = perf_counter()
    receipt_path = BATCH / "projects" / f"{project}.json"
    receipt, graph = read_base(project, pair.read(pair.check(receipt_path, spec["receipt_sha256"])))
    index_path = REVIEW / "projects" / f"{project}.index.json.gz"
    identity = pair.read(index_path.with_suffix(".receipt.json"))
    if (identity["max_iterations"] != LIMIT or identity["graph_sha256"] != receipt["graph_sha256"]
            or identity["receipt_sha256"] != spec["receipt_sha256"]
            or any(row["max_iterations"] != LIMIT for row in receipt["package_bindings"].values())):
        raise ValueError(f"PROJECT_INPUT_DRIFT:{project}")
    with gzip.open(pair.check(index_path, identity["index_sha256"]), "rt", encoding="utf-8") as stream:
        index = json.load(stream)
    roots = set(graph["roots"])
    edges = {row["edge_id"]: row for row in graph["baseline_reachable_edges"]}
    arcs = {(edge["caller_node"], edge["callee_node"]) for edge in edges.values()}
    reached = closure.forward(roots, arcs)
    frozen = pair.frozen_scope(project)
    frozen_roots = {pair.node("application", sym) for sym in frozen["root_scope"]["root_symbols"]}
    sources = pinned_source(project, receipt)
    if source_identity(sources.roots["application"]) != frozen["application_source_identity"]:
        raise ValueError(f"APPLICATION_SOURCE_DRIFT:{project}")
    counts, bodies, shapes, unattributed, unlocated, opaque, evidence = audit_prefix(
        reached, edges.values(), index, closure.LexicalAudit(sources))
    open_rows = [{"caller": state, "owner": state.partition("|")[0], "reason": reason}
                 for state, reasons in sorted(opaque.items()) for reason in sorted(reasons)]
    # One reachable opaque effect suffices to reject the current whole-prefix closure.
    # Keep every occurrence in the project audit, and use one in the kernel replay.
    root_ok = bool(roots) and roots == frozen_roots and not receipt["root_obligations"]
    package_gaps = any(rows[case["record_id"]]["baseline"]["reached_missing_packages"] for case in cases)
    replayed_targets = {}
    results = []
    for case in cases:
        rid = case["record_id"]
        row = rows[rid]
        baseline = row["baseline"]
        owner = pair.package_owner(case["distribution"], case["version"])
        targets = {pair.node(owner, target["symbol"]) for target in case["targets"]}
        witness = baseline["witness"]
        result = {"record_id": rid, "project_id": project, "stage": spec["stage"],
                  "verdict": "UNKNOWN", "reason_codes": [], "replays": []}
        if witness:
            replay_proof(witness, targets, roots, edges)
            links = [(left.get("callee_context"), right.get("caller_context"))
                     for left, right in zip(witness["edges"], witness["edges"][1:])]
            context_gaps = sum(left is None or right is None for left, right in links)
            context_differences = sum(left is not None and right is not None and left != right for left, right in links)
            result.update(graph_observation="CANDIDATE_PATH", context_gaps=context_gaps,
                          context_differences=context_differences,
                          reason_codes=["GRAPH_PATH_REPLAYED_CONTEXT_JOIN_UNATTESTED"])
        elif baseline["bounded_graph"] == "UNKNOWN":
            result.update(graph_observation="INPUT_OR_GRAPH_TARGET_INCOMPLETE",
                          reason_codes=baseline["unknown_reasons"])
        else:
            if baseline["bounded_graph"] != "Unreachable" or reached & targets:
                raise ValueError(f"BASELINE_ENDPOINT_DRIFT:{rid}")
            result["graph_observation"] = "NO_PATH_IN_GRAPH"
            for target in case["targets"]:
                state = pair.node(owner, target["symbol"])
                anchored = closure.verify_anchor(sources, owner, target)
                flags = dict(environment_verified=True, root_set_complete=root_ok, vf_anchor_verified=anchored,
                             source_scope_complete=not package_gaps and not bodies["NO_PINNED_FUNCTION_AST"],
                             edge_coverage_complete=not opaque)
                key = state, anchored
                if not roots:
                    continue
                if key not in replayed_targets:
                    replay = closure.target_closure(rid, state, roots, arcs, [], open_rows[:1], flags, receipt["graph_sha256"])
                    if replay["closure_certificate"] is None:
                        replayed_targets[key] = rid, replay
                else:
                    _, replay = replayed_targets[key]
                replay_id, replay = replayed_targets.get(key, (rid, replay))
                result["replays"].append({**replay, "structural_replay_query": replay_id})
            result["reason_codes"] = sorted({reason for replay in result["replays"] for reason in replay["reason_codes"]})
            if not roots:
                result["reason_codes"].append("ROOT_SET_INCOMPLETE")
            if result["replays"] and all(proof["closure_certificate"] is not None for proof in result["replays"]):
                result["verdict"] = "UNREACHABLE_UNDER_MODEL"
        results.append(result)
    path = out / "projects" / f"{project}.callsites.jsonl.gz"
    temporary = path.with_suffix(".tmp")
    with gzip.open(temporary, "wt", encoding="utf-8", compresslevel=1) as stream:
        for item in evidence:
            stream.write(json.dumps(item, sort_keys=True, separators=(",", ":")) + "\n")
    temporary.replace(path)
    report = {"project_id": project, "stage": spec["stage"], "scope_unit": "OWNER_QUALIFIED_FUNCTION_SYMBOL",
              "graph_sha256": receipt["graph_sha256"], "index_sha256": identity["index_sha256"],
              "callsites_sha256": pair.sha(path), "roots": len(roots), "root_set_frozen_and_accounted": root_ok,
              "b1_reached_symbols": len(reached), "explicit_ast_calls": len(evidence), "callsite_counts": counts,
              "function_counts": bodies, "call_shapes": shapes, "unattributed_owner_frontiers": unattributed,
              "unlocated_frontiers": sum(unlocated.values()), "blocking_callers": len(opaque),
              "reached_open_reason_callers": Counter(reason for reasons in opaque.values() for reason in reasons),
              "reached_edge_completeness": Counter(str(edge.get("possible_targets_complete")) for edge in edges.values()),
              "reached_missing_packages": sorted({name for case in cases for name in
                                                   rows[case["record_id"]]["baseline"]["reached_missing_packages"]}),
              "nonconverged_packages": sum(row["status"] == "NONCONVERGED" for row in receipt["package_bindings"].values()),
              "records": results, "seconds": perf_counter() - start}
    pair.write(out / "projects" / f"{project}.json", report)
    pair.basic.progress(project=project, stage=spec["stage"], ast_calls=len(evidence), blocking_callers=len(opaque),
                        graph_results=dict(Counter(item["graph_observation"] for item in results)))
    return report


def aggregate(projects, benchmark):
    records = [row for project in projects for row in project["records"]]
    graph = Counter(row["graph_observation"] for row in records)
    decisions = Counter(row["verdict"] for row in records)
    negative = decisions["UNREACHABLE_UNDER_MODEL"]
    metrics = {"projects": len(projects), "queries": len(records), "graph_observations": graph,
               "verdicts": decisions, "graph_path_context_gaps": sum(row.get("context_gaps", 0) > 0 for row in records),
               "graph_path_context_differences": sum(row.get("context_differences", 0) > 0 for row in records),
               "candidate_paths_by_benchmark_label": Counter(benchmark[row["record_id"]]["ground_truth"]["reachable"] for row in records
                                                            if row["graph_observation"] == "CANDIDATE_PATH"),
               "decision_coverage": negative / len(records),
               "negative_certification_rate": negative / graph["NO_PATH_IN_GRAPH"] if graph["NO_PATH_IN_GRAPH"] else None}
    for key in ("callsite_counts", "function_counts", "call_shapes", "reached_edge_completeness", "reached_open_reason_callers"):
        metrics[key] = sum((Counter(project[key]) for project in projects), Counter())
    for key in ("roots", "b1_reached_symbols", "explicit_ast_calls", "blocking_callers", "nonconverged_packages", "seconds"):
        metrics[key] = sum(project[key] for project in projects)
    for state in ("NO_PATH_IN_GRAPH", "INPUT_OR_GRAPH_TARGET_INCOMPLETE"):
        metrics[state.lower() + "_reason_queries"] = Counter(reason for row in records if row["graph_observation"] == state
                                                             for reason in row["reason_codes"])
    return metrics


def main():
    timer = perf_counter()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()
    out = args.out.resolve()
    reviewed = pair.read(REVIEW / "plan.json")
    for path, digest in reviewed["input_sha256"].items():
        pair.check(pair.BASE / path, digest)
    plan = pair.read(BATCH / "plan.json")
    pooled = pair.read(BATCH / "pooled.json")
    rows = {row["record_id"]: row for row in pooled["records"]}
    benchmark = {row["record_id"]: row for row in pair.basic.b1.rows(pair.check(pair.BENCHMARK, plan["benchmark_sha256"]))}
    if plan["max_iterations"] != LIMIT or len(benchmark) != 873 or len(rows) != 810 or not rows.keys() <= benchmark.keys():
        raise ValueError("BASELINE_AUDIT_POPULATION_DRIFT")
    (out / "projects").mkdir(parents=True, exist_ok=True)
    stage_reports = {}
    for stage, expected in (("complete", 104), ("open", 706)):
        cases = plan["stages"][stage]
        if {row["record_id"] for group in cases.values() for row in group} != {
                rid for rid, row in rows.items() if row["stage"] == stage} or sum(map(len, cases.values())) != expected:
            raise ValueError(f"STAGE_POPULATION_DRIFT:{stage}")
        def audit(pid):
            return audit_project(pid, cases[pid], rows, reviewed["projects"][pid], out)

        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            stage_reports[stage] = list(pool.map(audit, sorted(cases)))
    projects = [project for reports in stage_reports.values() for project in reports]
    metrics = aggregate(projects, benchmark)
    outside = {row["record_id"]: row for row in csv.DictReader((BATCH / "accounting_873.csv").read_text(encoding="utf-8").splitlines())}
    if outside.keys() != benchmark.keys():
        raise ValueError("ACCOUNTING_MEMBERSHIP_DRIFT")
    results = {row["record_id"]: row for project in projects for row in project["records"]}
    with (out / "accounting_873.csv").open("w", encoding="utf-8", newline="") as stream:
        fields = ["record_id", "project_id", "work_queue", "input_status", "graph_observation", "verdict", "reasons"]
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for rid, row in outside.items():
            result = results.get(rid, {})
            writer.writerow({key: row[key] for key in fields[:3]} | {"input_status": row["run_status"],
                            "graph_observation": result.get("graph_observation"), "verdict": result.get("verdict"),
                            "reasons": ";".join(result.get("reason_codes", ()))})
    report = {"max_iterations": LIMIT, "pyflow_invoked": False, "composition_overlays_used": False,
              "benchmark_sha256": plan["benchmark_sha256"], "auditor_sha256": pair.sha(Path(__file__)),
              "input_sha256": reviewed["input_sha256"], "index_plan_sha256": pair.sha(REVIEW / "plan.json"),
              "graph_scope": "PROJECT_LOCAL_SYMBOL_PREFIX_OVER_SAVED_B1_EDGES",
              "positive_evidence_gate": "STRUCTURAL_CANDIDATE_REPLAY_ONLY_CONTEXT_AUDIT_DEFERRED",
              "independent_reference_labels_used": False, "baseline": metrics, "canonical_records": len(outside),
              "outside_b1_replay": Counter(row["work_queue"] for rid, row in outside.items() if rid not in results),
              "stages": {stage: aggregate(reports, benchmark) for stage, reports in stage_reports.items()},
              "project_receipt_sha256": {report["project_id"]: pair.sha(out / "projects" / f"{report['project_id']}.json")
                                         for report in projects},
              "wall_seconds": perf_counter() - timer}
    certified = metrics["verdicts"]["UNREACHABLE_UNDER_MODEL"]
    report["seconds_per_certified_negative"] = report["wall_seconds"] / certified if certified else None
    pair.write(out / "summary.json", report)
    pair.basic.progress(output=str(out), observations=metrics["graph_observations"], verdicts=metrics["verdicts"],
                        wall_seconds=report["wall_seconds"])


if __name__ == "__main__":
    main()
