"""Replay the saved graph results and account for every query in the DI batch."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path

import compare_verified_stitch_50000_873 as pair
from run_di_batch_50000_873 import OUT, QUEUES


def reachable(roots, arcs):
    outgoing = defaultdict(set)
    for caller, callee in arcs:
        outgoing[caller].add(callee)
    reached = set(roots)
    order = list(roots)
    for caller in order:
        unseen = outgoing[caller] - reached
        reached.update(unseen)
        order.extend(unseen)
    return reached


def replay_proof(proof, targets, roots, edges):
    current = proof["root_node"]
    if current not in roots:
        raise ValueError("WITNESS_ROOT_NOT_FROZEN")
    for step in proof["edges"]:
        if step["caller_node"] != current or edges.get(step["edge_id"]) != step:
            raise ValueError("WITNESS_DISCONNECTED_OR_EDGE_DRIFT")
        current = step["callee_node"]
    if current not in targets:
        raise ValueError("WITNESS_TARGET_DRIFT")


def verify_project(out, project, cases, records):
    receipt_path = out / "projects" / (project + ".json")
    receipt = pair.read(receipt_path)
    graph_path = pair.check(receipt_path.with_suffix(".graph.json.gz"), receipt["graph_sha256"])
    with gzip.open(graph_path, "rt", encoding="utf-8") as stream:
        graph = json.load(stream)
    if graph["max_iterations"] != 50_000 or any(row["max_iterations"] != 50_000 for row in receipt["package_bindings"].values()):
        raise ValueError(f"BUDGET_DRIFT:{project}")
    roots = set(graph["roots"])
    base_edges = {row["edge_id"]: row for row in graph["baseline_reachable_edges"]}
    base_nodes = reachable(roots, ((row["caller_node"], row["callee_node"]) for row in base_edges.values()))
    if graph["di_contextual_arcs"]:
        di_nodes = {state[0] for state in reachable({(root, None) for root in roots},
                    ((tuple(left), tuple(right)) for left, right in graph["di_contextual_arcs"]))}
        di_edges = graph["di_reached_edges"]
        if not base_nodes <= di_nodes or not base_edges.keys() <= di_edges.keys():
            raise ValueError(f"OVERLAY_LOST_BASELINE_EVIDENCE:{project}")
    else:
        di_edges, di_nodes = base_edges, base_nodes
    for case in cases:
        rid = case["record_id"]
        row = records[rid]
        owner = pair.package_owner(case["distribution"], case["version"])
        targets = {pair.node(owner, symbol) for symbol in row["matched_targets"]}
        for arm, nodes, edges in (("baseline", base_nodes, base_edges), ("di", di_nodes, di_edges)):
            proof = row[arm]["witness"]
            if bool(proof) != bool(targets & nodes) or bool(proof) != (row[arm]["selective_graph"] == "Reachable"):
                raise ValueError(f"REACHABILITY_REPLAY_DRIFT:{rid}:{arm}")
            if proof:
                replay_proof(proof, targets, roots, edges)
            elif not row[arm]["unknown_reasons"]:
                raise ValueError(f"UNEXPLAINED_UNKNOWN:{rid}:{arm}")
    return {"baseline_nodes": len(base_nodes), "di_nodes": len(di_nodes),
            "queries": len(cases), "nonconverged_bindings": sum(row["status"] == "NONCONVERGED" for row in receipt["package_bindings"].values()),
            "new_di_candidates": receipt["di_candidates"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--stage", choices=QUEUES)
    args = parser.parse_args()
    out = args.out.resolve()
    plan = pair.read(out / "plan.json")
    results = {}
    for stage in ([args.stage] if args.stage else QUEUES):
        projects = plan["stages"][stage]
        report = pair.read(out / (stage + ".json"))
        records = {row["record_id"]: row for row in report["records"]}
        expected = {case["record_id"] for cases in projects.values() for case in cases}
        if records.keys() != expected or len(records) != len(report["records"]):
            raise ValueError(f"QUERY_ACCOUNTING_DRIFT:{stage}")
        if report["pyflow_invoked"] or report["negative_closure_audited"]:
            raise ValueError(f"PROTOCOL_DRIFT:{stage}")
        for view, arms in report["metrics"].items():
            for arm, metrics in arms.items():
                if metrics != pair.score(records.values(), arm, view):
                    raise ValueError(f"METRIC_DRIFT:{stage}:{view}:{arm}")
                reasons = Counter(reason for row in records.values() for reason in row[arm]["unknown_reasons"])
                if reasons != report["unknown_reasons"][arm]:
                    raise ValueError(f"REASON_ACCOUNTING_DRIFT:{stage}:{arm}")
        results[stage] = {"projects": {project: verify_project(out, project, cases, records)
                                       for project, cases in projects.items() if project not in report["errors"]},
                          "execution_failures": report["errors"], "query_count": len(records)}
        pair.basic.progress(phase="REPLAY_VERIFIED", stage=stage, queries=len(records),
                            verified_projects=len(results[stage]["projects"]), errors=report["errors"])
    if not args.stage:
        pooled = pair.read(out / "pooled.json")
        assert len({row["record_id"] for row in pooled["records"]}) == sum(row["query_count"] for row in results.values())
        for field, arms in pooled["metrics"].items():
            for arm, metrics in arms.items():
                if metrics != pair.score(pooled["records"], arm, field):
                    raise ValueError(f"POOLED_SCORE_DRIFT:{field}:{arm}")
    pair.write(out / ("verification_" + args.stage + ".json" if args.stage else "verification.json"),
               {"stages": results, "scope": "saved-graph replay and score accounting", "negative_closure_audited": False})


if __name__ == "__main__":
    main()
