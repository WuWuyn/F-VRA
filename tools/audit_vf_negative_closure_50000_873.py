"""Replay source-attested finite may-closure on the 104-case benchmark slice."""

from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict, deque
import csv
import gzip
import json
from pathlib import Path

from pyshare.engine.query.query_may_closure import Frontier, MayQuery, evaluate, verify

import audit_vf_frontiers_50000_873 as frontier_audit
import compare_verified_stitch_50000_873 as pair
from declarative_di_binding import APP, Module
from index_vf_frontiers_50000_873 import BATCH, OUT as REVIEW, read_base
from review_vf_frontier_batch_50000_873 import pinned_source, recover_lexical_caller


OUT = pair.basic.ART / "vf_negative_closure_104_50000_v1"
MODEL = "pinned-python-static-symbols-literal-effects-v1"
CLOSED_LEAF = "<**PyList**>.append"
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


def node(owner, symbol):
    return pair.node(owner, symbol)


def forward(roots, edges):
    adjacency = defaultdict(set)
    for caller, callee in edges:
        adjacency[caller].add(callee)
    visited = set(roots)
    queue = deque(sorted(visited))
    while queue:
        for callee in sorted(adjacency[queue.popleft()] - visited):
            visited.add(callee)
            queue.append(callee)
    return visited


def portable_literal(expr):
    """Expressions without overload, reflection, or external callbacks."""
    if isinstance(expr, ast.Constant):
        return type(expr.value) in (str, bytes, int, float, complex, bool, type(None))
    if isinstance(expr, (ast.Tuple, ast.List)):
        return all(portable_literal(item) for item in expr.elts)
    return False


class LexicalAudit:
    def __init__(self, sources):
        self.sources = sources
        self.modules = {}
        self.definitions = {}

    def module(self, owner, path, tree):
        key = owner, path
        if key not in self.modules:
            self.modules[key] = Module(frontier_audit.lexical_module(path), path, tree, self.sources.hashes[owner][path])
        return self.modules[key]

    def body(self, state):
        if state not in self.definitions:
            owner, _, symbol = state.partition("|")
            path, tree, function = self.sources.definition(owner, symbol)
            self.definitions[state] = (owner, self.module(owner, path, tree), function) if function else (owner, None, None)
        return self.definitions[state]

    def direct(self, owner, mod, scope, expr):
        """Return exact lexical targets for local top-level functions under frozen globals."""
        if isinstance(expr, ast.IfExp):
            # Both dispatch branches are retained. Effects of the test are checked at body level.
            yes = self.direct(owner, mod, scope, expr.body)
            no = self.direct(owner, mod, scope, expr.orelse)
            return yes | no if yes is not None and no is not None else None
        if not isinstance(expr, ast.Name):
            return None
        symbol = mod.resolve(expr, scope)
        if symbol != mod.name + "." + expr.id:
            return None
        candidate = mod.definitions.get(expr.id)
        if not isinstance(candidate, FUNCTIONS) or candidate.decorator_list:
            return None
        return {node(owner, symbol)}

    def envelope(self, owner, row):
        caller = row.get("caller")
        if not caller:
            return None
        site = row.get("callsite_id")
        call, ancestors, _ = self.sources.at_site(owner, row, caller)
        if call is None or not ancestors or not isinstance(ancestors[0], FUNCTIONS):
            return None
        path = site.rsplit(":", 3)[0]
        _, mod, actual_body = self.body(node(owner, caller))
        if mod is None or mod.path != path or actual_body.lineno != ancestors[0].lineno:
            return None
        selected = self.direct(owner, mod, actual_body, call.func)
        if selected is None:
            return None
        return {"targets": sorted(selected), "rule": "SOURCE_EXACT_LOCAL_FUNCTION",
                **mod.evidence(call)}

    def body_closed(self, state, proven_sites):
        owner, mod, body = self.body(state)
        if body is None:
            return "BODY_NOT_SOURCE_INDEXED"
        local_def = body in mod.tree.body
        if not local_def or body.decorator_list or isinstance(body, ast.AsyncFunctionDef):
            return "UNMODELED_RECEIVER_DECORATOR_OR_ASYNC"
        # Unproved initializer effects can alter the call bindings of an otherwise
        # simple function. Package analysis metadata alone does not establish purity.
        for item in mod.tree.body:
            if isinstance(item, FUNCTIONS):
                args = item.args
                defaults = (*args.defaults, *(value for value in args.kw_defaults if value is not None))
                if (item.decorator_list or any(not portable_literal(value) for value in defaults)
                        or item.returns is not None or getattr(item, "type_params", ())
                        or any(arg and arg.annotation is not None for arg in
                               (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg))):
                    return "MODULE_EFFECTS_UNMODELED"
            elif not (isinstance(item, ast.Pass) or isinstance(item, ast.Expr) and portable_literal(item.value)):
                return "MODULE_EFFECTS_UNMODELED"
        for statement in body.body:
            if isinstance(statement, ast.Pass):
                continue
            if not isinstance(statement, (ast.Return, ast.Expr)):
                return "BODY_OPERATIONS_UNMODELED"
            value = statement.value
            if value is None or portable_literal(value):
                continue
            if (not isinstance(value, ast.Call) or value.keywords or
                    not all(portable_literal(x) for x in value.args) or not isinstance(value.func, ast.Name)):
                return "IMPLICIT_OR_HIGHER_ORDER_EFFECTS_UNMODELED"
            target = self.direct(owner, mod, body, value.func)
            if not target or not target <= proven_sites.get((state, mod.path, value.lineno, value.col_offset), set()):
                return "CALLSITE_COVERAGE_UNATTESTED"
        return None


def site_parts(row):
    parts = (row.get("callsite_id") or "").rsplit(":", 3)
    if len(parts) != 4:
        return None
    path, line, column, _ = parts
    if line.isdecimal() and column.isdecimal():
        return path, int(line), int(column)
    return None


def stable_site(row):
    position = site_parts(row)
    return (row["owner"], row.get("caller"), position or (row.get("callsite_id"),))


def prepare_project(project, previous, plan, bindings):
    receipt_path = BATCH / "projects" / f"{project}.json"
    receipt, graph = read_base(project, pair.read(pair.check(receipt_path, bindings[project]["receipt_sha256"])))
    index_path = REVIEW / "projects" / f"{project}.index.json.gz"
    index_receipt = pair.read(index_path.with_suffix(".receipt.json"))
    review_path = REVIEW / "projects" / f"{project}.review.json"
    prior_review = pair.read(review_path)
    if (index_receipt["max_iterations"] != 50_000 or index_receipt["graph_sha256"] != receipt["graph_sha256"]
            or prior_review["index_sha256"] != index_receipt["index_sha256"]):
        raise ValueError(f"INDEX_OR_GRAPH_DRIFT:{project}")
    with gzip.open(pair.check(index_path, index_receipt["index_sha256"]), "rt", encoding="utf-8") as stream:
        saved = json.load(stream)
    sources = pinned_source(project, receipt)
    source = LexicalAudit(sources)
    cases = {row["record_id"]: row for row in plan[project]}
    initial = set(graph["roots"])
    edges = {(row["caller_node"], row["callee_node"]) for row in graph["baseline_reachable_edges"]}
    edges.update((row["caller_node"], row["callee_node"]) for row in graph["di_reached_edges"].values())
    reached = forward(initial, edges)
    rows = [row for row in prior_review["records"] if row["new_decision"] == "UNKNOWN"]
    if {row["record_id"] for row in rows} != {row["record_id"] for row in previous if row["project_id"] == project}:
        raise ValueError(f"UNKNOWN_SET_DRIFT:{project}")
    return receipt, graph, saved, sources, source, cases, reached, edges, rows, index_receipt


def finite_envelopes(saved, graph, source, reached):
    workloads = defaultdict(list)
    caller_hints = defaultdict(set)
    scopes = defaultdict(set)
    for owner, symbols in saved["scope_symbols"].items():
        for symbol in symbols:
            scopes[symbol].add(owner)
    attribution = Counter()
    memo = {}
    for row in saved["reached_calls"]:
        caller_hints[row["owner"], site_parts(row)].add(row["caller"])
    for raw in saved["frontiers"]:
        row = dict(raw)
        if not row["caller"] and site_parts(row):
            hints = caller_hints[row["owner"], site_parts(row)]
            if len(hints) == 1:
                row["caller"] = next(iter(hints))
                attribution["saved_caller"] += 1
            else:
                recovered = recover_lexical_caller(row, source.sources, scopes, reached, memo)
                if lexical := recovered.get("lexical_caller"):
                    row["caller"] = lexical
                    attribution["source_caller"] += 1
        workloads[stable_site(row)].append(row)
    by_site = defaultdict(list)
    known_edges = (*graph["baseline_reachable_edges"], *graph["di_reached_edges"].values())
    for edge in known_edges:
        by_site[stable_site(edge)].append(edge)
    native_leaf_sites = {tuple(row) for row in saved["native_leaf_sites"]}
    facts, open_rows, reconciled = [], [], Counter()
    for identity, rows in workloads.items():
        owner, name, position = identity
        caller = node(owner, name) if name else None
        kinds = sorted({row["kind"] or "UNSPECIFIED" for row in rows})
        observed = {edge["callee_node"] for edge in by_site[identity]}
        envelope = source.envelope(owner, rows[0]) if caller and site_parts(rows[0]) else None
        unknown_named_target = any(
            row["callee"] and not row["callee"].startswith(("<dynamic>", "<unknown>"))
            and row["callee"] not in {value.partition("|")[2] for value in (envelope or {}).get("targets", ())}
            for row in rows
        )
        if envelope and not unknown_named_target and observed <= set(envelope["targets"]):
            facts.append({"caller": caller, "site": position, **envelope, "previous_kinds": kinds})
            continue
        # A native primitive settles its own body obligation only. A dynamic
        # alternative or an incomplete receiver set at the same site stays open.
        pending = []
        for row in rows:
            if (row["kind"] in frontier_audit.EXACT_BODY_REASONS and row["callee"] == CLOSED_LEAF
                    and (owner, name, row["callsite_id"], row["callee"]) in native_leaf_sites):
                reconciled["NATIVE_LIST_APPEND_BODY"] += 1
            else:
                pending.append(row)
        if not pending:
            continue
        reason = "OPAQUE_OR_INCOMPLETE_CALLSITE" if caller else "CALLER_UNATTRIBUTED"
        open_rows.append({"caller": caller, "owner": owner, "site": position, "reason": reason,
                          "kinds": sorted({row["kind"] or "UNSPECIFIED" for row in pending}),
                          "known_callee_examples": sorted({row["callee"] for row in pending if row["callee"]})[:3]})
    return facts, open_rows, reconciled, attribution


def disjoint_from(target, edges, top_callers):
    reverse = {(callee, caller) for caller, callee in edges}
    return forward([target, *top_callers], reverse)


def attach_open(open_rows, reached, source, known_sites):
    top = list(open_rows)
    for state in sorted(reached):
        if reason := source.body_closed(state, known_sites):
            top.append({"caller": state, "owner": state.partition("|")[0],
                        "site": [state], "reason": reason, "kinds": [], "known_callee_examples": []})
    return top


def target_closure(record, target, roots, known, complete, open_rows, flags, identity):
    finite = [Frontier(f"finite:{i}", row["caller"], row["rule"], tuple(row["targets"]), True)
              for i, row in enumerate(complete)]
    opaque = []
    active_by_owner = defaultdict(list)
    for state in forward(roots, known | {(row["caller"], value) for row in complete for value in row["targets"]}):
        active_by_owner[state.partition("|")[0]].append(state)
    for i, row in enumerate(open_rows):
        # An unattributed record is conservatively attached to an active owner.
        # A dormant owner is not silently dropped when a finite edge opens it.
        active = active_by_owner[row["owner"]]
        caller = row["caller"] or (min(active) if active else None)
        if caller:
            opaque.append(Frontier(f"open:{i}", caller, row["reason"], None, False))
    blockers = {row.caller for row in opaque}
    finite_edges = {(row["caller"], value) for row in complete for value in row["targets"]}
    influencing = disjoint_from(target, known | finite_edges, blockers)
    irrelevant = [row for row in complete if not set(row["targets"]) & influencing]
    model_query = MayQuery(record, MODEL, identity, tuple(sorted(roots)), target,
                           tuple(sorted(known)), tuple(finite + opaque), **flags)
    result = evaluate(model_query)
    certificate = None
    if result.verdict == "UNREACHABLE_UNDER_MODEL":
        if not verify(model_query, result):
            raise ValueError(f"NEGATIVE_CERTIFICATE_REPLAY_FAILED:{record}")
        certificate = {"query": model_query.record(), "closure": result.record()}
    return {"target": target, "decision": result.verdict, "reason_codes": list(result.reasons),
            "reachable_top_sites": sum(row.caller in result.reachable_nodes for row in opaque),
            "finite_sites_disjoint_from_vf_and_open_effects": len(irrelevant),
            "disjoint_site_examples": irrelevant[:2], "evidence_sha256": result.evidence_sha256,
            "closure_certificate": certificate}


def verify_anchor(sources, owner, target):
    path, sha = target["source_file"], target["file_sha256"]
    if sources.hashes.get(owner, {}).get(path) != sha:
        return False
    match, _, definition = sources.definition(owner, target["symbol"])
    return match == path and definition is not None


def run_project(project, pending, baseline_plan, selected, prior_rows):
    receipt, graph, saved, sources, source, cases, reached, edges, previous, identity = prepare_project(
        project, pending, baseline_plan, selected)
    complete, open_rows, reconciled, attribution = finite_envelopes(saved, graph, source, reached)
    saturated = forward(graph["roots"], edges | {(row["caller"], dst) for row in complete for dst in row["targets"]})
    sites = defaultdict(set)
    for row in complete:
        sites[row["caller"], row["source_path"], row["line"], row["column"]].update(row["targets"])
    checked = attach_open(open_rows, saturated, source, sites)
    frozen = pair.frozen_scope(project)
    declared = {node(APP, value) for value in frozen["root_scope"]["root_symbols"]}
    declared.update(node(pair.package_owner(row["distribution"], row["version"]), row["handler_symbol"])
                    for row in frozen["root_scope"]["dependency_entry_roots"])
    flags = {
        "environment_verified": not frozen["dependency_scope"]["obligations"],
        "root_set_complete": declared == set(graph["roots"]) and not receipt["root_obligations"],
        "source_scope_complete": all(source.body(state)[1] is not None for state in saturated),
        "edge_coverage_complete": all(row["caller"] not in saturated for row in checked)
        and not any(row["caller"] is None and row["owner"] in {state.partition("|")[0] for state in saturated} for row in checked)
        and not receipt["missing_packages"]
        and all(row["status"] == "BUILT" for row in receipt["package_bindings"].values()),
    }
    stats = Counter(row["reason"] for row in checked)
    inactive = sum(bool(row["caller"]) and row["caller"] not in saturated for row in checked)
    outputs = []
    for row in previous:
        rid = row["record_id"]
        case = cases[rid]
        owner = pair.package_owner(case["distribution"], case["version"])
        per_target = []
        for item in case["targets"]:
            anchor = item["symbol"] in prior_rows[rid]["matched_targets"] and verify_anchor(sources, owner, item)
            per_target.append(target_closure(rid, node(owner, item["symbol"]), graph["roots"], edges, complete, checked,
                                {**flags, "vf_anchor_verified": anchor}, identity["index_sha256"]))
        negative = bool(per_target) and all(item["closure_certificate"] for item in per_target)
        outputs.append({"record_id": rid, "project_id": project, "prior_reason_codes": row["previous_reasons"],
                        "decision": "UNREACHABLE_UNDER_MODEL" if negative else "UNKNOWN",
                        "finite_site_count": len(complete), "audited_targets": per_target})
    return {"project_id": project, "records": outputs, "finite_envelopes": complete, "open_reasons": dict(stats),
            "reconciled_exact_primitive_bodies": dict(reconciled), "roots": graph["roots"], "flags": flags,
            "attributed_frontier_rows": dict(attribution), "top_sites_with_caller_outside_may_graph": inactive,
            "new_may_states": len(saturated - reached), "index_sha256": identity["index_sha256"],
            "graph_sha256": identity["graph_sha256"], "open_examples": checked[:6]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()
    out = args.out.resolve()
    (out / "projects").mkdir(parents=True, exist_ok=True)
    complete = pair.read(BATCH / "complete.json")
    initial = {row["record_id"]: row for row in complete["records"]}
    previous = pair.read(REVIEW / "complete.json")
    for row in previous["new_witnesses"]:
        rid = row["record_id"]
        initial[rid]["di"] = {**initial[rid]["di"], "bounded_graph": "Reachable", "selective_graph": "Reachable"}
    pending = [row for row in initial.values() if row["di"]["selective_graph"] == "UNKNOWN"]
    if len(pending) != 99 or len(initial) != 104 or previous["max_iterations"] != 50_000:
        raise ValueError("REVIEWED_104_SPLIT_DRIFT")
    selected = pair.read(REVIEW / "plan.json")["projects"]
    plan = pair.read(BATCH / "plan.json")["stages"]["complete"]
    projects = sorted(plan, key=lambda pid: pair.read(REVIEW / "projects" / f"{pid}.review.json")["open_frontiers"])
    reviewed = []
    for project in projects:
        report = run_project(project, pending, plan, selected, initial)
        pair.write(out / "projects" / f"{project}.json", report)
        reviewed.extend(report["records"])
        pair.basic.progress(project=project, reviewed=len(report["records"]), finite=len(report["finite_envelopes"]),
                            negatives=sum(row["decision"] != "UNKNOWN" for row in report["records"]))
    if len(reviewed) != 99 or {row["record_id"] for row in reviewed} != {row["record_id"] for row in pending}:
        raise ValueError("CLOSURE_QUERY_ACCOUNTING_DRIFT")
    by_id = {row["record_id"]: row for row in reviewed}
    for rid, row in initial.items():
        row["closure"] = dict(row["di"])
        if rid in by_id and by_id[rid]["decision"] == "UNREACHABLE_UNDER_MODEL":
            row["closure"].update(selective_graph="Unreachable", bounded_graph="Unreachable")
    metrics = {view: {arm: pair.score(initial.values(), arm, view) for arm in ("di", "closure")}
               for view in ("bounded_graph", "selective_graph")}
    report = {"reviewed": len(reviewed), "metrics": metrics,
              "new_negatives": sum(row["decision"] != "UNKNOWN" for row in reviewed),
              "queries_with_finite_envelopes": sum(row["finite_site_count"] > 0 for row in reviewed),
              "queries_with_disjoint_finite_sites": sum(any(t["finite_sites_disjoint_from_vf_and_open_effects"] > 0
                                                           for t in row["audited_targets"]) for row in reviewed),
              "per_query_reason_counts": dict(Counter(reason for row in reviewed for reason in
                        {reason for t in row["audited_targets"] for reason in t["reason_codes"]})),
              "code_sha256": pair.sha(Path(__file__)), "comparison_sha256": pair.sha(REVIEW / "complete.json"),
              "pyflow_invoked": False, "max_iterations": 50_000, "model_identity": MODEL}
    pair.write(out / "results.json", report)
    with (out / "results.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["record_id", "project", "reference", "closure_decision", "finite_sites", "vf_count", "reason_codes"])
        for row in reviewed:
            writer.writerow([row["record_id"], row["project_id"], initial[row["record_id"]]["label"], row["decision"],
                             row["finite_site_count"], len(row["audited_targets"]), " | ".join(sorted({
                             reason for target in row["audited_targets"] for reason in target["reason_codes"]}))])
    pair.basic.progress(**report)


if __name__ == "__main__":
    main()
