"""Independent, deliberately narrow closure attestation for direct-call Python."""

from __future__ import annotations

import ast
from pathlib import Path

from pyshare.engine.facts.source_inventory import QueryInput, SourceInventory, file_sha
from pyshare.engine.query.query_may_closure import Frontier, MayQuery, evaluate, verify


PROOF_SCHEMA = "pyshare.reachability.direct_static_proof.1"
ROOT_REVIEW_SCHEMA = "pyshare.reachability.root_review.1"


def _reviewed_roots(query: QueryInput, inventory: SourceInventory,
                    review: dict | None) -> bool:
    return bool(review and review.get("schema") == ROOT_REVIEW_SCHEMA
                and review.get("query_identity") == query.identity
                and review.get("source_identity") == inventory.source_identity
                and review.get("policy") == "exhaustive_explicit_entry_roots"
                and review.get("complete") is True
                and review.get("reviewer")
                and review.get("roots") == list(query.root_symbols))


def derive_direct_static_closure(query: QueryInput, inventory: SourceInventory,
                                 raw: dict, *, environment_verified: bool,
                                 root_review: dict | None) -> dict:
    """Attest a finite envelope only for source-only top-level direct calls.

    Anything outside this fragment stays UNKNOWN. The candidate cannot supply
    flags, root review, or a negative certificate to this function.
    """
    if inventory.disposition != "ELIGIBLE" or len(query.source_roots) != 1:
        return {"schema": PROOF_SCHEMA, "verdict": "UNKNOWN",
                "reasons": ["INELIGIBLE_OR_MULTI_ROOT"], "certificate_sha256": None}
    base = Path(query.source_roots[0].path).resolve()
    source_by_path = {row.path: row for row in inventory.source_files}
    anchors = {row.symbol: row for row in inventory.functions}
    roots_complete = _reviewed_roots(query, inventory, root_review)
    caps = {name: value for name, value in raw["solver"]["stats"].items()
            if name.endswith("_capped") and value}
    reasons = []
    fragment_source_ok = (len(inventory.source_files) == 1
                          and inventory.source_files[0].path == "__init__.py")
    if not fragment_source_ok:
        reasons.append("SOURCE_FRAGMENT_REQUIRES_SINGLE_FILE")
    if not roots_complete:
        reasons.append("ROOT_REVIEW_MISSING_OR_INCOMPLETE")
    if not environment_verified:
        reasons.append("ENVIRONMENT_UNVERIFIED")
    if not raw["solver"]["converged"] or caps:
        reasons.append("SOLVER_INCOMPLETE_OR_CAPPED")
    if any(not row.parsed or not row.indexed for row in inventory.source_files):
        reasons.append("SOURCE_PARSE_OR_INDEX_GAP")

    by_caller: dict[str, list[dict]] = {}
    for row in raw["transitions"]:
        by_caller.setdefault(row["caller"], []).append(row)
    queue = list(query.root_symbols)
    visited = set()
    frontiers = []
    known_edges = set()
    source_closed = fragment_source_ok
    edge_closed = fragment_source_ok
    while queue:
        caller = queue.pop(0)
        if caller in visited:
            continue
        visited.add(caller)
        anchor = anchors.get(caller)
        if anchor is None:
            source_closed = False
            reasons.append(f"SOURCE_FUNCTION_MISSING:{caller}")
            continue
        relative = anchor.source_file.split("/", 1)[1]
        source = source_by_path.get(relative)
        file = base / relative
        coverage = [row for row in raw["coverage"] if row["path"] == relative]
        if (source is None or not source.parsed or not source.indexed
                or len(coverage) != 1 or not coverage[0]["loaded"]
                or file_sha(file) != anchor.source_sha256):
            source_closed = False
            reasons.append(f"SOURCE_NOT_LOADED:{relative}")
            continue
        tree = ast.parse(file.read_bytes(), filename=str(file))
        module = caller.rsplit(".", 1)[0]
        if any(not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Pass))
               for node in tree.body):
            edge_closed = False
            reasons.append(f"UNSUPPORTED_MODULE_EFFECT:{relative}")
        candidates = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                      and node.lineno == anchor.line and f"{module}.{node.name}" == caller]
        if len(candidates) != 1:
            source_closed = False
            reasons.append(f"UNSUPPORTED_FUNCTION_SHAPE:{caller}")
            continue
        function = candidates[0]
        if (function.decorator_list or function.args.posonlyargs or function.args.args
                or function.args.kwonlyargs or function.args.vararg or function.args.kwarg
                or function.args.defaults or function.args.kw_defaults):
            edge_closed = False
            reasons.append(f"UNSUPPORTED_FUNCTION_SIGNATURE:{caller}")
        expected_sites = set()
        for statement in function.body:
            if isinstance(statement, ast.Pass):
                continue
            if isinstance(statement, ast.Return) and not isinstance(statement.value, ast.Call):
                continue
            if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant):
                continue
            if isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
                call = statement.value
            elif isinstance(statement, ast.Return) and isinstance(statement.value, ast.Call):
                call = statement.value
            else:
                edge_closed = False
                reasons.append(f"UNSUPPORTED_STATEMENT:{caller}:{statement.lineno}")
                continue
            if not isinstance(call.func, ast.Name) or call.args or call.keywords:
                edge_closed = False
                reasons.append(f"DYNAMIC_OR_ARGUMENT_CALL:{caller}:{call.lineno}")
                continue
            target = f"{module}.{call.func.id}"
            if target not in anchors:
                edge_closed = False
                reasons.append(f"TARGET_BODY_MISSING:{target}")
                continue
            expected_sites.add((relative, call.lineno, call.col_offset))
            matches = [row for row in by_caller.get(caller, [])
                       if row["callee"] == target and row["source_path"] == relative
                       and row["source_sha256"] == source.sha256
                       and row["line"] == call.lineno and row["column"] == call.col_offset
                       and row["binding_event"] and row["callee_context"]]
            if len(matches) != 1:
                edge_closed = False
                reasons.append(f"SOLVER_EDGE_GAP:{caller}:{call.lineno}")
            else:
                known_edges.add((caller, target))
                frontiers.append(Frontier(matches[0]["callsite_id"], caller,
                                          "direct_static", (target,), True))
                queue.append(target)
        unexpected = [row for row in raw["callsites"] if row["caller"] == caller
                      and (row["source_path"], row["line"], row["column"])
                      not in expected_sites]
        if unexpected:
            edge_closed = False
            reasons.append(f"UNEXPECTED_CALLSITE:{caller}")
        for row in by_caller.get(caller, []):
            known_edges.add((caller, row["callee"]))
        open_rows = [row for row in raw["unresolved_frontier"]
                     if row.get("caller") == caller or row.get("root") == caller]
        for index, row in enumerate(open_rows):
            frontiers.append(Frontier(f"open:{caller}:{index}:{row.get('kind')}", caller,
                                      row.get("kind", "unknown"), None, False))
        if open_rows:
            edge_closed = False
            reasons.append(f"OPEN_FRONTIER:{caller}")
    if not source_closed:
        reasons.append("SOURCE_SCOPE_INCOMPLETE")
    if not edge_closed:
        reasons.append("EDGE_COVERAGE_INCOMPLETE")
    may = MayQuery(query.identity, query.model_id, inventory.source_identity,
                   query.root_symbols, query.vf_symbol, tuple(sorted(known_edges)),
                   tuple(frontiers), environment_verified=environment_verified,
                   root_set_complete=roots_complete,
                   vf_anchor_verified=inventory.vf_anchor is not None,
                   source_scope_complete=source_closed and not any(
                       reason.startswith("SOURCE_") for reason in reasons),
                   edge_coverage_complete=edge_closed and raw["solver"]["converged"]
                   and not caps)
    closure = evaluate(may)
    if not verify(may, closure):
        raise ValueError("Closure replay failed")
    verdict = closure.verdict if not reasons else "UNKNOWN"
    return {"schema": PROOF_SCHEMA, "verdict": verdict,
            "reasons": sorted(set([*reasons, *closure.reasons])),
            "certificate_sha256": closure.certificate_sha256 if verdict != "UNKNOWN" else None,
            "may_query": may.record(), "closure": closure.record(),
            "attestations": {"environment_verified": environment_verified,
                             "root_set_complete": roots_complete,
                             "vf_anchor_verified": inventory.vf_anchor is not None,
                             "source_scope_complete": source_closed,
                             "edge_coverage_complete": edge_closed and not caps,
                             "basis": "direct_static_fragment_source_solver_replay"}}
