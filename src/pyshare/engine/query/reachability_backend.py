"""Query-scoped candidate and independent proof replay over selected PyFlow facts."""

from __future__ import annotations

import ast
from collections import defaultdict, deque
from dataclasses import replace
from pathlib import Path

from pyshare.engine.facts.source_inventory import QueryInput, SourceInventory, build_inventory, digest
from pyshare.engine.query.query_evidence import (
    CallsiteFact, InputIdentity, QueryEvidence, RootFact, SourceCoverageFact,
    SourceFile, WitnessReview,
)
from pyshare.engine.query.query_scope_backend import build_query_scope
from pyshare.engine.query.proof_auditor import derive_direct_static_closure


CANDIDATE_SCHEMA = "pyshare.reachability.candidate.1"
AUDIT_SCHEMA = "pyshare.reachability.audit.1"


def _path(raw: dict, query: QueryInput) -> tuple[list[str], list[dict]]:
    edges: dict[tuple[str, tuple[str, ...]], list[dict]] = defaultdict(list)
    for row in raw["transitions"]:
        if (row["source_path"] is not None and row["source_sha256"]
                and row["line"] > 0 and row["column"] >= 0
                and row["callee_context"] and row["binding_event"]):
            edges[(row["caller"], tuple(row["caller_context"]))].append(row)
    queue = deque((root, ("<global>",), [root], []) for root in query.root_symbols)
    seen = set()
    while queue:
        symbol, context, symbols, facts = queue.popleft()
        key = (symbol, context)
        if key in seen:
            continue
        seen.add(key)
        if symbol == query.vf_symbol and facts:
            return symbols, facts
        for row in sorted(edges.get(key, []), key=lambda item: item["source_fact_id"]):
            queue.append((row["callee"], tuple(row["callee_context"]),
                          [*symbols, row["callee"]], [*facts, row]))
    return [], []


def make_candidate(query: QueryInput, inventory: SourceInventory, raw: dict) -> dict:
    if (inventory.query_identity != query.identity
            or raw.get("query_identity") != query.identity
            or raw.get("source_identity") != inventory.source_identity):
        raise ValueError("Candidate input identity drift")
    path, witness = _path(raw, query)
    scope = build_query_scope(query, inventory, raw,
                              max_iterations=raw["budget"]["max_iterations"],
                              max_contexts=raw["budget"]["max_contexts_per_scope"])
    reasons = []
    if not raw["solver"]["converged"]:
        reasons.append("SOLVER_PARTIAL")
    if scope["frontiers"]:
        reasons.append("QUERY_OPEN_FRONTIER")
    if raw["unresolved_frontier"]:
        reasons.append("GLOBAL_FRONTIERS_PRESENT")
    if not path:
        reasons.append("NO_SOURCE_BACKED_WITNESS")
    candidate = {
        "schema": CANDIDATE_SCHEMA,
        "query_identity": query.identity,
        "source_identity": inventory.source_identity,
        "raw_identity": digest(raw),
        "candidate_path": path,
        "witness_fact_ids": [row["source_fact_id"] for row in witness],
        "provisional_disposition": "WITNESS_PENDING_AUDIT" if path else "UNKNOWN",
        "reasons": sorted(set(reasons)),
        "negative_certificate": None,
        "query_scope": scope,
        "global_frontier_count": len(raw["unresolved_frontier"]),
    }
    return candidate


def _ast_call_at(path: Path, line: int, column: int) -> bool:
    tree = ast.parse(path.read_bytes(), filename=str(path))
    return any(isinstance(node, ast.Call) and node.lineno == line
               and node.col_offset == column for node in ast.walk(tree))


def audit_candidate(query: QueryInput, frozen_inventory: SourceInventory,
                    raw: dict, candidate: dict, *, environment_verified: bool,
                    root_review: dict | None = None) -> dict:
    """Re-index source and derive witness review without trusting candidate flags."""
    fresh = build_inventory(query)
    if (fresh.record() != frozen_inventory.record()
            or candidate.get("schema") != CANDIDATE_SCHEMA
            or candidate.get("query_identity") != query.identity
            or candidate.get("source_identity") != fresh.source_identity
            or candidate.get("raw_identity") != digest(raw)
            or candidate.get("global_frontier_count") != len(raw["unresolved_frontier"])
            or raw.get("query_identity") != query.identity
            or raw.get("source_identity") != fresh.source_identity):
        raise ValueError("AUDIT_IDENTITY_OR_SOURCE_DRIFT")
    if fresh.disposition != "ELIGIBLE":
        return {"schema": AUDIT_SCHEMA, "verdict": "INELIGIBLE",
                "reasons": list(fresh.reasons), "candidate_valid": False,
                "scientific_acceptance": "PENDING"}
    if candidate.get("negative_certificate") is not None:
        raise ValueError("Candidate self-approval of negative certificate")
    if candidate.get("provisional_disposition") not in {"UNKNOWN", "WITNESS_PENDING_AUDIT"}:
        raise ValueError("Candidate self-approval of verdict")
    replay_scope = build_query_scope(query, fresh, raw,
                                     max_iterations=raw["budget"]["max_iterations"],
                                     max_contexts=raw["budget"]["max_contexts_per_scope"])
    for key in ("reachable_scopes", "known_edges", "frontiers", "candidate_closure",
                "negative_closure_eligible"):
        if digest(candidate.get("query_scope", {}).get(key)) != digest(replay_scope[key]):
            raise ValueError("Candidate query scope or closure does not replay")
    source_by_path = {row.path: row for row in fresh.source_files}
    raw_by_id = {row["source_fact_id"]: row for row in raw["transitions"]}
    if len(raw_by_id) != len(raw["transitions"]):
        raise ValueError("Duplicate raw fact ID")
    witnessed = []
    for fact_id in candidate["witness_fact_ids"]:
        row = raw_by_id.get(fact_id)
        if row is None or row["source_path"] not in source_by_path:
            raise ValueError("Witness fact absent from sealed raw source")
        source = source_by_path[row["source_path"]]
        if (source.sha256 != row["source_sha256"]
                or not _ast_call_at(Path(query.source_roots[0].path) / row["source_path"],
                                    row["line"], row["column"])):
            raise ValueError("Witness callsite is not source-backed")
        witnessed.append(row)
    path, expected = _path(raw, query)
    if (candidate["candidate_path"] != path
            or candidate["witness_fact_ids"] != [row["source_fact_id"] for row in expected]
            or witnessed != expected):
        raise ValueError("Candidate path does not replay from raw facts")
    if not path:
        proof = derive_direct_static_closure(query, fresh, raw,
                                             environment_verified=environment_verified,
                                             root_review=root_review)
        if proof["verdict"] == "UNREACHABLE_UNDER_MODEL":
            return {"schema": AUDIT_SCHEMA, "verdict": "UNREACHABLE_UNDER_MODEL",
                    "reasons": [], "candidate_valid": True,
                    "closure_proof": proof, "scientific_acceptance": "PENDING"}
        reasons = set(candidate["reasons"])
        reasons.update(("NO_ACCEPTED_WITNESS", *proof["reasons"]))
        if not environment_verified:
            reasons.add("ENVIRONMENT_UNVERIFIED")
        return {"schema": AUDIT_SCHEMA, "verdict": "UNKNOWN",
                "reasons": sorted(reasons), "candidate_valid": True,
                "closure_proof": proof,
                "scientific_acceptance": "PENDING"}
    root_facts = tuple(RootFact(anchor.symbol, anchor.source_file.split("/", 1)[1],
                                anchor.line, anchor.source_sha256, verified=True,
                                engine_function=anchor.symbol, engine_context="<global>")
                       for anchor in fresh.root_anchors)
    relevant_paths = {row["source_path"] for row in witnessed}
    relevant_paths.update(item.source_path for item in root_facts)
    if fresh.vf_anchor is not None:
        relevant_paths.add(fresh.vf_anchor.source_file.split("/", 1)[1])
    witness_sources = tuple(row for row in fresh.source_files if row.path in relevant_paths)
    facts = QueryEvidence(
        identity=InputIdentity(query.query_id, fresh.source_identity,
                               fresh.source_identity, "", "", "selected-pyflow",
                               raw["selected_source_identity"], "", "CS1",
                               exact_environment_verified=environment_verified,
                               context_policy="CS1"),
        roots=query.root_symbols, target=query.vf_symbol,
        source_files=tuple(SourceFile(row.path, row.sha256) for row in witness_sources),
        loaded_source_paths=tuple(row["path"] for row in raw["coverage"]
                                  if row["loaded"] and row["path"] in relevant_paths),
        source_coverage=tuple(SourceCoverageFact(row["path"],
                                                "loaded" if row["loaded"] else "missing")
                              for row in raw["coverage"] if row["path"] in relevant_paths),
        root_facts=root_facts,
        callsites=tuple(CallsiteFact(
            row["caller"], row["callee"], row["source_path"], row["line"],
            row["column"], "CS1", resolution="verified", callsite_id=row["callsite_id"],
            caller_context=row["caller_context"][0],
            callee_context=row["callee_context"][0],
            source_sha256=row["source_sha256"])
                        for row in witnessed),
        candidate_path=tuple(path), root_anchors_verified=True,
        vf_anchor_verified=True,
        analysis_status="complete" if raw["solver"]["converged"] else "partial",
        solver_binding_caps=sum(value for name, value in raw["solver"]["stats"].items()
                                if name.endswith("_capped") and isinstance(value, int)),
        open_frontier=(),
    )
    reviewed = replace(facts, witness_review=WitnessReview(
        "independent_source_replay", facts.evidence_hash(), True, True))
    result = reviewed.assess()
    return {"schema": AUDIT_SCHEMA, "verdict": result.verdict.value,
            "reasons": list(result.reasons), "candidate_valid": True,
            "evidence_sha256": facts.evidence_hash(),
            "witness_fact_ids": candidate["witness_fact_ids"],
            "global_frontier_count": len(raw["unresolved_frontier"]),
            "scientific_acceptance": "PENDING"}
