"""Bounded query-relevant projection of selected raw facts into a may graph."""

from __future__ import annotations

from collections import defaultdict, deque

from pyshare.engine.facts.source_inventory import QueryInput, SourceInventory, digest
from pyshare.engine.query.pyflow_query_refinement import EvaluationCache, Unit, refine
from pyshare.engine.query.query_may_closure import Frontier, MayQuery, evaluate


SCHEMA = "pyshare.reachability.query_scope.1"


def build_query_scope(query: QueryInput, inventory: SourceInventory, raw: dict, *,
                      max_iterations: int = 10000, max_contexts: int = 10000,
                      max_memory_bytes: int = 2**30) -> dict:
    if raw["query_identity"] != query.identity or inventory.query_identity != query.identity:
        raise ValueError("Query scope input drift")
    by_caller: dict[str, list[dict]] = defaultdict(list)
    for row in raw["transitions"]:
        by_caller[row["caller"]].append(row)
    reachable = set(query.root_symbols)
    queue = deque(query.root_symbols)
    while queue:
        for row in by_caller.get(queue.popleft(), []):
            if row["callee"] not in reachable:
                reachable.add(row["callee"])
                queue.append(row["callee"])
    units = [Unit(inventory.source_identity, query.model_id, digest(raw),
                  "selected-CS1", scope, "CS1") for scope in sorted(reachable)]

    def evaluate_unit(unit: Unit, _inputs: dict, _dependencies: dict) -> dict:
        return {"transitions": by_caller.get(unit.scope, []),
                "frontiers": [row for row in raw["unresolved_frontier"]
                              if row.get("caller") == unit.scope
                              or row.get("root") == unit.scope],
                "reads": [], "transfers": [], "returns": [], "effects": {}}

    refined = refine(units, evaluate_unit, EvaluationCache(),
                     max_iterations=max_iterations, max_contexts=max_contexts,
                     max_memory_bytes=max_memory_bytes)
    known_edges = tuple(sorted({(row["caller"], row["callee"])
                                for row in raw["transitions"] if row["caller"] in reachable}))
    frontier_rows = [row for row in raw["unresolved_frontier"]
                     if row.get("caller") in reachable or row.get("root") in reachable]
    if not raw["solver"]["converged"]:
        frontier_rows.append({"kind": "solver_partial", "caller": query.root_symbols[0]})
    if refined["status"] != "CONVERGED":
        frontier_rows.append({"kind": "refinement_partial", "caller": query.root_symbols[0],
                              "detail": refined["stop_reason"]})
    if any(not row.parsed or not row.indexed for row in inventory.source_files):
        frontier_rows.append({"kind": "source_gap", "caller": query.root_symbols[0]})
    if inventory.disposition != "ELIGIBLE":
        frontier_rows.append({"kind": "anchor_gap", "caller": query.root_symbols[0]})
    frontiers = tuple(Frontier(f"{row.get('callsite_id', row.get('root', 'scope'))}:"
                               f"{row.get('kind', 'unknown')}:{index}",
                               row.get("caller", row.get("root", query.root_symbols[0])),
                               row.get("kind", "unknown"), None, False)
                      for index, row in enumerate(frontier_rows))
    may = MayQuery(query.identity, query.model_id, inventory.source_identity,
                   query.root_symbols, query.vf_symbol, known_edges, frontiers,
                   environment_verified=False, root_set_complete=False,
                   vf_anchor_verified=False, source_scope_complete=False,
                   edge_coverage_complete=False)
    closure = evaluate(may)
    return {"schema": SCHEMA, "query_identity": query.identity,
            "reachable_scopes": sorted(reachable), "known_edges": known_edges,
            "frontiers": frontier_rows, "refinement": refined,
            "candidate_closure": closure.record(),
            "negative_closure_eligible": False}
