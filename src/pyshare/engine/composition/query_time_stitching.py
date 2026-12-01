"""Query-scoped, source-backed app/package binding over selected PyFlow facts."""

from __future__ import annotations

from collections import defaultdict, deque
import copy
import hashlib
from pathlib import Path

from pyshare.engine.composition.pyflow_incremental_bind import digest
from pyshare.engine.composition.reachability_composition import ReachabilityComposition
from pyshare.engine.facts.source_inventory import QueryInput, SourceInventory


SCHEMA = "pyshare.reachability.query_stitching.1"


def _state(row: dict, side: str) -> tuple[str, tuple[str, ...]]:
    return row[side], tuple(row[side + "_context"])


def _record_state(state: tuple[str, tuple[str, ...]]) -> dict:
    return {"symbol": state[0], "context": list(state[1])}


def _scoped_transition(edge: dict, *, query: QueryInput,
                       state: tuple[str, tuple[str, ...]], app_path: str) -> dict:
    scope = digest({"query": query.identity, "state": _record_state(state)})[:24]

    def scoped(items: list[str]) -> list[str]:
        return [f"q:{scope}:{item}" for item in items]

    app_edge = edge["source_path"] == app_path and edge["caller"] == state[0]
    binding = {"native_fact_id": edge["source_fact_id"],
               "app_binding_site": edge["binding_provenance"],
               "query_state": _record_state(state)}
    return {"caller": edge["caller"],
            "caller_context": list(state[1]) if app_edge else scoped(edge["caller_context"]),
            "callee": edge["callee"], "callee_context": scoped(edge["callee_context"]),
            "callsite_id": edge["callsite_id"],
            "source_path": edge["source_path"],
            "source_sha256": edge["source_sha256"],
            "line": edge["line"], "column": edge["column"],
            "source_span_status": "verified_bound_relation",
            "source_fact_id": digest({"edge": edge, "query_state": _record_state(state)}),
            "native_source_fact_id": edge["source_fact_id"],
            "binding_event": binding, "possible_targets_complete": False,
            "origin": "query_bound_package", "template_identity": edge["template_identity"],
            "app_context": state[0], "app_context_state": list(state[1])}


def stitch_query(query: QueryInput, inventory: SourceInventory, raw: dict,
                 package_raw: dict, plan: dict) -> tuple[dict, dict]:
    """Bind only root-reachable application states; never certify negative closure."""
    if (plan.get("schema") != "pyshare.reachability.binding_plan.2"
            or plan.get("mode") != "query_reachable"
            or plan.get("model_identity") != query.model_id
            or inventory.disposition != "ELIGIBLE"
            or inventory.query_identity != query.identity
            or raw.get("query_identity") != query.identity
            or raw.get("source_identity") != inventory.source_identity
            or len(query.source_roots) != 1):
        raise ValueError("QUERY_STITCH_INPUT_DRIFT")
    app_root = Path(plan["app_root"]).resolve()
    if app_root != Path(query.source_roots[0].path).resolve():
        raise ValueError("QUERY_STITCH_APP_ROOT_DRIFT")
    package_source = Path(plan["package_source"]).resolve()
    max_bindings = plan["max_context_bindings"]
    if not isinstance(max_bindings, int) or isinstance(max_bindings, bool) or max_bindings <= 0:
        raise ValueError("QUERY_STITCH_BUDGET_INVALID")

    root_name = query.source_roots[0].name
    source_hashes = {row.path: row.sha256 for row in inventory.source_files
                     if row.root == root_name and row.parsed and row.indexed}
    package_hashes = {path.relative_to(package_source).as_posix():
                      hashlib.sha256(path.read_bytes()).hexdigest()
                      for path in sorted(package_source.rglob("*.py"))}
    app_anchors: dict[str, list[str]] = defaultdict(list)
    for anchor in inventory.functions:
        source_root, _, relative = anchor.source_file.partition("/")
        if (source_root == root_name and relative in source_hashes
                and package_hashes.get(relative) != anchor.source_sha256):
            app_anchors[anchor.symbol].append(relative)

    by_caller: dict[tuple[str, tuple[str, ...]], list[dict]] = defaultdict(list)
    unreplayable: list[dict] = []
    for row in raw["transitions"]:
        path = row.get("source_path")
        source_ok = (path in source_hashes
                     and row.get("source_sha256") == source_hashes[path]
                     and row.get("line", 0) > 0 and row.get("column", -1) >= 0)
        context_ok = bool(row.get("binding_event") and row.get("caller_context")
                          and row.get("callee_context"))
        if source_ok and context_ok:
            by_caller[_state(row, "caller")].append(row)
        elif row.get("caller") and row.get("source_fact_id"):
            unreplayable.append({
                "kind": "raw_transition_unreplayable", "caller": row["caller"],
                "caller_context": row.get("caller_context", []),
                "callsite_id": row.get("callsite_id"),
                "source_fact_id": row["source_fact_id"],
                "reason": "SOURCE_OR_CALLSITE_UNVERIFIED" if not source_ok
                          else "CONTEXT_BINDING_UNVERIFIED"})
    for edges in by_caller.values():
        edges.sort(key=lambda row: row["source_fact_id"])

    composer = ReachabilityComposition(dependency_identity=plan["dependency_identity"],
                                       model_identity=plan["model_identity"])
    roots = sorted((symbol, ("<global>",)) for symbol in query.root_symbols)
    reached = set(roots)
    queue = deque(roots)
    bound_states: set[tuple[str, tuple[str, ...]]] = set()
    bindings: list[dict] = []
    bound_edges: dict[str, dict] = {}
    # The current binder adds observed, source-backed relations but has no
    # checked finite target envelope. Keep that obligation visible even when
    # every selected binding itself succeeds.
    frontiers: list[dict] = [
        {"kind": "query_binding_model_open", "caller": symbol,
         "caller_context": ["<global>"]} for symbol in query.root_symbols]
    frontiers.extend(sorted(unreplayable, key=lambda row: row["source_fact_id"]))

    def enqueue(state: tuple[str, tuple[str, ...]]) -> None:
        if state not in reached:
            reached.add(state)
            queue.append(state)

    while queue:
        state = queue.popleft()
        symbol, context = state
        paths = app_anchors.get(symbol, [])
        if state not in bound_states and paths:
            bound_states.add(state)
            if len(paths) != 1:
                frontiers.append({"kind": "ambiguous_app_context", "caller": symbol,
                                  "caller_context": list(context)})
            elif len(bindings) >= max_bindings:
                frontiers.append({"kind": "query_binding_cap", "caller": symbol,
                                  "caller_context": list(context), "limit": max_bindings})
            else:
                app_path = paths[0]
                composition = composer.bind(package_raw, package_source, app_root,
                                            app_path, symbol)
                scoped_edges = [_scoped_transition(edge, query=query, state=state,
                                                   app_path=app_path)
                                for edge in composition["edges"]]
                for edge in sorted(scoped_edges, key=lambda item: item["source_fact_id"]):
                    if edge["source_fact_id"] in bound_edges:
                        raise ValueError("QUERY_STITCH_DUPLICATE_FACT_ID")
                    bound_edges[edge["source_fact_id"]] = edge
                    by_caller[_state(edge, "caller")].append(edge)
                    if _state(edge, "caller") in reached:
                        enqueue(_state(edge, "callee"))
                for row in composition["frontiers"]:
                    frontiers.append({"kind": "query_binding_frontier", "caller": symbol,
                                      "caller_context": list(context), "detail": row})
                bindings.append({"state": _record_state(state), "app_path": app_path,
                                 "composition": composition,
                                 "bound_fact_ids": sorted(edge["source_fact_id"]
                                                          for edge in scoped_edges)})
        for edge in sorted(by_caller.get(state, []), key=lambda item: item["source_fact_id"]):
            enqueue(_state(edge, "callee"))

    stitching = {"schema": SCHEMA, "query_identity": query.identity,
                 "source_identity": inventory.source_identity,
                 "raw_identity": digest(raw), "package_raw_identity": digest(package_raw),
                 "plan_identity": digest(plan), "bindings": bindings,
                 "reachable_states": [_record_state(state) for state in sorted(reached)],
                 "bound_fact_ids": sorted(bound_edges), "frontiers": frontiers,
                 "status": "PARTIAL" if frontiers else "COMPLETE",
                 "negative_closure_eligible": False}
    facts = copy.deepcopy(raw)
    facts["transitions"].extend(bound_edges[key] for key in sorted(bound_edges))
    facts["unresolved_frontier"].extend(frontiers)
    facts["composition_identity"] = digest(stitching)
    return stitching, facts
