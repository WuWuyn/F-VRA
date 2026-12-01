"""Canonical context-state may graph and query-relevant open-frontier ledger."""

from __future__ import annotations

from collections import defaultdict, deque

from pyshare.engine.composition.method_binding import _index
from pyshare.engine.facts.method_query import MethodQuery
from pyshare.engine.facts.source_inventory import digest


SCHEMA = "pyshare.reachability.context_graph.2"


def _state(row: dict) -> tuple[str, str, tuple[str, ...]]:
    return row["namespace"], row["symbol"], tuple(row["context"])


def _record(row: tuple) -> dict:
    return {"namespace": row[0], "symbol": row[1], "context": list(row[2])}


def _span(row: dict) -> tuple:
    return row.get("source_path"), row.get("line"), row.get("column")


def candidate_paths_for_graph(graph: dict, targets: tuple[str, ...]) -> dict[str, list[str]]:
    """Run target lookups on an already composed, target-independent graph."""
    adjacency: dict[tuple, list[dict]] = defaultdict(list)
    for edge in graph["edges"]:
        adjacency[_state(edge["caller"])].append(edge)
    roots = [_state(row) for row in graph["roots"]]
    seen = set(roots)
    predecessors: dict[tuple, tuple[tuple, dict]] = {}
    queue = deque(roots)
    while queue:
        parent = queue.popleft()
        for edge in sorted(adjacency.get(parent, []),
                           key=lambda item: item["fact_id"]):
            child = _state(edge["callee"])
            if child not in seen:
                seen.add(child)
                predecessors[child] = (parent, edge)
                queue.append(child)
    paths = {}
    for target in targets:
        matches = sorted(state for state in seen if state[1] == target)
        alternatives = []
        for match in matches:
            state = match
            path = []
            while state in predecessors:
                parent, edge = predecessors[state]
                path.append(edge["fact_id"])
                state = parent
            alternatives.append(list(reversed(path)))
        paths[target] = min(alternatives, key=lambda path: (len(path), path)) \
            if alternatives else []
    return paths


def build_context_graph(query: MethodQuery, raw: dict, envelopes: dict,
                        binding: dict) -> dict:
    query.validate()
    if (raw.get("query_identity") != query.identity
            or envelopes.get("query_identity") != query.identity
            or binding.get("query_identity") != query.identity
            or envelopes.get("raw_identity") != digest(raw)
            or binding.get("raw_identity") != digest(raw)):
        raise ValueError("GRAPH_INPUT_IDENTITY_DRIFT")
    envelope_index = {
        (row["root"], row["callsite_id"], tuple(row["context"])): row
        for row in envelopes["envelopes"]}
    source_symbols = _index(query)
    edges = {}
    incomplete_raw = []
    for row in raw["transitions"]:
        if not row.get("callee_context") or not row.get("binding_event"):
            incomplete_raw.append(row)
            continue
        envelope = envelope_index.get((row["root"], row["callsite_id"],
                                       tuple(row["caller_context"])))
        if envelope and envelope["kind"] == "FINITE" \
                and row["callee"] not in envelope["possible_targets"]:
            continue
        callee_source = source_symbols.get(row["callee"])
        if callee_source is None:
            continue
        edge = {
            "caller": {"namespace": row["namespace"],
                       "symbol": row["caller"],
                       "context": row["caller_context"]},
            "callee": {"namespace": callee_source["namespace"],
                       "symbol": row["callee"],
                       "context": row["callee_context"]},
            "fact_id": row["source_fact_id"], "origin": "pyflow_observed",
            "source_sha256": row["source_sha256"],
            "callsite_id": row["callsite_id"],
            "envelope_kind": envelope["kind"] if envelope else "TOP",
        }
        edges[digest(edge)] = edge
    for row in binding["edges"]:
        edge = {**row, "origin": "context_binding",
                "envelope_kind": "FINITE"}
        edges[digest(edge)] = edge
    edges = [edges[key] for key in sorted(edges)]
    adjacency: dict[tuple, list[dict]] = defaultdict(list)
    for edge in edges:
        adjacency[_state(edge["caller"])].append(edge)
    roots = [_state(row) for row in binding["roots"]]
    reached = set(roots)
    predecessors: dict[tuple, tuple[tuple, dict]] = {}
    queue = deque(roots)
    while queue:
        for edge in sorted(adjacency.get(queue[0], []), key=lambda row: row["fact_id"]):
            child = _state(edge["callee"])
            if child not in reached:
                reached.add(child)
                predecessors[child] = (queue[0], edge)
                queue.append(child)
        queue.popleft()
    # Raw facts may contain calls from contexts that are outside this query's
    # root closure. The projected graph contains only the reachable states, so
    # every persisted edge must have both endpoints in that closure.
    edges = [edge for edge in edges
             if _state(edge["caller"]) in reached
             and _state(edge["callee"]) in reached]
    paths = {}
    for target in query.vf_symbols:
        matches = sorted(row for row in reached if row[1] == target)
        if not matches:
            paths[target] = []
            continue
        alternatives = []
        for match in matches:
            state = match
            path = []
            while state in predecessors:
                parent, edge = predecessors[state]
                path.append(edge["fact_id"])
                state = parent
            alternatives.append(list(reversed(path)))
        paths[target] = min(alternatives, key=lambda path: (len(path), path))
    finite_spans = {(_span(row), row["caller"], tuple(row["context"]))
                    for row in envelopes["envelopes"]
                    if row["kind"] == "FINITE" and row["context"]}
    finite_spans.update(((edge["app_parent"]["source_path"],
                          edge["app_parent"]["call_line"],
                          edge["app_parent"]["call_column"]),
                         edge["caller"]["symbol"],
                         tuple(edge["caller"]["context"]))
                        for edge in binding["edges"]
                        if edge["rule_id"] == "DECLARED_IMPORT_CALL_1")
    frontiers = {}
    for row in envelopes["envelopes"]:
        if row["kind"] != "TOP":
            continue
        exact = (row["namespace"], row["caller"], tuple(row["context"]))
        matching = [state for state in reached
                    if state[0] == row["namespace"] and state[1] == row["caller"]]
        relevant = (exact in reached and (_span(row), row["caller"], exact[2])
                    not in finite_spans) if row["context"] else any(
            (_span(row), row["caller"], state[2]) not in finite_spans
            for state in matching)
        frontier = {"kind": row["reason"], "caller": _record(exact),
                    "callsite_id": row["callsite_id"],
                    "relevant": relevant,
                    "scope_cut": None if relevant else "UNREACHED_OR_FINITE_CONTEXT"}
        frontiers[digest(frontier)] = frontier
    for row in (*raw["unresolved_frontier"], *binding["frontiers"]):
        caller = row.get("caller")
        if isinstance(caller, dict):
            relevant = _state(caller) in reached
        elif isinstance(caller, str):
            relevant = any(state[1] == caller for state in reached)
            if relevant and row.get("kind") == "unobserved_callsite":
                prefix = ":".join(str(row.get("callsite_id", "")).split(":")[:3])
                relevant = not any(
                    site_id.startswith(prefix + ":") and
                    (site["source_path"], site["line"], site["column"],
                     site["caller"], state[2]) in {
                        (*span, symbol, context) for span, symbol, context in finite_spans}
                    for site_id, site in ((item["callsite_id"], item)
                                          for item in envelopes["envelopes"])
                    for state in reached if state[1] == caller)
        else:
            relevant = (bool(row.get("root") in query.root_symbols)
                        or bool(row.get("namespace") and any(
                            state[0] == row["namespace"] for state in reached)))
        frontier = {"kind": row.get("kind", "unresolved"),
                    "detail": row, "relevant": relevant,
                    "scope_cut": None if relevant else "UNREACHED_STATE"}
        frontiers[digest(frontier)] = frontier
    for row in incomplete_raw:
        caller = {"namespace": row["namespace"], "symbol": row["caller"],
                  "context": row["caller_context"]}
        relevant = _state(caller) in reached
        frontier = {"kind": "pyflow_context_unresolved",
                    "caller": caller, "parent_fact_id": row["source_fact_id"],
                    "relevant": relevant,
                    "scope_cut": None if relevant else "UNREACHED_STATE"}
        frontiers[digest(frontier)] = frontier
    return {"schema": SCHEMA, "query_identity": query.identity,
            "raw_identity": digest(raw), "envelope_identity": digest(envelopes),
            "binding_identity": digest(binding),
            "roots": [_record(row) for row in roots],
            "states": [_record(row) for row in sorted(reached)],
            "edges": edges, "frontiers": [frontiers[key] for key in sorted(frontiers)],
            "candidate_paths": paths,
            "candidate_negative_closed": not any(row["relevant"] for row in frontiers.values())
            and raw.get("complete") is True and binding.get("status") == "COMPLETE"}


def verify_context_graph(query: MethodQuery, raw: dict, envelopes: dict,
                         binding: dict, claimed: dict) -> bool:
    return build_context_graph(query, raw, envelopes, binding) == claimed
