"""Independent source-backed witness and finite-closure replay."""

from __future__ import annotations

import ast
from pathlib import Path

from pyshare.engine.composition.method_binding import _index, verify_binding
from pyshare.engine.facts.method_query import MethodQuery
from pyshare.engine.facts.source_inventory import digest, file_sha
from pyshare.engine.query.method_graph import verify_context_graph
from pyshare.engine.query.method_target_envelopes import verify_envelopes


SCHEMA = "pyshare.reachability.method_audit.2"


def aggregate_target_outcomes(outcomes: list[dict]) -> str:
    if (not outcomes or len({row["target"] for row in outcomes}) != len(outcomes)
            or any(row["verdict"] not in {"REACHABLE", "UNREACHABLE_UNDER_MODEL",
                                              "UNKNOWN"} for row in outcomes)
            or any(row["verdict"] != "UNKNOWN" and not row.get("proof_sha256")
                   for row in outcomes)):
        raise ValueError("TARGET_OUTCOMES_INVALID")
    verdicts = {row["verdict"] for row in outcomes}
    return ("REACHABLE" if "REACHABLE" in verdicts else
            "UNREACHABLE_UNDER_MODEL" if verdicts == {"UNREACHABLE_UNDER_MODEL"}
            else "UNKNOWN")


def _call_at(path: Path, line: int, column: int) -> bool:
    tree = ast.parse(path.read_bytes(), filename=str(path))
    return any(isinstance(node, ast.Call) and node.lineno == line
               and node.col_offset == column for node in ast.walk(tree))


def _witness_valid(query: MethodQuery, raw: dict, graph: dict,
                   fact_ids: list[str]) -> bool:
    edges = {row["fact_id"]: row for row in graph["edges"]}
    sources = {row.name: row for row in query.sources}
    raw_facts = {row["source_fact_id"]: row for row in raw["transitions"]}
    if not fact_ids or any(fact_id not in edges for fact_id in fact_ids):
        return False
    prior = None
    for fact_id in fact_ids:
        edge = edges[fact_id]
        if prior is not None and prior != edge["caller"]:
            return False
        if edge["origin"] == "pyflow_observed":
            parent = raw_facts.get(fact_id)
            if parent is None or parent.get("parent_pyflow_fact_id") is None:
                return False
            relative = parent.get("source_path")
            if not relative:
                return False
            namespace, _, path_text = relative.partition("/")
            source = sources.get(namespace)
            if source is None:
                return False
            path = Path(source.path) / path_text
            if (not path.is_file() or file_sha(path) != parent["source_sha256"]
                    or not _call_at(path, parent["line"], parent["column"])
                    or not parent.get("binding_event")
                    or not parent.get("callee_context")):
                return False
        elif (edge["origin"] == "context_binding"
              and edge["rule_id"] == "PACKAGE_PYFLOW_CALL_1"):
            parent = edge["package_parent"]
            namespace, _, path_text = parent["source_path"].partition("/")
            source = sources.get(namespace)
            if (source is None or not parent.get("parent_relation_id")
                    or not parent.get("parent_pyflow_transition_sha256")
                    or not parent.get("parent_raw_identity")):
                return False
            path = Path(source.path) / path_text
            if (not path.is_file() or file_sha(path) != parent["source_sha256"]
                    or not _call_at(path, parent["call_line"],
                                    parent["call_column"])):
                return False
        elif edge["origin"] == "context_binding":
            for key in ("app_parent", "package_parent"):
                parent = edge[key]
                namespace, _, path_text = parent["source_path"].partition("/")
                source = sources.get(namespace)
                if source is None:
                    return False
                path = Path(source.path) / path_text
                if not path.is_file() or file_sha(path) != parent["source_sha256"]:
                    return False
            app = edge["app_parent"]
            namespace, _, path_text = app["source_path"].partition("/")
            if not _call_at(Path(sources[namespace].path) / path_text,
                            app["call_line"], app["call_column"]):
                return False
            package = edge["package_parent"]
            if package.get("alias_source_path"):
                alias_namespace, _, alias_path = package[
                    "alias_source_path"].partition("/")
                alias_source = sources.get(alias_namespace)
                if (alias_source is None or not package.get("alias_relation_id")
                        or file_sha(Path(alias_source.path) / alias_path)
                        != package.get("alias_source_sha256")):
                    return False
            if edge["rule_id"] == "PACKAGE_CALLBACK_FORMAL_1" and not edge[
                    "package_parent"].get("parent_pyflow_fact_id"):
                return False
        else:
            return False
        prior = edge["callee"]
    return prior["symbol"] in query.vf_symbols


def _source_closure_reasons(query: MethodQuery, raw: dict, envelopes: dict,
                            binding: dict, graph: dict, target: str) -> list[str]:
    reasons = []
    if not raw.get("complete") or any(not row.get("visited")
                                      for row in raw["root_coverage"]):
        reasons.append("ROOT_OR_PYFLOW_PARTIAL")
    if any(row["relevant"] for row in graph["frontiers"]):
        reasons.append("REACHABLE_OPEN_FRONTIER")
    if target in {row["symbol"] for row in graph["states"]}:
        reasons.append("MAY_TARGET_REACHED")
    anchors = _index(query)
    if target not in anchors:
        reasons.append("VF_SOURCE_ANCHOR_MISSING")
    finite = {(row["namespace"], row["caller"], tuple(row["context"]),
               row["source_path"], row["line"], row["column"])
              for row in envelopes["envelopes"] if row["kind"] == "FINITE"}
    finite.update((edge["caller"]["namespace"], edge["caller"]["symbol"],
                   tuple(edge["caller"]["context"]),
                   edge["app_parent"]["source_path"],
                   edge["app_parent"]["call_line"],
                   edge["app_parent"]["call_column"])
                  for edge in binding["edges"]
                  if edge["rule_id"] == "DECLARED_IMPORT_CALL_1")
    for state in graph["states"]:
        symbol = state["symbol"]
        anchor = anchors.get(symbol)
        if anchor is None:
            reasons.append(f"REACHED_BODY_MISSING:{symbol}")
            continue
        tree = anchor["tree"]
        for item in tree.body:
            if isinstance(item, (ast.Import, ast.ImportFrom, ast.FunctionDef,
                                 ast.AsyncFunctionDef, ast.ClassDef, ast.Pass)):
                continue
            if isinstance(item, ast.Expr) and isinstance(item.value, ast.Constant):
                continue
            reasons.append(f"UNSUPPORTED_MODULE_EFFECT:{anchor['source_path']}:{item.lineno}")
        node = anchor["node"]
        if node.decorator_list:
            reasons.append(f"DECORATOR_UNMODELED:{symbol}")
        for statement in node.body:
            if isinstance(statement, ast.Pass):
                continue
            expression = None
            if isinstance(statement, ast.Expr):
                expression = statement.value
            elif isinstance(statement, (ast.Return, ast.Assign, ast.AnnAssign)):
                expression = statement.value
            if isinstance(expression, ast.Constant) or (isinstance(statement, ast.Return)
                                                        and expression is None):
                continue
            if not isinstance(expression, ast.Call):
                reasons.append(f"UNSUPPORTED_STATEMENT:{symbol}:{statement.lineno}")
                continue
            site = (state["namespace"], symbol, tuple(state["context"]),
                    anchor["source_path"], expression.lineno, expression.col_offset)
            if site not in finite:
                reasons.append(f"UNCHECKED_CALLSITE:{symbol}:{expression.lineno}")
    return sorted(set(reasons))


def _audit_method_checked(query: MethodQuery, raw: dict, envelopes: dict,
                          projections: dict[str, dict], binding: dict,
                          graph: dict) -> dict:
    """Recompute C--E from source; never read a reference label or candidate flag."""
    query.validate()
    if not verify_envelopes(query, raw, envelopes):
        raise ValueError("AUDIT_ENVELOPE_REPLAY_DRIFT")
    if not verify_binding(query, raw, projections, binding):
        raise ValueError("AUDIT_BINDING_REPLAY_DRIFT")
    if not verify_context_graph(query, raw, envelopes, binding, graph):
        raise ValueError("AUDIT_GRAPH_REPLAY_DRIFT")
    outcomes = []
    for target in query.vf_symbols:
        path = graph["candidate_paths"][target]
        if target in query.root_symbols and target in _index(query):
            outcomes.append({"target": target, "verdict": "REACHABLE",
                             "reasons": [], "witness_fact_ids": [],
                             "proof_sha256": digest({"query": query.identity,
                                                     "root_anchor": target,
                                                     "graph": digest(graph)})})
            continue
        if path and _witness_valid(query, raw, graph, path):
            outcomes.append({"target": target, "verdict": "REACHABLE",
                             "reasons": [], "witness_fact_ids": path,
                             "proof_sha256": digest({"query": query.identity,
                                                     "graph": digest(graph),
                                                     "target": target,
                                                     "path": path})})
            continue
        reasons = _source_closure_reasons(query, raw, envelopes, binding, graph,
                                          target)
        if path:
            reasons.append("WITNESS_REPLAY_FAILED")
        if reasons:
            outcomes.append({"target": target, "verdict": "UNKNOWN",
                             "reasons": sorted(set(reasons)),
                             "witness_fact_ids": [], "proof_sha256": None})
        else:
            outcomes.append({"target": target,
                             "verdict": "UNREACHABLE_UNDER_MODEL",
                             "reasons": [], "witness_fact_ids": [],
                             "proof_sha256": digest({"query": query.identity,
                                                     "graph": digest(graph),
                                                     "target": target,
                                                     "states": graph["states"],
                                                     "finite": sorted(finite for finite in
                                                                      (row["callsite_id"] for row in
                                                                       envelopes["envelopes"]
                                                                       if row["kind"] == "FINITE"))})})
    verdict = aggregate_target_outcomes(outcomes)
    return {"schema": SCHEMA, "query_identity": query.identity,
            "graph_identity": digest(graph), "verdict": verdict,
            "target_outcomes": outcomes,
            "reasons": sorted({reason for row in outcomes for reason in row["reasons"]})
            if verdict == "UNKNOWN" else [],
            "proof_sha256": digest(outcomes) if verdict != "UNKNOWN" else None,
            "oracle_accessed": False}


def audit_method(query: MethodQuery, raw: dict, envelopes: dict,
                 projections: dict[str, dict], binding: dict, graph: dict) -> dict:
    """Turn every failed replay gate into an explicit non-decisive result."""
    try:
        return _audit_method_checked(query, raw, envelopes, projections,
                                     binding, graph)
    except (ValueError, KeyError, TypeError, FileNotFoundError,
            SyntaxError) as exc:
        return {"schema": SCHEMA, "query_identity": query.identity,
                "graph_identity": digest(graph), "verdict": "UNKNOWN",
                "target_outcomes": [
                    {"target": target, "verdict": "UNKNOWN",
                     "reasons": [f"AUDIT_REPLAY_FAILED:{type(exc).__name__}:{exc}"],
                     "witness_fact_ids": [], "proof_sha256": None}
                    for target in query.vf_symbols],
                "reasons": [f"AUDIT_REPLAY_FAILED:{type(exc).__name__}:{exc}"],
                "proof_sha256": None, "oracle_accessed": False}
