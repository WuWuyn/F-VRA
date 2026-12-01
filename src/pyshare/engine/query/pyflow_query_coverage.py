"""Query-scoped root/frontier obligations; never approves a negative verdict."""

from __future__ import annotations

import ast
from collections import defaultdict, deque
from pathlib import Path

from pyshare.engine.composition.pyflow_incremental_bind import digest, file_hash


UNKNOWN_INFLUENCE = "POSSIBLY_RELEVANT_OR_UNKNOWN"
IRRELEVANT = "PROVEN_IRRELEVANT"


def _module_for_path(path: str, loaded: set[str]) -> tuple[str | None, str]:
    module = ".".join(Path(path).with_suffix("").parts)
    if module.endswith(".__init__"):
        module = module.removesuffix(".__init__")
    matches = [name for name in loaded if module == name or module.endswith("." + name)]
    if not matches:
        return None, "MISSING_LOADED_MODULE"
    longest = max(len(name) for name in matches)
    winners = [name for name in matches if len(name) == longest]
    if len(winners) != 1:
        return None, "AMBIGUOUS_MODULE_NAMESPACE"
    # Multiple loaded modules may refer to suffixes of one source; without
    # a path-to-module map we must not silently select a shorter alias.
    if len(matches) > 1:
        return None, "AMBIGUOUS_MODULE_NAMESPACE"
    return winners[0], "SOURCE_PATH_SUFFIX_MATCH"


def root_ledger(p0: dict, p5b: dict, raw: dict, source_root: Path) -> dict:
    manifest = {row["path"]: row["sha256"] for row in raw["source_files"]}
    loaded = set(raw["modules_loaded"])
    analyzed = {row["scope"] for row in raw["pre_projection"]["analyzed_scope_contexts"]}
    transition_paths = {row["source_path"] for row in raw["transitions"]}
    seeded_anchors = {(row["canonical"], row["function_path"], row["function_line"],
                       row["function_sha256"], row["evidence_path"],
                       row["evidence_line"], row["evidence_sha256"])
                      for row in p5b["cli_roots"]}
    rows = []
    for root in p0["roots"]:
        source_path = root["source_path"]
        path = source_root / source_path
        evidence = source_root / root["evidence_path"]
        validated = bool(
            manifest.get(source_path) == root["function_sha256"]
            and manifest.get(root["evidence_path"]) == root["actual_evidence_sha256"]
            and path.is_file() and evidence.is_file()
            and file_hash(path) == root["function_sha256"]
            and file_hash(evidence) == root["actual_evidence_sha256"]
            and any(isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                    and node.lineno == root["actual_function_line"]
                    and node.name == root["qualified_name"].rsplit(".", 1)[-1]
                    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))))
        anchor = (root["qualified_name"], source_path, root["actual_function_line"],
                  root["function_sha256"], root["evidence_path"], root["evidence_line"],
                  root["actual_evidence_sha256"])
        seeded = validated and anchor in seeded_anchors
        module, namespace_proof = _module_for_path(source_path, loaded)
        canonical_module = ".".join(Path(source_path).with_suffix("").parts)
        if canonical_module.endswith(".__init__"):
            canonical_module = canonical_module.removesuffix(".__init__")
        tail = root["qualified_name"][len(canonical_module) + 1:] if (
            root["qualified_name"].startswith(canonical_module + ".")) else ""
        engine_scope = f"{module}.{tail}" if module and tail else None
        analyzed_status = bool(validated and engine_scope and engine_scope in analyzed)
        rows.append({"canonical": root["qualified_name"], "source_path": source_path,
                     "source_sha256": root["function_sha256"],
                     "function_line": root["actual_function_line"],
                     "evidence_path": root["evidence_path"],
                     "evidence_line": root["evidence_line"],
                     "evidence_sha256": root["actual_evidence_sha256"],
                     "cross_file_evidence": root["cross_file_evidence"],
                     "declared": True, "validated": validated, "seeded": seeded,
                     "analyzed": analyzed_status,
                     "unresolved": not (validated and seeded and analyzed_status),
                     "engine_scope": engine_scope,
                     "namespace_proof": namespace_proof,
                     "source_coverage": {"requested": source_path in manifest,
                                         "loaded": module is not None,
                                         "visited": ("PROVEN_CALLSITE" if source_path in transition_paths
                                                     else "UNKNOWN")}})
    return {"schema_version": "pyshare.p3h.root_ledger.1",
            "project_id": p0["project_id"], "profile": p5b["profile"],
            "source_manifest_identity": digest(raw["source_files"]),
            "rows": rows,
            "counts": {key: sum(bool(row[key]) for row in rows)
                       for key in ("declared", "validated", "seeded", "analyzed", "unresolved")},
            "source_counts": {"requested_files": len(manifest),
                              "loaded_module_names": len(loaded),
                              "files_with_observed_callsite": len(transition_paths),
                              "visited_file_coverage": "UNKNOWN"}}


def normalize_frontiers(raw: dict) -> dict:
    manifest = {row["path"]: row["sha256"] for row in raw["source_files"]}
    rows = []
    for index, item in enumerate(raw["unresolved_frontier"]):
        path = item.get("source_path")
        rows.append({"parent_index": index, "source_path": path,
                     "source_sha256": manifest.get(path),
                     "source_gap": path not in manifest,
                     "line": item.get("line"), "callsite_id": item.get("callsite_id"),
                     "caller_context": item.get("caller_context"),
                     "reason": item.get("reason"), "detail": item.get("detail"),
                     "observed_callee": item.get("callee"),
                     "model_support": "UNRESOLVED_OR_UNSUPPORTED",
                     "possible_targets": None, "envelope_complete": False,
                     "cap_provenance": None})
    caps = raw["solver_stats"]["bindings_capped"]
    return {"schema_version": "pyshare.p3h.frontier_ledger.1",
            "source_manifest_identity": digest(raw["source_files"]),
            "parent_frontier_count": len(raw["unresolved_frontier"]),
            "rows": rows,
            "aggregate_cap_obligation": {"reason": "UNLOCATED_BINDING_CAP",
                                         "count": caps, "source_path": None,
                                         "callsite_id": None, "caller_context": None,
                                         "possible_targets": None,
                                         "envelope_complete": False}}


def _reachable(starts: list[str], edges: list[list[str]]) -> set[str]:
    graph: dict[str, set[str]] = defaultdict(set)
    for caller, callee in edges:
        graph[caller].add(callee)
    seen = set(starts)
    queue = deque(starts)
    while queue:
        for neighbor in graph[queue.popleft()]:
            if neighbor not in seen:
                seen.add(neighbor)
                queue.append(neighbor)
    return seen


def classify_influence(case: dict, model_identity: str) -> dict:
    """Exclude only with a complete finite overapproximation and a cut."""
    frontier = case["frontier"]
    envelope = frontier.get("possible_targets")
    graph_identity = digest({"roots": case["roots"], "edges": case["edges"],
                             "target": case["target"]})
    envelope_identity = digest(frontier)
    base = {"model_identity": model_identity, "graph_identity": graph_identity,
            "envelope_identity": envelope_identity}
    if (not case["root_set_complete"] or not case["source_scope_complete"]
            or case["unlocated_caps"] or not frontier["envelope_complete"]
            or envelope is None):
        return {**base, "disposition": UNKNOWN_INFLUENCE,
                "reason": "INCOMPLETE_ROOT_SOURCE_CAP_OR_ENVELOPE", "cut_proof": None}
    may_edges = case["edges"] + [[frontier["caller"], target] for target in envelope]
    from_roots = _reachable(case["roots"], may_edges)
    if frontier["caller"] not in from_roots:
        cut = {"kind": "CALLER_UNREACHABLE_IN_COMPLETE_G_MAY",
               "caller": frontier["caller"], "roots": case["roots"]}
    elif all(case["target"] not in _reachable([target], may_edges)
             for target in envelope):
        cut = {"kind": "ALL_POSSIBLE_TARGETS_DISJOINT_FROM_VF",
               "possible_targets": envelope, "target": case["target"]}
    else:
        cut = None
    return {**base, "disposition": IRRELEVANT if cut else UNKNOWN_INFLUENCE,
            "reason": "COMPLETE_G_MAY_CUT" if cut else "POSSIBLE_G_MAY_PATH",
            "cut_proof": cut}


def verify_cut_proof(case: dict, result: dict, model_identity: str) -> bool:
    if result["disposition"] != IRRELEVANT or not result.get("cut_proof"):
        return False
    replay = classify_influence(case, model_identity)
    return replay == result
