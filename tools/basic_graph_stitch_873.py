"""Conservative, context-insensitive composition of already published call facts.

Only a source-verified package fact with an exact analyzed scope may extend a
call into that package. Native import aliases and module bindings provide
separate, provenance-marked export bridges.
"""

from __future__ import annotations

import ast
from collections import defaultdict, deque
from functools import lru_cache
import hashlib
import json
from pathlib import Path

from pyshare.engine.facts.pyflow_native_validation import validate_relation


def digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def node(owner: str, symbol: str) -> str:
    return f"{owner}|{symbol}"


def package_owner(name: str, version: str) -> str:
    return f"package:{name}@{version}"


def analyzed_scopes(raw: dict, *, package: bool) -> set[str]:
    section = raw.get("pre_projection", raw) if package else raw
    return {row["scope"] for row in section.get("analyzed_scope_contexts", [])}


@lru_cache(maxsize=2048)
def _verified_calls(path: Path, expected_sha256: str) -> tuple[ast.Call, ...]:
    source = path.read_bytes()
    if hashlib.sha256(source).hexdigest() != expected_sha256:
        return ()
    try:
        return tuple(node for node in ast.walk(ast.parse(source.decode("utf-8")))
                     if isinstance(node, ast.Call))
    except (SyntaxError, UnicodeError):
        return ()


def _abstract_candidates(raw: dict, transition: dict, source_root: Path | None,
                         *, package: bool) -> list[tuple[str, dict]]:
    """Resolve only values already serialized by PyFlow at an exact callsite."""
    if source_root is None or "[unknown_callable]" not in transition.get("callee", ""):
        return []
    relative = transition.get("source_path")
    line, column = transition.get("line"), transition.get("column")
    source_hashes = {row["path"]: row["sha256"] for row in raw.get("source_files", [])}
    if (not relative or relative not in source_hashes or not isinstance(line, int)
            or not isinstance(column, int) or column < 0):
        return []
    path = source_root / relative
    if not path.is_file():
        return []
    calls = [node for node in _verified_calls(path, source_hashes[relative])
             if node.lineno == line and node.col_offset == column]
    if len(calls) != 1:
        return []
    func = calls[0].func
    if isinstance(func, ast.Name):
        name, member = func.id, None
    elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        name, member = func.value.id, func.attr
    else:
        return []
    section = raw.get("pre_projection", raw) if package else raw
    values: list[tuple[str, dict]] = []
    for row in section.get("scope_inputs", []):
        if row.get("scope") == transition["caller"]:
            for value in row.get("parameters", {}).get(name, []):
                values.append((value, {"fact_kind": "scope_input", "fact": row}))
    bindings = raw.get("solver_package_state", {}).get("module_bindings", []) if package else [
        {"module": module, "name": name, "values": names.get(name, [])}
        for module, names in raw.get("module_bindings", {}).items()
        if name in names and transition["caller"].startswith(module + ".")]
    for row in bindings:
        if row.get("name") == name and transition["caller"].startswith(row.get("module", "") + "."):
            for value in row.get("values", []):
                values.append((value, {"fact_kind": "module_binding", "fact": row}))
    found: dict[str, dict] = {}
    for value, provenance in values:
        kind, _, symbol = value.partition(":")
        if kind == "func" and member is None:
            target = symbol
        elif kind == "bound_method" and member is None:
            target = symbol.partition("|")[0]
        elif kind in {"instance", "class", "module"} and member:
            target = symbol + "." + member
        else:
            continue
        if target and not target.startswith(("<dynamic>", "__pyshare_symbolic__")):
            found[target] = {"abstract_value": value, **provenance}
    return sorted(found.items())


def _native_export_bridges(raw: dict, body: set[str], source_root: Path | None,
                           source_hashes: dict[str, str]) -> list[dict]:
    """Project exact, source-backed PyFlow export bindings as graph bridges."""
    if source_root is None:
        return []
    bridges: list[dict] = []
    native_bindings = raw.get("solver_package_state", {}).get("module_bindings", [])
    for relation in raw.get("package_boundary_relations", []):
        if relation.get("kind") != "import_alias":
            continue
        valid, _ = validate_relation(relation, raw, source_hashes, source_root)
        values = relation.get("solver_fact", {}).get("values", [])
        if not valid or len(values) != 1 or not values[0].startswith("func:"):
            continue
        bridges.append({"caller": relation["owner"] + "." + relation["formal"],
                        "callee": values[0][5:], "callsite_id": None,
                        "source_fact_id": relation["native_fact_id"],
                        "source_path": relation["source_path"],
                        "source_sha256": relation["source_sha256"],
                        "binding_rule": "PYFLOW_PACKAGE_ALIAS",
                        "binding_provenance": {"native_fact_kind": relation["native_fact_kind"],
                                               "solver_fact": relation["solver_fact"]},
                        "possible_targets_complete": False})
    defined_callers = {row.get("caller") for row in raw.get("transitions", [])}
    for binding in native_bindings:
        values = binding.get("values", [])
        if len(values) != 1 or not values[0].startswith("bound_method:"):
            continue
        method, separator, receiver = values[0][len("bound_method:"):].partition("|")
        if not separator or not method.startswith(receiver + "."):
            continue
        if method not in body or method not in defined_callers:
            continue
        module, public = binding.get("module"), binding.get("name")
        if not module or not public:
            continue
        prefix = module.replace(".", "/")
        source_path = next((path for path in (prefix + "/__init__.py", prefix + ".py")
                            if path in source_hashes), None)
        if source_path is None:
            continue
        path = source_root / source_path
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != source_hashes[source_path]:
            continue
        bridges.append({"caller": module + "." + public, "callee": method,
                        "callsite_id": None,
                        "source_fact_id": digest({"native_module_binding": binding,
                                                  "source_sha256": source_hashes[source_path]}),
                        "source_path": source_path,
                        "source_sha256": source_hashes[source_path],
                        "binding_rule": "PYFLOW_PACKAGE_MODULE_BINDING",
                        "binding_provenance": {"native_fact_kind": "pyflow_module_bound_method_binding",
                                               "solver_fact": binding},
                        "possible_targets_complete": False})
    return bridges


def compose(*, project_id: str, application_roots: list[str],
            dependency_roots: list[dict], application_facts: list[dict],
            packages: dict[str, dict], missing_packages: dict[str, str],
            application_source_root: Path | None = None) -> dict:
    """Project fixed facts; add only source-bound abstract-value candidates."""
    scopes: dict[str, set[str]] = {"application": set()}
    facts: dict[str, list[dict]] = {"application": []}
    frontiers: list[dict] = []
    symbolic: list[tuple[str, dict, dict]] = []
    body_missing_sites: set[tuple[str, str | None, str | None]] = set()
    for raw in application_facts:
        scopes["application"].update(analyzed_scopes(raw, package=False))
        facts["application"].extend(raw["transitions"])
        symbolic.extend(("application", transition, {"raw": raw,
                         "root": application_source_root, "package": False})
                        for transition in raw["transitions"]
                        if "[unknown_callable]" in transition.get("callee", ""))
        frontiers.extend({"owner": "application", "reason": "PYFLOW_FRONTIER", **row}
                         for row in raw["unresolved_frontier"])
        body_missing_sites.update(("application", row.get("callsite_id"), row.get("callee"))
                                  for row in raw["unresolved_frontier"]
                                  if (row.get("kind") or row.get("reason")) == "body_missing")

    package_scopes: dict[str, set[str]] = {}
    package_exports: dict[str, set[str]] = {}
    for name, item in sorted(packages.items()):
        owner = package_owner(name, item["version"])
        body = analyzed_scopes(item["raw"], package=True)
        if not body:
            raise ValueError(f"PACKAGE_ANALYZED_SCOPES_MISSING:{project_id}:{name}")
        source_hashes = item["source_files"]
        bridges = item.get("_native_export_bridges")
        if bridges is None:
            bridges = _native_export_bridges(item["raw"], body,
                                              item.get("source_root"), source_hashes)
            item["_native_export_bridges"] = bridges
        exports = {row["caller"] for row in bridges}
        scopes[owner] = body | exports
        package_scopes[name] = body
        package_exports[name] = exports
        facts[owner] = list(item["raw"]["transitions"]) + bridges
        symbolic.extend((owner, transition, {"raw": item["raw"],
                         "root": item.get("source_root"), "package": True})
                        for transition in item["raw"]["transitions"]
                        if "[unknown_callable]" in transition.get("callee", ""))
        frontiers.extend({"owner": owner, "reason": "PYFLOW_FRONTIER", **row}
                         for row in item["raw"]["unresolved_frontier"])
        body_missing_sites.update((owner, row.get("callsite_id"), row.get("callee"))
                                  for row in item["raw"]["unresolved_frontier"]
                                  if (row.get("kind") or row.get("reason")) == "body_missing")

    by_symbol: dict[str, list[str]] = defaultdict(list)
    for name, body in package_scopes.items():
        item = packages[name]
        owner = package_owner(name, item["version"])
        roots = set(item["import_roots"])
        for symbol in body | package_exports[name]:
            if symbol.split(".", 1)[0] in roots:
                by_symbol[symbol].append(owner)

    edges: dict[str, dict] = {}
    unresolved: list[dict] = list(frontiers)
    candidate_count = 0
    body_missing_stitched = 0
    for owner, transition, payload in symbolic:
        if transition["caller"] not in scopes[owner]:
            continue
        for target, provenance in _abstract_candidates(
                payload["raw"], transition, payload["root"], package=payload["package"]):
            candidate_count += 1
            facts[owner].append({**transition, "callee": target,
                                 "source_fact_id": digest({"unknown": transition.get("source_fact_id"),
                                                           "target": target, "provenance": provenance}),
                                 "candidate_rule": "EXACT_PYFLOW_ABSTRACT_VALUE",
                                 "candidate_provenance": provenance,
                                 "possible_targets_complete": False})
    for owner, transitions in facts.items():
        for transition in transitions:
            caller, callee = transition.get("caller"), transition.get("callee")
            if not caller or not callee:
                unresolved.append({"owner": owner, "reason": "MALFORMED_TRANSITION",
                                   "transition": transition})
                continue
            call = {"owner": owner, "caller": caller, "callee": callee,
                    "callsite_id": transition.get("callsite_id"),
                    "source_fact_id": transition.get("source_fact_id") or digest(transition),
                    "source_path": transition.get("source_path"),
                    "source_sha256": transition.get("source_sha256")}
            if caller not in scopes[owner]:
                unresolved.append({**call, "reason": "CALLER_BODY_NOT_ANALYZED"})
                continue
            if transition.get("possible_targets_complete") is False:
                unresolved.append({**call, "reason": "INCOMPLETE_TARGET_SET"})
            if callee.startswith(("<dynamic>", "__pyshare_symbolic__")):
                unresolved.append({**call, "reason": "DYNAMIC_TARGET"})
                continue
            if callee in scopes[owner]:
                target_owner, rule = owner, "SAME_ARTIFACT_ANALYZED_SCOPE"
            else:
                candidates = sorted(set(by_symbol.get(callee, ())) - {owner})
                if len(candidates) == 1:
                    target_owner, rule = candidates[0], "EXACT_PACKAGE_ANALYZED_SCOPE"
                else:
                    root = callee.split(".", 1)[0]
                    demanded = [name for name, item in packages.items()
                                if root in item["import_roots"]]
                    if len(candidates) > 1:
                        reason = "AMBIGUOUS_PACKAGE_DEFINITION"
                    elif any(root in item["import_roots"] for item in
                             missing_packages.values() if isinstance(item, dict)):
                        reason = "PACKAGE_GRAPH_MISSING"
                    elif demanded:
                        reason = "TARGET_BODY_NOT_ANALYZED"
                    else:
                        reason = "TARGET_OUTSIDE_VERIFIED_FACTS"
                    unresolved.append({**call, "reason": reason,
                                       "candidate_owners": candidates})
                    continue
            edge = {**call, "caller_node": node(owner, caller),
                    "callee_node": node(target_owner, callee),
                    "target_owner": target_owner, "matching_rule": rule,
                    "caller_context": transition.get("caller_context"),
                    "callee_context": transition.get("callee_context"),
                    "possible_targets_complete": transition.get("possible_targets_complete")}
            if transition.get("candidate_rule"):
                edge["candidate_rule"] = transition["candidate_rule"]
                edge["candidate_provenance"] = transition["candidate_provenance"]
            if transition.get("binding_rule"):
                edge["binding_rule"] = transition["binding_rule"]
                edge["binding_provenance"] = transition["binding_provenance"]
            if (owner, transition.get("callsite_id"), callee) in body_missing_sites:
                edge["body_missing_stitched"] = True
                body_missing_stitched += 1
            edge["edge_id"] = digest(edge)
            edges[edge["edge_id"]] = edge

    roots = []
    root_obligations = []
    for symbol in application_roots:
        if symbol in scopes["application"]:
            roots.append(node("application", symbol))
        else:
            root_obligations.append({"owner": "application",
                                     "reason": "ROOT_BODY_NOT_ANALYZED", "symbol": symbol})
    for entry in dependency_roots:
        name, symbol = entry["distribution"], entry["handler_symbol"]
        item = packages.get(name)
        if item and symbol in package_scopes[name]:
            roots.append(node(package_owner(name, item["version"]), symbol))
        else:
            root_obligations.append({"owner": f"package:{name}",
                                     "reason": "DEPENDENCY_ROOT_BODY_UNAVAILABLE",
                                     "symbol": symbol})

    unresolved.extend(root_obligations)
    adjacency: dict[str, list[dict]] = defaultdict(list)
    for edge in edges.values():
        adjacency[edge["caller_node"]].append(edge)
    reached = set(roots)
    queue = deque(roots)
    reached_edges = set()
    while queue:
        for edge in adjacency.get(queue.popleft(), ()):
            reached_edges.add(edge["edge_id"])
            if edge["callee_node"] not in reached:
                reached.add(edge["callee_node"])
                queue.append(edge["callee_node"])

    definitions = {"application": sorted(scopes["application"])}
    definitions.update({package_owner(name, packages[name]["version"]): sorted(body)
                        for name, body in package_scopes.items()})
    return {"schema": "pyshare.reachability.basic_source_aware_graph.1",
            "project_id": project_id, "roots": sorted(set(roots)),
            "root_obligations": root_obligations,
            "reachable_nodes": sorted(reached),
            "reachable_edge_ids": sorted(reached_edges),
            "reachable_cross_package_edges": sum(
                edges[key]["matching_rule"] == "EXACT_PACKAGE_ANALYZED_SCOPE"
                for key in reached_edges),
            "reachable_unresolved_records": sum(
                bool(row.get("caller")) and
                node(row["owner"], row["caller"]) in reached
                for row in unresolved),
            "abstract_candidate_count": candidate_count,
            "body_missing_stitched_edges": body_missing_stitched,
            "definitions": definitions,
            "edges": [edges[key] for key in sorted(edges)],
            "unresolved": unresolved, "missing_packages": missing_packages,
            "negative_closure_claimed": False}


def witness(graph: dict, target_nodes: set[str]) -> dict | None:
    adjacency: dict[str, list[dict]] = defaultdict(list)
    for edge in graph["edges"]:
        adjacency[edge["caller_node"]].append(edge)
    seen = set(graph["roots"])
    parent: dict[str, tuple[str, dict]] = {}
    queue = deque(graph["roots"])
    while queue:
        current = queue.popleft()
        if current in target_nodes:
            path = []
            while current in parent:
                previous, edge = parent[current]
                path.append(edge)
                current = previous
            return {"root_node": current, "edges": list(reversed(path))}
        for edge in sorted(adjacency.get(current, ()), key=lambda item: item["edge_id"]):
            successor = edge["callee_node"]
            if successor not in seen:
                seen.add(successor)
                parent[successor] = current, edge
                queue.append(successor)
    return None
