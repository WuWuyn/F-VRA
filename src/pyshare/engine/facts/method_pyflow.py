"""All-root PyFlow observations with explicit source and root provenance.

The pinned engine has a single entry file. We run it once per reviewed root,
then union only source-backed observations. Separate runs never imply that a
cross-namespace call or an unobserved target has been resolved.
"""

from __future__ import annotations

import ast
from pathlib import Path

from pyshare.engine.facts.method_query import MethodQuery
from pyshare.engine.facts.pyflow_raw_adapter import (
    SolverBudget, produce_raw_facts, selected_source_identity,
)
from pyshare.engine.facts.source_inventory import QueryInput, build_inventory, digest


SCHEMA = "pyshare.reachability.pyflow_facts.2"


def produce_all_root_facts(query: MethodQuery, *, repo: Path) -> dict:
    query.validate()
    if selected_source_identity(repo) != query.pyflow_identity:
        raise ValueError("METHOD_PYFLOW_IDENTITY_DRIFT")
    budget = SolverBudget(
        max_seconds=float(query.limits["wall_seconds"]),
        max_iterations=int(query.limits["max_iterations"]),
        max_values_per_binding=int(query.limits["max_values_per_binding"]),
        max_contexts_per_scope=int(query.limits["max_contexts_per_scope"]),
    )
    entries = []
    roots = []
    transitions = []
    callsites = []
    context_coverage = []
    frontiers = []
    coverage = []
    for symbol in query.root_symbols:
        matching = [source for source in query.sources
                    if source.role == "application"
                    and (not source.import_prefix or symbol == source.import_prefix
                         or symbol.startswith(source.import_prefix + "."))]
        if len(matching) != 1:
            roots.append({"symbol": symbol, "seeded": False, "visited": False,
                          "covered": False, "reason": "ROOT_NAMESPACE_AMBIGUOUS"})
            frontiers.append({"kind": "root_namespace_ambiguous", "root": symbol})
            continue
        source = matching[0]
        v1 = QueryInput(
            digest({"source": source.source_identity, "namespace": source.name,
                    "root": symbol, "model": query.model_id,
                    "pyflow": query.pyflow_identity, "limits": query.limits}),
            (source.as_v1_root(),),
            (symbol,), symbol, query.model_id,
        )
        inventory = build_inventory(v1)
        if inventory.disposition != "ELIGIBLE":
            roots.append({"symbol": symbol, "namespace": source.name,
                          "seeded": False, "visited": False, "covered": False,
                          "reason": ";".join(inventory.reasons)})
            frontiers.extend({"kind": "root_unresolved", "root": symbol,
                              "reason": reason} for reason in inventory.reasons)
            continue
        raw = produce_raw_facts(v1, inventory, repo=repo, budget=budget)
        entries.append({"root": symbol, "namespace": source.name,
                        "v1_query_identity": v1.identity,
                        "raw_identity": digest(raw), "solver": raw["solver"],
                        "function_context_analyses": len(raw["analyzed_scope_contexts"])})
        visited = any(row["scope"] == symbol for row in raw["analyzed_scope_contexts"])
        roots.append({"symbol": symbol, "namespace": source.name,
                      "source_identity": source.source_identity,
                      "seeded": True, "visited": visited, "covered": False,
                      "reason": "TARGET_ENVELOPE_UNCHECKED" if visited else "ROOT_UNVISITED"})
        for row in raw["transitions"]:
            enriched = {**row, "namespace": source.name,
                        "root": symbol,
                        "source_path": f"{source.name}/{row['source_path']}"
                        if row.get("source_path") else None,
                        "callsite_id": f"{source.name}/{row['callsite_id']}",
                        "parent_pyflow_fact_id": row["source_fact_id"],
                        "parent_raw_identity": digest(raw),
                        "origin": "pinned_pyflow"}
            enriched["source_fact_id"] = digest({
                "namespace": source.name, "root": symbol,
                "parent": row["source_fact_id"], "raw": digest(raw),
            })
            transitions.append(enriched)
        for row in raw["callsites"]:
            site_frontiers = [item["kind"] for item in raw["unresolved_frontier"]
                              if item.get("callsite_id") == row["callsite_id"]]
            if not row["possible_targets_complete"]:
                site_frontiers.append("target_envelope_unchecked")
            loaded = any(item["path"] == row["source_path"] and item["loaded"]
                         for item in raw["coverage"])
            visit = any(item["scope"] == row["caller"]
                        and item["context"] == row["caller_context"]
                        for item in raw["analyzed_scope_contexts"])
            context_coverage.append({
                "namespace": source.name, "root": symbol,
                "callsite_id": f"{source.name}/{row['callsite_id']}",
                "caller": row["caller"], "context": row["caller_context"],
                "loaded": loaded, "seeded": row["caller"] == symbol,
                "visited": visit, "covered": False,
                "unresolved": sorted(set(site_frontiers)),
            })
            callsites.append({**row, "namespace": source.name,
                              "root": symbol,
                              "source_path": f"{source.name}/{row['source_path']}"
                              if row.get("source_path") else None,
                              "callsite_id": f"{source.name}/{row['callsite_id']}",
                              "target_envelope": "TOP"})
        for row in raw["unresolved_frontier"]:
            kind = row["kind"]
            callee = row.get("callee", "")
            if kind == "body_missing" and any(
                    dep.role == "dependency" and
                    (callee == dep.import_prefix or
                     callee.startswith(dep.import_prefix + "."))
                    for dep in query.sources):
                kind = "dependency_body_missing"
            frontiers.append({**row, "namespace": source.name,
                              "kind": kind,
                              "root": symbol,
                              "callsite_id": f"{source.name}/{row['callsite_id']}"
                              if row.get("callsite_id") else None})
        for row in raw["coverage"]:
            coverage.append({**row, "namespace": source.name,
                             "root": symbol,
                             "source_path": f"{source.name}/{row['path']}"})
            if not row["loaded"]:
                continue
            source_file = Path(source.path) / row["path"]
            tree = ast.parse(source_file.read_bytes(), filename=str(source_file))
            for node in ast.walk(tree):
                imports = []
                if isinstance(node, ast.Import):
                    imports = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0:
                    imports = [node.module] if node.module else []
                for name in imports:
                    for dependency in query.sources:
                        if dependency.role != "dependency" or not (
                                name == dependency.import_prefix or
                                name.startswith(dependency.import_prefix + ".")):
                            continue
                        relative = name[len(dependency.import_prefix):].lstrip(".")
                        stem = Path(dependency.path).joinpath(*relative.split(".")) if relative else Path(dependency.path)
                        body_exists = (stem.with_suffix(".py").is_file()
                                       or (stem / "__init__.py").is_file())
                        frontiers.append({
                            "kind": "dependency_body_unloaded" if body_exists
                            else "dependency_body_missing",
                            "namespace": source.name, "root": symbol,
                            "source_path": f"{source.name}/{row['path']}",
                            "line": node.lineno, "imported_module": name,
                            "dependency_namespace": dependency.name,
                            "dependency_source_identity": dependency.source_identity,
                        })
    return {
        "schema": SCHEMA, "query_identity": query.identity,
        "source_identity": digest({row.name: row.source_identity for row in query.sources}),
        "selected_source_identity": query.pyflow_identity,
        "root_runs": entries, "root_coverage": roots,
        "transitions": sorted(transitions, key=lambda row: row["source_fact_id"]),
        "callsites": sorted(callsites, key=lambda row: (row["root"], row["callsite_id"])),
        "context_coverage": sorted(context_coverage,
                                   key=lambda row: (row["root"], row["callsite_id"])),
        "coverage": sorted(coverage, key=lambda row: (row["root"], row["source_path"])),
        "unresolved_frontier": frontiers,
        "complete": len(entries) == len(query.root_symbols)
        and all(row["visited"] for row in roots)
        and all(row["solver"]["converged"] for row in entries),
    }
