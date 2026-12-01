"""Namespaced, replayable package-boundary facts from selected PyFlow state."""

from __future__ import annotations

import ast
from pathlib import Path

from pyshare.engine.facts.method_query import MethodSource, source_identity
from pyshare.engine.facts.pyflow_native_validation import validate_relation
from pyshare.engine.facts.source_inventory import digest, file_sha


SCHEMA = "pyshare.reachability.package_projection.2"


def _module(prefix: str, relative: str) -> str:
    parts = list(Path(relative).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(part for part in (prefix, *parts) if part)


def _call_owner(call: ast.Call, module: str,
                parents: dict[ast.AST, ast.AST]) -> str | None:
    scopes = []
    node: ast.AST = call
    while node in parents:
        node = parents[node]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            scopes.append(node.name)
    return ".".join((module, *reversed(scopes))) if scopes else None


def project_package_boundaries(source: MethodSource, raw: dict) -> dict:
    source.validate()
    if source.role != "dependency" or raw.get("adapter_id") != "PF-P1-SYMBOLIC-3":
        raise ValueError("PACKAGE_PROJECTION_INPUT_INVALID")
    base = Path(source.path).resolve()
    expected = {path.relative_to(base).as_posix(): file_sha(path)
                for path in sorted(base.rglob("*.py"))}
    observed = {row["path"]: row["sha256"] for row in raw.get("source_files", [])}
    if expected != observed or source_identity(base) != source.source_identity:
        raise ValueError("PACKAGE_PROJECTION_SOURCE_DRIFT")
    relations = []
    frontiers = []
    internal_calls = []
    trees = {relative: ast.parse((base / relative).read_bytes(),
                                 filename=relative) for relative in expected}
    source_symbols = set()
    call_owners: dict[str, dict[tuple[int, int], list[str | None]]] = {}
    def collect(body: list[ast.stmt], module: str,
                scope: tuple[str, ...] = ()) -> None:
        for node in body:
            if isinstance(node, ast.ClassDef):
                collect(node.body, module, (*scope, node.name))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                source_symbols.add(".".join((module, *scope, node.name)))
                collect(node.body, module, (*scope, node.name))
    for relative, tree in trees.items():
        module = _module(source.import_prefix, relative)
        collect(tree.body, module)
        parents = {child: parent for parent in ast.walk(tree)
                   for child in ast.iter_child_nodes(parent)}
        sites: dict[tuple[int, int], list[str | None]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                sites.setdefault((node.lineno, node.col_offset), []).append(
                    _call_owner(node, module, parents))
        call_owners[relative] = sites

    def qualify(symbol: str) -> str | None:
        if symbol in source_symbols:
            return symbol
        raw_root = base.name
        if symbol == raw_root or symbol.startswith(raw_root + "."):
            renamed = source.import_prefix + symbol[len(raw_root):]
            if renamed in source_symbols:
                return renamed
        prefixed = f"{source.import_prefix}.{symbol}"
        return prefixed if prefixed in source_symbols else None

    raw_identity = digest(raw)
    for row in raw.get("transitions", []):
        relative = row.get("source_path")
        caller = qualify(row.get("caller", ""))
        callee = qualify(row.get("callee", ""))
        if (row.get("context_status") != "bound"
                or not row.get("binding_event")
                or not row.get("bound_callee_context")
                or relative not in expected
                or row.get("source_sha256") != expected[relative]
                or caller is None or callee is None):
            continue
        owners = call_owners[relative].get((row.get("line"),
                                           row.get("column")), [])
        if owners != [caller]:
            continue
        parent = digest(row)
        internal_calls.append({
            "namespace": source.name, "caller": caller,
            "callee": callee,
            "caller_context": row["caller_context"],
            "callee_context": row["bound_callee_context"],
            "source_path": f"{source.name}/{relative}",
            "source_sha256": row["source_sha256"],
            "line": row["line"], "column": row["column"],
            "parent_pyflow_transition_sha256": parent,
            "parent_raw_identity": raw_identity,
            "source_fact_id": digest({"namespace": source.name,
                                      "source_identity": source.source_identity,
                                      "transition": parent}),
        })
    for row in raw.get("package_boundary_relations", []):
        valid, reason = validate_relation(row, raw, expected, base)
        if not valid:
            frontiers.append({"kind": "package_relation_unverified",
                              "namespace": source.name, "reason": reason,
                              "source_path": f"{source.name}/{row.get('source_path', '')}",
                              "native_fact_id": row.get("native_fact_id")})
            continue
        owner = row["owner"]
        raw_root = base.name
        if owner == raw_root or owner.startswith(raw_root + "."):
            owner = source.import_prefix + owner[len(raw_root):]
        elif source.import_prefix and not (owner == source.import_prefix
                                            or owner.startswith(source.import_prefix + ".")):
            owner = f"{source.import_prefix}.{owner}"
        relations.append({
            **row, "namespace": source.name,
            "owner_symbol": owner,
            "source_path": f"{source.name}/{row['source_path']}",
            "parent_pyflow_fact_id": row["native_fact_id"],
            "parent_raw_identity": digest(raw),
            "source_fact_id": digest({"namespace": source.name,
                                      "source_identity": source.source_identity,
                                      "native_fact_id": row["native_fact_id"],
                                      "source_sha256": row["source_sha256"]}),
        })
    modules = {_module(source.import_prefix, relative): relative
               for relative in expected}
    for fact in raw.get("solver_package_state", {}).get("module_bindings", []):
        module = fact.get("module", "")
        if module == base.name or module.startswith(base.name + "."):
            owner = source.import_prefix + module[len(base.name):]
        else:
            owner = module
        relative = modules.get(owner)
        values = fact.get("values", [])
        if relative is None or len(values) != 1:
            continue
        value = values[0]
        if value.startswith("func:"):
            target = value.removeprefix("func:")
        elif value.startswith("bound_method:"):
            target = value.removeprefix("bound_method:").split("|", 1)[0]
        else:
            continue
        target = qualify(target)
        if target is None:
            continue
        name = fact.get("name")
        matching = [node for node in trees[relative].body
                    if (isinstance(node, (ast.Import, ast.ImportFrom))
                        and any((alias.asname or alias.name.split(".")[0]) == name
                                for alias in node.names))
                    or (isinstance(node, (ast.Assign, ast.AnnAssign))
                        and any(isinstance(child, ast.Name) and child.id == name
                                and isinstance(child.ctx, ast.Store)
                                for child in ast.walk(node)))]
        if len(matching) != 1:
            continue
        source_sha = expected[relative]
        parent = digest(fact)
        relations.append({
            "kind": "module_callable_binding", "namespace": source.name,
            "owner_symbol": owner, "formal": name,
            "target_symbol": target,
            "solver_fact": fact,
            "native_fact_kind": "pyflow_module_binding",
            "parent_pyflow_fact_id": parent,
            "parent_raw_identity": raw_identity,
            "source_path": f"{source.name}/{relative}",
            "source_sha256": source_sha,
            "line": matching[0].lineno,
            "source_fact_id": digest({"namespace": source.name,
                                      "source_identity": source.source_identity,
                                      "module_binding": parent,
                                      "source_sha256": source_sha}),
        })
    for row in (*raw.get("package_boundary_frontiers", []),
                *raw.get("unresolved_frontier", [])):
        relative = row.get("source_path")
        frontiers.append({**row, "namespace": source.name,
                          "kind": row.get("reason", "unresolved"),
                          "source_path": f"{source.name}/{relative}" if relative else None})
    represented = {(row.get("source_path"), row.get("line"), row.get("column"))
                   for row in relations + frontiers}
    represented.update((f"{source.name}/{row.get('source_path')}",
                        row.get("line"), row.get("column"))
                       for row in raw.get("transitions", []))
    for relative, sha in expected.items():
        tree = trees[relative]
        for call in (node for node in ast.walk(tree) if isinstance(node, ast.Call)):
            key = (f"{source.name}/{relative}", call.lineno, call.col_offset)
            if key not in represented:
                frontiers.append({"kind": "package_call_unmatched",
                                  "namespace": source.name,
                                  "source_path": key[0], "source_sha256": sha,
                                  "line": call.lineno, "column": call.col_offset})
    return {"schema": SCHEMA, "namespace": source.name,
            "source_identity": source.source_identity,
            "raw_identity": raw_identity,
            "relations": sorted(relations, key=lambda row: row["source_fact_id"]),
            "internal_calls": sorted(internal_calls,
                                     key=lambda row: row["source_fact_id"]),
            "frontiers": frontiers,
            "solver_converged": raw.get("converged") is True}


def verify_package_projection(source: MethodSource, raw: dict, claimed: dict) -> bool:
    return project_package_boundaries(source, raw) == claimed
