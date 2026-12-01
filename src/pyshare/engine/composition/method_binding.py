"""Query-reached application/dependency binding with both source parents.

Only imports and callables justified by declared source are bound. An
ambiguous, dynamically rebound, or unsupported form remains a frontier.
"""

from __future__ import annotations

import ast
from collections import defaultdict, deque
from pathlib import Path

from pyshare.engine.facts.method_query import MethodQuery
from pyshare.engine.facts.method_cache import composition_work_key
from pyshare.engine.facts.source_inventory import digest, file_sha


SCHEMA = "pyshare.reachability.context_binding.2"
RULE_IMPORT_CALL = "DECLARED_IMPORT_CALL_1"
RULE_CALLBACK = "PACKAGE_CALLBACK_FORMAL_1"
RULE_PACKAGE_CALL = "PACKAGE_PYFLOW_CALL_1"


def _module(prefix: str, relative: str) -> str:
    parts = list(Path(relative).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(part for part in (prefix, *parts) if part)


def _index(query: MethodQuery) -> dict[str, dict]:
    symbols = {}
    for source in query.sources:
        for path in sorted(Path(source.path).rglob("*.py")):
            relative = path.relative_to(source.path).as_posix()
            module = _module(source.import_prefix, relative)
            tree = ast.parse(path.read_bytes(), filename=str(path))
            def visit(body: list[ast.stmt], scope: tuple[str, ...] = ()) -> None:
                for node in body:
                    if isinstance(node, ast.ClassDef):
                        visit(node.body, (*scope, node.name))
                    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        symbols[".".join((module, *scope, node.name))] = {
                            "namespace": source.name, "role": source.role,
                            "source_path": f"{source.name}/{relative}",
                            "source_sha256": file_sha(path), "node": node,
                            "tree": tree, "module": module, "file": path,
                        }
                        visit(node.body, (*scope, node.name))
            visit(tree.body)
    return symbols


def _imports(tree: ast.Module, symbols: dict) -> dict[str, list[tuple[str, int]]]:
    bindings: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for row in tree.body:
        if isinstance(row, ast.ImportFrom) and row.level == 0 and row.module:
            for alias in row.names:
                if alias.name != "*":
                    target = f"{row.module}.{alias.name}"
                    bindings[alias.asname or alias.name].append((target, row.lineno))
        elif isinstance(row, ast.Import):
            for alias in row.names:
                prefix = alias.asname or alias.name.split(".")[0]
                bindings[prefix].append((alias.name, row.lineno))
    return bindings


def _call_target(call: ast.Call, imports: dict, symbols: dict,
                 aliases: dict) -> tuple[str | None, int | None, dict | None]:
    candidate = None
    import_line = None
    if isinstance(call.func, ast.Name):
        rows = imports.get(call.func.id, [])
        if len(rows) == 1:
            candidate, import_line = rows[0]
    elif isinstance(call.func, ast.Attribute):
        parts = []
        cursor = call.func
        while isinstance(cursor, ast.Attribute):
            parts.append(cursor.attr)
            cursor = cursor.value
        if isinstance(cursor, ast.Name):
            rows = imports.get(cursor.id, [])
            if len(rows) == 1:
                candidate = rows[0][0] + "." + ".".join(reversed(parts))
                import_line = rows[0][1]
    if candidate in symbols:
        return candidate, import_line, None
    alias = aliases.get(candidate)
    if alias and alias[0] in symbols:
        return alias[0], import_line, alias[1]
    return None, None, None


def _state(namespace: str, symbol: str, context: tuple[str, ...]) -> tuple:
    return namespace, symbol, context


def _record(state: tuple) -> dict:
    return {"namespace": state[0], "symbol": state[1],
            "context": list(state[2])}


def _direct_calls(function: ast.FunctionDef | ast.AsyncFunctionDef):
    """Calls in an invoked body's control flow, excluding dormant nested scopes."""
    class Calls(ast.NodeVisitor):
        def __init__(self) -> None:
            self.found: list[ast.Call] = []

        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            return

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            return

        def visit_ClassDef(self, node: ast.ClassDef) -> None:
            return

        def visit_Lambda(self, node: ast.Lambda) -> None:
            return

        def visit_If(self, node: ast.If) -> None:
            self.visit(node.test)
            branches = (node.body if isinstance(node.test, ast.Constant)
                        and bool(node.test.value) else
                        node.orelse if isinstance(node.test, ast.Constant) else
                        (*node.body, *node.orelse))
            for item in branches:
                self.visit(item)

        def visit_While(self, node: ast.While) -> None:
            self.visit(node.test)
            if not (isinstance(node.test, ast.Constant)
                    and not bool(node.test.value)):
                for item in node.body:
                    self.visit(item)
            for item in node.orelse:
                self.visit(item)

        def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
            return

        def visit_Call(self, node: ast.Call) -> None:
            self.found.append(node)
            self.generic_visit(node)

    visitor = Calls()
    for statement in function.body:
        visitor.visit(statement)
    return iter(visitor.found)


def bind_reached_contexts(query: MethodQuery, raw: dict,
                          projections: dict[str, dict]) -> dict:
    query.validate()
    if raw.get("query_identity") != query.identity:
        raise ValueError("BINDING_RAW_IDENTITY_DRIFT")
    sources = {row.name: row for row in query.sources}
    for name, projection in projections.items():
        if (name not in sources or sources[name].role != "dependency"
                or projection.get("namespace") != name
                or projection.get("source_identity") != sources[name].source_identity):
            raise ValueError("BINDING_PACKAGE_IDENTITY_DRIFT")
    symbols = _index(query)
    alias_candidates: dict[str, list[tuple[str, dict]]] = defaultdict(list)
    internal_by_caller: dict[tuple, list[dict]] = defaultdict(list)
    for projection in projections.values():
        for relation in projection["relations"]:
            if relation["kind"] not in {"import_alias", "module_callable_binding"}:
                continue
            alias = relation["owner_symbol"] + "." + relation["formal"]
            if relation["kind"] == "module_callable_binding":
                target = relation["target_symbol"]
            else:
                values = relation.get("solver_fact", {}).get("values", [])
                targets = [value.removeprefix("func:") for value in values
                           if value.startswith("func:")]
                if len(targets) != 1:
                    continue
                target = targets[0]
            if target not in symbols:
                _, _, suffix = target.partition(".")
                prefix = sources[projection["namespace"]].import_prefix
                renamed = f"{prefix}.{suffix}" if suffix else prefix
                if renamed in symbols:
                    target = renamed
            alias_candidates[alias].append((target, relation))
        for call in projection.get("internal_calls", []):
            internal_by_caller[(projection["namespace"], call["caller"],
                                tuple(call["caller_context"]))].append(call)
    aliases = {
        name: min(candidates, key=lambda item: item[1]["source_fact_id"])
        for name, candidates in alias_candidates.items()
        if len({target for target, _ in candidates}) == 1
    }
    raw_by_caller: dict[tuple, list[dict]] = defaultdict(list)
    for edge in raw["transitions"]:
        raw_by_caller[(edge["namespace"], edge["caller"],
                       tuple(edge["caller_context"]))].append(edge)
    roots = []
    frontiers = []
    for name, projection in projections.items():
        frontiers.extend({"kind": "package_projection_frontier",
                          "namespace": name, "detail": row}
                         for row in projection["frontiers"])
    for symbol in query.root_symbols:
        anchor = symbols.get(symbol)
        if not anchor or anchor["role"] != "application":
            frontiers.append({"kind": "root_source_missing", "root": symbol})
            continue
        roots.append(_state(anchor["namespace"], symbol, ("<global>",)))
    reached = set(roots)
    queue = deque(roots)
    edges = {}
    resolution_attempts = 0
    max_states = int(query.limits["max_iterations"])
    while queue:
        if len(reached) > max_states:
            frontiers.append({"kind": "binding_state_cap", "limit": max_states})
            break
        state = queue.popleft()
        namespace, symbol, context = state
        anchor = symbols.get(symbol)
        if anchor and anchor["role"] == "dependency" and len(context) >= 2 \
                and context[0].startswith("bind:"):
            for call in internal_by_caller.get((namespace, symbol, context[1:]), []):
                resolution_attempts += 1
                callee = symbols.get(call["callee"])
                if callee is None or callee["namespace"] != namespace:
                    frontiers.append({"kind": "package_target_body_missing",
                                      "caller": _record(state),
                                      "parent_fact_id": call["source_fact_id"]})
                    continue
                child = _state(namespace, call["callee"],
                               (context[0], *call["callee_context"]))
                edge = {"caller": _record(state), "callee": _record(child),
                        "rule_id": RULE_PACKAGE_CALL,
                        "package_parent": {
                            "source_path": call["source_path"],
                            "source_sha256": call["source_sha256"],
                            "call_line": call["line"],
                            "call_column": call["column"],
                            "parent_pyflow_transition_sha256":
                                call["parent_pyflow_transition_sha256"],
                            "parent_raw_identity": call["parent_raw_identity"],
                            "parent_relation_id": call["source_fact_id"],
                        },
                        "binding_lineage": context[0]}
                edge["fact_id"] = digest(edge)
                edges[edge["fact_id"]] = edge
                if child not in reached:
                    reached.add(child)
                    queue.append(child)
        for row in raw_by_caller.get(state, []):
            resolution_attempts += 1
            if not row.get("callee_context") or not row.get("binding_event"):
                frontiers.append({"kind": "pyflow_context_unresolved",
                                  "caller": _record(state),
                                  "parent_fact_id": row["source_fact_id"]})
                continue
            callee = symbols.get(row["callee"])
            if callee is None:
                frontiers.append({"kind": "observed_target_body_missing",
                                  "caller": _record(state),
                                  "parent_fact_id": row["source_fact_id"]})
                continue
            child = _state(callee["namespace"], row["callee"],
                           tuple(row["callee_context"]))
            if child not in reached:
                reached.add(child)
                queue.append(child)
        if not anchor or anchor["role"] != "application":
            continue
        imports = _imports(anchor["tree"], symbols)
        node = anchor["node"]
        for call in _direct_calls(node):
            resolution_attempts += 1
            target, import_line, alias = _call_target(call, imports,
                                                      symbols, aliases)
            if target is None:
                import_name = (call.func.id if isinstance(call.func, ast.Name)
                               else call.func.value.id if isinstance(call.func, ast.Attribute)
                               and isinstance(call.func.value, ast.Name) else None)
                rows = imports.get(import_name, []) if import_name else []
                dependency_prefixes = tuple(item.import_prefix for item in query.sources
                                            if item.role == "dependency")
                if rows and any(row[0] == prefix or row[0].startswith(prefix + ".")
                                for row in rows for prefix in dependency_prefixes if prefix):
                    frontiers.append({
                        "kind": "ambiguous_import_binding" if len(rows) != 1
                        else "dependency_body_missing",
                        "caller": _record(state),
                        "source_path": anchor["source_path"],
                        "line": call.lineno, "column": call.col_offset,
                    })
                continue
            if symbols[target]["role"] != "dependency":
                continue
            # Any assignment to the imported callable in this scope changes
            # the binding; do not guess a target for such a call.
            root_name = (call.func.id if isinstance(call.func, ast.Name)
                         else call.func.value.id if isinstance(call.func.value, ast.Name)
                         else None)
            parameters = (*node.args.posonlyargs, *node.args.args,
                          *node.args.kwonlyargs)
            if root_name and (root_name in {arg.arg for arg in parameters}
                              or root_name in {node.args.vararg.arg
                                               if node.args.vararg else None,
                                               node.args.kwarg.arg
                                               if node.args.kwarg else None}
                              or any(isinstance(item, ast.Name)
                                     and item.id == root_name
                                     and isinstance(item.ctx, (ast.Store, ast.Del))
                                     for item in ast.walk(node))
                              or any(isinstance(item, ast.Name)
                                     and item.id == root_name
                                     and isinstance(item.ctx, (ast.Store, ast.Del))
                                     for statement in anchor["tree"].body
                                     if not isinstance(statement,
                                                       (ast.FunctionDef,
                                                        ast.AsyncFunctionDef,
                                                        ast.ClassDef))
                                     for item in ast.walk(statement))):
                frontiers.append({"kind": "import_callable_rebound",
                                  "caller": _record(state),
                                  "source_path": anchor["source_path"],
                                  "line": call.lineno, "column": call.col_offset})
                continue
            child_context = (f"bind:{digest([state, anchor['source_path'], call.lineno, call.col_offset])[:20]}",
                             "<global>")
            child = _state(symbols[target]["namespace"], target, child_context)
            app_parent = {"source_path": anchor["source_path"],
                          "source_sha256": anchor["source_sha256"],
                          "call_line": call.lineno, "call_column": call.col_offset,
                          "import_line": import_line}
            package_parent = {"source_path": symbols[target]["source_path"],
                              "source_sha256": symbols[target]["source_sha256"],
                              "function_line": symbols[target]["node"].lineno}
            if alias is not None:
                package_parent["alias_source_path"] = alias["source_path"]
                package_parent["alias_source_sha256"] = alias["source_sha256"]
                package_parent["alias_relation_id"] = alias["source_fact_id"]
            edge = {"caller": _record(state), "callee": _record(child),
                    "rule_id": RULE_IMPORT_CALL, "app_parent": app_parent,
                    "package_parent": package_parent,
                    "binding_lineage": digest({"analysis": composition_work_key(query),
                                               "caller": state, "target": target,
                                               "call": [call.lineno, call.col_offset]})}
            edge["fact_id"] = digest(edge)
            edges[edge["fact_id"]] = edge
            if child not in reached:
                reached.add(child)
                queue.append(child)
            projection = projections.get(symbols[target]["namespace"])
            relations = [row for row in projection["relations"]
                         if row.get("owner_symbol") == target
                         and row["kind"] == "callback_parameter"] if projection else []
            for relation in relations:
                resolution_attempts += 1
                formals = [arg.arg for arg in symbols[target]["node"].args.args]
                if relation["formal"] not in formals:
                    continue
                position = formals.index(relation["formal"])
                if position >= len(call.args) or not isinstance(call.args[position], ast.Name):
                    frontiers.append({"kind": "callback_binding_unresolved",
                                      "caller": _record(child),
                                      "package_parent_fact_id": relation["source_fact_id"]})
                    continue
                name = call.args[position].id
                local = f"{anchor['module']}.{name}"
                imported = imports.get(name, [])
                callback = local if local in symbols else (
                    imported[0][0] if len(imported) == 1 and imported[0][0] in symbols
                    else None)
                if callback is None or symbols[callback]["role"] != "application":
                    frontiers.append({"kind": "callback_target_unresolved",
                                      "caller": _record(child), "argument": name})
                    continue
                callback_state = _state(symbols[callback]["namespace"], callback,
                                        (f"callback:{edge['binding_lineage'][:20]}",))
                callback_edge = {
                    "caller": _record(child), "callee": _record(callback_state),
                    "rule_id": RULE_CALLBACK, "app_parent": app_parent,
                    "package_parent": {"source_path": relation["source_path"],
                                       "source_sha256": relation["source_sha256"],
                                       "parent_pyflow_fact_id": relation["parent_pyflow_fact_id"],
                                       "parent_relation_id": relation["source_fact_id"]},
                    "binding_lineage": edge["binding_lineage"],
                }
                callback_edge["fact_id"] = digest(callback_edge)
                edges[callback_edge["fact_id"]] = callback_edge
                if callback_state not in reached:
                    reached.add(callback_state)
                    queue.append(callback_state)
    return {"schema": SCHEMA, "query_identity": query.identity,
            "raw_identity": digest(raw),
            "package_projection_identities": {name: digest(row)
                                               for name, row in projections.items()},
            "roots": [_record(row) for row in roots],
            "reached_states": [_record(row) for row in sorted(reached)],
            "edges": [edges[key] for key in sorted(edges)],
            "frontiers": frontiers,
            "contextual_resolution_attempts": resolution_attempts,
            "status": "PARTIAL" if frontiers else "COMPLETE"}


def verify_binding(query: MethodQuery, raw: dict, projections: dict[str, dict],
                   claimed: dict) -> bool:
    return bind_reached_contexts(query, raw, projections) == claimed
