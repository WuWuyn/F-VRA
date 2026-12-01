"""Conservative, source-replayable callsite target envelopes.

PyFlow candidates are observations. A finite upper bound is issued only for
the supported source forms when the pinned engine observed exactly the same
callee and no mutation or alternate dynamic target is visible.
"""

from __future__ import annotations

import ast
from pathlib import Path

from pyshare.engine.facts.method_query import MethodQuery
from pyshare.engine.facts.source_inventory import digest, file_sha


SCHEMA = "pyshare.reachability.target_envelopes.2"
RULES = frozenset({"DIRECT_NAME_V1", "IMPORT_ALIAS_V1", "LOCAL_ALIAS_V1",
                   "LITERAL_FALSE_V1", "BOUND_METHOD_V1", "CALLBACK_ARGUMENT_V1"})
UNSAFE_CALLS = frozenset({"exec", "eval", "globals", "locals", "setattr", "delattr"})


def _module(source, relative: str) -> str:
    parts = list(Path(relative).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(part for part in (source.import_prefix, *parts) if part)


def _source_index(query: MethodQuery) -> dict[str, tuple[object, str]]:
    result = {}
    for source in query.sources:
        for path in Path(source.path).rglob("*.py"):
            relative = path.relative_to(source.path).as_posix()
            result[_module(source, relative)] = (source, relative)
    return result


def _parents(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    return {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}


def _enclosing_function(node: ast.AST, parents: dict) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    while node in parents:
        node = parents[node]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return node
    return None


def _literal_false(node: ast.AST, parents: dict) -> bool:
    child = node
    while child in parents:
        parent = parents[child]
        if (isinstance(parent, ast.If) and child in parent.body
                and isinstance(parent.test, ast.Constant) and parent.test.value is False):
            return True
        child = parent
    return False


def _writes(name: str, scope: ast.AST) -> list[ast.AST]:
    writes = []
    for node in ast.walk(scope):
        if isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, (ast.Store, ast.Del)):
            writes.append(node)
        elif isinstance(node, (ast.Global, ast.Nonlocal)) and name in node.names:
            writes.append(node)
    return writes


def _resolve_name(name: str, module: str, tree: ast.Module,
                  function: ast.FunctionDef | ast.AsyncFunctionDef | None,
                  call: ast.Call, source_index: dict) -> tuple[str | None, str | None]:
    # A local unconditional alias is valid only if it has exactly one write,
    # precedes the call, and is not a parameter or a nested-scope binding.
    if function is not None:
        args = function.args
        parameters = [*args.posonlyargs, *args.args, *args.kwonlyargs]
        if name in {arg.arg for arg in parameters} or name in {args.vararg.arg if args.vararg else None,
                                                               args.kwarg.arg if args.kwarg else None}:
            return None, None
        writes = _writes(name, function)
        if writes:
            if len(writes) != 1:
                return None, None
            assignment = next((item for item in function.body
                               if isinstance(item, ast.Assign) and len(item.targets) == 1
                               and isinstance(item.targets[0], ast.Name)
                               and item.targets[0].id == name
                               and isinstance(item.value, ast.Name)
                               and item.lineno < call.lineno), None)
            if assignment is None:
                return None, None
            target, _ = _resolve_name(assignment.value.id, module, tree, None,
                                      call, source_index)
            return (target, "LOCAL_ALIAS_V1") if target else (None, None)
    bindings: list[tuple[str, str]] = []
    for item in tree.body:
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and item.name == name:
            if item.decorator_list:
                return None, None
            bindings.append((f"{module}.{name}", "DIRECT_NAME_V1"))
        elif isinstance(item, ast.ImportFrom) and item.level == 0 and item.module:
            for alias in item.names:
                if (alias.asname or alias.name) == name:
                    bindings.append((f"{item.module}.{alias.name}", "IMPORT_ALIAS_V1"))
        elif isinstance(item, ast.Assign):
            if any(isinstance(target, ast.Name) and target.id == name for target in item.targets):
                return None, None
        elif isinstance(item, (ast.ClassDef, ast.Import)):
            if getattr(item, "name", None) == name or any(
                    (alias.asname or alias.name.split(".")[0]) == name
                    for alias in getattr(item, "names", [])):
                return None, None
    if len(bindings) != 1:
        return None, None
    target, rule = bindings[0]
    target_module, _, function_name = target.rpartition(".")
    if target_module not in source_index:
        matches = [candidate for candidate in source_index
                   if candidate.endswith("." + target_module)]
        if len(matches) != 1:
            return None, None
        target_module = matches[0]
        target = f"{target_module}.{function_name}"
    source, relative = source_index[target_module]
    target_tree = ast.parse((Path(source.path) / relative).read_bytes())
    if len([item for item in target_tree.body
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
            and item.name == function_name and not item.decorator_list]) != 1:
        return None, None
    return target, rule


def _bound_method_target(call: ast.Call, function: ast.FunctionDef | ast.AsyncFunctionDef | None,
                         tree: ast.Module, module: str,
                         parents: dict) -> tuple[str | None, dict | None]:
    if (function is None or not isinstance(call.func, ast.Attribute)
            or not isinstance(call.func.value, ast.Name)):
        return None, None
    receiver = call.func.value.id
    writes = _writes(receiver, function)
    assignments = [item for item in function.body
                   if isinstance(item, ast.Assign) and len(item.targets) == 1
                   and isinstance(item.targets[0], ast.Name)
                   and item.targets[0].id == receiver
                   and isinstance(item.value, ast.Call)
                   and isinstance(item.value.func, ast.Name)
                   and not item.value.args and not item.value.keywords
                   and item.lineno < call.lineno]
    if len(writes) != 1 or len(assignments) != 1:
        return None, None
    loads = [node for node in ast.walk(function)
             if isinstance(node, ast.Name) and node.id == receiver
             and isinstance(node.ctx, ast.Load)]
    if len(loads) != 1 or loads[0] is not call.func.value:
        return None, None
    constructor = assignments[0].value
    class_name = constructor.func.id
    classes = [node for node in tree.body
               if isinstance(node, ast.ClassDef) and node.name == class_name]
    if len(classes) != 1:
        return None, None
    cls = classes[0]
    if (cls.bases or cls.keywords or cls.decorator_list
            or any(isinstance(node, ast.FunctionDef)
                   and node.name in {"__getattr__", "__getattribute__", "__setattr__"}
                   for node in cls.body)):
        return None, None
    methods = [node for node in cls.body
               if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
               and node.name == call.func.attr and not node.decorator_list]
    if len(methods) != 1 or not methods[0].args.args \
            or methods[0].args.args[0].arg != "self":
        return None, None
    return f"{module}.{class_name}.{call.func.attr}", {
        "receiver": receiver, "constructor_line": constructor.lineno,
        "constructor_column": constructor.col_offset,
        "class_line": cls.lineno, "method_line": methods[0].lineno,
    }


def _callback_target(call: ast.Call, function: ast.FunctionDef | ast.AsyncFunctionDef | None,
                     site: dict, raw: dict, query: MethodQuery,
                     source_index: dict) -> tuple[str | None, dict | None]:
    if (function is None or not isinstance(call.func, ast.Name)
            or function.args.posonlyargs or function.args.vararg
            or function.args.kwarg or function.args.kwonlyargs):
        return None, None
    parameters = [arg.arg for arg in function.args.args]
    name = call.func.id
    if name not in parameters or _writes(name, function):
        return None, None
    index = parameters.index(name)
    incoming = [row for row in raw["transitions"]
                if row["root"] == site["root"]
                and row["callee"] == site["caller"]
                and row["callee_context"] == site["caller_context"]]
    if not incoming:
        return None, None
    callback_edges = [row for row in raw["transitions"]
                      if row["root"] == site["root"]
                      and row["callsite_id"] == site["callsite_id"]
                      and row["caller_context"] == site["caller_context"]]
    if len(callback_edges) != 1:
        return None, None
    callback = callback_edges[0]
    target = callback["callee"]
    parent_ids = []
    for parent in incoming:
        binding = parent.get("binding_event") or {}
        atoms = binding.get("bound_parameters", {}).get(name, [])
        if atoms != [f"func:{callback['engine_callee']}"]:
            return None, None
        source_name, _, relative = parent["source_path"].partition("/")
        source = next((item for item in query.sources if item.name == source_name), None)
        if source is None:
            return None, None
        file = Path(source.path) / relative
        if not file.is_file() or file_sha(file) != parent["source_sha256"]:
            return None, None
        tree = ast.parse(file.read_bytes())
        calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
                 and node.lineno == parent["line"] and node.col_offset == parent["column"]]
        if len(calls) != 1 or len(calls[0].args) <= index or calls[0].keywords \
                or not isinstance(calls[0].args[index], ast.Name):
            return None, None
        parents = _parents(tree)
        resolved, _ = _resolve_name(calls[0].args[index].id,
                                    _module(source, relative), tree,
                                    _enclosing_function(calls[0], parents), calls[0],
                                    source_index)
        if resolved != target:
            return None, None
        parent_ids.append(parent["source_fact_id"])
    return target, {"formal": name, "argument_index": index,
                    "binding_parent_fact_ids": sorted(parent_ids)}


def _derive(query: MethodQuery, raw: dict, site: dict, source_index: dict) -> dict:
    source = next((row for row in query.sources if row.name == site["namespace"]), None)
    path_text = site.get("source_path")
    observed = tuple(sorted(set(site.get("candidate_targets", []))))
    base = {"callsite_id": site["callsite_id"], "namespace": site["namespace"],
            "root": site["root"],
            "caller": site["caller"], "context": site["caller_context"],
            "source_path": site.get("source_path"),
            "line": site.get("line"), "column": site.get("column"),
            "observed": list(observed), "kind": "TOP", "possible_targets": None,
            "rule_id": None, "rule_evidence": None,
            "reason": "UNSUPPORTED_OR_UNCHECKED_CALL"}
    if source is None or not path_text or not path_text.startswith(source.name + "/"):
        return base
    relative = path_text[len(source.name) + 1:]
    path = Path(source.path) / relative
    if not path.is_file() or file_sha(path) != site.get("source_sha256"):
        return {**base, "reason": "SOURCE_DRIFT"}
    tree = ast.parse(path.read_bytes(), filename=str(path))
    matches = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
               and node.lineno == site.get("line") and node.col_offset == site.get("column")]
    if len(matches) != 1:
        return {**base, "reason": "CALLSITE_SPAN_UNREPLAYABLE"}
    call = matches[0]
    parents = _parents(tree)
    if _literal_false(call, parents):
        evidence = {"source_sha256": file_sha(path), "line": call.lineno,
                    "column": call.col_offset, "rule": "LITERAL_FALSE_V1"}
        return {**base, "kind": "FINITE", "possible_targets": [],
                "rule_id": "LITERAL_FALSE_V1", "rule_evidence": evidence,
                "reason": None}
    if any(isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
           and node.func.id in UNSAFE_CALLS for node in ast.walk(tree)):
        return {**base, "reason": "DYNAMIC_MUTATION_POSSIBLE"}
    module = _module(source, relative)
    function = _enclosing_function(call, parents)
    extra = None
    if isinstance(call.func, ast.Name):
        target, rule = _resolve_name(call.func.id, module, tree,
                                     function, call, source_index)
        if target is None:
            target, extra = _callback_target(call, function, site, raw,
                                             query, source_index)
            rule = "CALLBACK_ARGUMENT_V1" if target else None
    else:
        target, extra = _bound_method_target(call, function, tree, module, parents)
        rule = "BOUND_METHOD_V1" if target else None
    if target is None or target not in observed or observed != (target,):
        return {**base, "reason": "OBSERVED_TARGET_SET_NOT_EXHAUSTIVE"}
    parents_facts = [row for row in raw["transitions"]
                     if row["callsite_id"] == site["callsite_id"]
                     and row["root"] == site["root"]
                     and row["caller_context"] == site["caller_context"]
                     and row["callee"] == target and row["namespace"] == site["namespace"]
                     and row["source_sha256"] == site["source_sha256"]]
    if len(parents_facts) != 1 or not parents_facts[0].get("parent_pyflow_fact_id"):
        return {**base, "reason": "PYFLOW_PARENT_MISSING"}
    evidence = {"source_sha256": file_sha(path), "line": call.lineno,
                "column": call.col_offset, "rule": rule,
                "parent_fact_id": parents_facts[0]["source_fact_id"],
                "parent_pyflow_fact_id": parents_facts[0]["parent_pyflow_fact_id"]}
    if extra:
        evidence.update(extra)
    if rule == "BOUND_METHOD_V1":
        binding = parents_facts[0].get("binding_event") or {}
        receiver_atom = f"instance:{parents_facts[0]['engine_callee'].rsplit('.', 1)[0]}"
        if binding.get("bound_parameters", {}).get("self") != [receiver_atom]:
            return {**base, "reason": "RECEIVER_BINDING_UNVERIFIED"}
    return {**base, "kind": "FINITE", "possible_targets": [target],
            "rule_id": rule, "rule_evidence": evidence, "reason": None}


def project_envelopes(query: MethodQuery, raw: dict) -> dict:
    query.validate()
    if raw.get("query_identity") != query.identity:
        raise ValueError("ENVELOPE_RAW_QUERY_DRIFT")
    index = _source_index(query)
    envelopes = [_derive(query, raw, site, index) for site in raw["callsites"]]
    return {"schema": SCHEMA, "query_identity": query.identity,
            "raw_identity": digest(raw), "rule_version": "selected-static-1",
            "envelopes": envelopes,
            "frontiers": [{"kind": row["reason"], "callsite_id": row["callsite_id"],
                           "caller": row["caller"], "context": row["context"]}
                          for row in envelopes if row["kind"] == "TOP"]}


def verify_envelopes(query: MethodQuery, raw: dict, claimed: dict) -> bool:
    return project_envelopes(query, raw) == claimed
