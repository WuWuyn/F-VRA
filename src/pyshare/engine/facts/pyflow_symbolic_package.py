"""Selected PyFlow symbolic package facts before function-level projection.

This adapter reports unresolved symbolic boundaries instead of treating a
concrete application-bound edge as a reusable package summary.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import tokenize
from pathlib import Path

from pyflow.analysis.callgraph.constraint_based.engine import ConstraintCallGraphBuilder
from pyflow.analysis.callgraph.constraint_based.model import (
    AnalysisOptions, CONTAINER_KIND, UNKNOWN_VALUE,
    make_string,
)
from pyflow.analysis.callgraph.constraint_based.model import make_func, make_module

from pyshare.engine.facts.package_boundary import BoundaryFrontier, BoundaryRelation


ADAPTER_ID = "PF-PREPROJECTION-CONTEXT-1"
NATIVE_BOUNDARY_ID = "PF-P1-SYMBOLIC-3"
SYMBOLIC_PREFIX = "__pyshare_symbolic__."


def read_source(path: Path) -> str:
    with tokenize.open(path) as handle:
        return handle.read()


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def atoms(values) -> list[str]:
    return sorted({f"{value.kind}:{value.name}" for value in values})


def seed_roles_for_scope(scope) -> dict[str, set[str]]:
    """Choose formal roles to probe; only solver output can prove a transfer."""
    roles = {param: set() for param in scope.params}
    for statement in scope.body:
        for node in ast.walk(statement):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in roles:
                    roles[node.func.id].add("callable")
                elif (isinstance(node.func, ast.Attribute) and
                      isinstance(node.func.value, ast.Name) and node.func.value.id in roles):
                    roles[node.func.value.id].add("receiver")
            elif isinstance(node, ast.Return) and isinstance(node.value, ast.Name):
                if node.value.id in roles:
                    roles[node.value.id].add("callable")
            elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Name):
                if (node.value.id in roles and any(isinstance(target, ast.Name)
                    and target.id in scope.global_names for target in node.targets)):
                    roles[node.value.id].add("callable")
            elif isinstance(node, (ast.List, ast.Tuple, ast.Set)):
                for value in node.elts:
                    if isinstance(value, ast.Name) and value.id in roles:
                        roles[value.id].add("callable")
    return {param: kinds for param, kinds in roles.items() if kinds}


class EvidenceBuilder(ConstraintCallGraphBuilder):
    def _eval_expr(self, scope, scope_context, expr, env, callees,
                   input_changed_scope_contexts):
        values = super()._eval_expr(
            scope, scope_context, expr, env, callees,
            input_changed_scope_contexts)
        if not isinstance(expr, ast.Call):
            return values

        # External standard-library mapping constructors have no body in the
        # declared source tree. Keep PyFlow's unknown value, but also track the
        # mutable mapping that source code can subsequently populate.
        if not expr.args and not expr.keywords and isinstance(expr.func, (
                ast.Name, ast.Attribute)):
            constructors = super()._eval_expr(
                scope, scope_context, expr.func, env, callees,
                input_changed_scope_contexts)
            if any(value.name in {"collections.OrderedDict", "collections.defaultdict"}
                   and value.kind in {"func", "class"}
                   for value in constructors):
                values = set(values)
                values.add(self._new_container("dict", scope, scope_context, expr))

        # PyFlow records dict.items() as an unresolved builtin. Materialize
        # source-backed entries as tuple values so ordinary loop unpacking and
        # return flow can carry the stored receiver to a later callsite.
        if (isinstance(expr.func, ast.Attribute) and expr.func.attr == "items"
                and not expr.args and not expr.keywords):
            receivers = super()._eval_expr(
                scope, scope_context, expr.func.value, env, callees,
                input_changed_scope_contexts)
            iterable = self._new_container("DictItems", scope, scope_context, expr)
            for receiver in receivers:
                if receiver.kind != CONTAINER_KIND or not receiver.name.startswith("dict:"):
                    continue
                self._register_container_dependency(receiver.name, "*")
                entries = self.container_key_values.get(receiver.name, {})
                for key, entry_values in entries.items():
                    if not entry_values:
                        continue
                    pair = self._new_container(
                        f"TupleDictItem:{receiver.name}:{key}", scope,
                        scope_context, expr)
                    key_value = make_string(key) if not key.startswith("#") else UNKNOWN_VALUE
                    self._merge_value_set(
                        self.container_key_values[pair.name]["#0"], {key_value},
                        preserve_callables=True)
                    self._merge_value_set(
                        self.container_key_values[pair.name]["#1"], set(entry_values),
                        preserve_callables=True)
                    self._merge_value_set(
                        self.container_elements[iterable.name], {pair},
                        preserve_callables=True)
                # A dynamic subscript has no concrete key in the heap map.
                # Its values still form possible mapping entries.
                elements = self.container_elements.get(receiver.name, set())
                if elements:
                    pair = self._new_container(
                        f"TupleDictItem:{receiver.name}:*", scope,
                        scope_context, expr)
                    self._merge_value_set(
                        self.container_key_values[pair.name]["#0"],
                        {UNKNOWN_VALUE}, preserve_callables=True)
                    self._merge_value_set(
                        self.container_key_values[pair.name]["#1"],
                        set(elements), preserve_callables=True)
                    self._merge_value_set(
                        self.container_elements[iterable.name], {pair},
                        preserve_callables=True)
            if self.container_elements.get(iterable.name):
                values = set(values)
                values.add(iterable)
        return values

    def _assign_target(self, scope, target, values, env, weak=False,
                       global_writes=None, nonlocal_writes=None,
                       changed_instance_fields=None, changed_class_fields=None):
        changed = super()._assign_target(
            scope, target, values, env, weak=weak,
            global_writes=global_writes, nonlocal_writes=nonlocal_writes,
            changed_instance_fields=changed_instance_fields,
            changed_class_fields=changed_class_fields)
        # The selected PyFlow state handles name[key] but omits obj.field[key].
        # Reuse its ordinary field resolution and container write semantics.
        if not (isinstance(target, ast.Subscript)
                and isinstance(target.value, ast.Attribute)
                and isinstance(target.value.value, ast.Name)):
            return changed
        receiver_values = env.get(target.value.value.id, set())
        containers = self._resolve_attribute(receiver_values, target.value.attr)
        keys = self._subscript_keys(target)
        for container in containers:
            if container.kind != CONTAINER_KIND:
                continue
            if self._merge_value_set(
                    self.container_elements[container.name], set(values),
                    preserve_callables=True):
                changed = True
                self._note_container_state_changed(container.name, "*")
            for key in keys:
                if self._merge_value_set(
                        self.container_key_values[container.name][key], set(values),
                        preserve_callables=True):
                    changed = True
                    self._note_container_state_changed(container.name, key)
        if keys:
            self._clear_container_key_maybe_missing(containers, keys)
        return changed

    def _run_fixpoint(self):
        if getattr(self, "symbolic_seed_enabled", False):
            self.symbolic_seed_records = []
            for scope in self.scopes.values():
                if scope.name == scope.module or scope.module == "main":
                    continue
                path = Path(self._scope_source_path(scope) or "")
                if not path.is_file() or not path.is_relative_to(self.symbolic_source_root):
                    continue
                for formal, kinds in seed_roles_for_scope(scope).items():
                    for role in sorted(kinds):
                        seed_id = f"{SYMBOLIC_PREFIX}{scope.name}.{formal}.{role}"
                        value = make_module(seed_id) if role == "receiver" else make_func(seed_id)
                        inputs = self.scope_inputs.setdefault(
                            (scope.name, ("<global>",)),
                            {param: set() for param in scope.params})
                        inputs.setdefault(formal, set()).add(value)
                        self.symbolic_seed_records.append({
                            "owner": scope.name, "formal": formal, "role": role,
                            "seed_id": seed_id, "abstract_value": f"{value.kind}:{value.name}",
                            "source_path": path.relative_to(self.symbolic_source_root).as_posix(),
                            "source_sha256": sha(path), "context": ["<global>"]})
        return super()._run_fixpoint()

    def _record_callsite_callee(self, caller_scope, caller_context, call_node, callee_name):
        super()._record_callsite_callee(caller_scope, caller_context, call_node, callee_name)
        site_key = (caller_scope.name,
                    tuple(self._normalize_context_for_scope(caller_scope.name, caller_context)),
                    int(getattr(call_node, "lineno", -1) or -1),
                    int(getattr(call_node, "col_offset", -1) or -1),
                    self._callsite_ordinals.get(id(call_node), -1), callee_name)
        if not hasattr(self, "_pending_binding_site"):
            self._pending_binding_site = {}
        self._pending_binding_site[callee_name] = site_key

    def _bind_call_arguments(self, callee_scope_name, callee_context, arg_values,
                             kwarg_values, star_arg_values=None, dynamic_kwarg_values=None):
        site_key = getattr(self, "_pending_binding_site", {}).pop(callee_scope_name, None)
        changed = super()._bind_call_arguments(
            callee_scope_name, callee_context, arg_values, kwarg_values,
            star_arg_values=star_arg_values, dynamic_kwarg_values=dynamic_kwarg_values)
        if site_key is not None:
            if not hasattr(self, "binding_events"):
                self.binding_events = {}
            normalized = self._normalize_context_for_scope(callee_scope_name, callee_context)
            self.binding_events[site_key] = {
                "callee_context": list(normalized),
                "argument_values": [atoms(values) for values in arg_values],
                "keyword_values": {name: atoms(values) for name, values in sorted(kwarg_values.items())},
                "bound_parameters": {name: atoms(values) for name, values in sorted(
                    self.scope_inputs.get((callee_scope_name, normalized), {}).items())},
            }
        return changed

    def _materialize_graph(self):
        # The public CallGraph unions contexts. Snapshot the solver state first.
        self.pre_projection = {
            "scope_inputs": [
                {"scope": scope, "context": list(context),
                 "parameters": {name: atoms(values) for name, values in sorted(params.items())}}
                for (scope, context), params in self.scope_inputs.items()
            ],
            "scope_returns": [
                {"scope": scope, "context": list(context), "values": atoms(values)}
                for (scope, context), values in self.scope_returns.items()
            ],
            "scope_callees": [
                {"scope": scope, "context": list(context), "callees": sorted(callees)}
                for (scope, context), callees in self.scope_callees.items()
            ],
            "analyzed_scope_contexts": [
                {"scope": scope, "context": list(context)}
                for scope, context in self._analyzed_scope_contexts
            ],
            "callsites": list(self.call_site_edge_index().items()),
            "binding_events": dict(getattr(self, "binding_events", {})),
        }
        return super()._materialize_graph()


def symbolic_unresolved(source_root: Path, files: list[Path]) -> list[dict]:
    """Identify parameter invocations, but do not infer a package summary."""
    rows: list[dict] = []
    for file in files:
        tree = ast.parse(read_source(file), filename=str(file))
        relative = file.relative_to(source_root).as_posix()
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            args = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
            parameters = {arg.arg for arg in args}
            if node.args.vararg:
                parameters.add(node.args.vararg.arg)
            if node.args.kwarg:
                parameters.add(node.args.kwarg.arg)
            for child in ast.walk(node):
                if not isinstance(child, ast.Call):
                    continue
                role = None
                if isinstance(child.func, ast.Name) and child.func.id in parameters:
                    role = "callback_parameter_invocation"
                elif (isinstance(child.func, ast.Attribute)
                      and isinstance(child.func.value, ast.Name)
                      and child.func.value.id in parameters):
                    role = "receiver_parameter_method_invocation"
                if role:
                    rows.append({"reason": "unsupported_relation", "relation": role,
                                 "source_path": relative, "source_sha256": sha(file),
                                 "line": child.lineno, "column": child.col_offset,
                                 "scope": node.name,
                                 "detail": "AST identifies a symbolic boundary; PyFlow solver output has no app-independent transfer relation."})
    return sorted(rows, key=lambda row: (row["source_path"], row["line"], row["column"], row["relation"]))


def package_boundaries(builder: EvidenceBuilder, root: Path) -> tuple[list[dict], list[dict]]:
    """Extract transfer candidates from PyFlow's own ScopeInfo bodies/parameters.

    The representation is an adapter contribution. It is not a solver proof that
    an app binding is feasible, and it cannot establish negative closure.
    """
    relations: list[BoundaryRelation] = []
    frontiers: list[BoundaryFrontier] = []
    scopes = {name: scope for name, scope in builder.scopes.items()
              if scope.module != "main" and name != scope.module}
    setters: dict[tuple[str, str], tuple[str, str]] = {}

    def path_for(module: str) -> Path | None:
        part = Path(*module.split("."))
        candidates = [root / part.with_suffix(".py"), root / part / "__init__.py"]
        return next((path for path in candidates if path.is_file()), None)

    for scope in scopes.values():
        for node in scope.body:
            if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Name):
                continue
            if node.value.id not in scope.params:
                continue
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id in scope.global_names:
                    setters[(scope.module, target.id)] = (scope.name, node.value.id)

    for scope in scopes.values():
        path = path_for(scope.module)
        if path is None:
            frontiers.append(BoundaryFrontier("pyflow", NATIVE_BOUNDARY_ID,
                "source_missing", scope.module, None, None, None, scope.name))
            continue
        relative = path.relative_to(root).as_posix()
        digest = sha(path)
        params = set(scope.params)
        modeled_calls: set[tuple[int, int]] = set()
        for statement in scope.body:
            for node in ast.walk(statement):
                kind = formal = member = ""
                native_id = ""
                if isinstance(node, ast.Call):
                    if isinstance(node.func, ast.Name) and node.func.id in params:
                        kind, formal = "callback_parameter", node.func.id
                    elif (isinstance(node.func, ast.Attribute) and
                          isinstance(node.func.value, ast.Name) and
                          node.func.value.id in params):
                        kind, formal, member = "receiver_method", node.func.value.id, node.func.attr
                    elif isinstance(node.func, ast.Name) and node.func.id == scope.name.rsplit(".", 1)[-1]:
                        kind = "recursion"
                    elif isinstance(node.func, ast.Name):
                        setter = setters.get((scope.module, node.func.id))
                        if setter:
                            kind, formal = "global_binding", setter[1]
                            native_id = f"{setter[0]}:{setter[1]}->{scope.name}:{node.func.id}"
                elif isinstance(node, ast.Return) and isinstance(node.value, ast.Name) and node.value.id in params:
                    kind, formal = "return_callable", node.value.id
                if not kind:
                    continue
                if not native_id:
                    native_id = f"{scope.name}:{formal or kind}:{node.lineno}:{node.col_offset}"
                relations.append(BoundaryRelation(
                    engine="pyflow", variation_id=NATIVE_BOUNDARY_ID, kind=kind,
                    owner=scope.name, formal=formal, source_path=relative,
                    source_sha256=digest, line=node.lineno, column=node.col_offset,
                    native_fact_kind="pyflow_scope_parameter_ast" if formal else "pyflow_scope_ast",
                    native_fact_id=native_id, context_policy="CS1", member=member))
                if isinstance(node, ast.Call):
                    modeled_calls.add((node.lineno, node.col_offset))
        for statement in scope.body:
            for node in ast.walk(statement):
                if not isinstance(node, ast.Call) or (node.lineno, node.col_offset) in modeled_calls:
                    continue
                missing_module = (isinstance(node.func, ast.Attribute) and
                                  isinstance(node.func.value, ast.Name) and
                                  node.func.value.id not in builder.modules and
                                  node.func.value.id not in params)
                frontiers.append(BoundaryFrontier(
                    "pyflow", NATIVE_BOUNDARY_ID,
                    "body_missing" if missing_module else "unsupported_relation",
                    relative, digest, node.lineno, node.col_offset,
                    f"Unmodeled engine scope call in {scope.name}"))
    for scope in builder.scopes.values():
        if scope.name != scope.module or scope.module == "main":
            continue
        path = path_for(scope.module)
        if path is None:
            continue
        relative = path.relative_to(root).as_posix()
        digest = sha(path)
        for statement in scope.body:
            if isinstance(statement, ast.ImportFrom):
                frontiers.append(BoundaryFrontier(
                    "pyflow", NATIVE_BOUNDARY_ID, "unsupported_relation",
                    relative, digest, statement.lineno, statement.col_offset,
                    "Import/re-export symbolic identity has no native transfer record"))
    relation_sites = {(row.source_path, row.line, row.column) for row in relations}
    for row in symbolic_unresolved(root, sorted(root.rglob("*.py"))):
        if (row["source_path"], row["line"], row["column"]) not in relation_sites:
            frontiers.append(BoundaryFrontier("pyflow", NATIVE_BOUNDARY_ID,
                "unsupported_relation", row["source_path"], row["source_sha256"],
                row["line"], row["column"], row["relation"]))
    return ([row.record() for row in sorted(set(relations), key=lambda r: (r.source_path, r.line, r.column, r.kind))],
            [row.record() for row in sorted(set(frontiers), key=lambda r: (r.source_path, r.line or 0, r.column or 0, r.reason))])


def symbolic_solver_state(builder: EvidenceBuilder, root: Path) -> dict:
    """Serialize only marked values and callsites from PyFlow's fixpoint state."""
    callsites = []
    for site, targets in builder.call_site_edge_index().items():
        marked = sorted(target for target in targets if target.startswith(SYMBOLIC_PREFIX))
        if not marked:
            continue
        path = Path(site.source_path) if site.source_path else None
        relative = path.relative_to(root).as_posix() if path and path.is_relative_to(root) else None
        callsites.append({"caller": site.caller_scope, "caller_context": list(site.caller_context),
                          "source_path": relative, "line": site.line, "column": site.column,
                          "ordinal": site.ordinal, "targets": marked})
    returns = [
        {"scope": scope, "context": list(context), "values": marked}
        for (scope, context), values in builder.scope_returns.items()
        if (marked := [atom for atom in atoms(values) if SYMBOLIC_PREFIX in atom])
    ]
    global_writes = [
        {"scope": scope, "context": list(context), "name": name, "values": marked}
        for (scope, context), names in builder.scope_global_writes.items()
        for name, values in names.items()
        if (marked := [atom for atom in atoms(values) if SYMBOLIC_PREFIX in atom])
    ]
    module_bindings = [
        {"module": module, "name": name, "values": marked}
        for module, names in builder.module_bindings.items()
        for name, values in names.items()
        if (marked := [atom for atom in atoms(values) if SYMBOLIC_PREFIX in atom])
    ]
    return {"callsites": sorted(callsites, key=lambda row: (row["source_path"], row["line"], row["column"])),
            "returns": sorted(returns, key=lambda row: (row["scope"], row["context"])),
            "global_writes": sorted(global_writes, key=lambda row: (row["scope"], row["name"])),
            "module_bindings": sorted(module_bindings, key=lambda row: (row["module"], row["name"]))}


def package_solver_state(builder: EvidenceBuilder, root: Path) -> dict:
    """Preserve the underlying solver facts used by the P1 package exporter."""
    callsites = []
    for site, targets in builder.call_site_edge_index().items():
        path = Path(site.source_path) if site.source_path else None
        if not path or not path.is_relative_to(root) or site.caller_scope.startswith("main"):
            continue
        callsites.append({"caller": site.caller_scope, "caller_context": list(site.caller_context),
                          "source_path": path.relative_to(root).as_posix(),
                          "line": site.line, "column": site.column, "ordinal": site.ordinal,
                          "targets": sorted(targets)})
    returns = [{"scope": scope, "context": list(context), "values": atoms(values)}
               for (scope, context), values in builder.scope_returns.items()
               if not scope.startswith("main")]
    global_writes = [{"scope": scope, "context": list(context), "name": name,
                      "values": atoms(values)}
                     for (scope, context), names in builder.scope_global_writes.items()
                     for name, values in names.items() if not scope.startswith("main")]
    module_bindings = [{"module": module, "name": name, "values": atoms(values)}
                       for module, names in builder.module_bindings.items()
                       for name, values in names.items() if module != "main"]
    return {"callsites": sorted(callsites, key=lambda row: (row["source_path"], row["line"],
                                                    row["column"], row["caller_context"])),
            "returns": sorted(returns, key=lambda row: (row["scope"], row["context"])),
            "global_writes": sorted(global_writes, key=lambda row: (row["scope"], row["name"])),
            "module_bindings": sorted(module_bindings, key=lambda row: (row["module"], row["name"]))}


def solver_package_relations(builder: EvidenceBuilder, root: Path,
                             candidates: list[dict], state: dict) -> list[dict]:
    """Join marked inputs to observed fixpoint facts; AST candidates cannot pass alone."""
    seeds = {(row["owner"], row["formal"], row["role"]): row
             for row in getattr(builder, "symbolic_seed_records", [])}
    callsites = state["callsites"]
    rows: list[dict] = []

    def emit(kind: str, owner: str, formal: str, source_path: str, line: int,
             column: int, native_kind: str, native_id: str, fact: dict,
             seed: dict | None = None, member: str = "") -> None:
        source = root / source_path
        if not source.is_file() or owner.startswith("main"):
            return
        row = BoundaryRelation(
            engine="pyflow", variation_id=NATIVE_BOUNDARY_ID, kind=kind,
            owner=owner, formal=formal, source_path=source_path,
            source_sha256=sha(source), line=line, column=column,
            native_fact_kind=native_kind, native_fact_id=native_id,
            context_policy="CS1", member=member).record()
        row["seed_id"] = seed["seed_id"] if seed else None
        row["solver_fact"] = fact
        rows.append(row)

    def site_id(site: dict) -> str:
        return (f"{site['caller']}@{','.join(site['caller_context'])}:"
                f"{site['source_path']}:{site['line']}:{site['column']}:{site['ordinal']}")

    for candidate in candidates:
        kind, owner, formal = candidate["kind"], candidate["owner"], candidate["formal"]
        sites = [site for site in callsites if site["caller"] == owner
                 and site["source_path"] == candidate["source_path"]
                 and site["line"] == candidate["line"] and site["column"] == candidate["column"]]
        if kind in {"callback_parameter", "receiver_method"}:
            role = "receiver" if kind == "receiver_method" else "callable"
            seed = seeds.get((owner, formal, role))
            if not seed:
                continue
            target = seed["seed_id"] + ("." + candidate["member"] if role == "receiver" else "")
            for site in sites:
                if target in site["targets"]:
                    emit(kind, owner, formal, candidate["source_path"], candidate["line"],
                         candidate["column"],
                         "pyflow_seeded_receiver_proxy_callsite" if role == "receiver"
                         else "pyflow_seeded_callsite_edge",
                         f"{site_id(site)}->{target}", site, seed, candidate["member"])
        elif kind == "return_callable":
            seed = seeds.get((owner, formal, "callable"))
            if not seed:
                continue
            for fact in state["returns"]:
                if fact["scope"] == owner and seed["abstract_value"] in fact["values"]:
                    emit(kind, owner, formal, candidate["source_path"], candidate["line"],
                         candidate["column"], "pyflow_seeded_scope_return",
                         f"return:{owner}@{','.join(fact['context'])}->{seed['seed_id']}", fact, seed)
        elif kind == "global_binding":
            setter_ref, global_ref = candidate["native_fact_id"].split("->", 1)
            setter, seed_formal = setter_ref.rsplit(":", 1)
            global_name = global_ref.rsplit(":", 1)[1]
            seed = seeds.get((setter, seed_formal, "callable"))
            if not seed:
                continue
            module = setter.rsplit(".", 1)[0]
            writes = [fact for fact in state["global_writes"]
                      if fact["scope"] == setter and fact["name"] == global_name
                      and seed["abstract_value"] in fact["values"]]
            bindings = [fact for fact in state["module_bindings"]
                        if fact["module"] == module and fact["name"] == global_name
                        and seed["abstract_value"] in fact["values"]]
            if not writes or not bindings:
                continue
            for site in sites:
                if seed["seed_id"] in site["targets"]:
                    emit(kind, owner, formal, candidate["source_path"], candidate["line"],
                         candidate["column"], "pyflow_seeded_global_flow_callsite",
                         f"{setter}:{seed_formal}->{site_id(site)}:{seed['seed_id']}",
                         {"callsite": site, "global_write": writes[0],
                          "module_binding": bindings[0]}, seed)

    # A marked callback may pass through a nested closure/container before use.
    for seed in seeds.values():
        if seed["role"] != "callable":
            continue
        for site in callsites:
            if (site["caller"].startswith(seed["owner"] + ".") and
                    seed["seed_id"] in site["targets"]):
                scope = builder.scopes.get(site["caller"])
                source_call = next((node for statement in scope.body for node in ast.walk(statement)
                                    if isinstance(node, ast.Call) and node.lineno == site["line"]
                                    and node.col_offset == site["column"]), None) if scope else None
                if not source_call or not isinstance(source_call.func, ast.Subscript):
                    continue
                emit("container_closure", site["caller"], seed["formal"], site["source_path"],
                     site["line"], site["column"], "pyflow_seeded_container_callsite",
                     f"{seed['owner']}:{seed['formal']}->{site_id(site)}:{seed['seed_id']}",
                     site, seed)

    # Native return facts for locally defined callables, including closures.
    for scope in builder.scopes.values():
        if scope.name == scope.module or scope.module == "main":
            continue
        source = Path(builder._scope_source_path(scope) or "")
        if not source.is_file() or not source.is_relative_to(root):
            continue
        relative = source.relative_to(root).as_posix()
        for statement in scope.body:
            if not isinstance(statement, ast.Return) or not isinstance(statement.value, ast.Name):
                continue
            target = scope.name + "." + statement.value.id
            if target not in builder.scopes:
                continue
            for fact in state["returns"]:
                if fact["scope"] == scope.name and f"func:{target}" in fact["values"]:
                    emit("return_callable", scope.name, statement.value.id, relative,
                         statement.lineno, statement.col_offset, "pyflow_scope_return_callable",
                         f"return:{scope.name}@{','.join(fact['context'])}->{target}", fact)

    # Re-exports are supported only if the solver's module binding names the target.
    for scope in builder.scopes.values():
        if scope.name != scope.module or scope.module == "main":
            continue
        source = Path(builder._scope_source_path(scope) or "")
        if not source.is_file() or not source.is_relative_to(root):
            continue
        relative = source.relative_to(root).as_posix()
        for statement in scope.body:
            if not isinstance(statement, ast.ImportFrom):
                continue
            for alias in statement.names:
                public = alias.asname or alias.name
                for fact in state["module_bindings"]:
                    if fact["module"] == scope.module and fact["name"] == public:
                        for value in fact["values"]:
                            if value.startswith("func:") and not value.startswith("func:main."):
                                emit("import_alias", scope.name, public, relative,
                                     statement.lineno, statement.col_offset,
                                     "pyflow_module_alias_binding",
                                     f"alias:{scope.module}.{public}->{value}", fact)

    # A solver-observed pair of reverse callsites is a package-local cycle.
    pairs = {(site["caller"], target) for site in callsites for target in site["targets"]
             if target in builder.scopes and not target.startswith("main")}
    for site in callsites:
        for target in site["targets"]:
            if (target, site["caller"]) in pairs and target in builder.scopes:
                emit("recursion", site["caller"], "", site["source_path"], site["line"],
                     site["column"], "pyflow_callsite_cycle",
                     f"cycle:{site_id(site)}->{target}", site)

    unique = {(row["kind"], row["owner"], row["source_path"], row["line"],
               row["column"], row["native_fact_id"]): row for row in rows}
    return sorted(unique.values(), key=lambda row: (row["source_path"], row["line"],
                                                  row["column"], row["kind"], row["native_fact_id"]))


def transitions(builder: EvidenceBuilder, root: Path, options: AnalysisOptions) -> tuple[list[dict], list[dict]]:
    state = builder.pre_projection
    observed = {(item["scope"], tuple(item["context"]))
                for item in state["analyzed_scope_contexts"]}
    rows: list[dict] = []
    frontiers: list[dict] = []
    parsed_calls: dict[Path, list[ast.Call]] = {}
    for site, callees in state["callsites"]:
        path = Path(site.source_path) if site.source_path else None
        relative = path.relative_to(root).as_posix() if path and path.is_relative_to(root) else None
        source_hash = sha(path) if path and path.is_file() else None
        source_column = site.column
        span_status = "engine"
        if source_column < 0 and path and path.is_file():
            if path not in parsed_calls:
                parsed_calls[path] = [node for node in ast.walk(ast.parse(read_source(path)))
                                      if isinstance(node, ast.Call)]
            matching_calls = [node for node in parsed_calls[path] if node.lineno == site.line]
            if len(matching_calls) == 1:
                source_column = matching_calls[0].col_offset
                span_status = "unique_source_ast_call"
        callsite_id = f"{relative}:{site.line}:{source_column}:{site.ordinal}"
        for callee in sorted(callees):
            binding_key = (site.caller_scope, tuple(site.caller_context),
                           site.line, site.column, site.ordinal, callee)
            binding = state["binding_events"].get(binding_key)
            expected = ("<global>",)
            if options.context_sensitive and callee not in builder.modules:
                token = f"{site.caller_scope}@{site.line}:{site.column}"
                expected = (*site.caller_context, token)[-options.context_depth:]
            candidate_contexts = sorted(context for scope, context in observed if scope == callee)
            status = "observed" if (callee, expected) in observed else "candidate"
            if callee not in builder.scopes:
                status = "out_of_scope"
            if binding is not None:
                status = "bound"
            row = {"caller": site.caller_scope, "caller_context": list(site.caller_context),
                   "callsite_id": callsite_id, "source_path": relative,
                   "source_sha256": source_hash, "line": site.line,
                   "column": source_column, "engine_column": site.column,
                   "source_span_status": span_status,
                   "callee": callee, "derived_callee_context": list(expected),
                   "bound_callee_context": binding["callee_context"] if binding else None,
                   "binding_event": binding,
                   "observed_callee_contexts": [list(context) for context in candidate_contexts],
                   "context_status": status,
                   "context_note": "Bound context captured at argument binding" if binding else
                   "Derived from callsite; closure-context overrides are not exposed by the public callsite index."}
            rows.append(row)
            if source_column < 0 or relative is None or source_hash is None:
                frontiers.append({"reason": "unsupported_relation", "callsite_id": callsite_id,
                                  "source_path": relative, "line": site.line,
                                  "caller_context": list(site.caller_context), "callee": callee,
                                  "detail": "source_span_unresolved"})
            if callee.startswith("<dynamic>") or status not in {"observed", "bound"}:
                frontiers.append({"reason": "dynamic_target" if callee.startswith("<dynamic>")
                                  else "unsupported_relation" if status == "candidate" else "body_missing",
                                  "callsite_id": callsite_id, "source_path": relative,
                                  "line": site.line, "caller_context": list(site.caller_context),
                                  "callee": callee, "detail": status})
    return sorted(rows, key=lambda row: (row["callsite_id"], row["callee"], row["caller_context"])), frontiers


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--context-sensitive", action="store_true")
    parser.add_argument("--max-values-per-binding", type=int, default=128)
    parser.add_argument("--max-seconds", type=float, default=30)
    parser.add_argument("--no-time-limit", action="store_true")
    parser.add_argument("--max-iterations", type=int, default=50000)
    parser.add_argument("--max-contexts-per-scope", type=int, default=64)
    parser.add_argument("--package-only", action="store_true")
    parser.add_argument("--native-boundary", action="store_true")
    args = parser.parse_args()
    max_seconds = None if args.no_time_limit else args.max_seconds
    root = args.source.resolve()
    files = sorted(root.rglob("*.py"))
    if not files:
        raise ValueError("No Python source")
    entry = next((path for path in files if path.name == "__init__.py"), files[0])
    additional = {str(path): read_source(path) for path in files if path != entry}
    options = AnalysisOptions(
        context_sensitive=args.context_sensitive, context_depth=1,
        allocation_site_sensitive_instances=False, allow_fixture_graph_loading=False,
        skip_stdlib_modules=True, skip_external_modules=True,
        analyze_reachable_only=False, seed_entry_file_scopes=False,
        fixpoint_max_iterations=args.max_iterations, fixpoint_max_seconds=max_seconds,
        max_values_per_binding=args.max_values_per_binding,
        max_contexts_per_scope=args.max_contexts_per_scope,
        requeue_policy="priority", strict_precision_mode=False, emit_solver_stats=True,
    )
    builder = EvidenceBuilder(read_source(entry), entry_path=str(entry), options=options,
                              additional_sources=additional, project_root=str(root),
                              canonical_entry_names=True)
    builder.symbolic_seed_enabled = bool(args.native_boundary and args.package_only)
    builder.symbolic_source_root = root
    graph = builder.build()
    edges, frontiers = transitions(builder, root, options)
    if args.native_boundary and args.package_only and root / "main.py" in files:
        # PyFlow uses ``main`` for its synthetic application entry. A real
        # package module named main.py remains in the checked source inventory,
        # but its package boundary semantics are unresolved under that name.
        frontiers.append({"reason": "unsupported_relation",
                          "detail": "package_main_module_name_collision",
                          "source_path": "main.py", "source_sha256": sha(root / "main.py"),
                          "line": None, "column": None})
    if args.package_only and not args.native_boundary:
        frontiers.extend(symbolic_unresolved(root, files))
    if builder.fixpoint_truncated:
        frontiers.append({"reason": "budget_exhausted", "detail": builder.fixpoint_stop_reason})
    payload = {
        "adapter_id": NATIVE_BOUNDARY_ID if args.native_boundary else ADAPTER_ID,
        "context_policy": "CS1" if args.context_sensitive else "CI",
        "options": {"max_values_per_binding": args.max_values_per_binding,
                    "max_contexts_per_scope": args.max_contexts_per_scope,
                    "iteration_limit": args.max_iterations,
                    "max_seconds": max_seconds},
        "source_files": [{"path": path.relative_to(root).as_posix(), "sha256": sha(path)}
                         for path in files],
        "modules_loaded": sorted(builder.modules),
        "pre_projection": {key: sorted(value, key=lambda row: (row["scope"], row["context"]))
                           for key, value in builder.pre_projection.items()
                           if key not in {"callsites", "binding_events"}},
        "transitions": edges, "unresolved_frontier": frontiers,
        "adjacency": {name: sorted(callees) for name, callees in graph.get().items()},
        "solver_stats": builder.solver_stats.__dict__,
        "converged": not builder.fixpoint_truncated,
        "termination_reason": builder.fixpoint_stop_reason,
        "diagnostics": list(builder.diagnostics),
    }
    if args.native_boundary:
        ast_candidates, boundary_frontiers = package_boundaries(builder, root)
        solver_state = package_solver_state(builder, root)
        relations = (solver_package_relations(builder, root, ast_candidates, solver_state)
                     if args.package_only else [])
        accepted = {(row["kind"], row["owner"], row["formal"], row["source_path"],
                     row["line"], row["column"]) for row in relations}
        for row in ast_candidates:
            key = (row["kind"], row["owner"], row["formal"], row["source_path"],
                   row["line"], row["column"])
            if key in accepted:
                continue
            boundary_frontiers.append(BoundaryFrontier(
                "pyflow", NATIVE_BOUNDARY_ID, "unsupported_relation",
                row["source_path"], row["source_sha256"], row["line"], row["column"],
                f"{row['owner']}:{row['formal']} has a parsed ScopeInfo AST candidate "
                "but no package-only solver transfer fact").record())
        payload["package_boundary_relations"] = relations
        payload["package_boundary_candidates_ast"] = ast_candidates
        payload["symbolic_seeds"] = getattr(builder, "symbolic_seed_records", [])
        payload["symbolic_solver_state"] = symbolic_solver_state(builder, root)
        payload["solver_package_state"] = solver_state
        payload["package_boundary_frontiers"] = sorted(boundary_frontiers,
            key=lambda row: (row["source_path"], row["line"] or 0,
                             row["column"] or 0, row["reason"], row["detail"]))
        payload["boundary_provenance_note"] = (
            "Marked symbolic formals are injected only in package-only mode. Relations cite "
            "PyFlow fixpoint callsite/return/global/alias state; parsed ScopeInfo candidates "
            "alone remain diagnostic. The proxy receiver models callable attribute access, "
            "not descriptor or inheritance semantics; no negative closure is implied.")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if args.output.exists():
        raise FileExistsError(args.output)
    args.output.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")


if __name__ == "__main__":
    main()
