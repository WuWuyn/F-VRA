"""Pinned PyFlow fact producer. All emitted targets remain may-target candidates."""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import tokenize

from pyshare.engine.facts.source_inventory import QueryInput, SourceInventory, file_sha
from pyshare.engine.facts.pyflow_precise_publication import resolve_precise_source_site


SCHEMA = "pyshare.reachability.pyflow_raw.1"
SELECTED_SOURCE_IDENTITY = "67deab0e059fd2fa77e23e935292bc41a409e39289b98d23c070f2be94e1c84e"


def selected_source_identity(repo: Path) -> str:
    """Read the selected tree identity, not a caller-supplied engine alias."""
    vendor = repo / "vendor/pyflow"
    manifest = json.loads((vendor / "SOURCES.json").read_text(encoding="utf-8"))
    if (manifest.get("schema") != "pyshare.pyflow_vendor.2"
            or manifest.get("selected_engine_path") != "engine/src/pyflow"
            or manifest.get("source_lineage", {}).get("source_identity")
            != SELECTED_SOURCE_IDENTITY):
        raise ValueError("Selected PyFlow source identity differs from SOURCES.json")
    for relative, expected in manifest["files"].items():
        path = vendor / relative
        if not path.is_file() or path.is_symlink() or file_sha(path) != expected:
            raise ValueError(f"Selected PyFlow source drift: {relative}")
    return SELECTED_SOURCE_IDENTITY


def _source(path: Path) -> str:
    with tokenize.open(path) as handle:
        return handle.read()


def _atoms(values) -> list[str]:
    return sorted({f"{value.kind}:{value.name}" for value in values})


def _abstract_value_records(values, normalize) -> list[dict] | None:
    if values is None:
        return None
    return sorted(
        ({"kind": value.kind, "name": normalize(value.name),
          "closure_context": ([normalize(part) for part in value.closure_context]
                              if value.closure_context is not None else None)}
         for value in values),
        key=lambda row: (row["kind"], row["name"], row["closure_context"] or []),
    )


def capture_callsite_abstract_values(builder, site, callsite_id: str,
                                     source_hash: str | None, normalize) -> dict | None:
    """Publish values observed in native `_eval_expr`, without evaluating again."""
    key = (site.caller_scope, tuple(site.caller_context), site.source_path, site.line,
           site.column, site.ordinal)
    observed = getattr(builder, "callsite_abstract_values", {}).get(key)
    if observed is None or source_hash is None:
        return None
    values = observed["values"]
    return {
        "origin": "PYFLOW_SAME_RUN_EXPRESSION_EVALUATION",
        "source_sha256": source_hash,
        "callsite_id": callsite_id,
        "caller_context": [normalize(part) for part in site.caller_context],
        "observed_evaluations": observed["observed_evaluations"],
        "target_values": _abstract_value_records(values.get(("target", 0)), normalize),
        "receiver_values": _abstract_value_records(values.get(("receiver", 0)), normalize),
        "positional_arguments": [
            {"kind": kind, "values": _abstract_value_records(values.get(("positional", index)), normalize)}
            for index, kind in enumerate(observed["positional_kinds"])
        ],
        "keyword_arguments": [
            {"name": name, "values": _abstract_value_records(values.get(("keyword", index)), normalize)}
            for index, name in enumerate(observed["keyword_names"])
        ],
        "possible_targets_complete": False,
    }


def _source_calls(path: Path, module: str) -> list[tuple[str, int, int]]:
    class Calls(ast.NodeVisitor):
        def __init__(self):
            self.scope: list[str] = []
            self.rows: list[tuple[str, int, int]] = []

        def visit_ClassDef(self, node):
            self.scope.append(node.name)
            self.generic_visit(node)
            self.scope.pop()

        def visit_FunctionDef(self, node):
            self.scope.append(node.name)
            self.generic_visit(node)
            self.scope.pop()

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_Call(self, node):
            self.rows.append((".".join(part for part in (module, *self.scope) if part), node.lineno,
                              node.col_offset))
            self.generic_visit(node)

    visitor = Calls()
    visitor.visit(ast.parse(_source(path), filename=str(path)))
    return visitor.rows


@dataclass(frozen=True)
class SolverBudget:
    max_seconds: float = 30.0
    max_iterations: int = 50000
    max_values_per_binding: int = 128
    max_contexts_per_scope: int = 64

    def validate(self) -> None:
        if min(self.max_seconds, self.max_iterations, self.max_values_per_binding,
               self.max_contexts_per_scope) <= 0:
            raise ValueError("Every solver bound must be positive")


def ledger_builder_class():
    """PyFlow builder that also keeps the values it evaluated at every callsite.

    Built on demand so importing this module does not require PyFlow.
    """
    from pyflow.analysis.callgraph.constraint_based.engine import ConstraintCallGraphBuilder

    class LedgerBuilder(ConstraintCallGraphBuilder):
        def _eval_expr(self, scope, scope_context, expr, env, callees,
                       input_changed_scope_contexts):
            frames = self.__dict__.setdefault("_call_capture_frames", [])
            frame = None
            if isinstance(expr, ast.Call) and self._callsite_ordinals.get(id(expr), -1) >= 0:
                roles: dict[int, list[tuple[str, int]]] = {}

                def observe(node, role):
                    roles.setdefault(id(node), []).append(role)

                observe(expr.func, ("target", 0))
                if isinstance(expr.func, ast.Attribute):
                    observe(expr.func.value, ("receiver", 0))
                for index, arg in enumerate(expr.args):
                    observe(arg.value if isinstance(arg, ast.Starred) else arg,
                            ("positional", index))
                for index, keyword in enumerate(expr.keywords):
                    observe(keyword.value, ("keyword", index))
                frame = {"roles": roles, "values": {},
                         "positional_kinds": ["star" if isinstance(arg, ast.Starred)
                                              else "positional" for arg in expr.args],
                         "keyword_names": [keyword.arg for keyword in expr.keywords],
                         "site": (scope.name,
                                  tuple(self._normalize_context_for_scope(scope.name, scope_context)),
                                  self._scope_source_path(scope),
                                  int(getattr(expr, "lineno", -1) or -1),
                                  int(getattr(expr, "col_offset", -1) or -1),
                                  self._callsite_ordinals[id(expr)])}
                frames.append(frame)
            try:
                result = super()._eval_expr(scope, scope_context, expr, env, callees,
                                            input_changed_scope_contexts)
            except BaseException:
                if frame is not None:
                    frames.pop()
                raise
            if frame is not None:
                frames.pop()
                ledger = self.__dict__.setdefault("callsite_abstract_values", {})
                row = ledger.setdefault(frame["site"],
                                        {"values": {}, "positional_kinds": frame["positional_kinds"],
                                         "keyword_names": frame["keyword_names"],
                                         "observed_evaluations": 0})
                row["observed_evaluations"] += 1
                for role, values in frame["values"].items():
                    row["values"].setdefault(role, set()).update(values)
            for active in frames:
                for role in active["roles"].get(id(expr), ()):
                    active["values"].setdefault(role, set()).update(result)
            return result

        def _record_callsite_callee(self, caller_scope, caller_context, call_node, callee_name):
            super()._record_callsite_callee(caller_scope, caller_context, call_node, callee_name)
            key = (caller_scope.name,
                   tuple(self._normalize_context_for_scope(caller_scope.name, caller_context)),
                   int(getattr(call_node, "lineno", -1) or -1),
                   int(getattr(call_node, "col_offset", -1) or -1),
                   self._callsite_ordinals.get(id(call_node), -1), callee_name)
            if not hasattr(self, "_pending_binding_site"):
                self._pending_binding_site = {}
            self._pending_binding_site[callee_name] = key

        def _bind_call_arguments(self, callee_scope_name, callee_context, arg_values,
                                 kwarg_values, star_arg_values=None,
                                 dynamic_kwarg_values=None):
            key = getattr(self, "_pending_binding_site", {}).pop(callee_scope_name, None)
            changed = super()._bind_call_arguments(
                callee_scope_name, callee_context, arg_values, kwarg_values,
                star_arg_values=star_arg_values,
                dynamic_kwarg_values=dynamic_kwarg_values)
            if key is not None:
                if not hasattr(self, "binding_events"):
                    self.binding_events = {}
                normalized = self._normalize_context_for_scope(callee_scope_name, callee_context)
                self.binding_events[key] = {
                    "callee_context": list(normalized),
                    "argument_values": [_atoms(values) for values in arg_values],
                    "keyword_values": {name: _atoms(values)
                                       for name, values in sorted(kwarg_values.items())},
                    "bound_parameters": {name: _atoms(values) for name, values in sorted(
                        self.scope_inputs.get((callee_scope_name, normalized), {}).items())},
                }
            return changed

        def _materialize_graph(self):
            self.raw_before_projection = {
                "scope_inputs": [{"scope": scope, "context": list(context),
                                  "parameters": {name: _atoms(values)
                                                 for name, values in sorted(params.items())}}
                                 for (scope, context), params in self.scope_inputs.items()],
                "scope_returns": [{"scope": scope, "context": list(context),
                                   "values": _atoms(values)}
                                  for (scope, context), values in self.scope_returns.items()],
                "scope_callees": [{"scope": scope, "context": list(context),
                                   "callees": sorted(callees)}
                                  for (scope, context), callees in self.scope_callees.items()],
                "analyzed_scope_contexts": [
                    {"scope": scope, "context": list(context)}
                    for scope, context in self._analyzed_scope_contexts],
                "callsites": list(self.call_site_edge_index().items()),
                "binding_events": dict(getattr(self, "binding_events", {})),
                "module_bindings": {scope: {name: _atoms(values)
                                             for name, values in sorted(bindings.items())}
                                    for scope, bindings in self.module_bindings.items()},
                "instance_fields": {scope: {name: _atoms(values)
                                             for name, values in sorted(fields.items())}
                                    for scope, fields in self.instance_fields.items()},
                "class_fields": {scope: {name: _atoms(values)
                                          for name, values in sorted(fields.items())}
                                 for scope, fields in self.class_fields.items()},
                "container_elements": {name: _atoms(values)
                                       for name, values in self.container_elements.items()},
            }
            return super()._materialize_graph()

    return LedgerBuilder


def produce_raw_facts(query: QueryInput, inventory: SourceInventory, *, repo: Path,
                      budget: SolverBudget = SolverBudget()) -> dict:
    """Run one bounded selected-source query and retain solver/source gaps.

    The process runner must enforce a separate wall-clock and memory bound.
    The builder's finite worklist is not a finite possible-target envelope.
    """
    from pyflow.analysis.callgraph.constraint_based.model import AnalysisOptions

    budget.validate()
    if selected_source_identity(repo) != SELECTED_SOURCE_IDENTITY:
        raise ValueError("PyFlow source identity drift")
    if inventory.query_identity != query.identity or inventory.disposition != "ELIGIBLE":
        raise ValueError("Source inventory is ineligible or belongs to another query")
    if len(query.source_roots) != 1:
        raise ValueError("MULTI_SOURCE_ROOT_UNSUPPORTED")
    base = Path(query.source_roots[0].path).resolve()
    engine_prefix = base.name
    declared_prefix = query.source_roots[0].import_prefix
    module_prefixes: dict[str, str] = {}

    def normalize(name: str) -> str:
        for engine_module in sorted(module_prefixes, key=len, reverse=True):
            if name == engine_module or name.startswith(engine_module + "."):
                return module_prefixes[engine_module] + name[len(engine_module):]
        if name == engine_prefix:
            return declared_prefix or "<root>"
        if name.startswith(engine_prefix + "."):
            suffix = name[len(engine_prefix) + 1:]
            return f"{declared_prefix}.{suffix}" if declared_prefix else suffix
        return name

    def normalize_context(context) -> list[str]:
        return [normalize(item) for item in context]
    if not inventory.root_anchors:
        raise ValueError("No resolved entry root")
    entry_relative = inventory.root_anchors[0].source_file.split("/", 1)[1]
    entry = (base / entry_relative).resolve()
    if not entry.is_file() or file_sha(entry) != inventory.root_anchors[0].source_sha256:
        raise ValueError("Entry source drift")
    files = sorted(base.rglob("*.py"))
    if [(row.path, row.sha256) for row in inventory.source_files] != sorted(
            (path.relative_to(base).as_posix(), file_sha(path)) for path in files):
        raise ValueError("Source inventory drift")

    LedgerBuilder = ledger_builder_class()
    options = AnalysisOptions(
        context_sensitive=True, context_depth=1,
        allocation_site_sensitive_instances=False, allow_fixture_graph_loading=False,
        skip_stdlib_modules=True, skip_external_modules=True,
        analyze_reachable_only=True, seed_entry_file_scopes=True,
        fixpoint_max_iterations=budget.max_iterations,
        fixpoint_max_seconds=budget.max_seconds,
        max_values_per_binding=budget.max_values_per_binding,
        max_contexts_per_scope=budget.max_contexts_per_scope,
        requeue_policy="priority", strict_precision_mode=False, emit_solver_stats=True,
    )
    additional = {str(path): _source(path) for path in files if path != entry}
    builder = LedgerBuilder(_source(entry), entry_path=str(entry), options=options,
                            additional_sources=additional, project_root=str(base),
                            canonical_entry_names=True)
    graph = builder.build()
    for engine_module, module_info in builder.modules.items():
        source_path = module_info.path
        if not source_path:
            continue
        path = Path(source_path).resolve()
        if not path.is_relative_to(base):
            continue
        relative = path.relative_to(base).with_suffix("")
        parts = list(relative.parts)
        if parts[-1] == "__init__":
            parts.pop()
        module_prefixes[engine_module] = ".".join(
            part for part in (declared_prefix, *parts) if part)
    state = builder.raw_before_projection
    transitions: list[dict] = []
    frontiers: list[dict] = []
    site_rows: list[dict] = []
    for site, callees in state["callsites"]:
        path = Path(site.source_path) if site.source_path else None
        relative = path.relative_to(base).as_posix() if path and path.is_relative_to(base) else None
        source_hash = file_sha(path) if path and path.is_file() else None
        column, span = (resolve_precise_source_site(path, site.line, site.column)
                        if path and path.is_file()
                        else (site.column, "source_missing"))
        site_id = f"{relative}:{site.line}:{column}:{site.ordinal}"
        site_rows.append({"callsite_id": site_id, "caller": normalize(site.caller_scope),
                          "engine_caller": site.caller_scope,
                          "caller_context": normalize_context(site.caller_context),
                          "source_path": relative, "source_sha256": source_hash,
                          "line": site.line, "column": column,
                          "source_span_status": span,
                          "engine_observed": True,
                           "caller_side_abstract_values": capture_callsite_abstract_values(
                               builder, site, site_id, source_hash, normalize),
                          "candidate_targets": sorted(normalize(callee) for callee in callees),
                          "possible_targets_complete": False})
        if not callees:
            frontiers.append({"kind": "empty_candidate_set", "callsite_id": site_id,
                              "caller": normalize(site.caller_scope), "source_path": relative})
        for callee in sorted(callees):
            binding_key = (site.caller_scope, tuple(site.caller_context),
                           site.line, site.column, site.ordinal, callee)
            binding = state["binding_events"].get(binding_key)
            row = {"caller": normalize(site.caller_scope),
                   "engine_caller": site.caller_scope,
                   "caller_context": normalize_context(site.caller_context),
                   "callee": normalize(callee), "engine_callee": callee,
                   "callee_context": normalize_context(binding["callee_context"])
                   if binding else [],
                   "binding_event": binding,
                   "callsite_id": site_id, "source_path": relative,
                   "source_sha256": source_hash, "line": site.line,
                   "column": column, "source_span_status": span,
                   "source_fact_id": hashlib.sha256(
                       json.dumps([site_id, site.caller_scope, list(site.caller_context),
                                   callee], separators=(",", ":")).encode()).hexdigest(),
                   "possible_targets_complete": False}
            transitions.append(row)
            if relative is None or source_hash is None or column < 0:
                frontiers.append({"kind": "source_span_unresolved", "callsite_id": site_id,
                                  "caller": normalize(site.caller_scope), "callee": normalize(callee)})
            if callee.startswith("<dynamic>") or callee not in builder.scopes:
                frontiers.append({"kind": "dynamic_target" if callee.startswith("<dynamic>")
                                  else "body_missing", "callsite_id": site_id,
                                  "caller": normalize(site.caller_scope),
                                  "callee": normalize(callee)})
    observed_source_spans = {(row["source_path"], row["line"], row["column"])
                             for row in site_rows}
    for path in files:
        relative = path.relative_to(base).as_posix()
        parts = list(path.relative_to(base).with_suffix("").parts)
        if parts[-1] == "__init__":
            parts.pop()
        module = ".".join(part for part in (declared_prefix, *parts) if part)
        for caller, line, column in _source_calls(path, module):
            if (relative, line, column) in observed_source_spans:
                continue
            site_id = f"{relative}:{line}:{column}:source"
            site_rows.append({"callsite_id": site_id, "caller": caller,
                              "engine_caller": None, "caller_context": [],
                              "source_path": relative, "source_sha256": file_sha(path),
                              "line": line, "column": column,
                              "source_span_status": "source_ast_unobserved",
                              "engine_observed": False,
                               "caller_side_abstract_values": None,
                              "candidate_targets": [],
                              "possible_targets_complete": False})
            frontiers.append({"kind": "unobserved_callsite", "callsite_id": site_id,
                              "caller": caller, "source_path": relative})
    visited = {normalize(row["scope"]) for row in state["analyzed_scope_contexts"]}
    loaded_modules = sorted(normalize(module) for module in builder.modules)
    for anchor in inventory.root_anchors:
        if anchor.symbol not in visited:
            frontiers.append({"kind": "root_unvisited", "root": anchor.symbol})
    if builder.fixpoint_truncated:
        frontiers.append({"kind": "budget_exhausted", "detail": builder.fixpoint_stop_reason})
    coverage = []
    for row in inventory.source_files:
        # Module names are only a heuristic for load/visit reporting. They
        # never become coverage attestations for a negative certificate.
        parts = list(Path(row.path).with_suffix("").parts)
        if parts[-1] == "__init__":
            parts.pop()
        module = ".".join(part for part in (declared_prefix, *parts) if part)
        loaded = module in loaded_modules
        coverage.append({**row.record(), "loaded": loaded, "seeded": row.path == entry_relative,
                         "visited": any(anchor.source_file == row.identity and anchor.symbol in visited
                                        for anchor in inventory.functions),
                         "covered": False})
    return {"schema": SCHEMA, "query_identity": query.identity,
            "selected_source_identity": SELECTED_SOURCE_IDENTITY,
            "source_identity": inventory.source_identity,
            "entry_file": entry_relative, "budget": asdict(budget),
            "solver": {"converged": not builder.fixpoint_truncated,
                       "termination_reason": builder.fixpoint_stop_reason,
                       "stats": builder.solver_stats.__dict__,
                       "diagnostics": list(builder.diagnostics)},
            "source_files": [{"path": row.path, "sha256": row.sha256}
                             for row in inventory.source_files],
            "loaded_modules": loaded_modules,
            "coverage": coverage,
            "scope_inputs": state["scope_inputs"],
            "scope_returns": state["scope_returns"],
            "scope_callees": state["scope_callees"],
            "module_bindings": state["module_bindings"],
            "instance_fields": state["instance_fields"],
            "class_fields": state["class_fields"],
            "container_elements": state["container_elements"],
            "analyzed_scope_contexts": [{**row, "scope": normalize(row["scope"]),
                                         "engine_scope": row["scope"],
                                         "context": normalize_context(row["context"])}
                                        for row in state["analyzed_scope_contexts"]],
            "callsites": sorted(site_rows, key=lambda row: row["callsite_id"]),
            "transitions": sorted(transitions, key=lambda row: row["source_fact_id"]),
            "unresolved_frontier": frontiers,
            "adjacency": {name: sorted(callees) for name, callees in graph.get().items()}}
