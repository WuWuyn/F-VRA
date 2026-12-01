"""V3 full-B6 cache variation over solver-backed PyFlow package facts.

This is a B6 P2 screening contract. It does not turn a relation into an RQ1
reachability verdict or claim that app analysis is skipped for a new context.
"""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
from typing import Callable


def stable_hash(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def package_files(source: Path) -> list[dict]:
    files = sorted(path for path in source.rglob("*.py") if path != source / "main.py")
    if not files:
        raise ValueError("No package Python source")
    return [{"path": path.relative_to(source).as_posix(), "sha256": file_hash(path)} for path in files]


def import_identity(app_file: Path) -> str:
    tree = ast.parse(app_file.read_text(encoding="utf-8"), filename=str(app_file))
    imports = [ast.dump(node, include_attributes=False) for node in tree.body
               if isinstance(node, (ast.Import, ast.ImportFrom))]
    return stable_hash(imports)


def normalized_frontiers(package: dict, app: dict) -> list[dict]:
    rows = []
    for origin, items in (("package", package.get("package_boundary_frontiers", [])),
                          ("app", app.get("unresolved_frontier", []))):
        for item in items:
            rows.append({"origin": origin, "reason": item.get("reason"),
                         "source_path": item.get("source_path"), "line": item.get("line"),
                         "column": item.get("column"), "detail": item.get("detail"),
                         "callee": item.get("callee")})
    return sorted(rows, key=lambda row: json.dumps(row, sort_keys=True))


def _inputs(app: dict, scope: str, formal: str) -> list[tuple[list[str], list[str]]]:
    return [(row["context"], row.get("parameters", {}).get(formal, []))
            for row in app.get("pre_projection", {}).get("scope_inputs", [])
            if row["scope"] == scope]


def _app_transitions(app: dict, relation: dict) -> list[dict]:
    return [row for row in app.get("transitions", [])
            if row.get("source_path") == relation["source_path"]
            and row.get("line") == relation["line"]
            and row.get("caller") == relation["owner"]
            and row.get("context_status") == "bound"
            and row.get("binding_event") and not row.get("callee", "").startswith("<dynamic>")]


def _call_at(app_file: Path, row: dict, name: str) -> bool:
    """Verify the application calls the imported alias at this source site."""
    tree = ast.parse(app_file.read_text(encoding="utf-8"), filename=str(app_file))
    return any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name) and node.func.id == name
        and node.lineno == row["line"] and node.col_offset == row["column"]
        for node in ast.walk(tree)
    )


def _returned_call_link(app_file: Path, app: dict, owner: str, row: dict) -> bool:
    """Require a source assignment of an owner result followed by its call."""
    tree = ast.parse(app_file.read_text(encoding="utf-8"), filename=str(app_file))
    owner_sites = {(item["line"], item["column"])
                   for item in app.get("transitions", [])
                   if item.get("source_path") == "main.py"
                   and item.get("callee") == owner
                   and item.get("context_status") == "bound"
                   and item.get("binding_event")}
    assigned = {
        target.id for node in ast.walk(tree)
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)
        and (node.value.lineno, node.value.col_offset) in owner_sites
        for target in node.targets if isinstance(target, ast.Name)
    }
    return any(
        isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
        and node.func.id in assigned
        and node.lineno == row["line"] and node.col_offset == row["column"]
        for node in ast.walk(tree)
    )


def bind_relations(package: dict, app: dict, context: str,
                   template_identity: str, app_sha256: str,
                   app_file: Path) -> dict:
    """Join package facts to app solver values; emit no source-name-only target."""
    transitions = []
    frontiers = normalized_frontiers(package, app)
    for relation in package.get("package_boundary_relations", []):
        kind, owner, formal = relation["kind"], relation["owner"], relation["formal"]
        candidates: list[tuple[dict, list[str]]] = []
        if kind in {"callback_parameter", "receiver_method"}:
            for row in _app_transitions(app, relation):
                inputs = _inputs(app, owner, formal)
                values = next((values for scope_context, values in inputs
                               if scope_context == row["caller_context"]), [])
                target = row["callee"]
                if kind == "callback_parameter" and f"func:{target}" in values:
                    candidates.append((row, values))
                if kind == "receiver_method" and relation["member"] and target.endswith("." + relation["member"]):
                    klass = target.rsplit(".", 1)[0]
                    if f"instance:{klass}" in values:
                        candidates.append((row, values))
        elif kind == "global_binding":
            setter = relation["native_fact_id"].split("->", 1)[0].rsplit(":", 1)[0]
            for row in _app_transitions(app, relation):
                values = sorted({value for _, formal_values in _inputs(app, setter, formal)
                                 for value in formal_values})
                if f"func:{row['callee']}" in values:
                    candidates.append((row, values))
        elif kind == "return_callable":
            returns = [item for item in app.get("pre_projection", {}).get("scope_returns", [])
                       if item["scope"] == owner]
            if relation.get("seed_id"):
                for input_context, values in _inputs(app, owner, formal):
                    matching = [item for item in returns if item["context"] == input_context]
                    for value in values:
                        if not value.startswith("func:") or not any(value in item["values"] for item in matching):
                            continue
                        target = value.removeprefix("func:")
                        for row in app.get("transitions", []):
                            if (row.get("source_path") == "main.py" and row.get("callee") == target
                                    and row.get("context_status") == "bound" and row.get("binding_event")):
                                candidates.append((row, values))
            else:
                targets = {value.removeprefix("func:")
                           for value in relation["solver_fact"].get("values", [])
                           if value.startswith("func:")}
                for row in app.get("transitions", []):
                    if (row.get("source_path") == "main.py" and row.get("callee") in targets
                            and row.get("context_status") == "bound" and row.get("binding_event")
                            and any(f"func:{row['callee']}" in item["values"] for item in returns)
                            and _returned_call_link(app_file, app, owner, row)):
                        candidates.append((row, ["func:" + row["callee"]]))
        elif kind == "import_alias":
            targets = {value.removeprefix("func:")
                       for value in relation["solver_fact"].get("values", [])
                       if value.startswith("func:")}
            tree = ast.parse(app_file.read_text(encoding="utf-8"), filename=str(app_file))
            imported = any(
                isinstance(node, ast.ImportFrom) and node.module == owner
                and any(alias.name == formal and (alias.asname is None or alias.asname == formal)
                        for alias in node.names)
                for node in tree.body
            )
            if imported:
                for row in app.get("transitions", []):
                    if (row.get("source_path") == "main.py" and row.get("callee") in targets
                            and row.get("context_status") == "bound" and row.get("binding_event")
                            and _call_at(app_file, row, formal)):
                        candidates.append((row, ["func:" + row["callee"]]))
        elif kind == "container_closure":
            outer = relation["native_fact_id"].split(":", 1)[0]
            values = sorted({value for _ctx, items in _inputs(app, outer, formal)
                             for value in items})
            for row in _app_transitions(app, relation):
                if f"func:{row['callee']}" in values:
                    candidates.append((row, values))
        elif kind == "recursion":
            targets = set(relation["solver_fact"].get("targets", []))
            for row in _app_transitions(app, relation):
                if row["callee"] in targets:
                    candidates.append((row, []))
        else:
            continue
        if not candidates:
            frontiers.append({"origin": "bind", "reason": "engine_fact_missing",
                              "source_path": relation["source_path"], "line": relation["line"],
                              "column": relation["column"], "detail": relation["native_fact_id"],
                              "callee": None})
        for row, values in candidates:
            transitions.append({"relation_kind": kind, "caller": row["caller"],
                                "caller_context": row["caller_context"],
                                "source_path": row["source_path"],
                                "source_sha256": row.get("source_sha256"),
                                "line": row["line"], "column": row["column"],
                                "callee": row["callee"],
                                "callee_context": row.get("bound_callee_context"),
                                "app_callsite_id": row["callsite_id"],
                                "app_binding_values": values,
                                "package_fact_id": relation["native_fact_id"],
                                "package_seed_id": relation.get("seed_id"),
                                "template_identity": template_identity,
                                "app_source_sha256": app_sha256,
                                "context_identity": context})
    transitions = sorted({stable_hash(row): row for row in transitions}.values(),
                         key=lambda row: (row["source_path"], row["line"], row["callee"],
                                          row["caller_context"], row["package_fact_id"]))
    frontiers = sorted({stable_hash(row): row for row in frontiers}.values(),
                       key=lambda row: json.dumps(row, sort_keys=True))
    if not transitions:
        status = "UNKNOWN"
    elif frontiers:
        status = "BOUND_WITH_OPEN_FRONTIER"
    else:
        status = "BOUND_RELATION"
    evidence = {"context_identity": context, "template_identity": template_identity,
                "app_source_sha256": app_sha256, "transitions": transitions,
                "frontiers": frontiers, "status": status,
                "rq1_verdict": "NOT_EVALUATED_MICRO_PROBE"}
    evidence["evidence_sha256"] = stable_hash(evidence)
    return evidence


class PyFlowContextCache:
    """Two-level in-memory cache with explicit engine calls and event evidence."""

    def __init__(self, identities: dict[str, str],
                 analyze_package: Callable[[Path], tuple[dict, dict]],
                 analyze_app: Callable[[Path], tuple[dict, dict]],
                 validate_package: Callable[[dict, Path], None]) -> None:
        self.identities = dict(identities)
        self.analyze_package = analyze_package
        self.analyze_app = analyze_app
        self.validate_package = validate_package
        self.templates: dict[str, dict] = {}
        self.bindings: dict[str, dict] = {}

    def resolve(self, source: Path, context: str) -> dict:
        if not context:
            raise ValueError("Context identity is required")
        files = package_files(source)
        package_key = stable_hash({"files": files, "identities": self.identities})
        events = []
        work = []
        template = self.templates.get(package_key)
        if template is None:
            raw, resource = self.analyze_package(source)
            if raw.get("source_files") != files or not raw.get("converged"):
                raise ValueError("Package source or convergence mismatch")
            if any(raw.get("solver_stats", {}).get(name, 0) for name in ("bindings_capped", "contexts_capped")):
                raise ValueError("Package solver cap prevents reusable template")
            self.validate_package(raw, source)
            package_evidence = {"source_files": files,
                                "package_boundary_relations": raw.get("package_boundary_relations", []),
                                "package_boundary_frontiers": raw.get("package_boundary_frontiers", []),
                                "symbolic_seeds": raw.get("symbolic_seeds", []),
                                "solver_stats": raw.get("solver_stats", {})}
            if "main." in json.dumps(package_evidence):
                raise ValueError("Concrete application target in shared template")
            template = {"key": package_key, "identity": stable_hash(package_evidence),
                        "evidence": package_evidence}
            self.templates[package_key] = template
            events.append({"layer": "template", "event": "miss", "key": package_key})
            work.append({"phase": "package_solve", **resource})
        else:
            events.append({"layer": "template", "event": "hit", "key": package_key})
        app_file = source / "main.py"
        app_hash = file_hash(app_file)
        imports_hash = import_identity(app_file)
        binding_key = stable_hash({"template_key": package_key,
                                   "template_identity": template["identity"],
                                   "app_sha256": app_hash, "context": context,
                                   "import_binding_sha256": imports_hash})
        binding = self.bindings.get(binding_key)
        if binding is None:
            app, resource = self.analyze_app(source)
            expected_files = [*files, {"path": "main.py", "sha256": app_hash}]
            if sorted(app.get("source_files", []), key=lambda row: row["path"]) != sorted(expected_files, key=lambda row: row["path"]):
                raise ValueError("App source mismatch")
            if not app.get("converged"):
                raise ValueError("App analysis did not converge")
            if any(app.get("solver_stats", {}).get(name, 0) for name in ("bindings_capped", "contexts_capped")):
                raise ValueError("App solver cap prevents accepted binding")
            binding = bind_relations(template["evidence"], app, context,
                                     template["identity"], app_hash, app_file)
            self.bindings[binding_key] = binding
            events.append({"layer": "binding", "event": "miss", "key": binding_key})
            work.append({"phase": "app_solve", **resource})
        else:
            events.append({"layer": "binding", "event": "hit", "key": binding_key})
        return {"template": template, "binding": binding, "cache_events": events,
                "work": work, "template_count": len(self.templates),
                "binding_count": len(self.bindings)}
