"""Restricted incremental binding of verified PyFlow package boundary facts.

This is a method probe, not a general Python interpreter or an RQ1 verdict.
Unsupported application syntax is an explicit frontier.
"""

from __future__ import annotations

import ast
import hashlib
import json
from pathlib import Path
from typing import Callable

SUPPORTED = {"callback_parameter", "receiver_method", "return_callable", "global_binding"}
MODEL = "PF-P1-SYMBOLIC-3"
DEPENDENCY = "B6_FIXTURE_SOURCE_V1"


def digest(data: object) -> str:
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=False).encode("utf-8")).hexdigest()


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def package_files(source: Path) -> list[dict]:
    return [{"path": path.relative_to(source).as_posix(), "sha256": file_hash(path)}
            for path in sorted(source.rglob("*.py")) if path != source / "main.py"]


def _functions(source: Path) -> dict[str, ast.FunctionDef]:
    tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
    return {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}


def _formal_index(fn: ast.FunctionDef, formal: str) -> int:
    names = [arg.arg for arg in fn.args.posonlyargs + fn.args.args]
    if formal not in names or fn.args.vararg or fn.args.kwarg:
        raise ValueError("Unsupported formal binding: " + formal)
    return names.index(formal)


def compile_template(raw: dict, source: Path, identities: dict[str, str],
                     verify_relation: Callable[[dict, dict, dict, Path], tuple[bool, str]]) -> dict:
    """Require a verified solver relation for every exported template relation."""
    if (identities.get("model") != MODEL or identities.get("dependency") != DEPENDENCY
            or not callable(verify_relation)):
        raise ValueError("Unverified model, dependency or relation checker")
    files = package_files(source)
    if (raw.get("source_files") != files or not raw.get("converged")
            or any(raw.get("solver_stats", {}).get(name, 0)
                   for name in ("bindings_capped", "contexts_capped"))):
        raise ValueError("Package source, convergence or cap mismatch")
    hashes = {row["path"]: row["sha256"] for row in files}
    relations = []
    for row in raw.get("package_boundary_relations", []):
        if row.get("kind") not in SUPPORTED:
            continue
        valid, proof = verify_relation(row, raw, hashes, source)
        if not valid:
            raise ValueError("Invalid native package relation: " + proof)
        package_path = source / row["source_path"]
        funcs = _functions(package_path)
        owner_fn = funcs.get(row["owner"].rsplit(".", 1)[-1])
        setter = (row["solver_fact"]["global_write"]["scope"]
                  if row["kind"] == "global_binding" else None)
        formal_fn = funcs.get(setter.rsplit(".", 1)[-1]) if setter else owner_fn
        if formal_fn is None:
            raise ValueError("Package formal source unavailable")
        index = _formal_index(formal_fn, row["formal"])
        relation = {key: row[key] for key in (
            "kind", "owner", "formal", "member", "source_path", "source_sha256",
            "line", "column", "native_fact_id", "native_fact_kind")}
        relation["formal_index"] = index
        relation["setter_owner"] = setter
        relation["native_site_ordinal"] = (row["solver_fact"].get("callsite", row["solver_fact"])
                                            .get("ordinal"))
        relations.append(relation)
    if not relations:
        raise ValueError("No supported verified package relation")
    template = {"schema_version": "pyshare.pyflow.incremental_template.1",
                "package_files": files, "identities": dict(sorted(identities.items())),
                "relations": sorted(relations, key=lambda row: (row["source_path"],
                              row["line"], row["column"], row["native_fact_id"])),
                "frontiers": raw.get("package_boundary_frontiers", []),
                "provenance": "P1_VERIFIED_PYFLOW_SOLVER_RELATIONS"}
    if "main." in json.dumps(template, sort_keys=True):
        raise ValueError("Concrete app target in reusable package template")
    template["identity"] = digest(template)
    return template


def _app_index(app: Path) -> tuple[dict, list[dict]]:
    tree = ast.parse(app.read_text(encoding="utf-8"), filename=str(app))
    imports: dict[str, str] = {}
    functions: set[str] = set()
    classes: dict[str, set[str]] = {}
    calls: list[tuple[ast.Call, str | None]] = []
    frontiers: list[dict] = []
    assignments: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.ImportFrom) and stmt.module == "lib" and stmt.level == 0:
            for alias in stmt.names:
                if alias.name == "*":
                    frontiers.append({"reason": "UNSUPPORTED_IMPORT", "line": stmt.lineno})
                else:
                    imports[alias.asname or alias.name] = "lib." + alias.name
        elif isinstance(stmt, ast.FunctionDef):
            if stmt.decorator_list or stmt.args.args or len(stmt.body) != 1 or not isinstance(stmt.body[0], ast.Pass):
                frontiers.append({"reason": "UNSUPPORTED_FUNCTION_BODY", "line": stmt.lineno})
            else:
                functions.add(stmt.name)
        elif isinstance(stmt, ast.ClassDef):
            if stmt.bases or stmt.decorator_list:
                frontiers.append({"reason": "UNSUPPORTED_CLASS", "line": stmt.lineno})
            else:
                methods = {item.name for item in stmt.body if isinstance(item, ast.FunctionDef)
                           and not item.decorator_list and len(item.body) == 1
                           and isinstance(item.body[0], ast.Pass)}
                if len(methods) != len(stmt.body):
                    frontiers.append({"reason": "UNSUPPORTED_CLASS_BODY", "line": stmt.lineno})
                else:
                    classes[stmt.name] = methods
        elif isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            calls.append((stmt.value, None))
        elif (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
              and isinstance(stmt.targets[0], ast.Name) and isinstance(stmt.value, ast.Call)):
            name = stmt.targets[0].id
            if name in assignments or name in imports or name in functions or name in classes:
                frontiers.append({"reason": "APP_REBIND", "line": stmt.lineno})
            assignments.add(name)
            calls.append((stmt.value, name))
        else:
            frontiers.append({"reason": "UNSUPPORTED_APP_STMT", "line": getattr(stmt, "lineno", -1)})
    return {"imports": imports, "functions": functions, "classes": classes,
            "calls": calls, "assignments": assignments}, frontiers


def _formal_arg(call: ast.Call, relation: dict) -> ast.expr | None:
    index = relation["formal_index"]
    positional = call.args[index] if index < len(call.args) else None
    keywords = [row.value for row in call.keywords if row.arg == relation["formal"]]
    return positional if positional is not None and not keywords else (
        keywords[0] if positional is None and len(keywords) == 1 else None)


def _target(expr: ast.expr | None, index: dict, member: str = "") -> str | None:
    if isinstance(expr, ast.Name) and not member and expr.id in index["functions"]:
        return "main." + expr.id
    if (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name)
            and not expr.args and not expr.keywords and member
            and member in index["classes"].get(expr.func.id, set())):
        return "main." + expr.func.id + "." + member
    return None


def bind_template(template: dict, app: Path, context: str) -> dict:
    if not context or package_files(app.parent) != template["package_files"]:
        raise ValueError("Context or package source drift")
    app_hash = file_hash(app)
    try:
        index, frontiers = _app_index(app)
    except (SyntaxError, UnicodeError) as exc:
        index, frontiers = {}, [{"reason": "APP_PARSE_FAILED", "detail": type(exc).__name__}]
    if frontiers:
        return {"context": context, "app_sha256": app_hash,
                "template_identity": template["identity"], "transitions": [],
                "frontiers": frontiers, "status": "UNKNOWN", "app_solver_invocations": 0}
    transitions = []
    frontiers = list(template["frontiers"])
    calls = index["calls"]
    for relation in template["relations"]:
        kind = relation["kind"]
        owner = relation["owner"]
        def direct_matches(name: str) -> list[tuple[ast.Call, str | None]]:
            return [(call, assigned) for call, assigned in calls
                    if isinstance(call.func, ast.Name) and index["imports"].get(call.func.id) == name]
        app_call: ast.Call | None = None
        target: str | None = None
        resolved_site: dict | None = None
        if kind == "global_binding":
            setters = direct_matches(relation["setter_owner"])
            triggers = direct_matches(owner)
            if len(setters) == len(triggers) == 1 and setters[0][0].lineno < triggers[0][0].lineno:
                app_call = triggers[0][0]
                target = _target(_formal_arg(setters[0][0], relation), index)
        else:
            matches = direct_matches(owner)
            if len(matches) == 1:
                app_call, assigned = matches[0]
                target = _target(_formal_arg(app_call, relation), index,
                                 relation["member"] if kind == "receiver_method" else "")
                if kind == "return_callable":
                    invocations = [(call, var) for call, var in calls
                                   if assigned and isinstance(call.func, ast.Name)
                                   and call.func.id == assigned and call.lineno > app_call.lineno]
                    if len(invocations) == 1:
                        call = invocations[0][0]
                        resolved_site = {"path": "main.py", "line": call.lineno,
                                         "column": call.col_offset}
                    else:
                        target = None
                elif assigned is not None:
                    target = None
        if app_call is not None and target:
            site = resolved_site or {"path": relation["source_path"],
                                     "line": relation["line"], "column": relation["column"]}
            transitions.append({"relation_kind": kind, "callee": target,
                "resolved_site": site,
                "package_site": {"path": relation["source_path"],
                                 "sha256": relation["source_sha256"],
                                 "line": relation["line"], "column": relation["column"],
                                 "ordinal": relation["native_site_ordinal"]},
                "app_binding_site": {"path": "main.py", "sha256": app_hash,
                                     "line": app_call.lineno, "column": app_call.col_offset},
                "package_fact_id": relation["native_fact_id"],
                "template_identity": template["identity"], "context": context})
        else:
            frontiers.append({"reason": "APP_BINDING_UNRESOLVED", "kind": kind,
                              "owner": owner, "formal": relation["formal"],
                              "package_fact_id": relation["native_fact_id"]})
    transitions.sort(key=lambda row: (row["resolved_site"]["path"],
                      row["resolved_site"]["line"], row["callee"]))
    frontiers.sort(key=lambda row: json.dumps(row, sort_keys=True))
    return {"context": context, "app_sha256": app_hash,
            "template_identity": template["identity"], "transitions": transitions,
            "frontiers": frontiers,
            "status": "BOUND_RELATION" if transitions and not frontiers else "UNKNOWN",
            "app_solver_invocations": 0}


class IncrementalCache:
    def __init__(self, identities: dict[str, str], verifier: Callable) -> None:
        self.identities = dict(identities)
        self.verifier = verifier
        self.templates: dict[str, dict] = {}
        self.bindings: dict[str, dict] = {}

    def resolve(self, source: Path, package_raw: dict, context: str,
                overrides: dict[str, str] | None = None) -> dict:
        identities = {**self.identities, **(overrides or {})}
        key = digest({"package_files": package_files(source), "identities": identities})
        events = []
        template = self.templates.get(key)
        if template is None:
            events.append({"layer": "template", "event": "miss", "key": key})
            try:
                template = compile_template(package_raw, source, identities, self.verifier)
            except (ValueError, OSError, SyntaxError) as exc:
                events.append({"layer": "template", "event": "reject", "reason": str(exc)})
                return {"binding": {"context": context, "transitions": [],
                    "frontiers": [{"reason": "TEMPLATE_REJECTED", "detail": str(exc)}],
                    "status": "UNKNOWN", "app_solver_invocations": 0},
                    "cache_events": events, "work": {"template_compiles": 0,
                    "app_binds": 0, "app_solver_invocations": 0}, "template": None}
            self.templates[key] = template
            compiled = 1
        else:
            events.append({"layer": "template", "event": "hit", "key": key})
            compiled = 0
        app_hash = file_hash(source / "main.py")
        bind_key = digest({"template_identity": template["identity"], "app_sha256": app_hash,
                           "context": context, "import_identity": app_hash})
        bound = self.bindings.get(bind_key)
        if bound is None:
            events.append({"layer": "binding", "event": "miss", "key": bind_key})
            bound = bind_template(template, source / "main.py", context)
            self.bindings[bind_key] = bound
            bound_work = 1
        else:
            events.append({"layer": "binding", "event": "hit", "key": bind_key})
            bound_work = 0
        return {"template": template, "binding": bound, "cache_events": events,
                "work": {"template_compiles": compiled, "app_binds": bound_work,
                         "app_solver_invocations": 0}}
