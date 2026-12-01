"""Bounded B6 composition from independently verified PyFlow package facts."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Callable

from pyshare.engine.composition.pyflow_incremental_bind import (
    MODEL, DEPENDENCY, _formal_index, _functions, _formal_arg, _target,
    digest, file_hash, package_files,
)

KINDS = {"callback_parameter", "receiver_method", "return_callable", "global_binding",
         "import_alias", "container_closure", "recursion"}


def compile_template(raw: dict, source: Path, identities: dict[str, str],
                     verifier: Callable[[dict, dict, dict, Path], tuple[bool, str]]) -> dict:
    if identities.get("model") != MODEL or identities.get("dependency") != DEPENDENCY:
        raise ValueError("Unverified model or dependency")
    files = package_files(source)
    if (raw.get("source_files") != files or not raw.get("converged")
            or any(raw.get("solver_stats", {}).get(name, 0)
                   for name in ("bindings_capped", "contexts_capped"))):
        raise ValueError("Package source, convergence or cap mismatch")
    hashes = {item["path"]: item["sha256"] for item in files}
    relations = []
    for row in raw.get("package_boundary_relations", []):
        if row["kind"] not in KINDS:
            continue
        valid, reason = verifier(row, raw, hashes, source)
        if not valid:
            raise ValueError("Invalid native relation: " + reason)
        relation = {key: row[key] for key in (
            "kind", "owner", "formal", "member", "source_path", "source_sha256",
            "line", "column", "native_fact_id", "native_fact_kind")}
        relation["formal_index"] = None
        relation["binding_owner"] = None
        relation["local_target"] = None
        relation["native_site_ordinal"] = None
        kind = row["kind"]
        if (kind in {"callback_parameter", "receiver_method", "global_binding", "container_closure"}
                or (kind == "return_callable" and row.get("seed_id"))):
            seed = next((item for item in raw.get("symbolic_seeds", [])
                         if item["seed_id"] == row.get("seed_id")), None)
            if seed is None:
                raise ValueError("Missing formal symbolic seed")
            relation["binding_owner"] = seed["owner"]
            relation["formal_index"] = _formal_index(
                _functions(source / seed["source_path"])[seed["owner"].rsplit(".", 1)[-1]],
                seed["formal"])
        if kind == "return_callable" and row.get("seed_id") is None:
            relation["local_target"] = row["native_fact_id"].rsplit("->", 1)[-1]
        elif kind == "import_alias":
            values = [item.removeprefix("func:") for item in row["solver_fact"]["values"]
                      if item.startswith("func:")]
            if len(values) != 1:
                raise ValueError("Ambiguous re-export target")
            relation["local_target"] = values[0]
        elif kind == "recursion":
            relation["local_target"] = row["native_fact_id"].rsplit("->", 1)[-1]
        fact = row["solver_fact"].get("callsite", row["solver_fact"])
        relation["native_site_ordinal"] = fact.get("ordinal")
        relations.append(relation)
    frontiers = raw.get("package_boundary_frontiers", [])
    if not relations and not frontiers:
        raise ValueError("No package relation or frontier")
    template = {"schema_version": "pyshare.pyflow.incremental_template.2",
                "package_files": files, "identities": dict(sorted(identities.items())),
                "relations": sorted(relations, key=lambda item: (
                    item["source_path"], item["line"], item["column"], item["native_fact_id"])),
                "frontiers": frontiers,
                "provenance": "P1_VERIFIED_PYFLOW_SOLVER_RELATIONS"}
    if "main." in json.dumps(template, sort_keys=True):
        raise ValueError("Concrete app target in package template")
    template["identity"] = digest(template)
    return template


def _app_index(app: Path, allowed_modules: set[str]) -> tuple[dict, list[dict]]:
    tree = ast.parse(app.read_text(encoding="utf-8"), filename=str(app))
    imports = {}
    functions = set()
    classes = {}
    calls = []
    frontiers = []
    assignments = set()
    for stmt in tree.body:
        if (isinstance(stmt, ast.ImportFrom) and stmt.module in allowed_modules
                and stmt.level == 0):
            for alias in stmt.names:
                if alias.name == "*":
                    frontiers.append({"reason": "UNSUPPORTED_IMPORT", "line": stmt.lineno})
                else:
                    imports[alias.asname or alias.name] = stmt.module + "." + alias.name
        elif isinstance(stmt, ast.FunctionDef):
            if stmt.decorator_list or stmt.args.args or len(stmt.body) != 1 or not isinstance(stmt.body[0], ast.Pass):
                frontiers.append({"reason": "UNSUPPORTED_FUNCTION_BODY", "line": stmt.lineno})
            else:
                functions.add(stmt.name)
        elif isinstance(stmt, ast.ClassDef):
            methods = {item.name for item in stmt.body if isinstance(item, ast.FunctionDef)
                       and not item.decorator_list and len(item.body) == 1
                       and isinstance(item.body[0], ast.Pass)}
            if stmt.bases or stmt.decorator_list or len(methods) != len(stmt.body):
                frontiers.append({"reason": "UNSUPPORTED_CLASS", "line": stmt.lineno})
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
            "calls": calls}, frontiers


def bind_template(template: dict, app: Path, context: str) -> dict:
    if not context or package_files(app.parent) != template["package_files"]:
        raise ValueError("Context or package source drift")
    app_hash = file_hash(app)
    modules = {item["owner"].split(".", 1)[0] for item in template["relations"]}
    modules |= {Path(item["path"]).parts[0].removesuffix(".py")
                for item in template["package_files"]}
    try:
        index, app_frontiers = _app_index(app, modules)
    except (SyntaxError, UnicodeError) as exc:
        index, app_frontiers = {}, [{"reason": "APP_PARSE_FAILED", "detail": type(exc).__name__}]
    if app_frontiers:
        return {"context": context, "app_sha256": app_hash,
                "template_identity": template["identity"], "transitions": [],
                "frontiers": app_frontiers, "status": "UNKNOWN", "app_solver_invocations": 0}
    alias = {item["owner"] + "." + item["formal"]: item["local_target"]
             for item in template["relations"] if item["kind"] == "import_alias"}
    def imported_target(call: ast.Call) -> str | None:
        if not isinstance(call.func, ast.Name):
            return None
        name = index["imports"].get(call.func.id)
        return alias.get(name, name)
    calls = index["calls"]
    def matches(owner: str):
        return [(call, assigned) for call, assigned in calls if imported_target(call) == owner]
    roots = {imported_target(call) for call, _ in calls if imported_target(call)}
    reachable = set(roots)
    while True:
        next_reachable = reachable | {item["local_target"] for item in template["relations"]
            if item["kind"] == "recursion" and item["owner"] in reachable}
        if next_reachable == reachable:
            break
        reachable = next_reachable
    transitions = []
    frontiers = list(template["frontiers"])
    for relation in template["relations"]:
        kind, owner = relation["kind"], relation["owner"]
        matched_call = None
        target = None
        resolved_site = {"path": relation["source_path"],
                         "line": relation["line"], "column": relation["column"]}
        if kind == "import_alias":
            public = owner + "." + relation["formal"]
            found = [(call, assigned) for call, assigned in calls
                     if isinstance(call.func, ast.Name)
                     and index["imports"].get(call.func.id) == public]
            if len(found) == 1:
                matched_call = found[0][0]
                target = relation["local_target"]
                resolved_site = {"path": "main.py", "line": matched_call.lineno,
                                 "column": matched_call.col_offset}
        elif kind == "recursion":
            if owner in reachable:
                root_calls = [call for call, _ in calls if imported_target(call) in roots]
                if root_calls:
                    matched_call = root_calls[0]
                    target = relation["local_target"]
        elif kind == "global_binding":
            setters, triggers = matches(relation["binding_owner"]), matches(owner)
            if len(setters) == len(triggers) == 1 and setters[0][0].lineno < triggers[0][0].lineno:
                matched_call = triggers[0][0]
                target = _target(_formal_arg(setters[0][0], relation), index)
        else:
            binding_owner = relation["binding_owner"] or owner
            found = matches(binding_owner)
            if len(found) == 1:
                matched_call, assigned = found[0]
                if kind == "return_callable" and relation["local_target"]:
                    target = relation["local_target"]
                else:
                    target = _target(_formal_arg(matched_call, relation), index,
                                     relation["member"] if kind == "receiver_method" else "")
                if kind == "return_callable":
                    later = [call for call, _ in calls if assigned
                             and isinstance(call.func, ast.Name)
                             and call.func.id == assigned and call.lineno > matched_call.lineno]
                    if len(later) == 1:
                        resolved_site = {"path": "main.py", "line": later[0].lineno,
                                         "column": later[0].col_offset}
                    else:
                        target = None
                elif assigned is not None and kind != "container_closure":
                    target = None
        if target is not None and matched_call is not None:
            transitions.append({"relation_kind": kind, "callee": target,
                "resolved_site": resolved_site,
                "package_site": {"path": relation["source_path"],
                                 "sha256": relation["source_sha256"],
                                 "line": relation["line"], "column": relation["column"],
                                 "ordinal": relation["native_site_ordinal"]},
                "app_binding_site": {"path": "main.py", "sha256": app_hash,
                                     "line": matched_call.lineno, "column": matched_call.col_offset},
                "package_fact_id": relation["native_fact_id"],
                "template_identity": template["identity"], "context": context})
        else:
            frontiers.append({"reason": "APP_BINDING_UNRESOLVED", "kind": kind,
                              "owner": owner, "package_fact_id": relation["native_fact_id"]})
    unique = {(row["relation_kind"], row["callee"], row["resolved_site"]["path"],
               row["resolved_site"]["line"], row["resolved_site"]["column"]): row
              for row in transitions}
    transitions = sorted(unique.values(), key=lambda row: (
        row["resolved_site"]["path"], row["resolved_site"]["line"], row["callee"]))
    frontiers.sort(key=lambda row: json.dumps(row, sort_keys=True))
    return {"context": context, "app_sha256": app_hash,
            "template_identity": template["identity"], "transitions": transitions,
            "frontiers": frontiers,
            "status": "BOUND_RELATION" if transitions and not frontiers else "UNKNOWN",
            "app_solver_invocations": 0}


class IncrementalCacheV2:
    def __init__(self, identities: dict[str, str], verifier: Callable) -> None:
        self.identities = dict(identities)
        self.verifier = verifier
        self.templates = {}
        self.bindings = {}

    def resolve(self, source: Path, package_raw: dict, context: str) -> dict:
        key = digest({"files": package_files(source), "identities": self.identities})
        template = self.templates.get(key)
        events = []
        if template is None:
            events.append({"layer": "template", "event": "miss", "key": key})
            template = compile_template(package_raw, source, self.identities, self.verifier)
            self.templates[key] = template
            compiled = 1
        else:
            events.append({"layer": "template", "event": "hit", "key": key})
            compiled = 0
        app_hash = file_hash(source / "main.py")
        bind_key = digest({"template": template["identity"],
                           "app_sha256": app_hash, "context": context})
        binding = self.bindings.get(bind_key)
        if binding is None:
            events.append({"layer": "binding", "event": "miss", "key": bind_key})
            binding = bind_template(template, source / "main.py", context)
            self.bindings[bind_key] = binding
            bound = 1
        else:
            events.append({"layer": "binding", "event": "hit", "key": bind_key})
            bound = 0
        return {"template": template, "binding": binding,
                "cache_events": events,
                "work": {"template_compiles": compiled, "app_binds": bound,
                         "app_solver_invocations": 0}}
