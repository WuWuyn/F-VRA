"""Restricted composition of a verified PyFlow classmethod fact with real app source."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Callable

from pyshare.engine.composition.pyflow_incremental_bind import digest, file_hash, package_files


OWNER = "urllib3.util.retry.Retry.from_int"
CALLEE = "urllib3.util.retry.Retry.__init__"
PACKAGE_SITE = "urllib3/util/retry.py"
APP_CALLER = "requests.adapters.HTTPAdapter.__init__"
ENTRY_CALLER = "requests.sessions.Session.__init__"


def _method(tree: ast.AST, cls: str, method: str) -> ast.FunctionDef:
    classes = [node for node in getattr(tree, "body", [])
               if isinstance(node, ast.ClassDef) and node.name == cls]
    if len(classes) != 1:
        raise ValueError("Class definition unavailable or ambiguous")
    methods = [node for node in classes[0].body
               if isinstance(node, ast.FunctionDef) and node.name == method]
    if len(methods) != 1:
        raise ValueError("Method definition unavailable or ambiguous")
    return methods[0]


def _calls(method: ast.FunctionDef, predicate) -> list[ast.Call]:
    return [node for node in ast.walk(method) if isinstance(node, ast.Call)
            and predicate(node)]


def _assigned_name(tree: ast.AST, name: str) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            if any(isinstance(target, ast.Name) and target.id == name for target in targets):
                return True
        if (isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name)
                and node.target.id == name):
            return True
    return False


def compile_template(summary: dict, raw: dict, source: Path, identities: dict,
                     verifier: Callable) -> dict:
    files = package_files(source)
    if (summary.get("source_files") != files or raw.get("source_files") != files
            or summary.get("identities") != identities or not raw.get("converged")
            or any(value for name, value in raw.get("solver_stats", {}).items()
                   if name.endswith("_capped"))):
        raise ValueError("Package, model or solver state drift")
    hashes = {row["path"]: row["sha256"] for row in files}
    rows = [row for row in summary["accepted_relations"]
            if row["kind"] == "callback_parameter" and row["owner"] == OWNER
            and row["formal"] == "cls" and row["source_path"] == PACKAGE_SITE]
    if len(rows) != 1 or rows[0] not in raw.get("package_boundary_relations", []):
        raise ValueError("Classmethod relation unavailable or ambiguous")
    relation = rows[0]
    valid, reason = verifier(relation, raw, hashes, source)
    if not valid:
        raise ValueError("Native relation invalid: " + reason)
    tree = ast.parse((source / PACKAGE_SITE).read_text(encoding="utf-8"))
    method = _method(tree, "Retry", "from_int")
    constructor = _method(tree, "Retry", "__init__")
    if (len(method.decorator_list) != 1
            or not isinstance(method.decorator_list[0], ast.Name)
            or method.decorator_list[0].id != "classmethod"
            or not method.args.args or method.args.args[0].arg != "cls"):
        raise ValueError("Unsupported classmethod receiver")
    calls = _calls(method, lambda node: isinstance(node.func, ast.Name)
                   and node.func.id == "cls")
    if (len(calls) != 1 or calls[0].lineno != relation["line"]
            or calls[0].col_offset != relation["column"]
            or CALLEE not in relation["solver_fact"]["targets"]):
        raise ValueError("Class constructor not proven at native site")
    template = {"schema_version": "pyshare.pyflow.real_classmethod_template.1",
                "package_files": files, "identities": identities,
                "native_relation": relation,
                "constructor": {"callee": CALLEE, "source_path": PACKAGE_SITE,
                                "line": constructor.lineno,
                                "source_sha256": hashes[PACKAGE_SITE]},
                "frontiers": summary["frontiers"],
                "status": summary["status"]}
    if "requests." in json.dumps(template, sort_keys=True) or "main." in json.dumps(template, sort_keys=True):
        raise ValueError("Application target leaked into package template")
    template["identity"] = digest(template)
    return template


def bind_template(template: dict, app_root: Path, context: str) -> dict:
    paths = ("requests/adapters.py", "requests/sessions.py")
    app_hashes = {path: file_hash(app_root / path) for path in paths}
    def unknown(reason: str) -> dict:
        return {"context": context, "template_identity": template["identity"],
                "app_source_hashes": app_hashes, "transitions": [],
                "frontiers": [{"reason": reason}], "status": "UNKNOWN",
                "app_solver_invocations": 0}
    try:
        adapters = ast.parse((app_root / paths[0]).read_text(encoding="utf-8"))
        sessions = ast.parse((app_root / paths[1]).read_text(encoding="utf-8"))
        adapter_method = _method(adapters, "HTTPAdapter", "__init__")
        session_method = _method(sessions, "Session", "__init__")
    except (ValueError, SyntaxError, UnicodeError):
        return unknown("APP_SOURCE_UNSUPPORTED")
    package_imports = [alias for node in adapters.body if isinstance(node, ast.ImportFrom)
                       and node.level == 0 and node.module == "urllib3.util.retry"
                       for alias in node.names if alias.name == "Retry"
                       and (alias.asname or alias.name) == "Retry"]
    local_imports = [alias for node in sessions.body if isinstance(node, ast.ImportFrom)
                     and node.level == 1 and node.module == "adapters"
                     for alias in node.names if alias.name == "HTTPAdapter"
                     and (alias.asname or alias.name) == "HTTPAdapter"]
    package_calls = _calls(adapter_method, lambda node: isinstance(node.func, ast.Attribute)
                           and isinstance(node.func.value, ast.Name)
                           and node.func.value.id == "Retry" and node.func.attr == "from_int")
    entry_calls = _calls(session_method, lambda node: isinstance(node.func, ast.Name)
                         and node.func.id == "HTTPAdapter")
    entry_calls.sort(key=lambda node: (node.lineno, node.col_offset))
    if (len(package_imports) != 1 or len(local_imports) != 1
            or len(package_calls) != 1 or len(entry_calls) != 2
            or _assigned_name(adapters, "Retry")
            or _assigned_name(sessions, "HTTPAdapter")
            or not context.isdigit() or int(context) >= len(entry_calls)):
        return unknown("APP_BINDING_UNRESOLVED")
    call = package_calls[0]
    entry = entry_calls[int(context)]
    fact = template["native_relation"]
    package_context = [f"{APP_CALLER}@{call.lineno}:{call.col_offset}"]
    app_context = [f"{ENTRY_CALLER}@{entry.lineno}:{entry.col_offset}"]
    base = {"app_context": app_context, "package_context": package_context,
            "context": context, "template_identity": template["identity"],
            "app_source_hashes": app_hashes}
    transitions = [
        {**base, "kind": "app_boundary", "caller": APP_CALLER, "callee": OWNER,
         "callee_context": package_context,
         "site": {"path": paths[0], "line": call.lineno, "column": call.col_offset,
                  "sha256": app_hashes[paths[0]]},
         "entry_site": {"path": paths[1], "line": entry.lineno,
                        "column": entry.col_offset, "sha256": app_hashes[paths[1]]}},
        {**base, "kind": "package_classmethod", "caller": OWNER, "callee": CALLEE,
         "callee_context": [f"{OWNER}@{fact['line']}:{fact['column']}"],
         "site": {"path": fact["source_path"], "line": fact["line"],
                  "column": fact["column"], "sha256": fact["source_sha256"]},
         "native_fact_id": fact["native_fact_id"]},
    ]
    return {"context": context, "template_identity": template["identity"],
            "app_source_hashes": app_hashes, "transitions": transitions,
            "frontiers": [{"reason": "PACKAGE_PARTIAL_SUMMARY",
                           "count": len(template["frontiers"])}],
            "status": "UNKNOWN", "app_solver_invocations": 0}


class RealClassmethodCache:
    def __init__(self, identities: dict, verifier: Callable) -> None:
        self.identities = identities
        self.verifier = verifier
        self.templates = {}
        self.bindings = {}

    def resolve(self, summary: dict, raw: dict, package_source: Path,
                app_root: Path, context: str) -> dict:
        key = digest({"package_files": package_files(package_source),
                      "identities": self.identities})
        events = []
        template = self.templates.get(key)
        if template is None:
            template = compile_template(summary, raw, package_source,
                                        self.identities, self.verifier)
            self.templates[key] = template
            events.append({"layer": "template", "event": "miss"})
        else:
            events.append({"layer": "template", "event": "hit"})
        app_hashes = {path: file_hash(app_root / path)
                      for path in ("requests/adapters.py", "requests/sessions.py")}
        binding_key = digest({"template": template["identity"],
                              "app_source_hashes": app_hashes, "context": context})
        binding = self.bindings.get(binding_key)
        if binding is None:
            binding = bind_template(template, app_root, context)
            self.bindings[binding_key] = binding
            events.append({"layer": "binding", "event": "miss"})
        else:
            events.append({"layer": "binding", "event": "hit"})
        return {"template": template, "binding": binding, "cache_events": events,
                "work": {"app_solver_invocations": 0}}
