"""Restricted source-backed composition of a verified PyFlow receiver fact."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Callable

from pyshare.engine.composition.pyflow_incremental_bind import digest, file_hash, package_files
from pyshare.engine.composition.pyflow_real_classmethod_bind import _method, _calls, _assigned_name

OWNER = "urllib3.fields.RequestField.make_multipart"
TARGET = "urllib3.fields.RequestField._render_parts"
PACKAGE_PATH = "urllib3/fields.py"
APP_PATH = "requests/models.py"
APP_CALLER = "requests.models.RequestEncodingMixin._encode_files"
ENTRY_CALLER = "requests.models.PreparedRequest.prepare_body"


def compile_template(summary: dict, raw: dict, source: Path, identities: dict,
                     verifier: Callable) -> dict:
    content = {key: value for key, value in summary.items() if key != "identity"}
    files = package_files(source)
    if (summary.get("identity") != digest(content)
            or summary.get("source_files") != files
            or raw.get("source_files") != files
            or summary.get("identities") != identities
            or not raw.get("converged")
            or any(value for name, value in raw.get("solver_stats", {}).items()
                   if name.endswith("_capped"))):
        raise ValueError("Package summary, source or solver identity drift")
    candidates = [row for row in summary["accepted_relations"]
                  if row["kind"] == "receiver_method" and row["owner"] == OWNER
                  and row["formal"] == "self" and row["member"] == "_render_parts"
                  and row["source_path"] == PACKAGE_PATH]
    if len(candidates) != 1 or candidates[0] not in raw["package_boundary_relations"]:
        raise ValueError("Verified receiver relation unavailable")
    relation = candidates[0]
    hashes = {row["path"]: row["sha256"] for row in files}
    valid, reason = verifier(relation, raw, hashes, source)
    if not valid:
        raise ValueError("Native receiver relation invalid: " + reason)
    tree = ast.parse((source / PACKAGE_PATH).read_text(encoding="utf-8"))
    method = _method(tree, "RequestField", "make_multipart")
    constructor = _method(tree, "RequestField", "__init__")
    if not method.args.args or method.args.args[0].arg != "self":
        raise ValueError("Receiver method formal unsupported")
    calls = _calls(method, lambda node: isinstance(node.func, ast.Attribute)
                   and isinstance(node.func.value, ast.Name)
                   and node.func.value.id == "self"
                   and node.func.attr == "_render_parts")
    if (len(calls) != 1 or calls[0].lineno != relation["line"]
            or calls[0].col_offset != relation["column"]
            or TARGET not in relation["solver_fact"]["targets"]):
        raise ValueError("Receiver source and solver target disagree")
    template = {"schema_version": "pyshare.pyflow.real_receiver_template.1",
                "package_files": files, "identities": identities,
                "native_relation": relation,
                "constructor": {"callee": "urllib3.fields.RequestField.__init__",
                                "source_path": PACKAGE_PATH,
                                "source_sha256": hashes[PACKAGE_PATH],
                                "line": constructor.lineno},
                "frontier_count": len(summary["frontiers"]),
                "status": summary["status"]}
    if "requests." in json.dumps(template, sort_keys=True):
        raise ValueError("App target leaked into package template")
    template["identity"] = digest(template)
    return template


def bind_template(template: dict, app_root: Path, context: str) -> dict:
    app = app_root / APP_PATH
    app_hash = file_hash(app)
    def unknown(reason: str) -> dict:
        return {"context": context, "app_sha256": app_hash,
                "template_identity": template["identity"], "transitions": [],
                "frontiers": [{"reason": reason}], "status": "UNKNOWN",
                "app_solver_invocations": 0}
    try:
        tree = ast.parse(app.read_text(encoding="utf-8"))
        method = _method(tree, "RequestEncodingMixin", "_encode_files")
        entry = _method(tree, "PreparedRequest", "prepare_body")
    except (ValueError, SyntaxError, UnicodeError):
        return unknown("APP_SOURCE_UNSUPPORTED")
    imports = [alias for node in tree.body if isinstance(node, ast.ImportFrom)
               and node.level == 0 and node.module == "urllib3.fields"
               for alias in node.names if alias.name == "RequestField"
               and (alias.asname or alias.name) == "RequestField"]
    assigns = [node for node in ast.walk(method) if isinstance(node, ast.Assign)
               and any(isinstance(target, ast.Name) and target.id == "rf"
                       for target in node.targets)]
    constructors = [node.value for node in assigns if len(node.targets) == 1
                    and isinstance(node.targets[0], ast.Name)
                    and isinstance(node.value, ast.Call)
                    and isinstance(node.value.func, ast.Name)
                    and node.value.func.id == "RequestField"]
    method_calls = _calls(method, lambda node: isinstance(node.func, ast.Attribute)
                          and isinstance(node.func.value, ast.Name)
                          and node.func.value.id == "rf"
                          and node.func.attr == "make_multipart")
    entry_calls = _calls(entry, lambda node: isinstance(node.func, ast.Attribute)
                         and isinstance(node.func.value, ast.Name)
                         and node.func.value.id == "self"
                         and node.func.attr == "_encode_files")
    if (len(imports) != 1 or _assigned_name(tree, "RequestField")
            or len(assigns) != 1 or len(constructors) != 1
            or len(method_calls) != 1 or len(entry_calls) != 1
            or constructors[0].lineno >= method_calls[0].lineno
            or context != "0"):
        return unknown("APP_RECEIVER_BINDING_UNRESOLVED")
    constructor, call, entry_call = constructors[0], method_calls[0], entry_calls[0]
    app_context = [f"{ENTRY_CALLER}@{entry_call.lineno}:{entry_call.col_offset}"]
    package_context = [f"{APP_CALLER}@{call.lineno}:{call.col_offset}"]
    native = template["native_relation"]
    site = lambda path, line, column, sha: {
        "path": path, "line": line, "column": column, "sha256": sha}
    common = {"context": context, "app_context": app_context,
              "package_context": package_context,
              "template_identity": template["identity"],
              "app_sha256": app_hash}
    transitions = [
        {**common, "kind": "app_constructor", "caller": APP_CALLER,
         "callee": "urllib3.fields.RequestField.__init__",
         "callee_context": [f"{APP_CALLER}@{constructor.lineno}:{constructor.col_offset}"],
         "site": site(APP_PATH, constructor.lineno, constructor.col_offset, app_hash),
         "entry_site": site(APP_PATH, entry_call.lineno, entry_call.col_offset, app_hash)},
        {**common, "kind": "app_receiver", "caller": APP_CALLER,
         "callee": OWNER, "callee_context": package_context,
         "site": site(APP_PATH, call.lineno, call.col_offset, app_hash)},
        {**common, "kind": "package_receiver", "caller": OWNER,
         "callee": TARGET,
         "callee_context": [f"{OWNER}@{native['line']}:{native['column']}"],
         "site": site(PACKAGE_PATH, native["line"], native["column"],
                      native["source_sha256"]),
         "native_fact_id": native["native_fact_id"]},
    ]
    return {"context": context, "app_sha256": app_hash,
            "template_identity": template["identity"],
            "transitions": transitions,
            "frontiers": [{"reason": "PACKAGE_PARTIAL_SUMMARY",
                           "count": template["frontier_count"]}],
            "status": "UNKNOWN", "app_solver_invocations": 0}


class ContentBoundReceiverCache:
    def __init__(self, identities: dict, verifier: Callable) -> None:
        self.identities = dict(identities)
        self.verifier = verifier
        self.templates = {}
        self.bindings = {}

    def resolve(self, summary: dict, raw: dict, package_source: Path,
                app_root: Path, context: str) -> dict:
        key = digest({"schema": "pyflow.real_receiver.cache.1",
                      "package_files": package_files(package_source),
                      "summary": digest(summary), "raw": digest(raw),
                      "identities": self.identities})
        template = self.templates.get(key)
        events = []
        if template is None:
            template = compile_template(summary, raw, package_source,
                                        self.identities, self.verifier)
            self.templates[key] = template
            events.append({"layer": "template", "event": "miss", "key": key})
        else:
            events.append({"layer": "template", "event": "hit", "key": key})
        app_hash = file_hash(app_root / APP_PATH)
        bind_key = digest({"schema": "pyflow.real_receiver.binding.1",
                           "template": template["identity"],
                           "app_sha256": app_hash, "context": context})
        binding = self.bindings.get(bind_key)
        if binding is None:
            binding = bind_template(template, app_root, context)
            self.bindings[bind_key] = binding
            events.append({"layer": "binding", "event": "miss", "key": bind_key})
        else:
            events.append({"layer": "binding", "event": "hit", "key": bind_key})
        return {"template": template, "binding": binding, "cache_events": events,
                "work": {"app_solver_invocations": 0}}
