"""General source-backed package fact composition for bounded PyFlow contexts.

This module emits candidate relations, never project reachability verdicts.
"""

from __future__ import annotations

from collections import defaultdict
import ast
from dataclasses import dataclass
import json
from pathlib import Path
from typing import Callable

from pyshare.engine.composition.pyflow_incremental_bind import digest, file_hash, package_files


RELATION_KINDS = {
    "callback_parameter", "receiver_method", "return_callable", "import_alias",
    "global_binding", "container_closure", "recursion",
}


def compile_template(
    summary: dict, raw: dict, package_source: Path,
    verifier: Callable[[dict, dict, dict[str, str], Path], tuple[bool, str]],
    review: dict | None = None,
) -> dict:
    """Admit only relations validated against the same native solver/source."""
    source_files = package_files(package_source)
    content = {key: value for key, value in summary.items() if key != "identity"}
    if (summary.get("identity") != digest(content)
            or summary.get("source_files") != source_files
            or raw.get("source_files") != source_files
            or not raw.get("converged")
            or any(value for name, value in raw.get("solver_stats", {}).items()
                   if name.endswith("_capped"))):
        raise ValueError("Package summary, raw, source or cap identity drift")
    identities = summary.get("identities", {})
    if (identities.get("model") != "PF-P1-SYMBOLIC-3"
            or not identities.get("engine_commit") or not identities.get("dependency")):
        raise ValueError("Unsupported package model or missing identity")
    if review is not None and (not review.get("projection_review_pass")
                               or review.get("accepted_relations") != len(summary["accepted_relations"])):
        raise ValueError("Package review does not accept this relation population")
    native = {digest(row) for row in raw.get("package_boundary_relations", [])}
    hashes = {row["path"]: row["sha256"] for row in source_files}
    accepted = []
    for row in summary.get("accepted_relations", []):
        if row.get("kind") not in RELATION_KINDS or digest(row) not in native:
            raise ValueError("Unsupported or absent native package relation")
        valid, reason = verifier(row, raw, hashes, package_source)
        if not valid:
            raise ValueError("Native relation invalid: " + reason)
        accepted.append(row)
    if not accepted:
        raise ValueError("No accepted package relation")
    template = {
        "schema_version": "pyshare.pyflow.general_context_template.1",
        "source_files": source_files,
        "identities": identities,
        "summary_identity": summary["identity"],
        "native_raw_identity": digest(raw),
        "relations": accepted,
        "frontiers": summary["frontiers"],
        "status": summary["status"],
    }
    template["identity"] = digest(template)
    return template


@dataclass(frozen=True)
class AbstractValue:
    kind: str
    symbol: str
    fact_id: str = ""

    def record(self) -> dict:
        return {"kind": self.kind, "symbol": self.symbol, "fact_id": self.fact_id}


UNKNOWN = AbstractValue("unknown", "")


def _module(path: str) -> str:
    parts = Path(path).with_suffix("").parts
    if parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _source_index(root: Path) -> tuple[dict[str, ast.AST], dict[str, str]]:
    symbols: dict[str, ast.AST] = {}
    paths: dict[str, str] = {}
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        module = _module(rel)
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = f"{module}.{node.name}"
                symbols[name] = node
                paths[name] = rel
                if isinstance(node, ast.ClassDef):
                    for child in node.body:
                        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            symbols[f"{name}.{child.name}"] = child
                            paths[f"{name}.{child.name}"] = rel
    return symbols, paths


def _alias_map(template: dict) -> dict[str, str]:
    aliases = {}
    for row in template["relations"]:
        if row["kind"] != "import_alias":
            continue
        values = [value.removeprefix("func:") for value in row["solver_fact"]["values"]
                  if value.startswith("func:")]
        if len(values) == 1:
            aliases[f"{row['owner']}.{row['formal']}"] = values[0]
    return aliases


def _formal_values(owner: str, node: ast.AST, func: ast.AST,
                   arguments: list[AbstractValue], symbols: dict[str, ast.AST]) -> dict[str, AbstractValue]:
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return {}
    names = [arg.arg for arg in node.args.posonlyargs + node.args.args]
    supplied = list(arguments)
    if "." in owner and isinstance(func, ast.Attribute):
        klass = owner.rsplit(".", 1)[0]
        if klass in symbols and isinstance(symbols[klass], ast.ClassDef):
            if any(isinstance(dec, ast.Name) and dec.id == "classmethod"
                   for dec in node.decorator_list):
                supplied.insert(0, AbstractValue("class", klass))
            elif names and names[0] == "self":
                supplied.insert(0, AbstractValue("instance", klass))
    return {name: value for name, value in zip(names, supplied)}


def _returns_constructed_instance(node: ast.AST, klass: str) -> bool:
    """Require every explicit return to be a unique `cls(...)` result."""
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    names = [arg.arg for arg in node.args.posonlyargs + node.args.args]
    if not names or not any(isinstance(dec, ast.Name) and dec.id == "classmethod"
                            for dec in node.decorator_list):
        return False
    formal = names[0]
    assigned = set()
    for item in ast.walk(node):
        if (isinstance(item, ast.Assign) and len(item.targets) == 1
                and isinstance(item.targets[0], ast.Name)
                and isinstance(item.value, ast.Call)
                and isinstance(item.value.func, ast.Name)
                and item.value.func.id == formal):
            assigned.add(item.targets[0].id)
    returns = [item.value for item in ast.walk(node) if isinstance(item, ast.Return)]
    if not returns:
        return False
    return all(
        (isinstance(value, ast.Call) and isinstance(value.func, ast.Name)
         and value.func.id == formal)
        or (isinstance(value, ast.Name) and value.id in assigned)
        for value in returns
    )


def bind_context(template: dict, app_root: Path, app_path: str, context: str) -> dict:
    """Bind one straight-line application scope; unsupported flow stays open."""
    app_file = app_root / app_path
    app_hash = file_hash(app_file)
    package_hashes = {row["path"]: row["sha256"] for row in template["source_files"]}
    for path, content_hash in package_hashes.items():
        if file_hash(app_root / path) != content_hash:
            raise ValueError("Package source drift in application: " + path)
    symbols, symbol_paths = _source_index(app_root)
    if symbol_paths.get(context) != app_path:
        raise ValueError("Application context/source mismatch")
    node = symbols[context]
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        raise ValueError("Application context is not a function")
    tree = ast.parse(app_file.read_text(encoding="utf-8"), filename=str(app_file))
    aliases = _alias_map(template)
    imports: dict[str, tuple[str, str]] = {}
    frontiers: list[dict] = []
    for stmt in tree.body:
        if isinstance(stmt, ast.ImportFrom) and stmt.level == 0 and stmt.module:
            for item in stmt.names:
                if item.name == "*":
                    frontiers.append({"reason": "UNSUPPORTED_IMPORT", "line": stmt.lineno})
                    continue
                original = f"{stmt.module}.{item.name}"
                imports[item.asname or item.name] = (aliases.get(original, original), original)
        elif isinstance(stmt, ast.Import):
            for item in stmt.names:
                imports[item.asname or item.name.split(".")[0]] = (item.name, item.name)
    module_name = _module(app_path)
    env: dict[str, AbstractValue] = {}
    for name, (target, _) in imports.items():
        env[name] = AbstractValue("class" if isinstance(symbols.get(target), ast.ClassDef)
                                  else "callable" if isinstance(symbols.get(target),
                                            (ast.FunctionDef, ast.AsyncFunctionDef))
                                  else "unknown", target)
    for name, definition in symbols.items():
        if name.startswith(module_name + ".") and name.count(".") == module_name.count(".") + 1:
            env[name.rsplit(".", 1)[-1]] = AbstractValue(
                "class" if isinstance(definition, ast.ClassDef) else "callable", name)
    relation_by_owner: dict[str, list[dict]] = defaultdict(list)
    for row in template["relations"]:
        relation_by_owner[row["owner"]].append(row)
    transitions: list[dict] = []
    bindings: list[dict] = []

    def frontier(reason: str, call: ast.AST, detail: str = "") -> None:
        frontiers.append({"reason": reason, "source_path": app_path,
                          "source_sha256": app_hash,
                          "line": getattr(call, "lineno", 0),
                          "column": getattr(call, "col_offset", 0),
                          "context": context, "detail": detail})

    def site(path: str, line: int, column: int) -> dict:
        return {"path": path, "sha256": app_hash if path == app_path
                else package_hashes[path] if path in package_hashes
                else file_hash(app_root / path),
                "line": line, "column": column}

    def emit(family: str, caller: str, callee: str, call: ast.Call,
             source_path: str, fact_id: str = "", app_call: ast.Call | None = None) -> None:
        parent_call = app_call or call
        transitions.append({"family": family, "caller": caller,
                            "callee": callee,
                            "site": site(source_path, call.lineno, call.col_offset),
                            "app_binding_site": site(app_path,
                                  parent_call.lineno, parent_call.col_offset),
                            "context": context, "native_fact_id": fact_id,
                            "caller_context": [context] if source_path == app_path
                                else [f"{context}@{parent_call.lineno}:{parent_call.col_offset}"],
                            "callee_context": [f"{caller}@{call.lineno}:{call.col_offset}"],
                            "template_identity": template["identity"]})

    def expression(expr: ast.AST) -> AbstractValue:
        if isinstance(expr, ast.Name):
            return env.get(expr.id, UNKNOWN)
        if isinstance(expr, ast.Attribute):
            base = expression(expr.value)
            if base.kind in {"instance", "class", "module"}:
                target = f"{base.symbol}.{expr.attr}"
                if target in symbols:
                    return AbstractValue("callable", target, base.fact_id)
            return UNKNOWN
        if isinstance(expr, ast.Call):
            return call(expr)
        return UNKNOWN

    def call(node: ast.Call) -> AbstractValue:
        callee = expression(node.func)
        if callee.kind not in {"callable", "class"}:
            frontier("DYNAMIC_TARGET", node)
            return UNKNOWN
        args = [expression(arg) for arg in node.args]
        if node.keywords:
            # Keyword names are resolved below only for verified formals.
            keyword_values = {item.arg: expression(item.value) for item in node.keywords
                              if item.arg is not None}
        else:
            keyword_values = {}
        if callee.kind == "class":
            return AbstractValue("instance", callee.symbol)
        if callee.fact_id:
            emit("return_callable", context, callee.symbol, node, app_path,
                 callee.fact_id)
        definition = symbols.get(callee.symbol)
        if definition is None:
            frontier("TARGET_BODY_MISSING", node, callee.symbol)
            return UNKNOWN
        original = imports.get(node.func.id, ("", ""))[1] if isinstance(node.func, ast.Name) else ""
        if original and original != callee.symbol:
            alias_fact = next((row for row in template["relations"]
                               if row["kind"] == "import_alias"
                               and f"{row['owner']}.{row['formal']}" == original), None)
            if alias_fact:
                emit("import_alias", context, callee.symbol, node, app_path,
                     alias_fact["native_fact_id"])
        if symbol_paths.get(callee.symbol) in package_hashes:
            emit("app_call", context, callee.symbol, node, app_path)
        formal = _formal_values(callee.symbol, definition, node.func, args, symbols)
        if isinstance(definition, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for key, value in keyword_values.items():
                formal[key] = value
        for name, value in formal.items():
            bindings.append({"callsite": site(app_path, node.lineno, node.col_offset),
                             "callee": callee.symbol, "formal": name,
                             "value": value.record(), "context": context})
        returned = UNKNOWN
        for relation in relation_by_owner.get(callee.symbol, []):
            kind = relation["kind"]
            value = formal.get(relation["formal"], UNKNOWN)
            target = ""
            if kind == "callback_parameter":
                if value.kind == "callable":
                    target = value.symbol
                elif value.kind == "class" and f"{value.symbol}.__init__" in symbols:
                    target = f"{value.symbol}.__init__"
            elif kind == "receiver_method":
                if value.kind == "instance":
                    possible = f"{value.symbol}.{relation['member']}"
                    if possible in symbols:
                        target = possible
            elif kind == "return_callable":
                if value.kind == "callable" and isinstance(definition, ast.FunctionDef):
                    if any(isinstance(item, ast.Return)
                           and isinstance(item.value, ast.Name)
                           and item.value.id == relation["formal"]
                           for item in ast.walk(definition)):
                        returned = AbstractValue("callable", value.symbol,
                                                 relation["native_fact_id"])
                continue
            else:
                continue
            if target:
                package_site = ast.Call(func=ast.Name(id="", ctx=ast.Load()), args=[], keywords=[])
                package_site.lineno = relation["line"]
                package_site.col_offset = relation["column"]
                emit(kind, relation["owner"], target, package_site,
                     relation["source_path"], relation["native_fact_id"], node)
            else:
                frontier("APP_BINDING_UNRESOLVED", node, relation["native_fact_id"])
        if returned.kind != "unknown":
            return returned
        if isinstance(definition, ast.FunctionDef) and isinstance(node.func, ast.Attribute):
            base = expression(node.func.value)
            if base.kind == "class" and _returns_constructed_instance(definition, base.symbol):
                return AbstractValue("instance", base.symbol)
        return UNKNOWN

    for stmt in node.body:
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            call(stmt.value)
        elif (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
              and isinstance(stmt.targets[0], ast.Name)):
            env[stmt.targets[0].id] = expression(stmt.value)
        elif isinstance(stmt, ast.Return):
            pass
        elif isinstance(stmt, ast.Pass):
            pass
        elif isinstance(stmt, ast.If):
            frontier("AMBIGUOUS_ALIAS", stmt)
            break
        elif isinstance(stmt, (ast.Assign, ast.AnnAssign)):
            frontier("UNSUPPORTED_HEAP_EFFECT", stmt)
            break
        else:
            frontier("UNSUPPORTED_APP_STMT", stmt)
            break
    return {"context": context, "app_path": app_path, "app_sha256": app_hash,
            "template_identity": template["identity"],
            "transitions": transitions, "bindings": bindings,
            "frontiers": frontiers, "package_frontier_count": len(template["frontiers"]),
            "status": "UNKNOWN", "app_solver_invocations": 0}


class GeneralContextCache:
    """Content-bound package template and application binding caches."""

    def __init__(self, approved_identities: dict, verifier: Callable) -> None:
        self.approved_identities = dict(approved_identities)
        self.verifier = verifier
        self.templates: dict[str, dict] = {}
        self.bindings: dict[str, dict] = {}

    def resolve(self, summary: dict, raw: dict, package_source: Path,
                app_root: Path, app_path: str, context: str,
                profile_identity: str, review: dict | None = None) -> dict:
        if not profile_identity or summary.get("identities") != self.approved_identities:
            raise ValueError("Unapproved package model/dependency identity")
        source_files = package_files(package_source)
        template_key = digest({
            "schema": "pyflow.general_context.template_cache.1",
            "summary": digest(summary), "raw": digest(raw),
            "source_files": source_files, "review": digest(review) if review else None,
            "identities": self.approved_identities,
        })
        events = []
        template = self.templates.get(template_key)
        if template is None:
            template = compile_template(summary, raw, package_source, self.verifier, review)
            self.templates[template_key] = template
            events.append({"layer": "template", "event": "miss", "key": template_key})
        else:
            events.append({"layer": "template", "event": "hit", "key": template_key})
        app_files = [{"path": path.relative_to(app_root).as_posix(),
                      "sha256": file_hash(path)} for path in sorted(app_root.rglob("*.py"))]
        binding_key = digest({
            "schema": "pyflow.general_context.binding_cache.1",
            "template": template["identity"], "app_files": app_files,
            "app_path": app_path, "context": context,
            "profile": profile_identity,
        })
        binding = self.bindings.get(binding_key)
        if binding is None:
            binding = bind_context(template, app_root, app_path, context)
            self.bindings[binding_key] = binding
            events.append({"layer": "binding", "event": "miss", "key": binding_key})
        else:
            events.append({"layer": "binding", "event": "hit", "key": binding_key})
        return {"template": template, "binding": binding, "cache_events": events,
                "work": {"app_solver_invocations": 0}}
