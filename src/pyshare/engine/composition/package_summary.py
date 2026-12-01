"""Source-keyed, context-bound Requests summary prototype.

The extracted chain is a candidate may-call relation. This module deliberately
does not emit an RQ1 verdict or claim runtime feasibility.
"""

from __future__ import annotations

import ast
import hashlib
import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class SymbolicEdge:
    caller: str
    callee: str
    source_path: str
    line: int
    relation: str


@dataclass(frozen=True)
class PackageTemplate:
    package_source_hash: str
    configuration_id: str
    edges: tuple[SymbolicEdge, ...]
    supported: bool
    unsupported_reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class BoundCandidate:
    context_key: str
    package_source_hash: str
    project_source_sha256: str
    app_source_path: str
    app_callsite_line: int
    app_caller: str
    path: tuple[str, ...]
    source_edges: tuple[SymbolicEdge, ...]
    status: str = "candidate_only"


def source_tree_hash(package_root: Path) -> str:
    files = sorted(package_root.rglob("*.py"))
    if not files:
        raise ValueError("No package Python source")
    stream = hashlib.sha256()
    for path in files:
        relative = path.relative_to(package_root).as_posix()
        stream.update(relative.encode("utf-8") + b"\0")
        stream.update(hashlib.sha256(path.read_bytes()).digest())
    return stream.hexdigest()


def _method(root: ast.AST, class_name: str, method_name: str) -> ast.FunctionDef | None:
    for node in getattr(root, "body", []):
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            return next((item for item in node.body if isinstance(item, ast.FunctionDef)
                         and item.name == method_name), None)
    return None


def _function(root: ast.AST, name: str) -> ast.FunctionDef | None:
    return next((item for item in getattr(root, "body", []) if isinstance(item, ast.FunctionDef)
                 and item.name == name), None)


def _call(node: ast.AST, owner: str | None, name: str) -> ast.Call | None:
    for item in ast.walk(node):
        if not isinstance(item, ast.Call):
            continue
        func = item.func
        if owner is None and isinstance(func, ast.Name) and func.id == name:
            return item
        if owner is not None and isinstance(func, ast.Attribute) and func.attr == name \
                and isinstance(func.value, ast.Name) and func.value.id == owner:
            return item
    return None


def _parse(package_root: Path, file: str) -> ast.Module:
    return ast.parse((package_root / file).read_text(encoding="utf-8"), filename=file)


def build_requests_template(package_root: Path, configuration_id: str = "REQUESTS-SYMBOLIC-1") -> PackageTemplate:
    """Require explicit source constructs before emitting any symbolic chain."""
    digest = source_tree_hash(package_root)
    try:
        api = _parse(package_root, "requests/api.py")
        sessions = _parse(package_root, "requests/sessions.py")
        adapters = _parse(package_root, "requests/adapters.py")
    except (OSError, UnicodeError, SyntaxError) as exc:
        return PackageTemplate(digest, configuration_id, (), False, (f"SOURCE_PARSE:{type(exc).__name__}",))

    get = _function(api, "get")
    request = _function(api, "request")
    init = _method(sessions, "Session", "__init__")
    session_request = _method(sessions, "Session", "request")
    session_send = _method(sessions, "Session", "send")
    get_adapter = _method(sessions, "Session", "get_adapter")
    mount = _method(sessions, "Session", "mount")
    adapter_send = _method(adapters, "HTTPAdapter", "send")
    cert_verify = _method(adapters, "HTTPAdapter", "cert_verify")
    required = (get, request, init, session_request, session_send, get_adapter,
                mount, adapter_send, cert_verify)
    if any(item is None for item in required):
        return PackageTemplate(digest, configuration_id, (), False, ("REQUIRED_METHOD_MISSING",))
    get_call = _call(get, None, "request")
    context_call = next((item for item in ast.walk(request)
                         if isinstance(item, ast.With) and any(
                             isinstance(entry.context_expr, ast.Call)
                             and isinstance(entry.context_expr.func, ast.Attribute)
                             and entry.context_expr.func.attr == "Session"
                             and isinstance(entry.optional_vars, ast.Name)
                             and entry.optional_vars.id == "session"
                             for entry in item.items)), None)
    session_call = _call(context_call, "session", "request") if context_call else None
    request_send = _call(session_request, "self", "send")
    mount_calls = [item for item in ast.walk(init) if isinstance(item, ast.Call)
                   and isinstance(item.func, ast.Attribute) and item.func.attr == "mount"
                   and isinstance(item.func.value, ast.Name) and item.func.value.id == "self"
                   and len(item.args) >= 2 and isinstance(item.args[0], ast.Constant)
                   and item.args[0].value in ("http://", "https://")
                   and isinstance(item.args[1], ast.Call)
                   and isinstance(item.args[1].func, ast.Name)
                   and item.args[1].func.id == "HTTPAdapter"]
    mount_store = next((item for item in ast.walk(mount) if isinstance(item, ast.Assign)
                        and isinstance(item.value, ast.Name) and item.value.id == "adapter"
                        and any(isinstance(target, ast.Subscript)
                                and isinstance(target.value, ast.Attribute)
                                and isinstance(target.value.value, ast.Name)
                                and target.value.value.id == "self"
                                and target.value.attr == "adapters"
                                and isinstance(target.slice, ast.Name)
                                and target.slice.id == "prefix" for target in item.targets)), None)
    adapter_loop = next((item for item in ast.walk(get_adapter) if isinstance(item, ast.For)
                         and isinstance(item.target, ast.Tuple)
                         and [elt.id for elt in item.target.elts if isinstance(elt, ast.Name)] == ["prefix", "adapter"]
                         and isinstance(item.iter, ast.Call)
                         and isinstance(item.iter.func, ast.Attribute)
                         and item.iter.func.attr == "items"
                         and isinstance(item.iter.func.value, ast.Attribute)
                         and item.iter.func.value.attr == "adapters"
                         and isinstance(item.iter.func.value.value, ast.Name)
                         and item.iter.func.value.value.id == "self"), None)
    adapter_return = next((item for item in ast.walk(adapter_loop) if isinstance(item, ast.Return)
                           and isinstance(item.value, ast.Name) and item.value.id == "adapter"), None) if adapter_loop else None
    get_adapter_call = next((item.value for item in ast.walk(session_send) if isinstance(item, ast.Assign)
                             and any(isinstance(target, ast.Name) and target.id == "adapter" for target in item.targets)
                             and isinstance(item.value, ast.Call)
                             and isinstance(item.value.func, ast.Attribute)
                             and item.value.func.attr == "get_adapter"
                             and isinstance(item.value.func.value, ast.Name)
                             and item.value.func.value.id == "self"), None)
    adapter_call = _call(session_send, "adapter", "send")
    cert_call = _call(adapter_send, "self", "cert_verify")
    target_call = _call(cert_verify, None, "extract_zipped_paths")
    checks = {"API_GET": get_call, "API_SESSION_CONTEXT": context_call,
              "API_SESSION_REQUEST": session_call, "SESSION_REQUEST_SEND": request_send,
              "DEFAULT_ADAPTER_MOUNTS": {call.args[0].value for call in mount_calls} == {"http://", "https://"},
              "MOUNT_STORE": mount_store,
              "GET_ADAPTER_LOOP": adapter_loop, "GET_ADAPTER_RETURN": adapter_return,
              "SEND_GET_ADAPTER_BINDING": get_adapter_call,
              "SEND_ADAPTER_CALL": adapter_call, "ADAPTER_CERT_VERIFY": cert_call,
              "CERT_VERIFY_TARGET": target_call}
    missing = tuple(key for key, value in checks.items() if not value)
    if missing:
        return PackageTemplate(digest, configuration_id, (), False, missing)
    edges = (
        SymbolicEdge("requests.api.get", "requests.api.request", "requests/api.py", get_call.lineno, "direct_call"),
        SymbolicEdge("requests.api.request", "requests.sessions.Session.request", "requests/api.py", session_call.lineno, "with_enter_return"),
        SymbolicEdge("requests.sessions.Session.request", "requests.sessions.Session.send", "requests/sessions.py", request_send.lineno, "receiver_call"),
        SymbolicEdge("requests.sessions.Session.send", "requests.adapters.HTTPAdapter.send", "requests/sessions.py", adapter_call.lineno, "map_lookup_receiver"),
        SymbolicEdge("requests.adapters.HTTPAdapter.send", "requests.adapters.HTTPAdapter.cert_verify", "requests/adapters.py", cert_call.lineno, "receiver_call"),
        SymbolicEdge("requests.adapters.HTTPAdapter.cert_verify", "requests.utils.extract_zipped_paths", "requests/adapters.py", target_call.lineno, "direct_call"),
    )
    return PackageTemplate(digest, configuration_id, edges, True)


class RequestsSummaryCache:
    def __init__(self) -> None:
        self._templates: dict[tuple[str, str], PackageTemplate] = {}
        self.build_count = 0

    def template(self, package_root: Path, configuration_id: str = "REQUESTS-SYMBOLIC-1") -> PackageTemplate:
        key = (source_tree_hash(package_root), configuration_id)
        if key not in self._templates:
            self._templates[key] = build_requests_template(package_root, configuration_id)
            self.build_count += 1
        return self._templates[key]

    def bind(self, package_root: Path, app_source: Path, context_key: str) -> tuple[BoundCandidate, ...]:
        template = self.template(package_root)
        if not template.supported or not context_key:
            return ()
        source = app_source.read_bytes()
        tree = ast.parse(source, filename=str(app_source))
        if not any(isinstance(node, ast.Import) and any(alias.name == "requests" and alias.asname is None
                   for alias in node.names) for node in ast.walk(tree)):
            return ()
        # A rebinding or monkeypatch is outside this prototype's proof scope.
        if any(isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
               and any(isinstance(target, ast.Name) and target.id == "requests"
                       for target in (node.targets if isinstance(node, ast.Assign) else [node.target]))
               for node in ast.walk(tree)):
            return ()
        rows = []
        for function in (node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))):
            for node in ast.walk(function):
                if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
                    continue
                if not (isinstance(node.func.value, ast.Name) and node.func.value.id == "requests"
                        and node.func.attr == "get" and node.args and isinstance(node.args[0], ast.Constant)
                        and isinstance(node.args[0].value, str)
                        and node.args[0].value.startswith(("http://", "https://"))):
                    continue
                head = f"{app_source.stem}.{function.name}"
                path = (head, *(edge.caller for edge in template.edges), template.edges[-1].callee)
                rows.append(BoundCandidate(context_key, template.package_source_hash,
                                           hashlib.sha256(source).hexdigest(), app_source.name,
                                           node.lineno, head, path, template.edges))
        return tuple(rows)


def candidate_fingerprint(candidate: BoundCandidate) -> str:
    payload = {"context_key": candidate.context_key, "package_source_hash": candidate.package_source_hash,
               "project_source_sha256": candidate.project_source_sha256,
               "app_source_path": candidate.app_source_path, "app_callsite_line": candidate.app_callsite_line,
               "path": candidate.path, "source_edges": [edge.__dict__ for edge in candidate.source_edges]}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
