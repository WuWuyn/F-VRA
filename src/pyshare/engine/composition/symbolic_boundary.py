"""Restricted source-backed symbolic boundary experiment, not an engine backend.

Only the four explicitly modeled B6 forms are supported. Other forms retain
frontiers; absence of a transition cannot establish vulnerability unreachability.
"""

from __future__ import annotations

import ast
import hashlib
import json
import time
from dataclasses import asdict, dataclass
from pathlib import Path


MODEL_ID = "B6-SYMBOLIC-AST-1"


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def stable_hash(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


@dataclass(frozen=True)
class SymbolicRelation:
    kind: str
    owner: str
    parameter: str
    source_path: str
    source_sha256: str
    line: int
    column: int
    member: str = ""
    setter: str = ""
    global_name: str = ""


@dataclass(frozen=True)
class Template:
    source_sha256: str
    model_id: str
    relations: tuple[SymbolicRelation, ...]
    frontiers: tuple[str, ...]

    @property
    def identity(self) -> str:
        return stable_hash(asdict(self))


@dataclass(frozen=True)
class Transition:
    kind: str
    caller: str
    callee: str
    source_path: str
    source_sha256: str
    line: int
    column: int
    app_source_path: str
    app_source_sha256: str
    app_call_line: int
    app_call_column: int
    caller_context: str
    callee_context: str
    template_identity: str


@dataclass(frozen=True)
class Binding:
    context: str
    template_identity: str
    app_source_sha256: str
    dependency_identity: str
    transitions: tuple[Transition, ...]
    frontiers: tuple[str, ...]
    status: str
    rq1_verdict: str = "NOT_EVALUATED_MICRO_PROBE"

    @property
    def evidence_hash(self) -> str:
        return stable_hash(asdict(self))


def _function_nodes(tree: ast.Module) -> list[ast.FunctionDef]:
    return [node for node in tree.body if isinstance(node, ast.FunctionDef)]


def _parameters(fn: ast.FunctionDef) -> set[str]:
    return {arg.arg for arg in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs}


def extract_template(package_file: Path, model_id: str = MODEL_ID) -> Template:
    """Read package source only; never inspect an application or oracle."""
    source_hash = sha(package_file)
    try:
        tree = ast.parse(package_file.read_text(encoding="utf-8"), filename=package_file.name)
    except (OSError, UnicodeError, SyntaxError) as exc:
        return Template(source_hash, model_id, (), (f"PACKAGE_PARSE:{type(exc).__name__}",))
    if model_id != MODEL_ID:
        return Template(source_hash, model_id, (), ("UNSUPPORTED_MODEL",))
    relations: list[SymbolicRelation] = []
    frontiers: list[str] = []
    modeled_calls: set[tuple[int, int]] = set()
    functions = _function_nodes(tree)
    for fn in functions:
        params = _parameters(fn)
        owner = f"lib.{fn.name}"
        for node in ast.walk(fn):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in params:
                relations.append(SymbolicRelation("callback", owner, node.func.id,
                    package_file.name, source_hash, node.lineno, node.col_offset))
                modeled_calls.add((node.lineno, node.col_offset))
            elif (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                  and isinstance(node.func.value, ast.Name) and node.func.value.id in params):
                relations.append(SymbolicRelation("receiver", owner, node.func.value.id,
                    package_file.name, source_hash, node.lineno, node.col_offset,
                    member=node.func.attr))
                modeled_calls.add((node.lineno, node.col_offset))
            elif isinstance(node, ast.Return) and isinstance(node.value, ast.Name) and node.value.id in params:
                relations.append(SymbolicRelation("return_callable", owner, node.value.id,
                    package_file.name, source_hash, node.lineno, node.col_offset))
    # A global transfer is admitted only for one source-backed setter and caller.
    for trigger in functions:
        for call in ast.walk(trigger):
            if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Name):
                continue
            symbol = call.func.id
            setters = []
            for setter in functions:
                names = {name for node in setter.body if isinstance(node, ast.Global)
                         for name in node.names}
                if symbol not in names:
                    continue
                for node in setter.body:
                    if (isinstance(node, ast.Assign) and len(node.targets) == 1
                            and isinstance(node.targets[0], ast.Name)
                            and node.targets[0].id == symbol
                            and isinstance(node.value, ast.Name)
                            and node.value.id in _parameters(setter)):
                        setters.append((setter, node.value.id))
            if len(setters) == 1:
                setter, param = setters[0]
                relations.append(SymbolicRelation("global_binding", f"lib.{trigger.name}", param,
                    package_file.name, source_hash, call.lineno, call.col_offset,
                    setter=f"lib.{setter.name}", global_name=symbol))
                modeled_calls.add((call.lineno, call.col_offset))
            elif setters:
                frontiers.append(f"AMBIGUOUS_GLOBAL:{symbol}@{call.lineno}")
    for fn in functions:
        for node in ast.walk(fn):
            if isinstance(node, ast.Call) and (node.lineno, node.col_offset) not in modeled_calls:
                frontiers.append(f"UNSUPPORTED_PACKAGE_CALL:lib.{fn.name}@{node.lineno}:{node.col_offset}")
    if not relations:
        frontiers.append("NO_SUPPORTED_SYMBOLIC_RELATION")
    if any("main." in json.dumps(asdict(row)) for row in relations):
        raise ValueError("Concrete application target leaked into template")
    return Template(source_hash, model_id,
        tuple(sorted(set(relations), key=lambda r: (r.kind, r.owner, r.line, r.column))),
        tuple(sorted(set(frontiers))))


def _imports(tree: ast.Module) -> tuple[dict[str, str], tuple[str, ...]]:
    imported = {}
    frontiers = []
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.module == "lib" and node.level == 0:
            for alias in node.names:
                if alias.name == "*":
                    frontiers.append("WILDCARD_IMPORT")
                else:
                    imported[alias.asname or alias.name] = f"lib.{alias.name}"
        elif isinstance(node, ast.Import) and any(alias.name == "lib" for alias in node.names):
            frontiers.append("MODULE_IMPORT_UNSUPPORTED")
    return imported, tuple(frontiers)


def _app_calls(tree: ast.Module, imported: dict[str, str]) -> list[tuple[ast.Call, str, ast.stmt]]:
    calls = []
    for stmt in tree.body:
        node = stmt.value if isinstance(stmt, (ast.Expr, ast.Assign, ast.AnnAssign)) else None
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in imported:
            calls.append((node, imported[node.func.id], stmt))
    return calls


def _argument(call: ast.Call, fn: ast.FunctionDef, parameter: str) -> ast.expr | None:
    ordered = [arg.arg for arg in fn.args.posonlyargs + fn.args.args]
    if parameter in ordered and ordered.index(parameter) < len(call.args):
        return call.args[ordered.index(parameter)]
    return next((kw.value for kw in call.keywords if kw.arg == parameter), None)


def bind_template(template: Template, package_file: Path, app_file: Path,
                  context: str, dependency_identity: str) -> Binding:
    if not context or not dependency_identity:
        raise ValueError("Context and dependency identity are required")
    app_hash = sha(app_file)
    frontiers = list(template.frontiers)
    if sha(package_file) != template.source_sha256:
        return Binding(context, template.identity, app_hash, dependency_identity, (),
                       ("PACKAGE_SOURCE_CHANGED",), "UNKNOWN")
    try:
        package_tree = ast.parse(package_file.read_text(encoding="utf-8"))
        tree = ast.parse(app_file.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, SyntaxError) as exc:
        return Binding(context, template.identity, app_hash, dependency_identity, (),
                       (f"SOURCE_PARSE:{type(exc).__name__}",), "UNKNOWN")
    package_functions = {fn.name: fn for fn in _function_nodes(package_tree)}
    app_functions = {fn.name for fn in _function_nodes(tree)}
    app_classes = {node.name: node for node in tree.body if isinstance(node, ast.ClassDef)}
    imported, import_frontiers = _imports(tree)
    frontiers.extend(import_frontiers)
    if not imported:
        frontiers.append("LIB_IMPORT_UNRESOLVED")
    # Rebinding an imported name would invalidate the simple import model.
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name) and target.id in imported:
                    frontiers.append(f"IMPORT_REBOUND:{target.id}@{stmt.lineno}")
                if isinstance(target, ast.Name) and target.id in app_functions | set(app_classes):
                    frontiers.append(f"CALLABLE_REBOUND:{target.id}@{stmt.lineno}")
    calls = _app_calls(tree, imported) if not any(x.startswith(
        ("IMPORT_REBOUND", "CALLABLE_REBOUND")) for x in frontiers) else []
    transitions = []

    def callable_target(expr: ast.expr | None, member: str = "") -> str | None:
        if isinstance(expr, ast.Name) and not member and expr.id in app_functions:
            return f"main.{expr.id}"
        if (isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name)
                and not expr.args and not expr.keywords and expr.func.id in app_classes):
            class_node = app_classes[expr.func.id]
            if member and any(isinstance(n, ast.FunctionDef) and n.name == member
                              for n in class_node.body):
                return f"main.{expr.func.id}.{member}"
        return None

    for relation in template.relations:
        if relation.source_sha256 != template.source_sha256:
            frontiers.append(f"TEMPLATE_SOURCE_MISMATCH:{relation.owner}")
            continue
        candidates: list[tuple[str, ast.Call, int]] = []
        if relation.kind in {"callback", "receiver", "return_callable"}:
            function = package_functions.get(relation.owner.removeprefix("lib."))
            if function is None:
                frontiers.append(f"PACKAGE_FUNCTION_MISSING:{relation.owner}")
                continue
            for app_call, owner, stmt in calls:
                if owner != relation.owner:
                    continue
                arg = _argument(app_call, function, relation.parameter)
                target = callable_target(arg, relation.member)
                if relation.kind == "return_callable":
                    if not isinstance(stmt, ast.Assign) or len(stmt.targets) != 1 \
                            or not isinstance(stmt.targets[0], ast.Name):
                        target = None
                    elif not any(isinstance(later, ast.Expr) and isinstance(later.value, ast.Call)
                                 and isinstance(later.value.func, ast.Name)
                                 and later.value.func.id == stmt.targets[0].id
                                 and later.lineno > stmt.lineno for later in tree.body):
                        target = None
                    else:
                        later = next(later.value for later in tree.body
                                     if isinstance(later, ast.Expr) and isinstance(later.value, ast.Call)
                                     and isinstance(later.value.func, ast.Name)
                                     and later.value.func.id == stmt.targets[0].id
                                     and later.lineno > stmt.lineno)
                        app_call = later
                if target:
                    candidates.append((target, app_call, app_call.lineno))
                else:
                    frontiers.append(f"UNRESOLVED_{relation.kind.upper()}:{relation.owner}@{app_call.lineno}")
        elif relation.kind == "global_binding":
            setter_name = relation.setter.removeprefix("lib.")
            setter = package_functions.get(setter_name)
            if setter is None:
                frontiers.append(f"SETTER_MISSING:{relation.setter}")
                continue
            setters = [(call, _argument(call, setter, relation.parameter))
                       for call, owner, _ in calls if owner == relation.setter]
            triggers = [call for call, owner, _ in calls if owner == relation.owner]
            for trigger in triggers:
                prior = [(call, arg) for call, arg in setters if call.lineno < trigger.lineno]
                if len(prior) != 1:
                    frontiers.append(f"GLOBAL_ORDER_UNRESOLVED:{relation.owner}@{trigger.lineno}")
                    continue
                target = callable_target(prior[0][1])
                if target:
                    candidates.append((target, trigger, trigger.lineno))
                else:
                    frontiers.append(f"GLOBAL_TARGET_UNRESOLVED:{relation.owner}@{trigger.lineno}")
        for target, app_call, app_line in candidates:
            transitions.append(Transition(relation.kind, relation.owner, target,
                relation.source_path if relation.kind != "return_callable" else app_file.name,
                relation.source_sha256 if relation.kind != "return_callable" else app_hash,
                relation.line if relation.kind != "return_callable" else app_line,
                relation.column if relation.kind != "return_callable" else app_call.col_offset,
                app_file.name, app_hash, app_call.lineno, app_call.col_offset,
                context, f"{context}:{target}", template.identity))
    if not transitions and not frontiers:
        frontiers.append("NO_CONTEXT_BINDING")
    return Binding(context, template.identity, app_hash, dependency_identity,
                   tuple(sorted(set(transitions), key=lambda row: (row.kind, row.line, row.callee))),
                   tuple(sorted(set(frontiers))), "RESOLVED_RELATION" if transitions and not frontiers else "UNKNOWN")


class SymbolicCache:
    """Two-level cache; only symbolic templates are shared between contexts."""

    def __init__(self) -> None:
        self.templates: dict[tuple[str, str], Template] = {}
        self.bindings: dict[tuple[str, str, str, str], Binding] = {}
        self.events: list[dict] = []
        self.phase_ns = {"template": 0, "bind": 0}

    def resolve(self, package_file: Path, app_file: Path, context: str,
                dependency_identity: str, model_id: str = MODEL_ID) -> Binding:
        start = time.perf_counter_ns()
        key = (sha(package_file), model_id)
        template = self.templates.get(key)
        event = "hit" if template else "miss"
        if template is None:
            template = extract_template(package_file, model_id)
            self.templates[key] = template
        if any("main." in json.dumps(asdict(r)) for r in template.relations):
            raise ValueError("Concrete edge in shared template")
        self.phase_ns["template"] += time.perf_counter_ns() - start
        self.events.append({"layer": "template", "event": event,
                            "key": stable_hash(key), "reason": "source_and_model_identity"})
        start = time.perf_counter_ns()
        binding_key = (template.identity, sha(app_file), context, dependency_identity)
        binding = self.bindings.get(binding_key)
        event = "hit" if binding else "miss"
        if binding is None:
            binding = bind_template(template, package_file, app_file, context, dependency_identity)
            self.bindings[binding_key] = binding
        self.phase_ns["bind"] += time.perf_counter_ns() - start
        self.events.append({"layer": "binding", "event": event,
                            "key": stable_hash(binding_key), "reason": "template_app_context_dependency_identity"})
        return binding
