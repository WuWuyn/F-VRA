"""Entry points inside package code that the application activates.

The application scanner (``entrypoints.EntryPointScanner``) records two kinds of
activation besides the application's own entry points:

- URLconf modules it includes (``include("social_django.urls")``): the views of
  that module's ``urlpatterns`` (and of the modules it includes in turn) are web
  entry points, as in the application's own URLconf;
- objects it calls through an import (``CORS(app)``, ``Admin(app, engine)``,
  ``setup_routes(app)``): when the callee is a package class, the handlers its
  ``__init__`` or ``init_app`` (or a ``self.<method>()`` they call, or the same
  methods of its package base classes) registers with a framework are entry
  points; when it is a package function, the handlers it registers are.

A handler is registered by the call forms the application scanner knows
(``Route(path, endpoint=self.index)``, ``app.add_url_rule(..., view_func=f)``,
``app.after_request(f)``, ``app.add_middleware(Cls)``, ...) or by a route or hook
decorator on a function defined inside that code (``@self.get(path)`` in
strawberry's ``GraphQLRouter.__init__``). A handler built by
a factory (``f = make_after_request_function(...)``; ``app.after_request(f)``)
resolves to the nested function the factory returns.

Everything is static: package code is parsed, never imported. References that
resolve to nothing are reported in ``unresolved``.
"""
from __future__ import annotations

import ast
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

from pyshare.analysis.project.entrypoints import (
    HOOK_CALL_NAMES,
    HOOK_DECORATOR_NAMES,
    REGISTRATIONS,
    WEB_DECORATOR_NAMES,
    _EntryPointVisitor,
    _call_verb,
    _chain,
)
from pyshare.core.models import EntryPointType, FunctionNode

MAX_DEPTH = 4
ACTIVATION_METHODS = ("__init__", "init_app")


@dataclass
class _Module:
    name: str
    label: str
    tree: ast.Module
    imports: Dict[str, str]
    defs: Dict[str, ast.AST] = field(default_factory=dict)  # lexical qualified -> node


class PackageSource:
    """Lazy module index over package files: ``{module dotted name: (label, loader)}``."""

    def __init__(self, files: Dict[str, Callable[[], str]]):
        self.loaders: Dict[str, Tuple[str, Callable[[], str]]] = {}
        for label, loader in files.items():
            path = label.split("/", 1)[1] if label.startswith("site/") else label
            if not path.endswith(".py"):
                continue
            parts = path[:-3].split("/")
            if parts[-1] == "__init__":
                parts.pop()
            if parts and all(part.isidentifier() for part in parts):
                self.loaders.setdefault(".".join(parts), (label, loader))
        self._cache: Dict[str, Optional[_Module]] = {}

    def module(self, name: str) -> Optional[_Module]:
        if name in self._cache:
            return self._cache[name]
        found = None
        if name in self.loaders:
            label, loader = self.loaders[name]
            try:
                tree = ast.parse(loader())
            except (SyntaxError, ValueError, RecursionError, UnicodeError):
                tree = None
            if tree is not None:
                package = name if label.endswith("__init__.py") else None
                visitor = _EntryPointVisitor(label, name, package)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        visitor.visit_Import(node)
                    elif isinstance(node, ast.ImportFrom):
                        visitor.visit_ImportFrom(node)
                found = _Module(name, label, tree, visitor.imports)
                _index(tree, [], found.defs)
        self._cache[name] = found
        return found


def _index(node: ast.AST, prefix: List[str], defs: Dict[str, ast.AST]) -> None:
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            lexical = prefix + [child.name]
            defs.setdefault(".".join(lexical), child)
            _index(child, lexical, defs)
        elif not isinstance(child, ast.expr):
            _index(child, prefix, defs)


class PackageEntryPoints:
    def __init__(self, source: PackageSource):
        self.source = source
        self.entry_points: List[FunctionNode] = []
        self.unresolved: Set[str] = set()
        self._seen: Set[Tuple[str, int]] = set()

    # -- symbol resolution -------------------------------------------

    def resolve(self, dotted: str, depth: int = 0) -> Optional[Tuple[_Module, str]]:
        """``(module, lexical name)`` of a dotted name, following re-exports."""
        if depth > MAX_DEPTH:
            return None
        parts = dotted.split(".")
        for cut in range(len(parts) - 1, 0, -1):
            module = self.source.module(".".join(parts[:cut]))
            if module is None:
                continue
            rest = parts[cut:]
            if ".".join(rest) in module.defs:
                return module, ".".join(rest)
            if rest[0] in module.imports:
                return self.resolve(".".join([module.imports[rest[0]]] + rest[1:]), depth + 1)
            return None
        return None

    def _bases(self, module: _Module, lexical: str, depth: int = 0) -> List[Tuple[_Module, str]]:
        """The class and its package base classes, nearest first."""
        found = [(module, lexical)]
        node = module.defs.get(lexical)
        if depth >= MAX_DEPTH or not isinstance(node, ast.ClassDef):
            return found
        for base in node.bases:
            chain = _chain(base)
            if not chain:
                continue
            if chain[0] in module.defs:
                target = (module, ".".join(chain))
            else:
                target = self.resolve(".".join([module.imports.get(chain[0], chain[0])] + chain[1:]))
            if target and isinstance(target[0].defs.get(target[1]), ast.ClassDef):
                found.extend(self._bases(*target, depth + 1))
        return found

    def _method(self, classes: List[Tuple[_Module, str]], name: str) -> Optional[Tuple[_Module, str]]:
        for module, lexical in classes:
            if f"{lexical}.{name}" in module.defs:
                return module, f"{lexical}.{name}"
        return None

    # -- recording ---------------------------------------------------

    def _record(self, module: _Module, lexical: str, etype: EntryPointType, class_only: bool = False) -> None:
        node = module.defs.get(lexical)
        if isinstance(node, ast.ClassDef):
            for module_, class_name in self._bases(module, lexical):
                for name, child in module_.defs.items():
                    if (name.rpartition(".")[0] == class_name
                            and isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
                            and not (child.name.startswith("__") and child.name.endswith("__")
                                     and child.name != "__call__")):
                        self._add(module_, name, child, etype)
            return
        if class_only or not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            self.unresolved.add(f"{module.name}.{lexical}")
            return
        self._add(module, lexical, node, etype)

    def _add(self, module: _Module, lexical: str, node: ast.AST, etype: EntryPointType) -> None:
        key = (module.label, node.lineno)
        if key in self._seen:
            return
        self._seen.add(key)
        self.entry_points.append(FunctionNode(
            file_path=module.label, function_name=node.name,
            qualified_name=f"{module.name}.{lexical}", line_number=node.lineno, entry_type=etype))

    # -- URLconf includes --------------------------------------------

    def includes(self, names: Iterable[str]) -> None:
        queue = [(name, 0) for name in names]
        done = set()
        while queue:
            name, depth = queue.pop()
            if name in done or depth > MAX_DEPTH:
                continue
            done.add(name)
            module = self.source.module(name)
            if module is None:
                continue
            visitor = _EntryPointVisitor(module.label, module.name, module.name if module.label.endswith("__init__.py") else None)
            visitor.collect(module.tree)
            for dotted, etype, class_only in visitor.references:
                target = self.resolve(dotted)
                if target is None:
                    self.unresolved.add(dotted)
                else:
                    self._record(*target, etype, class_only)
            queue.extend((child, depth + 1) for child in visitor.includes)

    # -- activated classes and functions -----------------------------

    def activations(self, names: Iterable[str]) -> None:
        for dotted in names:
            target = self.resolve(dotted)
            if target is None:
                continue
            module, lexical = target
            node = module.defs.get(lexical)
            if isinstance(node, ast.ClassDef):
                classes = self._bases(module, lexical)
                bodies = [m for name in ACTIVATION_METHODS if (m := self._method(classes, name))]
                followed = list(bodies)
                for body_module, body in bodies:  # one level of self.<method>() calls
                    for call in ast.walk(body_module.defs[body]):
                        chain = _chain(call.func) if isinstance(call, ast.Call) else None
                        if chain and len(chain) == 2 and chain[0] == "self":
                            method = self._method(classes, chain[1])
                            if method and method not in followed:
                                followed.append(method)
                for body_module, body in followed:
                    self._registrations(body_module, body, classes)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self._registrations(module, lexical, [])

    def _registrations(self, module: _Module, lexical: str, classes: List[Tuple[_Module, str]]) -> None:
        function = module.defs[lexical]
        for name, child in list(module.defs.items()):
            if not name.startswith(lexical + ".") or not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for dec in child.decorator_list:
                verb_of = dec.func if isinstance(dec, ast.Call) else dec
                if not isinstance(verb_of, ast.Attribute):
                    continue
                if verb_of.attr in WEB_DECORATOR_NAMES:
                    self._add(module, name, child, EntryPointType.WEB)
                elif verb_of.attr in HOOK_DECORATOR_NAMES:
                    self._add(module, name, child, EntryPointType.HOOK)
        for call in ast.walk(function):
            if not isinstance(call, ast.Call):
                continue
            verb = _call_verb(call)
            handler, etype, class_only = None, None, False
            if verb in REGISTRATIONS:
                etype, index, keyword, class_only = REGISTRATIONS[verb]
                handler = call.args[index] if len(call.args) > index else next(
                    (kw.value for kw in call.keywords if kw.arg == keyword), None)
            elif verb in HOOK_CALL_NAMES and isinstance(call.func, ast.Attribute) and call.args:
                handler, etype = call.args[0], EntryPointType.HOOK
            if handler is None:
                continue
            target = self._handler(module, lexical, function, handler, classes)
            if target is None:
                chain = _chain(handler)
                self.unresolved.add(f"{module.name}.{lexical}: {'.'.join(chain) if chain else '<expr>'}")
            else:
                self._record(*target, etype, class_only)

    def _handler(self, module: _Module, lexical: str, function: ast.AST, expr: ast.expr,
                 classes: List[Tuple[_Module, str]]) -> Optional[Tuple[_Module, str]]:
        chain = _chain(expr)
        if not chain:
            return None
        if chain[0] == "self" and len(chain) == 2:
            return self._method(classes, chain[1])
        name = chain[0]
        if len(chain) == 1:
            if f"{lexical}.{name}" in module.defs:  # nested def
                return module, f"{lexical}.{name}"
            factory = _assigned_from_call(function, name)
            if factory is not None and _chain(factory) != chain:
                made = self._handler(module, lexical, function, factory, classes)
                if made is not None:
                    return _returned_def(*made) or made
            if name in module.defs:
                return module, name
        if name in module.defs:
            return module, ".".join(chain)
        if name in module.imports:
            return self.resolve(".".join([module.imports[name]] + chain[1:]))
        return None


    # -- handlers the application names directly ----------------------

    def references(self, rows: Iterable[list]) -> None:
        """Package handlers the application's own registrations name (``MIDDLEWARE``
        strings, URLconf views, ``Depends``/``add_middleware`` arguments)."""
        for dotted, etype, class_only in rows:
            target = self.resolve(dotted)
            if target is None and etype == "main" and "." in dotted:
                # ``Flask(...).run()``: the method may come from a package base class.
                owner, _, method = dotted.rpartition(".")
                holder = self.resolve(owner)
                if holder is not None and isinstance(holder[0].defs[holder[1]], ast.ClassDef):
                    target = self._method(self._bases(*holder), method)
            if target is None or (etype == "main" and isinstance(target[0].defs[target[1]], ast.ClassDef)):
                self.unresolved.add(dotted)  # a class called from __main__ is covered by `called`
            else:
                self._record(*target, EntryPointType(etype), class_only)

    # -- mounted URL handlers -----------------------------------------

    def url_methods(self, names: Iterable[str]) -> None:
        """Methods a class's ``get_urls`` hands to the URL resolver: every ``self.<method>``
        passed as an argument there (``path("", wrap(self.changelist_view))``)."""
        for dotted in names:
            target = self.resolve(dotted)
            if target is None:
                self.unresolved.add(dotted)
                continue
            classes = self._bases(*target)
            body = self._method(classes, "get_urls")
            if body is None:
                continue
            for call in ast.walk(body[0].defs[body[1]]):
                if not isinstance(call, ast.Call):
                    continue
                for arg in [*call.args, *(kw.value for kw in call.keywords)]:
                    chain = _chain(arg)
                    if chain and len(chain) == 2 and chain[0] == "self":
                        method = self._method(classes, chain[1])
                        if method is not None:
                            self._add(method[0], method[1], method[0].defs[method[1]], EntryPointType.WEB)


def _assigned_from_call(function: ast.AST, name: str) -> Optional[ast.expr]:
    """``g`` for ``name = g(...)`` in the function body (the last such assignment)."""
    found = None
    for node in ast.walk(function):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            if any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
                found = node.value.func
    return found


def _returned_def(module: _Module, lexical: str) -> Optional[Tuple[_Module, str]]:
    """The nested function a factory returns (``return inner``), if any."""
    node = module.defs.get(lexical)
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    for child in ast.walk(node):
        if isinstance(child, ast.Return) and isinstance(child.value, ast.Name):
            nested = f"{lexical}.{child.value.id}"
            if nested in module.defs:
                return module, nested
    return None


def scan_package_entry_points(activations: Dict[str, List[str]], source: PackageSource) -> PackageEntryPoints:
    scan = PackageEntryPoints(source)
    scan.includes(activations.get("includes", []))
    scan.activations(activations.get("called", []))
    scan.url_methods(activations.get("url_classes", []))
    scan.references(activations.get("references", []))
    scan.entry_points.sort(key=lambda node: (node.file_path, node.line_number))
    return scan
