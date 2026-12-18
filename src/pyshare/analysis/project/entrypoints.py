"""
project_scanner.scanner
═══════════════════════
Static entry-point discovery for a target Python project.

This is the first stage of the Application-Centered Call Graph pipeline. It
walks a project tree, parses every `.py` file with the stdlib ``ast`` module
(it NEVER imports or executes user code) and reports the functions that can
act as *entry points* into the application:

    a) functions invoked inside an ``if __name__ == "__main__":`` guard
    b) CLI commands           -> @app.command(), @click.command(), ...
    c) web routes             -> @app.get(...), @router.post(...), @app.route(...)
    d) Django URL views       -> path("x/", views.index), re_path(...), url(...) in a
                                 module that assigns ``urlpatterns``; ``View.as_view()``
                                 and Django REST framework ``router.register(prefix,
                                 ViewSet)`` make every method defined in the class an
                                 entry point
    e) MCP handlers           -> @mcp.tool(), @mcp.resource(...), @mcp.prompt(),
                                 @server.list_tools(), @server.call_tool(), ...,
                                 and ``mcp.add_tool(func)``
    f) request hooks          -> @app.before_request, @app.after_request,
                                 @app.errorhandler(...), @app.middleware("http"), ...,
                                 their call forms (``app.after_request(func)``), and the
                                 classes listed in a Django ``MIDDLEWARE`` setting
    g) route registrations    -> ``Route(path, func)``, ``app.add_url_rule(..., view_func=func)``,
                                 ``app.add_api_route(path, func)``, ``app.add_route(path, func)``
    h) pytest test functions  -> def test_*(...)
    i) console scripts        -> the functions that ``[project.scripts]``,
                                 ``[project.gui-scripts]``, ``[tool.poetry.scripts]`` or
                                 ``console_scripts`` (setup.cfg, setup.py) declare

Besides entry points, the scanner records what the application activates in its
packages (``EntryPointScanner.activations``): the URLconf modules it includes
(``include("pkg.urls")``) and the dotted names it calls (``CORS(app)``).
``package_entrypoints`` turns those into entry points inside package code.

Django views and ``add_tool`` registrations name functions or classes that
usually live in another module, so they are resolved after every file has been
parsed: the reference is turned into a dotted name through the module's imports
and matched against the qualified names found in the project (exactly, or as a
suffix when the project's import root lies below the scanned folder). A
reference that matches nothing is kept in ``EntryPointScanner.unresolved``.

Framework decorators are matched by the *method name* on the router object
(``command`` / ``get`` / ``route`` / ...) because a purely static scan cannot
know the real type of the ``app`` / ``router`` object that owns them.

Files that fail to parse (syntax errors, null bytes, ...) are logged and
skipped so a single broken module never aborts the scan.
"""
from __future__ import annotations

import ast
import configparser
import logging
import os
import re
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Set, Union

from pyshare.core.models import EntryPointType, FunctionNode

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

logger = logging.getLogger(__name__)

PathLike = Union[str, "os.PathLike[str]"]

# ══════════════════════════════════════════════════════════════════
# CONFIGURATION
# ══════════════════════════════════════════════════════════════════

# Directory names never worth descending into. Hidden directories (name
# starts with ".") are pruned in addition to these, which also covers
# ".venv", ".git", ".tox", etc.
DEFAULT_IGNORE_DIRS: Set[str] = {
    "venv", "env", "virtualenv", "__pycache__", "node_modules",
    "site-packages", "build", "dist", "var", "project_local",
}

# Decorator "verbs" (the attribute after the router object) that mark a
# function as a CLI command or a web route.
CLI_DECORATOR_NAMES: Set[str] = {"command", "group", "callback"}
WEB_DECORATOR_NAMES: Set[str] = {
    "get", "post", "put", "delete", "patch", "options", "head",
    "route", "api_route", "websocket", "websocket_route",
}

# Page routes of UI frameworks (NiceGUI ``@ui.page("/")``); attribute form only.
PAGE_DECORATOR_NAMES: Set[str] = {"page"}

# Decorator verbs of MCP server handlers (FastMCP and the low-level ``mcp`` Server).
# Only the attribute form counts (``@mcp.tool()``), never a bare ``@tool``.
MCP_DECORATOR_NAMES: Set[str] = {
    "tool", "resource", "prompt",
    "list_tools", "call_tool", "list_resources", "read_resource",
    "list_resource_templates", "list_prompts", "get_prompt",
}

# Decorator verbs of request hooks (Flask, Quart, FastAPI/Starlette, Sanic, ...).
# Only the attribute form counts (``@app.after_request``).
HOOK_DECORATOR_NAMES: Set[str] = {
    "before_request", "after_request", "teardown_request", "teardown_appcontext",
    "before_app_request", "after_app_request", "teardown_app_request",
    "before_first_request", "before_serving", "after_serving",
    "errorhandler", "app_errorhandler", "exception_handler",
    "middleware", "on_event", "context_processor", "app_context_processor",
    "url_value_preprocessor", "url_defaults",
}

# Call forms that register a handler, and the position (or keyword) of the handler.
# ``class_only`` handlers are classes whose methods become entry points.
REGISTRATIONS: Dict[str, tuple] = {
    # verb: (EntryPointType, positional index, keyword, class_only)
    "add_url_rule": (EntryPointType.WEB, 2, "view_func", False),
    "add_api_route": (EntryPointType.WEB, 1, "endpoint", False),
    "add_api_websocket_route": (EntryPointType.WEB, 1, "endpoint", False),
    "add_route": (EntryPointType.WEB, 1, "endpoint", False),
    "add_websocket_route": (EntryPointType.WEB, 1, "endpoint", False),
    "Route": (EntryPointType.WEB, 1, "endpoint", False),
    "WebSocketRoute": (EntryPointType.WEB, 1, "endpoint", False),
    "APIRoute": (EntryPointType.WEB, 1, "endpoint", False),
    "add_middleware": (EntryPointType.HOOK, 0, "middleware_class", True),
    "add_resource": (EntryPointType.WEB, 0, "resource", True),
    "Middleware": (EntryPointType.HOOK, 0, "cls", True),
    "add_exception_handler": (EntryPointType.HOOK, 1, "handler", False),
    "register_error_handler": (EntryPointType.HOOK, 1, "f", False),
}
# A class decorated with a route verb (flask-restx/Flask-RESTful ``@ns.route``,
# Falcon-style resources) answers requests through these methods.
HTTP_METHOD_NAMES: Set[str] = {"get", "post", "put", "delete", "patch", "head", "options"}

# Request-time dependencies (FastAPI ``Depends(fn)`` / ``Security(fn)``): the framework
# calls ``fn`` for each request to a route that declares it.
DEPENDENCY_CALL_NAMES: Set[str] = {"Depends", "Security"}

# Attribute references that mount a package's URL handlers, mapped to the classes
# whose ``get_urls`` name those handlers (``path("admin/", admin.site.urls)``).
URL_MOUNTS: Dict[str, tuple] = {
    "django.contrib.admin.site.urls": (
        "django.contrib.admin.sites.AdminSite", "django.contrib.admin.options.ModelAdmin",
    ),
}

HOOK_CALL_NAMES: Set[str] = {
    "before_request", "after_request", "teardown_request", "teardown_appcontext",
    "before_app_request", "after_app_request", "before_first_request",
}

# Django URL helpers whose second argument is the view.
DJANGO_URL_FUNCTIONS: Set[str] = {"path", "re_path", "url"}

# pytest's default `python_functions` convention.
TEST_PREFIX = "test_"


# ══════════════════════════════════════════════════════════════════
# AST HELPERS
# ══════════════════════════════════════════════════════════════════

def _is_main_guard(test: ast.expr) -> bool:
    """True for ``__name__ == "__main__"`` (either operand order)."""
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return False
    if not isinstance(test.ops[0], ast.Eq):
        return False
    left, right = test.left, test.comparators[0]
    return ((_is_name(left, "__name__") and _is_str(right, "__main__")) or
            (_is_name(right, "__name__") and _is_str(left, "__main__")))


def _is_name(node: ast.expr, ident: str) -> bool:
    return isinstance(node, ast.Name) and node.id == ident


def _is_str(node: ast.expr, value: str) -> bool:
    return isinstance(node, ast.Constant) and node.value == value


def _called_name(call: ast.Call) -> Optional[str]:
    """Bare-name target of a call, e.g. ``main`` for ``main()``.

    Attribute calls (``app.run()``, ``sys.exit()``) return ``None`` — only
    direct calls can refer to a function defined in the same module.
    """
    return call.func.id if isinstance(call.func, ast.Name) else None


def _chain(node: ast.expr) -> Optional[List[str]]:
    """``["views", "index"]`` for ``views.index``; ``None`` for anything else."""
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.Attribute):
        head = _chain(node.value)
        return head + [node.attr] if head else None
    return None


def _call_verb(call: ast.Call) -> Optional[str]:
    func = call.func
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return None


def _decorator_name(dec: ast.expr) -> Optional[str]:
    """The verb of a decorator: ``command`` for ``@app.command()`` / ``@app.command``."""
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Attribute):
        return target.attr
    if isinstance(target, ast.Name):
        return target.id
    return None


# ══════════════════════════════════════════════════════════════════
# AST VISITOR
# ══════════════════════════════════════════════════════════════════

_FuncDef = Union[ast.FunctionDef, ast.AsyncFunctionDef]


class _EntryPointVisitor(ast.NodeVisitor):
    """
    Collects entry-point functions from a single parsed module.

    A scope stack of enclosing class and function names lets the visitor build
    a qualified name (``module.Class.method``, ``module.outer.inner``, the form
    PyCG and PyFlow use) and tell module-level functions (the only valid
    ``__main__`` targets) from nested ones.
    """

    def __init__(self, file_path: str, module: str, package: Optional[str] = None) -> None:
        self.file_path = file_path
        self.module = module
        # Package that relative imports start from (the module itself for __init__.py).
        self.package = module.rpartition(".")[0] if package is None else package
        self.imports: Dict[str, str] = {}          # local name -> dotted target
        self.definitions: List[tuple] = []         # (qualified, name, lineno, enclosing class or None)
        self.references: List[tuple] = []          # (dotted target, EntryPointType, class_only)
        self._url_views: List[tuple] = []          # (expr or dotted str, class_only)
        self._other_refs: List[tuple] = []         # (expr, EntryPointType, class_only)
        self._assigns_urlpatterns = False
        self.includes: List[str] = []              # URLconf modules named by include(...)
        self.called: Set[str] = set()              # dotted names of called imported objects
        self.url_classes: Set[str] = set()         # package classes whose get_urls are mounted
        self._route_classes: List[bool] = []       # per enclosing class: decorated with a route
        self._include_exprs: List[object] = []
        self._classes: List[str] = []              # enclosing class names
        self._scopes: List[str] = []               # enclosing class and function names
        self._func_depth = 0                       # >0 => nested inside a function
        self._found: Dict[int, FunctionNode] = {}  # def-lineno -> node (de-dups)
        self._module_funcs: Dict[str, _FuncDef] = {}  # module-level def name -> node
        self._main_calls: Set[str] = set()         # names called in any __main__ guard
        self._main_chains: List[ast.expr] = []     # call targets in any __main__ guard
        self.main_methods: Set[str] = set()        # dotted ``Class.method`` run by __main__ code
        self._main_methods: List[tuple] = []       # (class expr, method) called on a new object there
        self.instances: Dict[str, Optional[str]] = {}  # module-level name -> dotted class it is built from
        self.bases: Dict[str, List[str]] = {}      # qualified class -> dotted base classes
        self._class_bases: Dict[str, List[ast.expr]] = {}

    # -- public ----------------------------------------------------

    def collect(self, tree: ast.Module) -> List[FunctionNode]:
        self.visit(tree)
        if Path(self.file_path).name == "__main__.py":  # ``python -m package`` runs its module code
            for statement in tree.body:
                if not isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    self._collect_main_calls(statement)
        self._collect_instances(tree)
        self.bases = {name: [dotted for dotted in map(self._dotted, nodes) if dotted]
                      for name, nodes in self._class_bases.items()}
        self._resolve_main_guard()
        self._resolve_references()
        return [self._found[line] for line in sorted(self._found)]

    # -- traversal -------------------------------------------------

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                self.imports[alias.asname] = alias.name
            else:
                head = alias.name.split(".")[0]
                self.imports.setdefault(head, head)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        base = node.module or ""
        if node.level:
            parts = self.package.split(".") if self.package else []
            parts = parts[: len(parts) - (node.level - 1)] if node.level > 1 else parts
            base = ".".join(p for p in parts + ([node.module] if node.module else []) if p)
        for alias in node.names:
            if alias.name != "*":
                self.imports[alias.asname or alias.name] = f"{base}.{alias.name}" if base else alias.name

    def visit_Assign(self, node: ast.Assign) -> None:
        if any(_is_name(target, "urlpatterns") for target in node.targets):
            self._assigns_urlpatterns = True
        if any(_is_name(target, name) for target in node.targets
               for name in ("MIDDLEWARE", "MIDDLEWARE_CLASSES")) and isinstance(node.value, (ast.List, ast.Tuple)):
            for item in node.value.elts:
                if isinstance(item, ast.Constant) and isinstance(item.value, str) and "." in item.value:
                    self._other_refs.append((item.value, EntryPointType.HOOK, True))
        self.generic_visit(node)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        if _is_name(node.target, "urlpatterns"):
            self._assigns_urlpatterns = True
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if _is_name(node.target, "urlpatterns"):
            self._assigns_urlpatterns = True
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        verb = _call_verb(node)
        if isinstance(node.func, ast.Name):  # ``from django.urls import re_path as url_func``
            source, _, original = self.imports.get(verb, "").rpartition(".")
            if original in DJANGO_URL_FUNCTIONS and source.startswith("django."):
                verb = original
        if verb in DJANGO_URL_FUNCTIONS:
            view = node.args[1] if len(node.args) > 1 else next(
                (kw.value for kw in node.keywords if kw.arg == "view"), None)
            if isinstance(view, ast.Call) and _call_verb(view) == "as_view" and isinstance(view.func, ast.Attribute):
                self._url_views.append((view.func.value, True))
            elif isinstance(view, ast.Constant) and isinstance(view.value, str) and "." in view.value:
                self._url_views.append((view.value, False))   # pre-2.0 string view
            elif view is not None and not (isinstance(view, ast.Call) or isinstance(view, (ast.Tuple, ast.List))):
                self._url_views.append((view, False))
        elif verb == "register" and isinstance(node.func, ast.Attribute) and len(node.args) > 1:
            receiver = _chain(node.func.value)
            if receiver and "router" in receiver[-1].lower():
                self._other_refs.append((node.args[1], EntryPointType.WEB, True))
        elif verb == "add_tool" and isinstance(node.func, ast.Attribute) and node.args:
            self._other_refs.append((node.args[0], EntryPointType.MCP, False))
        elif verb in REGISTRATIONS:
            etype, index, keyword, class_only = REGISTRATIONS[verb]
            handler = node.args[index] if len(node.args) > index else next(
                (kw.value for kw in node.keywords if kw.arg == keyword), None)
            if (isinstance(handler, ast.Call) and _call_verb(handler) == "as_view"
                    and isinstance(handler.func, ast.Attribute)):
                handler, class_only = handler.func.value, True   # Flask MethodView.as_view(...)
            if handler is not None and _chain(handler):
                self._other_refs.append((handler, etype, class_only))
        elif verb in DEPENDENCY_CALL_NAMES and node.args and _chain(node.args[0]):
            self._other_refs.append((node.args[0], EntryPointType.HOOK, False))
        elif verb in HOOK_CALL_NAMES and isinstance(node.func, ast.Attribute) and node.args:
            if _chain(node.args[0]):
                self._other_refs.append((node.args[0], EntryPointType.HOOK, False))
        if verb == "include" and node.args:
            self._include_exprs.append(node.args[0])
        chain = _chain(node.func)
        if chain and chain[0] in self.imports:
            self.called.add(".".join([self.imports[chain[0]]] + chain[1:]))
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        chain = _chain(node)
        if chain and chain[0] in self.imports:
            dotted = ".".join([self.imports[chain[0]]] + chain[1:])
            self.url_classes.update(URL_MOUNTS.get(dotted, ()))
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        if self._func_depth == 0:
            self.definitions.append((self._qualified(node.name), node.name, node.lineno, None, "class"))
            self._class_bases[self._qualified(node.name)] = node.bases
        routed = any(
            _decorator_name(dec) in WEB_DECORATOR_NAMES
            and isinstance(dec.func if isinstance(dec, ast.Call) else dec, ast.Attribute)
            for dec in node.decorator_list
        )
        self._route_classes.append(routed)
        self._classes.append(node.name)
        self._scopes.append(node.name)
        self.generic_visit(node)
        self._scopes.pop()
        self._classes.pop()
        self._route_classes.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._handle_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._handle_function(node)

    def visit_If(self, node: ast.If) -> None:
        if _is_main_guard(node.test):
            for statement in node.body:
                self._collect_main_calls(statement)
        self.generic_visit(node)

    def _collect_main_calls(self, node: ast.AST) -> None:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call):
                name = _called_name(sub)
                if name:
                    self._main_calls.add(name)
                if _chain(sub.func):
                    self._main_chains.append(sub.func)
                elif (isinstance(sub.func, ast.Attribute) and isinstance(sub.func.value, ast.Call)
                      and _chain(sub.func.value.func)):  # ``Worker().start()``
                    self._main_methods.append((sub.func.value.func, sub.func.attr))

    def _dotted(self, expr: ast.expr) -> Optional[str]:
        """Dotted target of a name or attribute chain, through this module's imports."""
        chain = _chain(expr)
        if not chain:
            return None
        local = {name for _, name, _, owner, _ in self.definitions if owner is None}
        base = self.imports.get(chain[0])
        if base is None:
            base = f"{self.module}.{chain[0]}" if chain[0] in local and self.module else chain[0]
        return ".".join([base] + chain[1:])

    def _collect_instances(self, tree: ast.Module) -> None:
        """Names the module code binds to a call, ``app = Flask(__name__)``; a name
        bound to two different calls is left out."""
        stack = list(tree.body)
        while stack:
            node = stack.pop()
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            pairs = []
            if isinstance(node, ast.Assign):
                pairs = [(target, node.value) for target in node.targets]
            elif isinstance(node, ast.AnnAssign):
                pairs = [(node.target, node.value)]
            elif isinstance(node, (ast.With, ast.AsyncWith)):
                pairs = [(item.optional_vars, item.context_expr) for item in node.items]
            for target, value in pairs:
                if isinstance(target, ast.Name):
                    built = self._dotted(value.func) if isinstance(value, ast.Call) else None
                    known = self.instances.setdefault(target.id, built)
                    if known != built:
                        self.instances[target.id] = None
            stack.extend(child for child in ast.iter_child_nodes(node)
                         if isinstance(child, (ast.stmt, ast.excepthandler)))

    # -- detection -------------------------------------------------

    def _handle_function(self, node: _FuncDef) -> None:
        at_module_level = not self._classes and self._func_depth == 0
        if at_module_level:
            self._module_funcs.setdefault(node.name, node)
        if self._func_depth == 0:
            owner = self._qualified("") if self._classes else None
            self.definitions.append((self._qualified(node.name), node.name, node.lineno, owner, "function"))

        etype = self._classify(node, at_module_level)
        if etype is not None:
            self._record(node.name, node.lineno, self._qualified(node.name), etype)

        self._func_depth += 1
        self._scopes.append(node.name)
        self.generic_visit(node)
        self._scopes.pop()
        self._func_depth -= 1

    def _classify(self, node: _FuncDef, at_module_level: bool) -> Optional[EntryPointType]:
        # An explicit framework decorator is the strongest signal.
        for dec in node.decorator_list:
            verb = _decorator_name(dec)
            if verb in WEB_DECORATOR_NAMES:
                return EntryPointType.WEB
            if verb in CLI_DECORATOR_NAMES:
                return EntryPointType.CLI
            target = dec.func if isinstance(dec, ast.Call) else dec
            if verb in MCP_DECORATOR_NAMES and isinstance(target, ast.Attribute):
                return EntryPointType.MCP
            if verb in HOOK_DECORATOR_NAMES and isinstance(target, ast.Attribute):
                return EntryPointType.HOOK
            if verb in PAGE_DECORATOR_NAMES and isinstance(target, ast.Attribute):
                return EntryPointType.WEB
        # An HTTP-verb method of a class registered as a route resource.
        if (self._func_depth == 0 and self._route_classes and self._route_classes[-1]
                and node.name in HTTP_METHOD_NAMES):
            return EntryPointType.WEB
        # pytest collects module-level `test_*` functions and `test_*` methods
        # of `Test*` classes — but not functions nested inside other functions.
        if node.name.startswith(TEST_PREFIX) and self._func_depth == 0:
            if at_module_level or self._classes[-1].startswith("Test"):
                return EntryPointType.TEST
        return None

    def _resolve_main_guard(self) -> None:
        """Emit a node for each `__main__`-guard call that resolves to a local def."""
        for name in self._main_calls:
            node = self._module_funcs.get(name)
            if node is not None:
                self._record(name, node.lineno, self._qualified(name),
                             EntryPointType.MAIN)
        # ``from package.cli import main`` ... ``main()``: the function lives elsewhere.
        for expr in self._main_chains:
            head = _chain(expr)[0]
            if head in self.imports and head not in self._module_funcs:
                self._other_refs.append((expr, EntryPointType.MAIN, False))
        # ``Worker()``, ``Worker().start()`` and ``app = Flask(...)`` ... ``app.run()``:
        # the constructor and the method run. Names that are no class match nothing.
        for expr in self._main_chains:
            chain = _chain(expr)
            built = self.instances.get(chain[0])
            if built and len(chain) == 2:
                self.main_methods.add(f"{built}.{chain[1]}")
            elif chain[0] not in self._module_funcs:
                self.main_methods.add(f"{self._dotted(expr)}.__init__")
                if len(chain) > 1 and chain[0] in self.imports:
                    self.main_methods.add(self._dotted(expr))
        for expr, method in self._main_methods:
            self.main_methods.update({f"{self._dotted(expr)}.__init__", f"{self._dotted(expr)}.{method}"})

    def _resolve_references(self) -> None:
        """Turn view and tool references into dotted names through this module's imports."""
        local = {name for _, name, _, owner, _ in self.definitions if owner is None}
        pending = ([(view, EntryPointType.WEB, class_only) for view, class_only in self._url_views]
                   if self._assigns_urlpatterns else []) + self._other_refs
        for expr in self._include_exprs if self._assigns_urlpatterns else []:
            if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
                self.includes.append(expr.value)
            elif _chain(expr):
                chain = _chain(expr)
                base = self.imports.get(chain[0], chain[0])
                self.includes.append(".".join([base] + chain[1:]))
        for expr, etype, class_only in pending:
            if isinstance(expr, str):
                self.references.append((expr, etype, class_only))
                continue
            chain = _chain(expr)
            if not chain:
                continue
            head = chain[0]
            if head in self.imports:
                base = self.imports[head]
            elif head in local:
                base = f"{self.module}.{head}" if self.module else head
            else:
                base = head
            self.references.append((".".join([base] + chain[1:]), etype, class_only))

    # -- bookkeeping -----------------------------------------------

    def _record(self, name: str, lineno: int, qualified: str,
                etype: EntryPointType) -> None:
        # Keyed by def line so a function matched by several rules is reported
        # once; the first (strongest) classification wins.
        self._found.setdefault(lineno, FunctionNode(
            file_path=self.file_path,
            function_name=name,
            qualified_name=qualified,
            line_number=lineno,
            entry_type=etype,
        ))

    def _qualified(self, name: str) -> str:
        return ".".join(p for p in ([self.module] + self._scopes + [name]) if p)


# ══════════════════════════════════════════════════════════════════
# PROJECT SCANNER
# ══════════════════════════════════════════════════════════════════

class EntryPointScanner:
    """
    Recursively scan a Python project for entry-point functions.

    Usage:
        scanner = EntryPointScanner("path/to/project")
        entry_points = scanner.scan()   # -> List[FunctionNode]
    """

    def __init__(self, target_project_path: PathLike, *,
                 ignore_dirs: Optional[Set[str]] = None) -> None:
        self.root = Path(target_project_path).resolve()
        self.ignore_dirs = set(DEFAULT_IGNORE_DIRS)
        if ignore_dirs:
            self.ignore_dirs |= set(ignore_dirs)
        self.entry_points: List[FunctionNode] = []
        self.unresolved: List[str] = []
        self.activations: Dict[str, list] = {"includes": [], "called": [], "url_classes": [], "references": []}
        self._external: Set[tuple] = set()

    def scan(self) -> List[FunctionNode]:
        if not self.root.exists():
            raise FileNotFoundError(f"Target project path does not exist: {self.root}")
        if not self.root.is_dir():
            raise NotADirectoryError(f"Target project path is not a directory: {self.root}")

        files = list(self._iter_py_files())
        logger.info("[ProjectScanner] Scanning %d .py file(s) under %s",
                    len(files), self.root)

        self.entry_points = []
        visitors = []
        for path in files:
            found, visitor = self._scan_file(path)
            self.entry_points.extend(found)
            if visitor is not None:
                visitors.append(visitor)
        self._resolve_project_references(visitors)
        self._add_console_scripts(visitors)
        local = {qualified for visitor in visitors for qualified, *_ in visitor.definitions}
        modules = {visitor.module for visitor in visitors}
        self.activations = {
            "includes": sorted({name for visitor in visitors for name in visitor.includes
                                if name not in modules}),
            "called": sorted({name for visitor in visitors for name in visitor.called
                              if name not in local and name.split(".")[0] not in modules}),
            "url_classes": sorted({name for visitor in visitors for name in visitor.url_classes}),
            # Handlers the application names but does not define (a package view in its
            # URLconf, a package middleware in MIDDLEWARE, a package Depends callable).
            "references": sorted(
                [dotted, etype, class_only] for dotted, etype, class_only in self._external
                if dotted.split(".")[0] not in {module.split(".")[0] for module in modules}
            ),
        }

        self.entry_points.sort(key=lambda fn: (fn.file_path, fn.line_number))
        logger.info("[ProjectScanner] Found %d entry point(s)", len(self.entry_points))
        return self.entry_points

    # -- file discovery --------------------------------------------

    def _iter_py_files(self) -> Iterator[Path]:
        # os.walk lets us prune ignored subtrees in place, so we never even
        # descend into a virtualenv full of third-party packages.
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = [d for d in dirnames if not self._is_ignored_dir(d)]
            for name in filenames:
                if name.endswith(".py"):
                    yield Path(dirpath) / name

    def _resolve_project_references(self, visitors: list) -> None:
        """Add the functions that Django URLconfs, DRF routers and ``add_tool`` name."""
        functions: Dict[str, tuple] = {}
        classes: Dict[str, str] = {}
        methods: Dict[str, List[tuple]] = {}
        self._functions = functions
        self._by_module = {visitor.module: visitor for visitor in visitors}
        for visitor in visitors:
            for qualified, name, lineno, owner, kind in visitor.definitions:
                if kind == "class":
                    classes[qualified] = visitor.file_path
                    continue
                functions[qualified] = (visitor.file_path, name, lineno)
                if owner is not None and (name == "__call__" or not (name.startswith("__") and name.endswith("__"))):
                    methods.setdefault(owner, []).append((qualified, visitor.file_path, name, lineno))

        def matches(index, dotted: str) -> List[str]:
            exact = [dotted] if dotted in index else []
            return exact or sorted(key for key in index if key.endswith("." + dotted))

        seen = {(str(node.file_path), node.line_number) for node in self.entry_points}
        unresolved = set()
        external = set()
        for visitor in visitors:
            for dotted, etype, class_only in visitor.references:
                targets = []
                names = [dotted]
                if not matches(classes, dotted) and not matches(functions, dotted):
                    names = [self._reexported(dotted) or dotted]
                for name in names if etype is not EntryPointType.MAIN else []:
                    for owner in matches(classes, name):
                        targets.extend(methods.get(owner, []))
                if not class_only and not targets:
                    targets = [(key, *functions[key]) for key in matches(functions, names[0])]
                if not targets:
                    unresolved.add(f"{visitor.module}: {dotted}")
                    external.add((dotted, etype.value, class_only))
                for qualified, file_path, name, lineno in targets:
                    if (str(file_path), lineno) in seen:
                        continue
                    seen.add((str(file_path), lineno))
                    self.entry_points.append(FunctionNode(
                        file_path=file_path, function_name=name, qualified_name=qualified,
                        line_number=lineno, entry_type=etype))
        for visitor in visitors:
            for dotted in sorted(visitor.main_methods):
                found = self._class_method(dotted, classes, matches)
                if found is None:
                    continue
                if found not in functions:
                    external.add((found, EntryPointType.MAIN.value, False))
                    continue
                file_path, name, lineno = functions[found]
                if (str(file_path), lineno) not in seen:
                    seen.add((str(file_path), lineno))
                    self.entry_points.append(FunctionNode(
                        file_path=file_path, function_name=name, qualified_name=found,
                        line_number=lineno, entry_type=EntryPointType.MAIN))
        self.unresolved = sorted(unresolved)
        self._external = external

    def _class_method(self, dotted: str, classes: Dict[str, str], matches, depth: int = 0) -> Optional[str]:
        """The application function ``Class.method`` names, through base classes and
        through a module-level object (``from pkg.app import app`` ... ``app.run()``);
        a class outside the application gives the dotted name to look up in packages."""
        owner, _, method = dotted.rpartition(".")
        if depth > 8 or not owner:
            return None
        found = matches(classes, owner)
        if not found:
            owner = self._reexported(owner) or owner
            found = matches(classes, owner)
        if len(found) > 1:
            return None
        if found:
            if f"{found[0]}.{method}" in self._functions:
                return f"{found[0]}.{method}"
            module = next(v for v in self._by_module.values() if found[0] in v.bases)
            for base in module.bases[found[0]]:
                target = self._class_method(f"{base}.{method}", classes, matches, depth + 1)
                if target is not None:
                    return target
            return None
        holder, _, name = owner.rpartition(".")
        holders = matches(self._by_module, holder) if holder else []
        if holders:
            built = self._by_module[holders[0]].instances.get(name) if len(holders) == 1 else None
            return self._class_method(f"{built}.{method}", classes, matches, depth + 1) if built else None
        return None if matches(self._functions, owner) else f"{owner}.{method}"

    def _reexported(self, dotted: str, depth: int = 0) -> Optional[str]:
        """The name an application module re-exports: ``pkg.main`` -> ``pkg.cli.main``
        when ``pkg/__init__.py`` has ``from .cli import main``."""
        if depth > 4:
            return None
        module, _, name = dotted.rpartition(".")
        owners = [module] if module in self._by_module else sorted(
            key for key in self._by_module if module and key.endswith("." + module))
        for owner in owners:
            target = self._by_module[owner].imports.get(name)
            if target is None or target == dotted:
                continue
            if any(key == target or key.endswith("." + target) for key in self._functions):
                return target
            found = self._reexported(target, depth + 1)
            return found or target
        return None

    def _add_console_scripts(self, visitors: list) -> None:
        """Functions the project's packaging files declare as console or GUI scripts."""
        seen = {(str(node.file_path), node.line_number) for node in self.entry_points}
        unresolved = set(self.unresolved)
        for folder, target in self._console_scripts():
            module, _, attribute = target.partition(":")
            dotted = f"{module}.{attribute}"
            base = [part for part in folder.relative_to(self.root).parts]
            candidates = [".".join(base + extra + [dotted]) for extra in ([], ["src"], ["lib"])]
            found = next((name for name in candidates if name in self._functions), None)
            if found is None:
                found = next((name for name in map(self._reexported, candidates) if name), None)
                if found is not None and found not in self._functions:
                    found = next((key for key in sorted(self._functions) if key.endswith("." + found)), None)
            if found is None:
                below = [key for key in self._functions if key.endswith("." + dotted)
                         and Path(self._functions[key][0]).is_relative_to(folder)]
                found = below[0] if len(below) == 1 else None
            if found is None:
                unresolved.add(f"{folder.relative_to(self.root).as_posix()}: script {target}")
                self._external.add((dotted, EntryPointType.CLI.value, False))
                continue
            file_path, name, lineno = self._functions[found]
            if (str(file_path), lineno) in seen:
                continue
            seen.add((str(file_path), lineno))
            self.entry_points.append(FunctionNode(
                file_path=file_path, function_name=name, qualified_name=found,
                line_number=lineno, entry_type=EntryPointType.CLI))
        self.unresolved = sorted(unresolved)

    def _console_scripts(self) -> Iterator[tuple]:
        """``(folder, "module:function")`` of every declared script."""
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = sorted(d for d in dirnames if not self._is_ignored_dir(d))
            folder = Path(dirpath)
            for name, read in (("pyproject.toml", _pyproject_scripts), ("setup.cfg", _setup_cfg_scripts),
                               ("setup.py", _setup_py_scripts)):
                if name not in filenames:
                    continue
                try:
                    targets = read((folder / name).read_text(encoding="utf-8-sig"))
                except Exception as exc:  # a malformed packaging file declares nothing
                    logger.warning("[ProjectScanner] Cannot read scripts of %s: %s", folder / name, exc)
                    continue
                for target in targets:
                    match = re.match(r"\s*([\w.]+)\s*:\s*([\w.]+)", target)
                    if match:
                        yield folder, f"{match[1]}:{match[2]}"

    def _is_ignored_dir(self, name: str) -> bool:
        return name.startswith(".") or name in self.ignore_dirs

    # -- per-file parse --------------------------------------------

    def _scan_file(self, path: Path) -> tuple:
        try:
            source = path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            logger.warning("[ProjectScanner] Cannot read %s: %s", path, exc)
            return [], None

        try:
            tree = ast.parse(source, filename=str(path))
        except SyntaxError as exc:
            logger.warning("[ProjectScanner] Skipping %s (syntax error: %s)", path, exc)
            return [], None
        except (ValueError, RecursionError) as exc:
            # ValueError: source contains null bytes; RecursionError: pathological nesting.
            logger.warning("[ProjectScanner] Skipping %s (parse failure: %s)", path, exc)
            return [], None

        module = self._module_name(path)
        package = module if path.name == "__init__.py" else None
        try:
            visitor = _EntryPointVisitor(str(path), module, package)
            return visitor.collect(tree), visitor
        except Exception as exc:  # last-resort guard: one file must never kill the scan
            logger.warning("[ProjectScanner] Skipping %s (visitor error: %s)", path, exc)
            return [], None

    def _module_name(self, path: Path) -> str:
        """Dotted module path relative to the project root (best effort)."""
        try:
            rel = path.resolve().relative_to(self.root)
        except ValueError:
            return path.stem
        parts = list(rel.with_suffix("").parts)
        if parts and parts[-1] == "__init__":
            parts.pop()
        return ".".join(parts)


def _pyproject_scripts(text: str) -> List[str]:
    data = tomllib.loads(text)
    project = data.get("project") or {}
    tables = [project.get("scripts"), project.get("gui-scripts"),
              ((data.get("tool") or {}).get("poetry") or {}).get("scripts")]
    found = []
    for table in tables:
        for value in (table or {}).values():
            if isinstance(value, dict):  # Poetry: {reference = "mod:func"} or {callable = "mod:func"}
                value = value.get("reference") or value.get("callable")
            if isinstance(value, str):
                found.append(value)
    return found


def _script_lines(value: object) -> List[str]:
    lines = value.splitlines() if isinstance(value, str) else value
    return [line.split("=", 1)[1] for line in lines or [] if isinstance(line, str) and "=" in line]


def _setup_cfg_scripts(text: str) -> List[str]:
    config = configparser.ConfigParser(interpolation=None, strict=False)
    config.read_string(text)
    if not config.has_section("options.entry_points"):
        return []
    section = config["options.entry_points"]
    return _script_lines(section.get("console_scripts")) + _script_lines(section.get("gui_scripts"))


def _setup_py_scripts(text: str) -> List[str]:
    """Literal ``console_scripts`` lists in setup.py (``entry_points={...}``)."""
    found = []
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and key.value in ("console_scripts", "gui_scripts"):
                    items = value.elts if isinstance(value, (ast.List, ast.Tuple)) else [value]
                    found.extend(_script_lines("\n".join(
                        item.value for item in items
                        if isinstance(item, ast.Constant) and isinstance(item.value, str))))
    return found


def scan_project(target_project_path: PathLike, *,
                 ignore_dirs: Optional[Set[str]] = None) -> List[FunctionNode]:
    """Convenience wrapper: scan a project and return its entry-point FunctionNodes."""
    return EntryPointScanner(target_project_path, ignore_dirs=ignore_dirs).scan()
