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
    f) pytest test functions  -> def test_*(...)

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
import logging
import os
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Set, Union

from pyshare.core.models import EntryPointType, FunctionNode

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

# Decorator verbs of MCP server handlers (FastMCP and the low-level ``mcp`` Server).
# Only the attribute form counts (``@mcp.tool()``), never a bare ``@tool``.
MCP_DECORATOR_NAMES: Set[str] = {
    "tool", "resource", "prompt",
    "list_tools", "call_tool", "list_resources", "read_resource",
    "list_resource_templates", "list_prompts", "get_prompt",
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
        self._classes: List[str] = []              # enclosing class names
        self._scopes: List[str] = []               # enclosing class and function names
        self._func_depth = 0                       # >0 => nested inside a function
        self._found: Dict[int, FunctionNode] = {}  # def-lineno -> node (de-dups)
        self._module_funcs: Dict[str, _FuncDef] = {}  # module-level def name -> node
        self._main_calls: Set[str] = set()         # names called in any __main__ guard

    # -- public ----------------------------------------------------

    def collect(self, tree: ast.Module) -> List[FunctionNode]:
        self.visit(tree)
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
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        if self._func_depth == 0:
            self.definitions.append((self._qualified(node.name), node.name, node.lineno, None, "class"))
        self._classes.append(node.name)
        self._scopes.append(node.name)
        self.generic_visit(node)
        self._scopes.pop()
        self._classes.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._handle_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._handle_function(node)

    def visit_If(self, node: ast.If) -> None:
        if _is_main_guard(node.test):
            for sub in ast.walk(node):
                if isinstance(sub, ast.Call):
                    name = _called_name(sub)
                    if name:
                        self._main_calls.add(name)
        self.generic_visit(node)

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

    def _resolve_references(self) -> None:
        """Turn view and tool references into dotted names through this module's imports."""
        local = {name for _, name, _, owner, _ in self.definitions if owner is None}
        pending = ([(view, EntryPointType.WEB, class_only) for view, class_only in self._url_views]
                   if self._assigns_urlpatterns else []) + self._other_refs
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
        for visitor in visitors:
            for qualified, name, lineno, owner, kind in visitor.definitions:
                if kind == "class":
                    classes[qualified] = visitor.file_path
                    continue
                functions[qualified] = (visitor.file_path, name, lineno)
                if owner is not None and not (name.startswith("__") and name.endswith("__")):
                    methods.setdefault(owner, []).append((qualified, visitor.file_path, name, lineno))

        def matches(index, dotted: str) -> List[str]:
            exact = [dotted] if dotted in index else []
            return exact or sorted(key for key in index if key.endswith("." + dotted))

        seen = {(str(node.file_path), node.line_number) for node in self.entry_points}
        unresolved = set()
        for visitor in visitors:
            for dotted, etype, class_only in visitor.references:
                targets = []
                for owner in matches(classes, dotted):
                    targets.extend(methods.get(owner, []))
                if not class_only and not targets:
                    targets = [(key, *functions[key]) for key in matches(functions, dotted)]
                if not targets:
                    unresolved.add(f"{visitor.module}: {dotted}")
                for qualified, file_path, name, lineno in targets:
                    if (str(file_path), lineno) in seen:
                        continue
                    seen.add((str(file_path), lineno))
                    self.entry_points.append(FunctionNode(
                        file_path=file_path, function_name=name, qualified_name=qualified,
                        line_number=lineno, entry_type=etype))
        self.unresolved = sorted(unresolved)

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


def scan_project(target_project_path: PathLike, *,
                 ignore_dirs: Optional[Set[str]] = None) -> List[FunctionNode]:
    """Convenience wrapper: scan a project and return its entry-point FunctionNodes."""
    return EntryPointScanner(target_project_path, ignore_dirs=ignore_dirs).scan()
