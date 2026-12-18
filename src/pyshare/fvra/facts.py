"""Syntax facts of one source tree, as small expressions a linker can evaluate later.

The call graph of a package says which calls PyShare resolved inside it. These
facts say what every call site holds, so that values from another package (an
argument, a receiver, a base class) can be bound without reading sources again.

An expression is a list:
  ["g", name]        module-level or imported name, fully dotted
  ["p", f, name]     parameter `name` of function f
  ["l", f, name]     local variable of function f
  ["c", e]           result of calling e
  ["t", e]           value declared to have type e, so a subclass may stand in
  ["a", e, name]     attribute of e
  ["f", f]           function or lambda defined here
  ["k", c]           class defined inside a function
  ["b", type]        literal or builtin value
  ["super", c]       super() inside class c
  ["prop", e]        property(e, ...) built by a call
  ["|", e, ...]      one of several
  ["s", text]        a string that spells a dotted name
  ["import", e]      what an import-by-name helper returns for the string e
  ["u"]              unknown

A container is written as its elements: a list of handlers is the union of the
handlers, and an item, a loop variable or an unpacked part is the container.
"""
from __future__ import annotations

import ast
import builtins
from pathlib import Path
import re
import warnings

FACTS_FORMAT = "facts-7"
UNKNOWN = ["u"]
BUILTINS = frozenset(dir(builtins))
BUILTIN_TYPES = frozenset({"str", "bytes", "int", "float", "bool", "list", "dict", "set", "tuple",
                           "frozenset", "bytearray", "complex", "object", "range", "enumerate", "zip",
                           "map", "filter", "reversed", "sorted", "len", "repr", "open", "iter", "min",
                           "max", "sum", "abs", "round", "hash", "id", "ord", "chr", "format", "input"})
# Helpers that turn a dotted string into the object it names.
IMPORTERS = {"import_string", "import_module", "import_by_path", "import_object", "load_object", "symbol_by_name",
             "module_member", "locate", "import_from_string", "get_class", "load_class", "import_attribute"}
DOTTED = re.compile(r"[A-Za-z_]\w*(?:[.:][A-Za-z_]\w*)+\Z")
PASSING = {"list", "set", "tuple", "dict", "frozenset", "sorted", "reversed", "enumerate", "iter", "zip", "filter",
           "min", "max"}
FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
MAX_EXPRESSIONS = 6  # alternatives kept for one variable, attribute or return value
MAX_DEPTH = 8
# Methods that put their last argument into the container they are called on.
STORES = {"append", "add", "insert", "extend", "update", "setdefault", "appendleft", "put", "register"}
# Containers whose element type is what an annotated value usually is when used.
HOLDERS = {"List", "Set", "FrozenSet", "Tuple", "Sequence", "MutableSequence", "Iterable", "Iterator", "Collection",
           "Generator", "AsyncGenerator", "AsyncIterator", "AsyncIterable", "Dict", "Mapping", "MutableMapping",
           "DefaultDict", "OrderedDict", "Deque", "ContextManager", "AsyncContextManager", "list", "set", "tuple",
           "dict", "frozenset", "deque", "defaultdict"}
WRAPPERS = {"Optional", "Union", "Annotated", "Final", "ClassVar", "Required", "NotRequired", "Awaitable"}


def module_name(relative: Path) -> str:
    parts = list(relative.with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def absolute(module: str, is_package: bool, level: int, name: str) -> str | None:
    if not level:
        return name
    parts = module.split(".") if module else []
    drop = level - 1 if is_package else level
    if drop > len(parts):
        return None
    base = parts[:len(parts) - drop]
    return ".".join([*base, *([name] if name else [])])


class Scope:
    """Names bound by one function body, or by a module."""

    def __init__(self, name: str, parent: "Scope | None", klass: str | None = None):
        self.name, self.parent, self.klass = name, parent, klass
        self.params: set[str] = set()
        self.bound: dict[str, list] = {}  # local name -> expressions
        self.exact: dict[str, list] = {}  # local name that is one import, function or class
        self.foreign: set[str] = set()  # declared global


class Extractor:
    def __init__(self, module: str, path: str, is_package: bool):
        self.module, self.path, self.is_package = module, path, is_package
        self.functions: dict[str, dict] = {}
        self.classes: dict[str, dict] = {}
        self.bindings: dict[str, list] = {}
        self.stars: list[str] = []
        self.imports: set[str] = set()
        self.class_body: dict | None = None  # class whose body is being read

    def qualify(self, *names: str) -> str:
        return ".".join(name for name in names if name)

    # -- names -------------------------------------------------------------
    def lookup(self, name: str, scope: Scope) -> list:
        if self.class_body and (name in self.class_body["methods"] or name in self.class_body["attrs"]):
            return ["a", ["k", self.class_body["name"]], name]
        here = scope
        while here is not None and here.parent is not None:  # function scopes only
            if name not in here.foreign:
                if name in here.exact:
                    return here.exact[name]
                if name in here.bound:
                    local = ["l", here.name, name]
                    return ["|", local, ["p", here.name, name]] if name in here.params else local
                if name in here.params:
                    return ["p", here.name, name]
            here = here.parent
        if name not in self.bindings and not self.stars and name in BUILTINS:
            return ["b", name] if name in BUILTIN_TYPES else ["g", "builtins." + name]
        return ["g", self.qualify(self.module, name)]

    def expr(self, node, scope: Scope, depth: int = 0) -> list:
        if node is None or depth > MAX_DEPTH:
            return UNKNOWN
        again = depth + 1
        match node:
            case ast.Name():
                return self.lookup(node.id, scope)
            case ast.Attribute():
                return ["a", self.expr(node.value, scope, again), node.attr]
            case ast.Call():
                if isinstance(node.func, ast.Name) and node.func.id == "super":
                    klass = self.enclosing_class(scope)
                    return ["super", klass] if klass else UNKNOWN
                func = self.expr(node.func, scope, again)
                if func[0] == "b":
                    # list(x), sorted(x), reversed(x) and enumerate(x) hold what x holds.
                    held = self.expr(node.args[0], scope, again) if node.args and func[1] in PASSING else UNKNOWN
                    return self.union([func, held])
                if func[0] == "g" and func[1].rpartition(".")[2] in {"property", "cached_property"} and node.args:
                    return ["prop", self.expr(node.args[0], scope, again)]
                # functools.partial and getattr with a literal name keep their target.
                if isinstance(node.func, ast.Name) and node.func.id == "getattr" and len(node.args) >= 2 \
                        and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                    return ["a", self.expr(node.args[0], scope, again), node.args[1].value]
                if node.args and (func == ["g", "functools.partial"]
                                  or func[0] == "g" and func[1].endswith(".partial")):
                    return self.expr(node.args[0], scope, again)
                leaf = func[1].rpartition(".")[2] if func[0] == "g" else func[2] if func[0] == "a" else ""
                if leaf in {"deepcopy", "copy"} and node.args and func[0] != "c":
                    return self.union([["c", func], self.expr(node.args[0], scope, again)])
                if leaf in IMPORTERS and node.args:
                    return self.union([["import", self.expr(node.args[0], scope, again)], ["c", func]])
                return ["c", func]
            case ast.Await() | ast.Starred() | ast.NamedExpr():
                return self.expr(node.value, scope, again)
            case ast.BoolOp():
                return self.union([self.expr(item, scope, again) for item in node.values])
            case ast.IfExp():
                return self.union([self.expr(node.body, scope, again), self.expr(node.orelse, scope, again)])
            case ast.Lambda():
                return ["f", self.lambda_name(node, scope)]
            case ast.Constant(value=str(text)) if len(text) < 150 and DOTTED.match(text):
                return ["s", text]
            case ast.Constant():
                return ["b", type(node.value).__name__]
            case ast.JoinedStr():
                return ["b", "str"]
            case ast.List() | ast.Tuple() | ast.Set():
                return self.union([["b", type(node).__name__.lower()],
                                   *(self.expr(item, scope, again) for item in node.elts[:40])])
            case ast.Dict():
                return self.union([["b", "dict"], *(self.expr(item, scope, again) for item in node.values[:40])])
            case ast.ListComp() | ast.SetComp() | ast.GeneratorExp():
                return self.union([["b", "list"], self.expr(node.elt, scope, again)])
            case ast.DictComp():
                return self.union([["b", "dict"], self.expr(node.value, scope, again)])
            case ast.Subscript():
                return self.expr(node.value, scope, again)
            case ast.Compare():
                return ["b", "bool"]
        return UNKNOWN

    @staticmethod
    def union(items: list) -> list:
        kept = []
        for item in items:
            for part in item[1:] if item[0] == "|" else [item]:
                if part != UNKNOWN and part not in kept:
                    kept.append(part)
        return UNKNOWN if not kept else kept[0] if len(kept) == 1 else ["|", *kept[:4 * MAX_EXPRESSIONS]]

    def annotation(self, node, scope: Scope, depth: int = 0) -> list:
        """The value an annotation promises, as an instance expression."""
        if node is None or depth > 4:
            return UNKNOWN
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            try:
                return self.annotation(ast.parse(node.value, mode="eval").body, scope, depth + 1)
            except (SyntaxError, ValueError, RecursionError):
                return UNKNOWN
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
            return self.union([self.annotation(node.left, scope, depth + 1),
                               self.annotation(node.right, scope, depth + 1)])
        if isinstance(node, ast.Subscript):
            head = node.value.attr if isinstance(node.value, ast.Attribute) else getattr(node.value, "id", "")
            if head in WRAPPERS:
                items = node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
                if head == "Annotated":
                    marks = [self.dependency(item, scope) for item in items[1:]]
                    return self.union([self.annotation(items[0], scope, depth + 1), *marks])
                return self.union([self.annotation(item, scope, depth + 1) for item in items])
            if head in {"Type", "type"}:
                return self.expr(node.slice, scope)
            if head in HOLDERS:  # a container is written as its elements
                items = node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
                return self.union([["b", head.lower()], *(self.annotation(item, scope, depth + 1) for item in items)])
            return self.annotation(node.value, scope, depth + 1)
        if isinstance(node, (ast.Name, ast.Attribute)):
            found = self.expr(node, scope)
            if found[0] == "b":
                return found
            return ["t", found] if found != UNKNOWN else UNKNOWN
        return UNKNOWN

    def dependency(self, node, scope: Scope) -> list:
        """Depends(f) hands the parameter what f returns."""
        if isinstance(node, ast.Call) and node.args:
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if name in {"Depends", "Security"}:
                return ["c", self.expr(node.args[0], scope)]
        return UNKNOWN

    @staticmethod
    def enclosing_class(scope: Scope) -> str | None:
        here = scope
        while here is not None:
            if here.klass:
                return here.klass
            here = here.parent
        return None

    @staticmethod
    def lambda_name(node, scope: Scope) -> str:
        return ".".join(part for part in (scope.name, f"<lambda:{node.lineno}:{node.col_offset}>") if part)

    # -- bodies ------------------------------------------------------------
    def collect(self, body, scope: Scope, inner: list, klass: dict | None = None) -> None:
        """First pass: what the statements of one scope bind, without entering other scopes."""
        is_module = scope.parent is None

        def bind(name: str, value, exact: bool = False) -> None:
            if klass is not None:
                klass["attrs"].setdefault(name, []).append([scope.name, value])
            elif is_module:
                self.bindings.setdefault(name, []).append(value)
            elif name in scope.foreign:
                self.bindings.setdefault(name, []).append(value)
            elif exact and name not in scope.bound and name not in scope.params:
                scope.exact[name] = value
            else:
                if name in scope.exact:
                    scope.bound.setdefault(name, []).append(scope.exact.pop(name))
                scope.bound.setdefault(name, []).append(value)

        pending = list(reversed(body))
        while pending:
            node = pending.pop()
            if isinstance(node, (*FUNCTIONS, ast.ClassDef)):
                name = self.qualify(klass["name"] if klass else scope.name or self.module, node.name)
                inner.append((node, name))
                if klass is None or isinstance(node, ast.ClassDef):
                    bind(node.name, ["k" if isinstance(node, ast.ClassDef) else "f", name], exact=True)
                pending.extend(reversed(node.decorator_list))
                continue
            if isinstance(node, ast.Lambda):
                inner.append((node, self.lambda_name(node, scope)))
                continue
            if isinstance(node, ast.Global):
                scope.foreign.update(node.names)
            elif isinstance(node, ast.Import):
                for item in node.names:
                    self.imports.add(item.name)
                    bind(item.asname or item.name.split(".")[0],
                         ["g", item.name if item.asname else item.name.split(".")[0]], exact=True)
            elif isinstance(node, ast.ImportFrom):
                base = absolute(self.module, self.is_package, node.level, node.module or "")
                if base is not None:
                    self.imports.add(base)
                    for item in node.names:
                        if item.name == "*":
                            self.stars.append(base)
                        else:
                            self.imports.add(f"{base}.{item.name}" if base else item.name)
                            bind(item.asname or item.name,
                                 ["g", f"{base}.{item.name}" if base else item.name], exact=True)
            else:
                targets, value = [], None
                if isinstance(node, ast.Assign):
                    targets, value = node.targets, node.value
                elif isinstance(node, ast.AnnAssign):
                    targets, value = [node.target], node
                elif isinstance(node, (ast.AugAssign, ast.NamedExpr)):
                    targets, value = [node.target], node.value
                elif isinstance(node, (ast.For, ast.AsyncFor, ast.comprehension)):
                    targets, value = [node.target], node.iter
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.args \
                        and node.func.attr in STORES:
                    self.later.append((node.func.value, node.args[-1], bind, scope, klass, "store"))
                elif isinstance(node, (ast.With, ast.AsyncWith)):
                    for item in node.items:
                        if item.optional_vars is not None:
                            self.later.append((item.optional_vars, item.context_expr, bind, scope, klass, "with"))
                elif isinstance(node, ast.ExceptHandler) and node.name:
                    bind(node.name, UNKNOWN)
                for target in targets:
                    self.later.append((target, value, bind, scope, klass, "assign"))
            pending.extend(reversed(list(ast.iter_child_nodes(node))))

    def assign(self, target, value, bind, scope: Scope, klass: dict | None, kind: str) -> None:
        """Second pass, once every name of the scope is known."""
        if isinstance(target, (ast.Tuple, ast.List)):
            parts = value.elts if isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts) else None
            for number, item in enumerate(target.elts):
                self.assign(item, parts[number] if parts else value, bind, scope, klass, kind)
            return
        if isinstance(target, ast.Starred):
            return self.assign(target.value, value, bind, scope, klass, kind)
        if isinstance(target, ast.Subscript):
            return self.assign(target.value, value, bind, scope, klass, "store")
        if isinstance(value, ast.AnnAssign):
            found = self.union([self.expr(value.value, scope), self.annotation(value.annotation, scope)])
        else:
            found = self.expr(value, scope)
        if kind == "with" and found != UNKNOWN:
            found = self.union([found, ["c", ["a", found, "__enter__"]]])
        if isinstance(target, ast.Name):
            if kind == "store" and scope.parent is not None:
                # x[k] = v and x.append(v) fill x; they do not make x a local name.
                place = self.lookup(target.id, scope)
                if found == UNKNOWN:
                    return
                if place[0] == "g" and target.id in self.bindings:
                    self.bindings[target.id].append(found)
                elif place[0] in {"l", "|"} and target.id in scope.bound:
                    scope.bound[target.id].append(found)
                return
            bind(target.id, found)
        elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and found != UNKNOWN:
            owner = self.lookup(target.value.id, scope)
            method = self.functions.get(scope.name)
            if method and method["class"] and method["params"] and owner == ["p", scope.name, method["params"][0]]:
                rows = self.classes[method["class"]]["attrs"].setdefault(target.attr, [])
                if len(rows) < MAX_EXPRESSIONS and [scope.name, found] not in rows:
                    rows.append([scope.name, found])

    def uses(self, body, scope: Scope) -> tuple[list, list, list]:
        """Call sites, attribute reads and returned values of one body."""
        sites, reads, returns, seen = [], [], [], set()
        pending = list(reversed(body))
        while pending:
            node = pending.pop()
            if isinstance(node, (*FUNCTIONS, ast.ClassDef)):
                for item in node.decorator_list:
                    pending.append(item)
                if isinstance(node, ast.ClassDef):
                    pending.extend(node.bases)
                continue
            if isinstance(node, ast.Lambda):
                continue
            if isinstance(node, ast.Call):
                func = self.expr(node.func, scope)
                leaf = (node.func.attr if isinstance(node.func, ast.Attribute)
                        else node.func.id if isinstance(node.func, ast.Name) else "")
                is_super = isinstance(node.func, ast.Name) and node.func.id == "super"
                if not is_super:
                    sites.append([node.lineno, func, [self.expr(item, scope) for item in node.args],
                                  {item.arg: self.expr(item.value, scope) for item in node.keywords if item.arg},
                                  leaf, isinstance(node.func, ast.Attribute),
                                  any(isinstance(item, ast.Starred) for item in node.args)
                                  or any(item.arg is None for item in node.keywords)])
                if isinstance(node.func, ast.Attribute):
                    pending.append(node.func.value)
                else:
                    pending.append(node.func)
                pending.extend(reversed([*node.args, *(item.value for item in node.keywords)]))
                continue
            if isinstance(node, (ast.With, ast.AsyncWith)):
                for item in node.items:
                    manager = self.expr(item.context_expr, scope)
                    if manager != UNKNOWN and manager[0] != "b":
                        names = (("__aenter__", "__aexit__") if isinstance(node, ast.AsyncWith)
                                 else ("__enter__", "__exit__"))
                        for name in names:
                            sites.append([node.lineno, ["a", manager, name], [], {}, name, True, False])
            elif isinstance(node, (ast.For, ast.AsyncFor)):
                items = self.expr(node.iter, scope)
                if items != UNKNOWN and items[0] != "b":
                    name = "__aiter__" if isinstance(node, ast.AsyncFor) else "__iter__"
                    sites.append([node.lineno, ["a", items, name], [], {}, name, True, False])
            elif isinstance(node, ast.Subscript) and isinstance(node.ctx, ast.Load):
                held = self.expr(node.value, scope)
                if held != UNKNOWN and held[0] != "b":
                    sites.append([node.lineno, ["a", held, "__getitem__"], [], {}, "__getitem__", True, False])
            elif isinstance(node, ast.Attribute) and isinstance(node.ctx, ast.Load):
                found = self.expr(node.value, scope)
                key = repr(found), node.attr
                if found != UNKNOWN and found[0] != "b" and key not in seen:
                    seen.add(key)
                    reads.append([node.lineno, found, node.attr])
            elif isinstance(node, (ast.Return, ast.Yield, ast.YieldFrom)) and node.value is not None:
                found = self.expr(node.value, scope)
                if found != UNKNOWN and found not in returns and len(returns) < MAX_EXPRESSIONS:
                    returns.append(found)
            pending.extend(reversed(list(ast.iter_child_nodes(node))))
        return sites, reads, returns

    def function(self, node, name: str, parent: Scope, klass: str | None) -> None:
        arguments = node.args
        positional = [item.arg for item in (*arguments.posonlyargs, *arguments.args)]
        everything = [*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs]
        scope = Scope(name, parent)
        scope.params = {item.arg for item in everything}
        for item in (arguments.vararg, arguments.kwarg):
            if item is not None:
                scope.params.add(item.arg)
        decorators = [] if isinstance(node, ast.Lambda) else node.decorator_list
        marks = {item.id if isinstance(item, ast.Name) else item.attr if isinstance(item, ast.Attribute) else ""
                 for item in decorators}
        kind = ("static" if "staticmethod" in marks else "class" if "classmethod" in marks
                or node_name(node) in {"__new__", "__init_subclass__", "__class_getitem__"} and klass else
                "property" if marks & {"property", "cached_property", "abstractproperty", "hybrid_property"}
                else "plain")
        outer = parent
        earlier = self.functions.get(name)
        row = self.functions[name] = {
            "module": self.module, "class": klass, "kind": kind, "line": node.lineno, "params": positional,
            "keyword": [item.arg for item in arguments.kwonlyargs],
            "star": [arguments.vararg.arg if arguments.vararg else None,
                     arguments.kwarg.arg if arguments.kwarg else None],
            "types": {}, "defaults": {}, "result": UNKNOWN, "locals": {}, "returns": [], "sites": [], "reads": [],
            "decorators": [self.expr(item, outer) for item, mark in
                           zip(decorators, [getattr(item, "id", getattr(item, "attr", "")) for item in decorators])
                           if mark not in {"staticmethod", "classmethod", "property", "abstractmethod", "overload"}],
        }
        for item in everything:
            found = self.annotation(item.annotation, outer)
            if found != UNKNOWN:
                row["types"][item.arg] = found
        defaults = [*zip(reversed(positional), reversed(arguments.defaults)),
                    *((item.arg, value) for item, value in zip(arguments.kwonlyargs, arguments.kw_defaults) if value)]
        for item, value in defaults:
            found = self.dependency(value, outer)
            found = found if found != UNKNOWN else self.expr(value, outer)
            if found != UNKNOWN and found != ["b", "NoneType"]:
                row["defaults"][item] = found
        if not isinstance(node, ast.Lambda):
            row["result"] = self.annotation(node.returns, outer)
        body = [ast.Return(value=node.body, lineno=node.lineno, col_offset=0)] if isinstance(node, ast.Lambda) else node.body
        self.body(body, scope, row)
        if earlier:
            self.functions[name] = merge(earlier, row)

    def body(self, statements, scope: Scope, row: dict) -> None:
        inner: list = []
        held, self.later = getattr(self, "later", []), []
        self.collect(statements, scope, inner)
        for item in self.later:
            if item[4] is None and item[5] != "store" and scope.parent is not None:
                for part in ast.walk(item[0]):  # known to be local before any value is read
                    if isinstance(part, ast.Name) and isinstance(part.ctx, ast.Store) and part.id not in scope.foreign:
                        scope.bound.setdefault(part.id, [])
        for item in self.later:
            self.assign(*item)
        self.later = held
        for node, name in inner:
            self.define(node, name, scope)
        sites, reads, returns = self.uses(statements, scope)
        row.update(sites=sites, reads=reads, returns=returns)
        if scope.parent is not None:
            row["locals"] = {name: kept for name, values in scope.bound.items()
                             if (kept := unique(values))}

    def define(self, node, name: str, scope: Scope) -> None:
        if isinstance(node, ast.ClassDef):
            row = self.classes[name] = {"name": name, "module": self.module, "line": node.lineno, "methods": {},
                                        "bases": [self.expr(base, scope) for base in node.bases], "attrs": {}}
            inner: list = []
            held, self.later = getattr(self, "later", []), []
            holder = Scope(scope.name, scope.parent, scope.klass)
            holder.params, holder.bound, holder.exact = scope.params, scope.bound, scope.exact
            holder.foreign = scope.foreign
            self.collect(node.body, holder, inner, klass=row)
            for item, inner_name in inner:
                if isinstance(item, FUNCTIONS):
                    row["methods"].setdefault(item.name, inner_name)
            outer_body, self.class_body = self.class_body, row
            for item in self.later:
                self.assign(*item)
            self.later, self.class_body = held, outer_body
            row["attrs"] = {key: rows for key, rows in ((key, [r for r in rows if r[1] != UNKNOWN][:MAX_EXPRESSIONS])
                                                         for key, rows in row["attrs"].items()) if rows}
            for item, inner_name in inner:
                if isinstance(item, FUNCTIONS):
                    method = Scope(scope.name, scope.parent, name)
                    method.params, method.bound, method.exact = scope.params, scope.bound, scope.exact
                    method.foreign = scope.foreign
                    self.function(item, inner_name, method, name)
                else:
                    self.define(item, inner_name, scope)
        else:
            self.function(node, name, scope, None)

    def run(self, tree: ast.Module) -> dict:
        scope = Scope("", None)
        row = self.functions[self.module or "<root>"] = {
            "module": self.module, "class": None, "kind": "module", "line": 1, "params": [], "keyword": [],
            "star": [None, None], "types": {}, "defaults": {}, "result": UNKNOWN, "locals": {}, "returns": [],
            "sites": [], "reads": [], "decorators": []}
        self.body(tree.body, scope, row)
        return {"path": self.path, "package": self.is_package, "stars": self.stars,
                "imports": sorted(item for item in self.imports if item),
                "bindings": {name: kept for name, values in self.bindings.items() if (kept := unique(values))}}


def merge(first: dict, second: dict) -> dict:
    """One function defined twice, as in the branches of an if or with typing.overload."""
    main, other = (second, first) if second["sites"] or not first["sites"] else (first, second)
    row = dict(main)
    for field in ("sites", "reads", "decorators"):
        row[field] = main[field] + other[field]
    row["returns"] = unique(main["returns"] + other["returns"])
    for field in ("types", "defaults", "locals"):
        row[field] = other[field] | main[field]
    if row["result"] == UNKNOWN:
        row["result"] = other["result"]
    if "property" in {first["kind"], second["kind"]}:
        row["kind"] = "property"
    row["line"] = first["line"]
    row["more_lines"] = [*first.get("more_lines", ()), second["line"]]
    return row


def node_name(node) -> str:
    return getattr(node, "name", "")


def unique(values: list) -> list:
    kept = []
    for value in values:
        if value != UNKNOWN and value not in kept:
            kept.append(value)
    return kept[:MAX_EXPRESSIONS]


def facts_below(path: Path, base: Path) -> dict:
    """Facts of every module below path; names are relative to base."""
    files = sorted(path.rglob("*.py")) if path.is_dir() else [path]
    return facts_of({file.relative_to(base).as_posix(): file.read_bytes() for file in files})


def facts_of(sources: dict[str, bytes]) -> dict:
    modules, functions, classes, skipped = {}, {}, {}, []
    for relative, data in sources.items():
        name = module_name(Path(relative))
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                tree = ast.parse(data)
            extractor = Extractor(name, relative, relative.rpartition("/")[2] == "__init__.py")
            modules[name] = extractor.run(tree)
        except (SyntaxError, ValueError, RecursionError) as error:
            skipped.append([relative, type(error).__name__])
            continue
        functions.update(extractor.functions)
        classes.update(extractor.classes)
    return {"modules": modules, "functions": functions, "classes": classes, "skipped": skipped}
