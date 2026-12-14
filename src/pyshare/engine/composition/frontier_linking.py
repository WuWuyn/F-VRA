"""Link calls that leave the application to package facts.

PyFlow runs on application sources only, so a call into a package ends at a
frontier. The values it held there (target, receiver, arguments) are used to
enter facts computed once per package, and travel along package formals until
the code calls back into the application.

Every link is a candidate. A path is never proof of execution, and a missing
path is reported as UNKNOWN unless no open frontier was reached.

Known limits: caller contexts inside the application are merged (each callsite
stays separate); package locals, fields and return values do not carry held
values; callbacks that a framework stores and invokes later are not linked.
"""

from __future__ import annotations

import ast
from collections import Counter, defaultdict, deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
import tokenize

# How each edge of a path was obtained. ANNOTATION and IMPORT are predictions
# made here, not values PyFlow inferred, so callers must enable them explicitly.
APP_EDGE = "app_pyflow_edge"
HELD_VALUE = "pyflow_held_value"
PACKAGE_EDGE = "package_pyflow_edge"
PACKAGE_VALUE = "package_bound_value"
ANNOTATION = "annotation_prediction"
IMPORT = "module_import_prediction"
PREDICTIONS = frozenset({ANNOTATION, IMPORT})

CALLABLE_KINDS = {"func", "class", "bound_method", "bound_class_method"}
CARRIED_KINDS = CALLABLE_KINDS | {"instance", "unknown"}

Values = frozenset[str]
NOTHING: Values = frozenset()


def _atoms(values) -> Values:
    return frozenset(f"{value.kind}:{value.name}" for value in values or ())


def _dotted(node) -> str | None:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    return ".".join([node.id, *reversed(parts)]) if isinstance(node, ast.Name) else None


def module_name(relative: Path) -> str:
    parts = relative.with_suffix("").parts
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def ordered_calls(body) -> list[ast.Call]:
    """Calls of one scope in PyFlow's per-scope ordinal order (post-order)."""
    found = []

    class Visitor(ast.NodeVisitor):
        def visit_Call(self, node):
            self.generic_visit(node)
            found.append(node)

    for statement in body:
        Visitor().visit(statement)
    return found


def _main_guards(tree) -> list[range]:
    """Lines that run only when the module is executed as a script."""
    return [range(node.body[0].lineno, node.body[-1].end_lineno + 1) for node in tree.body
            if isinstance(node, ast.If) and isinstance(node.test, ast.Compare)
            and isinstance(node.test.left, ast.Name) and node.test.left.id == "__name__"]


@dataclass
class Function:
    name: str
    module: str
    node: ast.AST
    owner: str
    class_name: str | None = None
    _calls: list | None = None
    _stored: set | None = None

    @property
    def calls(self) -> list[ast.Call]:
        if self._calls is None:
            self._calls = ordered_calls(self.node.body)
        return self._calls

    @property
    def stored(self) -> set[str]:
        """Names assigned anywhere in the body; their formal value is not trusted."""
        if self._stored is None:
            self._stored = {node.id for node in ast.walk(self.node) if isinstance(node, ast.Name)
                            and isinstance(node.ctx, (ast.Store, ast.Del))}
        return self._stored

    def has_decorator(self, name: str) -> bool:
        return any(isinstance(item, ast.Name) and item.id == name
                   for item in self.node.decorator_list)


class ProgramIndex:
    """Definitions, import aliases and class bases of the application and packages."""

    def __init__(self):
        self.functions: dict[str, Function] = {}
        self.classes: dict[str, tuple[str, list[str]]] = {}
        self.aliases: dict[str, list[str]] = {}
        self.instances: dict[str, list[str]] = {}
        self.stars: dict[str, list[str]] = {}
        self.imports: dict[str, list[str]] = {}
        self.trees: dict[str, ast.Module] = {}
        self.owners: dict[str, str] = {}
        self.unparsed: list[str] = []

    def add_tree(self, root: Path, owner: str) -> None:
        for path in sorted(root.rglob("*.py")):
            self.add_module(module_name(path.relative_to(root)), path, owner)

    def add_module(self, module: str, path: Path, owner: str) -> None:
        try:
            with tokenize.open(path) as stream:
                tree = ast.parse(stream.read(), filename=str(path))
        except (SyntaxError, UnicodeError, ValueError):
            self.unparsed.append(str(path))
            return
        package = module if path.name == "__init__.py" else module.rpartition(".")[0]
        self.trees[module], self.owners[module] = tree, owner
        self._visit(tree.body, module, module, package, owner, None, True)

    def _visit(self, body, prefix, module, package, owner, class_name, top) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = f"{prefix}.{node.name}"
                self.functions.setdefault(name, Function(name, module, node, owner, class_name))
                self._visit(node.body, name, module, package, owner, None, False)
            elif isinstance(node, ast.ClassDef):
                name = f"{prefix}.{node.name}"
                self.classes.setdefault(
                    name, (module, [base for item in node.bases if (base := _dotted(item))]))
                self._visit(node.body, name, module, package, owner, name, False)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                if top:
                    self._import(node, module, package)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                if top:
                    self._assign(node, module)
            else:
                for part in ("body", "orelse", "finalbody"):
                    self._visit(getattr(node, part, ()) or (), prefix, module, package, owner,
                                class_name, top)
                for part in getattr(node, "handlers", ()):
                    self._visit(part.body, prefix, module, package, owner, class_name, top)

    def _import(self, node, module, package) -> None:
        imports = self.imports.setdefault(module, [])
        if isinstance(node, ast.Import):
            for item in node.names:
                imports.append(item.name)
                local, target = ((item.asname, item.name) if item.asname
                                 else (item.name.partition(".")[0],) * 2)
                self.aliases.setdefault(f"{module}.{local}", []).append(target)
            return
        base = node.module or ""
        if node.level:
            parts = package.split(".")
            parts = parts[:len(parts) - node.level + 1]
            base = ".".join([*parts, *([base] if base else [])])
        imports.append(base)
        for item in node.names:
            if item.name == "*":
                self.stars.setdefault(module, []).append(base)
                continue
            imports.append(f"{base}.{item.name}")
            self.aliases.setdefault(f"{module}.{item.asname or item.name}", []).append(
                f"{base}.{item.name}")

    def _assign(self, node, module) -> None:
        """Record ``name = other.name`` and ``name = Class(...)`` at module level."""
        value = node.value
        called = isinstance(value, ast.Call)
        source = _dotted(value.func if called else value)
        if source is None:
            return
        table = self.instances if called else self.aliases
        for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
            if isinstance(target, ast.Name):
                table.setdefault(f"{module}.{target.id}", []).append(f"{module}.{source}")

    def _meanings(self, name: str) -> Iterable[tuple[str, str, str]]:
        """``name`` and every name it aliases, each with its module binding and the rest."""
        seen, stack = set(), [name]
        # Real re-export chains are short; the bound stops names that keep growing.
        while stack and len(seen) < 200:
            name = stack.pop()
            if name in seen:
                continue
            seen.add(name)
            # Only the deepest module can bind the next component of the name.
            module = name.rpartition(".")[0]
            while module and module not in self.owners:
                module = module.rpartition(".")[0]
            member, _, rest = name[len(module) + 1:].partition(".") if module else ("", "", "")
            binding = f"{module}.{member}"
            yield name, binding, rest
            if module:
                targets = self.aliases.get(binding) or [
                    f"{star}.{member}" for star in self.stars.get(module, ())]
                stack.extend(f"{target}.{rest}" if rest else target
                             for target in reversed(targets))

    def canonical(self, name: str) -> str | None:
        """Follow re-exports and module-level aliases to an indexed definition, or None."""
        return next((item for item, _, _ in self._meanings(name)
                     if item in self.functions or item in self.classes), None)

    def shared_method(self, name: str) -> tuple[Function, str] | None:
        """Method reached through a module-level instance, plus the class of that instance."""
        for _, binding, rest in self._meanings(name):
            if rest and "." not in rest:
                for made in self.instances.get(binding, ()):
                    class_name = self.canonical(made)
                    if class_name in self.classes and (
                            function := self.method(class_name, rest)):
                        return function, class_name
        return None

    def mro(self, name: str) -> list[str]:
        """Depth-first approximation of the method resolution order."""
        ordered, stack = [], [name]
        while stack:
            current = self.canonical(stack.pop())
            if current in self.classes and current not in ordered:
                ordered.append(current)
                module, bases = self.classes[current]
                stack.extend(f"{module}.{base}" for base in reversed(bases))
        return ordered

    def method(self, class_name: str, member: str) -> Function | None:
        return next((self.functions[name] for owner in self.mro(class_name)
                     if (name := f"{owner}.{member}") in self.functions), None)

    def callable(self, name: str) -> tuple[Function, str | None] | None:
        """Function entered by calling ``name``, plus the class of the instance it binds."""
        found = self.canonical(name)
        if found in self.functions:
            return self.functions[found], None
        if found in self.classes:
            function = self.method(found, "__init__")
            return (function, found) if function else None
        owner, _, member = name.rpartition(".")
        if owner and self.canonical(owner) in self.classes:
            function = self.method(owner, member)
            return (function, None) if function else None
        return self.shared_method(name)

    def import_closure(self, modules: Iterable[str], owner: str) -> set[str]:
        """Modules of ``owner`` executed when ``modules`` are imported."""
        seen, pending = set(), list(modules)
        while pending:
            name = pending.pop()
            while name:
                if self.owners.get(name) == owner and name not in seen:
                    seen.add(name)
                    pending.extend(self.imports.get(name, ()))
                name = name.rpartition(".")[0]
        return seen


@dataclass(frozen=True)
class Call:
    """One application callsite and the values PyFlow held there."""

    line: int
    node: ast.Call | None
    targets: Values = NOTHING
    receiver: Values | None = None
    positional: tuple[Values, ...] = ()
    keywords: tuple[tuple[str, Values], ...] = ()


@dataclass
class ApplicationFacts:
    modules: dict[str, Path]
    edges: dict[str, set[str]]
    calls: dict[str, list[Call]]
    roots: dict[str, str]
    analyzed: set[str]
    converged: bool = True
    capped: bool = False
    missing_roots: tuple[str, ...] = ()


def collect_application_facts(root: Path, root_files: Mapping[str, Iterable[str]], *,
                              extra_scopes: Iterable[str] = (),
                              max_iterations: int = 50000,
                              max_seconds: float | None = None) -> ApplicationFacts:
    """Run PyFlow on application sources and keep the values at every callsite.

    ``root_files`` maps a scanner entry-point name to its files under ``root``.
    ``extra_scopes`` are analysed too, without becoming entry points.
    """
    from pyflow.analysis.callgraph.constraint_based.model import AnalysisOptions
    from pyshare.engine.facts.pyflow_raw_adapter import ledger_builder_class

    sources = {}
    for path in sorted(root.rglob("*.py")):
        try:
            with tokenize.open(path) as stream:
                text = stream.read()
            ast.parse(text)
        except (SyntaxError, UnicodeError, ValueError):
            continue
        sources[path] = text
    placed = {name: next((root / item for item in files if root / item in sources), None)
              for name, files in root_files.items()}
    entry = next((path for path in placed.values() if path), None)
    if entry is None:
        raise ValueError("No entry point has a parsable application file")
    options = AnalysisOptions(
        context_sensitive=True, context_depth=1, allow_fixture_graph_loading=False,
        analyze_reachable_only=True, skip_external_modules=True, skip_stdlib_modules=True,
        fixpoint_max_iterations=max_iterations, fixpoint_max_seconds=max_seconds,
        emit_solver_stats=True)

    class Builder(ledger_builder_class()):
        def _run_fixpoint(self):
            # PyFlow rejects the whole run if one seed is not a scope it collected.
            self.options = replace(self.options, explicit_seed_scope_names=tuple(
                name for name in self.options.explicit_seed_scope_names if name in self.scopes))
            return super()._run_fixpoint()

    builder = Builder(
        sources[entry], entry_path=str(entry), project_root=str(root), canonical_entry_names=True,
        additional_sources={str(path): text for path, text in sources.items() if path != entry},
        options=options)

    roots = {}
    for name, path in placed.items():
        if path is None:
            continue
        scanner = module_name(path.relative_to(root))
        engine = builder.project_context.module_name_from_path(
            str(path), allow_absolute_fallback=False) or scanner
        # A name that does not start with its file's module is kept as given.
        roots[name] = (engine + name[len(scanner):]
                       if name == scanner or name.startswith(scanner + ".") else name)
    builder.options = replace(options, explicit_seed_scope_names=tuple(
        sorted({*roots.values(), *extra_scopes})))
    adjacency = builder.build().get()
    missing = tuple(sorted(name for name in root_files
                           if roots.get(name) not in builder.scopes))
    roots = {name: engine for name, engine in roots.items() if name not in missing}

    nodes = {scope.name: ordered_calls(scope.body) for scope in builder.scopes.values()}
    merged: dict[tuple, dict] = {}

    def row_for(scope, line, ordinal) -> dict:
        return merged.setdefault((scope, line, ordinal),
                                 {"targets": set(), "values": defaultdict(set), "seen": None})

    for site, callees in builder.call_site_edge_index().items():
        row_for(site.caller_scope, site.line, site.ordinal)["targets"].update(
            f"func:{callee}" for callee in callees if not callee.startswith("<dynamic>"))
    ledger = getattr(builder, "callsite_abstract_values", {})
    for (scope, _context, _path, line, _column, ordinal), observed in ledger.items():
        row = row_for(scope, line, ordinal)
        row["seen"] = observed
        for role, values in observed["values"].items():
            row["values"][role] |= _atoms(values)

    calls = defaultdict(list)
    for (scope, line, ordinal), row in sorted(merged.items(), key=lambda item: item[0]):
        scope_calls = nodes.get(scope, ())
        node = scope_calls[ordinal] if 0 <= ordinal < len(scope_calls) else None
        if node is not None and node.lineno != line:
            node = None
        values, seen = row["values"], row["seen"]
        kinds = seen["positional_kinds"] if seen else []
        # Positions after *args are not known, so binding stops there.
        count = kinds.index("star") if "star" in kinds else len(kinds)
        names = seen["keyword_names"] if seen else []
        targets = row["targets"] | {value for value in values[("target", 0)]
                                    if value.partition(":")[0] in CALLABLE_KINDS}
        attribute = node is not None and isinstance(node.func, ast.Attribute)
        calls[scope].append(Call(
            line, node, frozenset(targets),
            frozenset(values[("receiver", 0)]) if attribute else None,
            tuple(frozenset(values[("positional", index)]) for index in range(count)),
            tuple((name, frozenset(values[("keyword", index)]))
                  for index, name in enumerate(names) if name)))
    return ApplicationFacts(
        {name: Path(info.path) for name, info in builder.modules.items() if info.path},
        {caller: set(callees) for caller, callees in adjacency.items()}, dict(calls), roots,
        {scope for scope, _context in builder._analyzed_scope_contexts},
        not builder.fixpoint_truncated,
        bool(builder.solver_stats.bindings_capped or builder.solver_stats.contexts_capped),
        missing)


@dataclass
class LinkResult:
    parents: dict[str, tuple[str, str] | None]
    open_frontiers: Counter = field(default_factory=Counter)
    links: Counter = field(default_factory=Counter)
    unanalyzed: set[str] = field(default_factory=set)
    states: int = 0

    def path(self, target: str) -> list[dict] | None:
        if target not in self.parents:
            return None
        steps, current = [], target
        while (parent := self.parents[current]) is not None:
            steps.append({"caller": parent[0], "callee": current, "origin": parent[1]})
            current = parent[0]
        return steps[::-1]

    def verdict(self, targets: Iterable[str]) -> str:
        if any(target in self.parents for target in targets):
            return "CANDIDATE_PATH"
        return "UNKNOWN" if self.open_frontiers else "NO_PATH_IN_FACTS"


class FrontierLinker:
    """Joins one application to package facts; ``link`` runs one policy."""

    def __init__(self, application: ApplicationFacts,
                 packages: Iterable[tuple[Path, dict | None]],
                 package_roots: Iterable[str] = ()):
        """``packages`` pairs an import root with its ``pyflow_symbolic_package`` facts.

        Facts may be None when PyFlow could not finish; the sources still resolve names.
        ``package_roots`` are package functions a framework enters directly.
        """
        self.app = application
        self.index = ProgramIndex()
        for module, path in application.modules.items():
            self.index.add_module(module, path, "application")
        self.gaps = Counter()
        if not application.converged:
            self.gaps["application_not_converged"] += 1
        if application.capped:
            self.gaps["application_values_capped"] += 1
        self.package_sites: dict[str, dict[tuple[int, int], set[str]]] = {}
        for root, facts in packages:
            self.index.add_tree(root, "package")
            if facts is None:
                self.gaps["package_facts_missing"] += 1
                continue
            stats = facts.get("solver_stats") or {}
            if not facts.get("converged"):
                self.gaps["package_not_converged"] += 1
            if any(value for name, value in stats.items() if name.endswith("_capped")):
                self.gaps["package_values_capped"] += 1
            for row in facts["transitions"]:
                site = (row["line"], int(row["callsite_id"].rpartition(":")[2]))
                self.package_sites.setdefault(row["caller"], {}).setdefault(
                    site, set()).add(row["callee"])
        if self.index.unparsed:
            self.gaps["source_not_parsed"] += len(self.index.unparsed)
        self.package_roots = {name: self.index.callable(name) for name in package_roots}
        self.missing_roots = [*application.missing_roots, *sorted(
            name for name, found in self.package_roots.items() if not found)]
        if self.missing_roots:
            self.gaps["entry_point_not_found"] += len(self.missing_roots)
        self.guards = {name: _main_guards(tree) for name, tree in self.index.trees.items()
                       if self.index.owners[name] == "application"}

    def link(self, predictions: Iterable[str] = (), max_states: int = 200_000,
             bind_values: bool = True) -> LinkResult:
        """``bind_values=False`` keeps the links but forgets which call they came from."""
        predictions = frozenset(predictions)
        if predictions - PREDICTIONS:
            raise ValueError(f"Unknown predictions: {sorted(predictions - PREDICTIONS)}")
        result = LinkResult({}, Counter(self.gaps))
        seen, queue = set(), deque()

        def push(name: str, env: dict[str, Values], parent=None) -> None:
            env = env if bind_values else {}
            state = (name, tuple(sorted((key, tuple(sorted(value)))
                                        for key, value in env.items())))
            if state in seen:
                return
            if len(seen) >= max_states:
                result.open_frontiers["state_cap"] += 1
                return
            seen.add(state)
            result.parents.setdefault(name, parent)
            queue.append((name, env))

        roots = sorted(set(self.app.roots.values()))
        for name in roots:
            push(name, {})
        for _, found in sorted(self.package_roots.items()):
            if found:
                function = found[0]
                receiver = (frozenset({f"instance:{function.class_name}"})
                            if function.class_name else None)
                push(function.name, self._bind(function, receiver, (), ()))
        if IMPORT in predictions:
            modules = set()
            for name in roots:
                while name and name not in self.app.modules:
                    name = name.rpartition(".")[0]
                modules.add(name)
            for module in sorted(self.index.import_closure(modules, "application")):
                # A parent that is not a call records the assumption in the path.
                result.parents.setdefault("<import>", None)
                push(module, {}, ("<import>", IMPORT))
        visited = set()
        while queue:
            name, env = queue.popleft()
            frontier = Counter()
            function = self.index.functions.get(name)
            if function is not None and function.owner == "package":
                self._package(function, env, push, result, frontier)
            else:
                self._application(name, predictions, push, result, frontier)
            # Counted once per function, not once per bound state.
            if name not in visited:
                visited.add(name)
                result.open_frontiers.update(frontier)
        result.states = len(seen)
        return result

    def _enter(self, function, receiver, positional, keywords, caller, origin, push, result):
        # Application bodies already have PyFlow's own facts; only packages need bindings.
        env = (self._bind(function, receiver, positional, keywords)
               if function.owner == "package" else {})
        push(function.name, env, (caller, origin))
        result.links[origin] += 1

    @staticmethod
    def _bind(function: Function, receiver: Values | None, positional, keywords) -> dict:
        """Bind held values to formals. ``receiver`` is None for an unbound call."""
        arguments = function.node.args
        formals = [item.arg for item in (*arguments.posonlyargs, *arguments.args)]
        env = {}
        if function.class_name and not function.has_decorator("staticmethod"):
            if function.has_decorator("classmethod"):
                receiver = frozenset({f"class:{function.class_name}"})
            if receiver is not None and formals:
                env[formals.pop(0)] = receiver
        env.update(zip(formals, positional))
        named = {*formals, *(item.arg for item in arguments.kwonlyargs)}
        env.update((key, value) for key, value in keywords if key in named)
        return {key: kept for key, value in env.items()
                if (kept := frozenset(item for item in value
                                      if item.partition(":")[0] in CARRIED_KINDS))}

    def _called(self, value: str) -> tuple[Function, Values | None] | None:
        """Function entered by calling a held value, with the receiver to bind."""
        kind, _, name = value.partition(":")
        if kind == "instance":
            function = self.index.method(name.partition("#")[0], "__call__")
            return (function, frozenset({value})) if function else None
        if kind not in CALLABLE_KINDS:
            return None
        name, _, owner = name.partition("|")
        found = self.index.callable(name)
        if not found:
            return None
        function, constructed = found
        if constructed:
            return function, frozenset({f"instance:{constructed}"})
        return function, frozenset({f"instance:{owner}"}) if kind == "bound_method" else None

    def _member(self, value: str, member: str) -> tuple[Function, Values | None] | None:
        """Method found on a held receiver, with the receiver to bind."""
        kind, _, name = value.partition(":")
        name = name.partition("#")[0]
        if kind == "instance" or (kind in {"class", "func"}
                                  and self.index.canonical(name) in self.index.classes):
            if function := self.index.method(name, member):
                return function, frozenset({value}) if kind == "instance" else None
        return None

    def _application(self, name, predictions, push, result, frontier) -> None:
        if name not in self.app.analyzed and name != "<import>":
            # Reached only through a package, so PyFlow had no reason to visit it.
            result.unanalyzed.add(name)
            frontier["application_body_not_analyzed"] += 1
        module_scope = name in self.app.modules
        guards = self.guards.get(name, ()) if module_scope else ()
        calls = [call for call in self.app.calls.get(name, ())
                 if not any(call.line in guard for guard in guards)]
        # Importing a module does not run its __main__ block, so module edges are
        # taken per callsite; other scopes keep PyFlow's complete edge set.
        callees = ({value[5:] for call in calls for value in call.targets
                    if value.startswith("func:")} if module_scope
                   else self.app.edges.get(name, ()))
        for callee in sorted(callees):
            if callee in self.app.modules:
                push(callee, {}, (name, APP_EDGE))
            elif (found := self.index.callable(callee)) and found[0].owner == "application":
                push(found[0].name, {}, (name, APP_EDGE))
        for call in calls:
            linked, resolved = self._held_targets(call)
            origin = HELD_VALUE
            if not resolved and ANNOTATION in predictions and not call.receiver:
                linked, origin = self._annotated_target(name, call), ANNOTATION
            for function, receiver in linked:
                self._enter(function, receiver, call.positional, call.keywords, name, origin,
                            push, result)
            if not linked and not resolved:
                frontier["application_call_without_body" if call.targets
                         else "application_call_without_target"] += 1

    def _held_targets(self, call: Call) -> tuple[list[tuple[Function, Values | None]], bool]:
        """Package functions entered here, and whether any held value resolved."""
        instances = frozenset(value for value in call.receiver or ()
                              if value.startswith("instance:"))
        found: dict[str, tuple[Function, Values | None]] = {}
        for value in sorted(call.targets):
            if hit := self._called(value):
                function, receiver = hit
                if receiver is None and function.class_name and instances:
                    receiver = instances
                found[function.name] = function, receiver
        if call.node is not None and isinstance(call.node.func, ast.Attribute):
            for value in sorted(call.receiver or ()):
                if hit := self._member(value, call.node.func.attr):
                    found.setdefault(hit[0].name, hit)
        return [hit for hit in found.values() if hit[0].owner == "package"], bool(found)

    def _annotated_target(self, name: str, call: Call) -> list[tuple[Function, Values]]:
        """Predict a receiver from the annotation of an unassigned parameter."""
        function = self.index.functions.get(name)
        node = call.node
        if (function is None or node is None or not isinstance(node.func, ast.Attribute)
                or not isinstance(node.func.value, ast.Name)
                or node.func.value.id in function.stored):
            return []
        arguments = function.node.args
        annotation = next((item.annotation for item in
                           (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs)
                           if item.arg == node.func.value.id), None)
        if isinstance(annotation, ast.Subscript) and (_dotted(annotation.value) or "").rpartition(
                ".")[2] in {"Annotated", "Optional"}:
            annotation = annotation.slice
            if isinstance(annotation, ast.Tuple) and annotation.elts:
                annotation = annotation.elts[0]
        declared = _dotted(annotation)
        class_name = self.index.canonical(f"{function.module}.{declared}") if declared else None
        target = self.index.method(class_name, node.func.attr) if class_name else None
        return ([(target, frozenset({f"instance:{class_name}"}))]
                if target and target.owner == "package" else [])

    def _package(self, function: Function, env, push, result, frontier) -> None:
        arguments = function.node.args
        first = next(iter((*arguments.posonlyargs, *arguments.args)), None)

        def held(node) -> Values:
            if isinstance(node, ast.Name) and node.id not in function.stored:
                return env.get(node.id, NOTHING)
            return NOTHING

        sites = self.package_sites.get(function.name, {})
        used = set()
        for ordinal, node in enumerate(function.calls):
            used.add((node.lineno, ordinal))
            callees = sites.get((node.lineno, ordinal), ())
            attribute = isinstance(node.func, ast.Attribute)
            base = node.func.value if attribute else None
            is_super = (isinstance(base, ast.Call) and isinstance(base.func, ast.Name)
                        and base.func.id == "super")
            values = held(base if attribute else node.func)
            receiver = values if attribute else None
            if is_super and first is not None and function.class_name:
                # Which base is meant comes from the package edge, not the value.
                receiver = env.get(first.arg, NOTHING)
            named = _dotted(base) if attribute else None
            if named and self.index.canonical(f"{function.module}.{named}") in self.index.classes:
                receiver = None
            starred = next((index for index, item in enumerate(node.args)
                            if isinstance(item, ast.Starred)), len(node.args))
            positional = [held(item) for item in node.args[:starred]]
            keywords = [(item.arg, held(item.value)) for item in node.keywords if item.arg]

            targets: dict[str, tuple[Function, Values | None, str]] = {}
            for value in sorted(values):
                hit = self._member(value, node.func.attr) if attribute else self._called(value)
                if hit:
                    known = targets.get(hit[0].name)
                    bound = hit[1] if known is None else (known[1] or NOTHING) | (hit[1] or NOTHING)
                    targets[hit[0].name] = hit[0], bound, PACKAGE_VALUE
            for callee in sorted(callees):
                found = self.index.callable(callee)
                if found and found[0].name not in targets:
                    target, constructed = found
                    targets[target.name] = (
                        target, frozenset({f"instance:{constructed}"}) if constructed else receiver,
                        PACKAGE_EDGE)
            for target, bound, origin in targets.values():
                if target.owner == "application":
                    result.links["callback_into_application"] += 1
                self._enter(target, bound, positional, keywords, function.name, origin,
                            push, result)
            if not targets:
                frontier["package_call_without_target"] += 1
            elif any(value.startswith("unknown:") for value in values):
                frontier["package_call_with_unknown_value"] += 1
        # Calls PyFlow synthesised (decorators, implicit dunder calls) have no
        # source node here: keep the edge, bind nothing.
        for site, callees in sites.items():
            if site not in used:
                for callee in sorted(callees):
                    if found := self.index.callable(callee):
                        self._enter(found[0], None, (), (), function.name, PACKAGE_EDGE,
                                    push, result)


def link_application(root: Path, root_files: Mapping[str, Iterable[str]],
                     packages: Iterable[tuple[Path, dict | None]],
                     policies: Mapping[str, Mapping], package_roots: Iterable[str] = (), **limits,
                     ) -> tuple[FrontierLinker, dict[str, LinkResult]]:
    """Link every policy (keyword arguments of ``link``), analysing code packages call back.

    A callback found by linking may not be reachable in the application alone.
    PyFlow then runs again with it as an extra scope until no new one appears.
    """
    packages, package_roots = list(packages), list(package_roots)
    extra: set[str] = set()
    while True:
        facts = collect_application_facts(root, root_files, extra_scopes=extra, **limits)
        linker = FrontierLinker(facts, packages, package_roots)
        results = {name: linker.link(**options) for name, options in policies.items()}
        found = set().union(*(result.unanalyzed for result in results.values())) - extra
        if not found:
            return linker, results
        extra |= found
