"""Source-bound FastAPI receiver candidates for the declarative DI API."""

from __future__ import annotations

import ast
from collections import defaultdict, deque
from importlib.util import resolve_name

from basic_graph_stitch_873 import digest, node
from contextual_stitch_50000 import formal_call


APP = "application"
FUNCTION = (ast.FunctionDef, ast.AsyncFunctionDef)
WIRING = "dependency_injector.wiring."
CONTAINERS = "dependency_injector.containers."
PROVIDERS = "dependency_injector.providers."
RULE = "FASTAPI_DECLARATIVE_DI_RECEIVER"
UNSUPPORTED_WRITES = {
    "override", "override_providers", "override_provider", "reset_override",
    "reset_last_overriding", "reset_singletons", "unwire", "set_provider",
    "set_provides", "dependency_overrides", "dependency_overrides_provider",
}


def parts(expr):
    if isinstance(expr, ast.Name):
        return expr.id, ()
    if isinstance(expr, ast.Attribute):
        base, attrs = parts(expr.value)
        return base, (*attrs, expr.attr)
    return None, ()


def stores(tree):
    for item in ast.walk(tree):
        if isinstance(item, ast.Name) and isinstance(item.ctx, (ast.Store, ast.Del)):
            yield item.id
        elif isinstance(item, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)):
            yield item.name
        elif isinstance(item, ast.MatchMapping):
            yield item.rest


def simple_calls(statements):
    """Yield calls in a straight-line body and the normal arm of a try."""
    for statement in statements:
        if isinstance(statement, ast.Try):
            yield from simple_calls(statement.body)
            break
        elif isinstance(statement, (ast.Assign, ast.AnnAssign, ast.Expr, ast.Return)):
            value = statement.value
            if isinstance(value, ast.Await):
                value = value.value
            if isinstance(value, ast.Call):
                yield value
        if isinstance(statement, (ast.Return, ast.Raise)):
            break


class Module:
    def __init__(self, name, path, tree, source_hash):
        self.name, self.path, self.tree, self.sha = name, path, tree, source_hash
        self.definitions = {}
        bindings = defaultdict(list)
        package = name if path.endswith("/__init__.py") else name.rpartition(".")[0]
        self.wildcard = False
        for item in tree.body:
            if isinstance(item, (ast.ClassDef, *FUNCTION)):
                bindings[item.name].append(name + "." + item.name)
                self.definitions[item.name] = item
            elif isinstance(item, ast.Import):
                for alias in item.names:
                    local = alias.asname or alias.name.split(".")[0]
                    bindings[local].append(alias.name if alias.asname else local)
            elif isinstance(item, ast.ImportFrom):
                if item.level and not package:
                    continue
                try:
                    imported = resolve_name("." * item.level + (item.module or ""), package) if item.level else item.module
                except ImportError:
                    continue
                for alias in item.names:
                    self.wildcard |= alias.name == "*"
                    bindings[alias.asname or alias.name].append(imported + "." + alias.name)
        # Conservative on conditional imports and assignments as well as module-level rebinding.
        all_imports = defaultdict(int)
        for item in ast.walk(tree):
            if isinstance(item, ast.alias):
                all_imports[item.asname or item.name.split(".")[0]] += 1
        assigned = set(stores(tree))
        self.bindings = {key: entries[0] for key, entries in bindings.items()
                         if len(entries) == 1 and all_imports[key] <= 1 and key not in assigned}

    def resolve(self, expr, fn=None):
        name, attrs = parts(expr)
        if not name or self.wildcard or name not in self.bindings:
            return None
        if fn:
            args = fn.args
            local = {value.arg for value in (*args.posonlyargs, *args.args, *args.kwonlyargs,
                                           args.vararg, args.kwarg) if value}
            local.update(stores(fn))
            local.update(item.asname or item.name.split(".")[0] for item in ast.walk(fn) if isinstance(item, ast.alias))
            local.update(item.name for item in ast.walk(fn)
                         if item is not fn and isinstance(item, (ast.ClassDef, *FUNCTION)))
            if name in local:
                return None
        return ".".join((self.bindings[name], *attrs))

    def evidence(self, item):
        return {"source_path": self.path, "source_sha256": self.sha, "line": item.lineno, "column": item.col_offset}


class ProjectSource:
    def __init__(self, sources):
        self.modules = {}
        for path, checksum in sources.hashes[APP].items():
            if not path.endswith(".py"):
                continue
            tree, _, _, _ = sources.index(APP, path, checksum)
            if tree is None:
                continue
            name = path.removesuffix(".py").removesuffix("/__init__").replace("/", ".")
            if name in self.modules:
                raise ValueError(f"AMBIGUOUS_APPLICATION_MODULE:{name}")
            self.modules[name] = Module(name, path, tree, checksum)

    def definition(self, symbol):
        name, _, member = symbol.rpartition(".")
        mod = self.modules.get(name)
        item = mod.definitions.get(member) if mod and mod.bindings.get(member) == symbol else None
        return mod, item

    def member(self, class_symbol, name, *, static=False):
        mod, cls = self.definition(class_symbol)
        if not isinstance(cls, ast.ClassDef) or not self.safe_class(cls, mod, name, set()):
            return None
        methods = [item for item in cls.body if isinstance(item, FUNCTION) and item.name == name]
        if len(methods) != 1:
            return None
        method = methods[0]
        decorators = [d.id if isinstance(d, ast.Name) else None for d in method.decorator_list]
        if (static and decorators != ["staticmethod"]) or (not static and decorators):
            return None
        if static and ("staticmethod" in mod.bindings or "staticmethod" in set(stores(mod.tree))):
            return None
        return class_symbol + "." + name, mod, method

    def safe_class(self, cls, mod, member, seen):
        dangerous = {member, "__getattribute__", "__getattr__", "__new__", "__setattr__"}
        key = mod.name + "." + cls.name
        if key in seen or cls.keywords or cls.decorator_list:
            return False
        if any((isinstance(item, ast.Attribute) and item.attr in dangerous and isinstance(item.ctx, (ast.Store, ast.Del)))
               or (isinstance(item, ast.Name) and item.id in dangerous and isinstance(item.ctx, (ast.Store, ast.Del)))
               or (isinstance(item, FUNCTION) and item.name in dangerous - {member})
               for item in ast.walk(cls)):
            return False
        for base in cls.bases:
            symbol = mod.resolve(base)
            if symbol == "abc.ABC" or (isinstance(base, ast.Name) and base.id == "object" and not symbol):
                continue
            other_mod, other_class = self.definition(symbol or "")
            if not isinstance(other_class, ast.ClassDef) or not self.safe_class(other_class, other_mod, member, seen | {key}):
                return False
        return True

    def asgi_bootstraps(self, roots):
        projects = defaultdict(list)
        for symbol in roots:
            mod, fn = self.definition(symbol)
            if not isinstance(fn, FUNCTION):
                continue
            for call in simple_calls(fn.body):
                if mod.resolve(call.func, fn) != "uvicorn.run":
                    continue
                app = call.args[:1] + [kw.value for kw in call.keywords if kw.arg == "app"]
                if len(app) != 1 or not isinstance(app[0], ast.Constant) or not isinstance(app[0].value, str):
                    continue
                module, _, export = app[0].value.partition(":")
                target = self.modules.get(module)
                if target and any(isinstance(statement, ast.Assign) and
                                  any(isinstance(left, ast.Name) and left.id == export for left in statement.targets)
                                  for statement in target.tree.body):
                    projects[target.path].append(mod.evidence(call))
        return projects

    def constructors(self, modules):
        """Find constructors on source-visible module initializers."""
        result = defaultdict(list)
        for mod in self.modules.values():
            if mod.path not in modules:
                continue
            pending = deque((call, None) for call in simple_calls(mod.tree.body))
            visited = set()
            while pending:
                call, caller = pending.popleft()
                symbol = mod.resolve(call.func, caller)
                if not symbol:
                    continue
                target_module, target = self.definition(symbol)
                if isinstance(target, ast.ClassDef):
                    result[symbol].append(mod.evidence(call))
                elif (target_module is mod and isinstance(target, ast.FunctionDef)
                      and symbol not in visited and not target.decorator_list):
                    visited.add(symbol)
                    pending.extend((inner, target) for inner in simple_calls(target.body))
        return result


def unique_assignment(cls, name):
    values = [item.value for item in cls.body if isinstance(item, ast.Assign) and len(item.targets) == 1
              and isinstance(item.targets[0], ast.Name) and item.targets[0].id == name]
    return values[0] if len(values) == 1 and list(stores(cls)).count(name) == 1 else None


def bind_default(project, mod, fn, formal, member, constructors, bootstraps):
    args = fn.args
    positional = [arg.arg for arg in (*args.posonlyargs, *args.args)]
    defaults = dict(zip(reversed(positional), reversed(args.defaults)))
    defaults.update((arg.arg, default) for arg, default in zip(args.kwonlyargs, args.kw_defaults))
    default = defaults.get(formal)
    if (not isinstance(default, ast.Call) or mod.resolve(default.func) not in {"fastapi.Depends", "fastapi.params.Depends"}
            or len(default.args) != 1 or default.keywords or not fn.decorator_list
            or mod.resolve(fn.decorator_list[-1]) != WIRING + "inject"):
        return None
    marker = default.args[0]
    if (not isinstance(marker, ast.Subscript) or mod.resolve(marker.value) != WIRING + "Provide"
            or not isinstance(marker.slice, ast.Attribute)):
        return None
    container = mod.resolve(marker.slice.value)
    container_mod, cls = project.definition(container or "")
    activation = [item for item in constructors.get(container, ())
                  if item["source_path"] == mod.path or item["source_path"] in bootstraps]
    if (not isinstance(cls, ast.ClassDef) or cls.decorator_list or cls.keywords or len(cls.bases) != 1
            or container_mod.resolve(cls.bases[0]) != CONTAINERS + "DeclarativeContainer"
            or len(activation) != 1):
        return None
    if any(isinstance(item, ast.Attribute) and item.attr == marker.slice.attr and isinstance(item.ctx, (ast.Store, ast.Del))
           for source in project.modules.values() for item in ast.walk(source.tree)):
        return None
    wiring = unique_assignment(cls, "wiring_config")
    if (not isinstance(wiring, ast.Call) or container_mod.resolve(wiring.func) != CONTAINERS + "WiringConfiguration"
            or wiring.args or len(wiring.keywords) != 1 or wiring.keywords[0].arg != "packages"):
        return None
    packages = wiring.keywords[0].value
    if not isinstance(packages, (ast.List, ast.Tuple)) or not any(
        isinstance(entry, ast.Constant) and isinstance(entry.value, str) and
        (mod.name == entry.value or mod.name.startswith(entry.value + ".")) for entry in packages.elts
    ):
        return None
    factory = unique_assignment(cls, marker.slice.attr)
    if (not isinstance(factory, ast.Call) or container_mod.resolve(factory.func) not in
            {PROVIDERS + "Factory", PROVIDERS + "Singleton"} or not factory.args):
        return None
    implementation = container_mod.resolve(factory.args[0])
    target = project.member(implementation, member) if implementation else None
    if not target:
        return None
    evidence = {"formal": formal, "receiver": implementation, "provider": container + "." + marker.slice.attr,
                "marker": mod.evidence(default), "constructor": activation[0],
                "bootstrap": bootstraps.get(activation[0]["source_path"], []),
                "factory": container_mod.evidence(factory), "wiring": container_mod.evidence(wiring),
                "definition": target[1].evidence(target[2]),
                "conditions": ["default declarative wiring is active", "no runtime provider or dependency override"]}
    return target, evidence


def source_edge(caller, target, module, call, rule, evidence, frontier=None):
    location = module.evidence(call)
    fields = {"owner": APP, "caller": caller, "callee": target.partition("|")[2],
              "caller_node": node(APP, caller), "callee_node": target, "target_owner": target.partition("|")[0],
              **location, "callsite_id": frontier["callsite_id"] if frontier else
              f"{module.path}:{call.lineno}:{call.col_offset}:source",
              "matching_rule": rule, "binding_provenance": evidence,
              "possible_targets_complete": False}
    fields["edge_id"] = digest(fields)
    return fields


def declarative_overlays(sources, graph, api_evidence, route_roots):
    """Build isolated continuations from reviewed route roots and exact unresolved calls."""
    if not api_evidence:
        return {}
    project = ProjectSource(sources)
    if any(isinstance(item, ast.Attribute) and item.attr in UNSUPPORTED_WRITES
           for mod in project.modules.values() for item in ast.walk(mod.tree)):
        return {}
    bootstraps = project.asgi_bootstraps([key.partition("|")[2] for key in graph["roots"] if key.startswith(APP + "|")])
    route_modules = {mod.path for key in route_roots if (mod := project.definition(key)[0])}
    constructors = project.constructors(route_modules | bootstraps.keys())
    package_symbols = defaultdict(set)
    for owner, definitions in graph["definitions"].items():
        if owner != APP:
            for symbol in definitions:
                package_symbols[symbol].add(node(owner, symbol))
    for edge in graph["edges"]:
        if edge.get("binding_rule") in {"PYFLOW_PACKAGE_ALIAS", "PYFLOW_PACKAGE_MODULE_BINDING"}:
            package_symbols[edge["caller"]].add(edge["caller_node"])
    overlays = {}
    for row in graph["unresolved"]:
        caller = row.get("caller")
        if row.get("owner") != APP or caller not in route_roots:
            continue
        formal = formal_call(sources, APP, row)
        if not formal or formal[1] is None:
            continue
        mod, fn = project.definition(caller)
        call, scope, _ = sources.at_site(APP, row, caller)
        if (not isinstance(fn, FUNCTION) or not scope or
                (scope[0].name, scope[0].lineno, scope[0].col_offset) != (fn.name, fn.lineno, fn.col_offset)
                or call not in set(simple_calls(scope[0].body))):
            continue
        bound = bind_default(project, mod, fn, *formal, constructors, bootstraps)
        if not bound:
            continue
        (symbol, target_mod, method), evidence = bound
        first = source_edge(caller, node(APP, symbol), mod, call, RULE,
                            {**evidence, "pinned_api": api_evidence}, row)
        continuation, visited = {}, set()
        pending = deque([(symbol, target_mod, method)])
        while pending:
            current, current_mod, body = pending.popleft()
            if current in visited:
                continue
            visited.add(current)
            for site in simple_calls(body.body):
                dest = current_mod.resolve(site.func, body)
                if not dest:
                    continue
                class_symbol, _, attr = dest.rpartition(".")
                dest_mod, target_fn = project.definition(dest)
                if isinstance(target_fn, FUNCTION) and not target_fn.decorator_list:
                    local = (dest, dest_mod, target_fn)
                else:
                    local = project.member(class_symbol, attr, static=True)
                if local:
                    pending.append(local)
                    callee, proof_mod, proof_fn = node(APP, local[0]), local[1], local[2]
                    proof = {"definition": proof_mod.evidence(proof_fn)}
                elif len(package_symbols[dest]) == 1 and class_symbol not in project.modules:
                    callee = next(iter(package_symbols[dest]))
                    proof = {"saved_package_symbol": callee}
                else:
                    continue
                edge = source_edge(current, callee, current_mod, site, "DI_CONTINUATION_STATIC_CALL", proof)
                continuation[edge["edge_id"]] = edge
        overlays[first["edge_id"]] = {"entry": first, "continuation": list(continuation.values())}
    return overlays
