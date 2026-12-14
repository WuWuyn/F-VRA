"""Join stored package graphs and facts for one repository and find what its entry points reach.

Every configuration starts at the same entry points and differs only in the edges:

  N   resolved names, plus PyShare's present last resort: any function of the
      named package that ends in the same name
  S0  resolved names only
  S1  S0, plus calls whose receiver, callback or base class is known
  S1- S1 without knowledge of web frameworks (request objects, Django settings)
  T1  the typed calls of S1 alone, without the edges of the package graphs
  T3  T1, plus the S2 rule at calls T1 could not settle
  S2  S0, plus same-name methods from packages the calling module can see
  S3  S1, plus the S2 rule at calls S1 could not settle
  S4  S0, plus same-name methods from every package in the scope

S2, S3 and S4 take a cap: a call with more same-name candidates than that stays open.
"""
from __future__ import annotations

from collections import defaultdict, deque
import gzip
import json
from pathlib import Path
import sys
import time

from pyshare_facts import FACTS_FORMAT

STDLIB = sys.stdlib_module_names | {"anyio"}
SILENT_LIBRARIES = {"typing", "dataclasses", "builtins", "logging", "warnings", "json", "unittest"}
RUNS_HANDLER = {"http", "socketserver", "asyncio"}  # call documented methods of a class they are given
HANDLER_METHODS = ("handle", "setup", "finish", "data_received", "connection_made", "connection_lost",
                   "eof_received", "do_GET", "do_POST", "do_PUT", "do_HEAD", "do_DELETE")
# What a container hands back when nothing in the program defines the method.
ITEM_METHODS = {"items", "values", "get", "pop", "popleft", "popitem", "copy", "setdefault", "__iter__",
                "__aiter__", "__next__", "__getitem__"}
# The request object a web framework hands to a handler whose parameter has no annotation.
REQUESTS = {"django": ("django.core.handlers.wsgi.WSGIRequest",), "rest_framework": ("rest_framework.request.Request",),
            "starlette": ("starlette.requests.Request",), "fastapi": ("starlette.requests.Request",),
            "aiohttp": ("aiohttp.web_request.Request",), "sanic": ("sanic.request.Request",),
            "tornado": ("tornado.httputil.HTTPServerRequest",)}
SETTINGS = {"django.conf.LazySettings": "django.conf.global_settings"}  # object -> module with the defaults
HEIRS = 8  # subclasses of a declared type above which only the type itself is used
WIDE = 60  # values of one expression above which it counts as unknown
OBJECT_METHODS = {"__init__", "__new__", "__init_subclass__", "__setattr__", "__getattribute__", "__eq__",
                  "__repr__", "__getitem__", "__iter__", "__aiter__", "__enter__", "__exit__", "__aenter__", "__aexit__"}

CONFIGS = {
    "N": dict(typed=False, fallback=None, native_tail=True),
    "S0": dict(typed=False, fallback=None, native_tail=False),
    "S1": dict(typed=True, fallback=None, native_tail=False),
    "S1-": dict(typed=True, fallback=None, native_tail=False, frameworks=False),
    "T1": dict(typed=True, fallback=None, native_tail=False, resolved=False),
    "T3": dict(typed=True, fallback="visible", native_tail=False, resolved=False),
    "S2": dict(typed=False, fallback="visible", native_tail=False),
    "S3": dict(typed=True, fallback="visible", native_tail=False),
    "S4": dict(typed=False, fallback="all", native_tail=False),
}


def read(path: Path):
    return json.loads(gzip.decompress(path.read_bytes()))


class Limit(Exception):
    pass


class Program:
    """Sources of one scope, loaded package by package when a name first needs them."""

    def __init__(self, store: Path, application: str, packages: dict[str, str]):
        self.store, self.application, self.keys = store, application, dict(packages)
        self.functions: dict[str, dict] = {}
        self.classes: dict[str, dict] = {}
        self.modules: dict[str, dict] = {}
        self.package_of: dict[str, str] = {}  # module -> import root, "" for the application
        self.members: dict[str, dict[str, list]] = {}  # import root -> method name -> methods
        self.place: dict[tuple[str, str, int], str] = {}
        self.orders: dict[str, tuple[list, bool]] = {}
        self.static: dict[str, dict[str, list]] = {}
        self.bases: dict[str, list] = defaultdict(list)  # last name of a base -> classes
        self.heirs: dict[str, list] = {}
        self.loaded: set[str] = set()
        self.missing: set[str] = set()
        self.load("", application)

    def load(self, root: str, key: str) -> None:
        self.loaded.add(root)
        members = self.members[root] = defaultdict(list)
        path = self.store.parent / FACTS_FORMAT / f"{key}.json.gz"
        if not path.is_file():
            self.missing.add(root)
            return
        facts = read(path)
        for name, row in facts["modules"].items():
            if name not in self.modules:  # the application comes first and shadows packages
                self.modules[name] = row
                self.package_of[name] = root
        for name, row in facts["functions"].items():
            if name in self.functions:
                continue
            self.functions[name] = row
            row["root"] = root
            if row["class"]:
                members[name.rpartition(".")[2]].append(name)
            file = facts["modules"].get(row["module"], {}).get("path", "")
            if row["kind"] != "module":
                for line in (row["line"], *row.get("more_lines", ())):
                    self.place[root, file, line] = name
        for name, row in facts["classes"].items():
            if name not in self.classes:
                self.classes[name] = row
                for base in row["bases"]:
                    if base[0] in {"g", "a", "k"}:
                        self.bases[base[-1].rpartition(".")[2]].append(name)

    def ensure(self, dotted: str) -> None:
        root = dotted.partition(".")[0]
        if root in self.keys and root not in self.loaded:
            self.load(root, self.keys[root])

    def subclasses(self, klass: str, linker: "Linker") -> list[str]:
        """Classes of the application and of klass's own package that inherit from it, when they are few."""
        roots = {"", self.package_of.get(self.classes[klass]["module"], "") if klass in self.classes else ""}
        if klass not in self.heirs:
            self.heirs[klass] = []
            pending, found = [klass], []
            while pending and len(found) <= HEIRS:
                base = pending.pop()
                for name in self.bases.get(base.rpartition(".")[2], ()):
                    if name not in found and name != klass and self.package_of.get(self.classes[name]["module"]) in roots \
                            and base in linker.order(name)[0]:
                        found.append(name)
                        pending.append(name)
            self.heirs[klass] = found if len(found) <= HEIRS else []
        return self.heirs[klass]

    def direct(self, function: str) -> list:
        """(line, callee, external) the package graph resolved by itself."""
        root = self.functions[function]["root"]
        if root not in self.static:
            rows = self.static[root] = defaultdict(list)
            path = self.store / "graphs" / f"{self.keys[root] if root else self.application}.json.gz"
            if not path.is_file():
                self.missing.add(root)
            else:
                graph = read(path)
                names = {name: self.place.get((root, file, line)) or self.spelled(root, name)
                         for name, file, line, _scope in graph["nodes"]}
                for caller, callee, external, line, kind, _resolver, _score in graph["edges"]:
                    source = names.get(caller)
                    if source is None:
                        continue
                    if not external:
                        if names.get(callee):
                            rows[source].append((line, names[callee], False))
                    elif kind != "potential_pattern" and "." in callee:
                        rows[source].append((line, callee, True))
        return self.static[root].get(function, [])

    def spelled(self, root: str, name: str) -> str | None:
        for candidate in (f"{root}.{name}" if root else name, name):
            if candidate in self.functions:
                return candidate
        return None

    def start(self, name: str) -> str | None:
        """The function an entry point names."""
        self.ensure(name)
        if name in self.functions:
            return name
        if name in self.classes:
            return self.classes[name]["methods"].get("__init__")
        return None


class Linker:
    """Values are ("func", f), ("bound", f, receiver), ("class", c), ("inst", c), ("mod", m),
    ("prop", getter), ("super", c), ("prim", type), ("ext", name) and ("made", name): the last
    two come from outside the scope."""

    def __init__(self, program: Program, *, typed: bool, fallback: str | None, native_tail: bool,
                 cap: int, deadline: float, wide: int = WIDE, frameworks: bool = True,
                 resolved: bool = True):
        self.p, self.typed, self.fallback, self.cap = program, typed, fallback, cap
        self.native_tail, self.deadline, self.wide, self.frameworks = native_tail, deadline, wide, frameworks
        self.resolved = resolved
        self.values: dict[tuple, frozenset] = {}
        self.last: dict[tuple, frozenset] = {}
        self.readers: dict[tuple, set] = defaultdict(set)
        self.variables: dict[tuple, set] = defaultdict(set)
        self.reading: list = []
        self.active: set = set()
        self.partial: set = set()
        self.stale: set = set()
        self.parent: dict[str, tuple] = {}
        self.queue: deque = deque()
        self.queued: set = set()
        self.open: dict[tuple, str] = {}
        self.guessed: set = set()
        self.configured: set = set()
        self.visible_roots: dict[str, frozenset] = {}
        self.tails: dict[str, dict[str, list]] = {}
        self.silent = False

    # -- values --------------------------------------------------------------
    def store(self, key: tuple, values) -> None:
        known = self.variables[key]
        fresh = {value for value in values if value not in known}
        if fresh and len(known) <= self.wide:
            known |= fresh
            self.changed(key)

    def variable(self, key: tuple) -> set:
        if self.reading:
            self.readers[key].add(self.reading[-1])
        found = self.variables.get(key, ())
        return set() if len(found) > self.wide else set(found)

    def changed(self, key: tuple) -> None:
        pending, seen = [key], set()
        while pending:
            for reader in self.readers.pop(pending.pop(), ()):
                if reader in seen:
                    continue
                seen.add(reader)
                if reader[0] == "run":
                    self.push(reader[1])
                else:
                    self.values.pop(reader, None)
                    if reader in self.active:  # it goes on with what it read before this change
                        self.stale.add(reader)
                    pending.append(reader)

    def lazy(self, key: tuple, compute) -> set:
        """Remembered value of a local, attribute, global or result; dropped when an input grows."""
        if self.reading:
            self.readers[key].add(self.reading[-1])
        if key in self.values:
            return set(self.values[key])
        if key in self.active or len(self.active) > 150:
            self.partial.add(key)
            return set(self.last.get(key, ()))
        self.active.add(key)
        self.reading.append(key)
        try:
            found = compute()
        finally:
            self.reading.pop()
            self.active.discard(key)
        before = self.last.get(key, frozenset())
        found = frozenset(found) | before
        if len(found) > self.wide:
            found = frozenset()
        self.last[key] = found
        if key in self.partial:  # read while it was being computed: those readers saw too little
            self.partial.discard(key)
            if not found <= before:
                self.changed(key)
        if key in self.stale:
            self.stale.discard(key)
        else:
            self.values[key] = found
        if self.reading:  # a change above may have taken this reader off the list
            self.readers[key].add(self.reading[-1])
        return set(found)

    def union(self, expressions, depth: int = 0) -> set:
        found = set()
        for e in expressions:
            found |= self.eval(e, depth + 1)
        return found

    def eval(self, e: list, depth: int = 0) -> set:
        kind = e[0]
        if depth > 25 or kind == "u":
            return set()
        if kind == "g":
            return self.resolve(e[1])
        if kind == "b":
            return {("prim", e[1])}
        if kind == "s":
            return {("prim", "str:" + e[1])}
        if kind == "import":
            found = set()
            for value in self.eval(e[1], depth + 1):
                if value[0] == "prim" and value[1].startswith("str:"):
                    found |= self.resolve(value[1][4:].replace(":", "."))
            return found
        if kind == "|":
            return self.union(e[1:], depth)
        if kind == "f":
            return {("func", e[1])} if e[1] in self.p.functions else set()
        if kind == "k":
            return {("class", e[1])}
        if kind == "p":
            return self.parameter(e[1], e[2])
        if kind == "l":
            row = self.p.functions.get(e[1])
            return self.lazy(("l", e[1], e[2]), lambda: self.union(row["locals"].get(e[2], ()))) if row else set()
        if kind == "a":
            found = set()
            for value in self.eval(e[1], depth + 1):
                found |= self.attribute(value, e[2])
            return found
        if kind == "c":
            found = set()
            for value in self.eval(e[1], depth + 1):
                found |= self.result(value)
            if not found and e[1][0] == "a" and e[1][2] in ITEM_METHODS:
                found = {value for value in self.eval(e[1][1], depth + 1) if value[0] != "prim" or value[1].startswith("str:")}
            return found
        if kind == "t":
            found = set()
            for value in self.eval(e[1], depth + 1):
                found |= self.result(value)
                if value[0] == "class":
                    found |= {("inst", name) for name in self.p.subclasses(value[1], self)}
            return found
        if kind == "prop":
            return {("prop", value[1]) for value in self.eval(e[1], depth + 1) if value[0] in {"func", "bound"}}
        if kind == "super":
            return {("super", e[1])}
        return set()

    def parameter(self, function: str, name: str) -> set:
        row = self.p.functions.get(function)
        if row is None:
            return set()
        found = self.variable(("p", function, name))
        if row["class"] and row["kind"] != "static" and row["params"][:1] == [name]:
            return found or {("class" if row["kind"] == "class" else "inst", row["class"])}
        found |= self.lazy(("t", function, name), lambda: self.union(
            e for e in (row["types"].get(name), row["defaults"].get(name)) if e))
        return found or (self.request(row["module"]) if name == "request" else found)

    def request(self, module: str) -> set:
        if not self.frameworks:
            return set()
        return {("inst", klass) for root in self.visible(module) for klass in REQUESTS.get(root, ())
                if self.p.ensure(klass) or klass in self.p.classes}

    def resolve(self, dotted: str) -> set:
        return self.lazy(("g", dotted), lambda: self._resolve(dotted))

    def _resolve(self, dotted: str) -> set:
        self.p.ensure(dotted)
        if dotted in self.p.modules:
            return {("mod", dotted)}
        parts = dotted.split(".")
        for cut in range(len(parts) - 1, -1, -1):
            module = ".".join(parts[:cut])
            if module in self.p.modules:
                found = self.member(module, parts[cut])
                for name in parts[cut + 1:]:
                    found = {item for value in found for item in self.attribute(value, name)}
                if found or module:
                    return found
        return {("ext", dotted)}

    def member(self, module: str, name: str) -> set:
        """A name as an importer of the module sees it."""
        return self.lazy(("m", module, name), lambda: self._member(module, name))

    def _member(self, module: str, name: str) -> set:
        row, full = self.p.modules[module], f"{module}.{name}" if module else name
        self.configure(module)
        found = self.union(e for e in row["bindings"].get(name, ()) if e != ["g", full])
        if not found and full in self.p.modules:
            return {("mod", full)}
        for star in () if found else row["stars"]:
            self.p.ensure(star)
            if star in self.p.modules and (found := self.member(star, name)):
                break
        return found

    def order(self, klass: str) -> tuple[list, bool]:
        """Classes searched for an attribute, and whether every base was found."""
        if klass in self.p.orders:
            return self.p.orders[klass]
        self.p.orders[klass] = [klass], False
        row, chains, complete = self.p.classes.get(klass), [], True
        for base in row["bases"] if row else ():
            values = self.eval(base)
            kept = sorted(value[1] for value in values if value[0] == "class")
            if not kept and not (values and all(v[0] == "prim" or v[0] in {"ext", "made"}
                                                and v[1].partition(".")[0] in STDLIB for v in values)):
                complete = False
            for name in kept[:3]:
                chain, whole = self.order(name)
                complete &= whole
                chains.append(chain)
        order = [klass]
        for number, chain in enumerate(chains):  # a shared ancestor comes after all that inherit from it
            order += [name for name in chain if name not in order
                      and not any(name in later for later in chains[number + 1:])]
        self.p.orders[klass] = order, complete
        return order, complete

    def class_member(self, klass: str, name: str, receiver: tuple, after: str | None = None) -> set:
        order = self.order(klass)[0]
        if after in order:
            order = order[order.index(after) + 1:]
        for owner in order:
            row = self.p.classes.get(owner)
            if row is None:
                continue
            method = row["methods"].get(name)
            if method in self.p.functions:
                kind = self.p.functions[method]["kind"]
                if kind == "property" and receiver[0] == "inst":
                    return {("prop", method)}
                if kind == "static" or receiver[0] == "class" and kind != "class":
                    return {("func", method)}
                return {("bound", method, receiver)}
            if rows := row["attrs"].get(name):
                found = set()
                for value in self.lazy(("i", owner, name), lambda rows=rows: self.union(e for _f, e in rows)):
                    if value[0] == "func" and receiver[0] == "inst" and self.p.functions[value[1]]["class"]:
                        value = ("bound", value[1], receiver)
                    found.add(value)
                if found:
                    return found
        return set()

    def attribute(self, value: tuple, name: str) -> set:
        kind = value[0]
        if kind == "mod":
            return self.member(value[1], name)
        if kind in {"inst", "class", "super"}:
            if kind == "super":
                receivers = self.variable(("self", value[1])) or {("inst", value[1])}
                members = {item for one in receivers for item in self.class_member(one[1], name, one, value[1])}
            else:
                members = self.class_member(value[1], name, value)
            found = set()
            for item in members:
                found |= self.returned(item[1]) if item[0] == "prop" else {item}
            if not members and kind == "inst" and self.frameworks:
                if name == "request" and value[1] in self.p.classes:
                    for owner in self.order(value[1])[0]:
                        if owner in self.p.classes and (found := self.request(self.p.classes[owner]["module"])):
                            break
                elif value[1] in SETTINGS:
                    found = self.setting(SETTINGS[value[1]], name)
            return found
        if kind == "ext":
            return {("ext", f"{value[1]}.{name}")}
        if kind == "made":
            return {("ext", f"{value[1]}().{name}")}
        return set()

    def setting(self, defaults: str, name: str) -> set:
        """A settings object reads the application's settings module, then the framework's defaults."""
        found = set()
        for module, root in list(self.p.package_of.items()):
            if not root and "settings" in module and name in self.p.modules[module]["bindings"]:
                found |= self.member(module, name)
        self.p.ensure(defaults)
        return found or (self.member(defaults, name) if defaults in self.p.modules else found)

    def returned(self, function: str) -> set:
        row = self.p.functions.get(function)
        return self.lazy(("r", function), lambda: self.union([*row["returns"], row["result"]])) if row else set()

    def result(self, value: tuple) -> set:
        kind = value[0]
        if kind in {"func", "bound"}:
            return self.returned(value[1])
        if kind == "class":
            return {("inst", value[1])} if value[1] in self.p.classes else set()
        if kind == "inst":
            found = set()
            for item in self.class_member(value[1], "__call__", value):
                if item[0] in {"func", "bound"}:
                    found |= self.returned(item[1])
            return found
        if kind == "ext" and "()" not in value[1]:
            return {("made", value[1])}
        return set()

    # -- running -------------------------------------------------------------
    def configure(self, module: str) -> None:
        """A module body hands arguments to constructors; importing is not itself a path."""
        if self.typed and module not in self.configured:
            self.configured.add(module)
            body = self.p.functions.get(module or "<root>")
            if body and len(body["sites"]) <= 400:
                self.push((module or "<root>", "silent"))

    def push(self, item) -> None:
        if item not in self.queued:
            self.queued.add(item)
            self.queue.append(item)

    def reach(self, function: str, caller: str | None, line: int, why: str) -> None:
        if self.silent:
            if why == "constructor" and (function, "silent") not in self.configured:
                self.configured.add((function, "silent"))
                self.push((function, "silent"))
        elif function not in self.parent:
            self.parent[function] = caller, line, why
            self.push(function)

    def call(self, target: tuple, arguments: list, keywords: dict, caller: str, line: int, why: str) -> None:
        """Give a callee its arguments and follow it."""
        kind, receiver, shift = target[0], None, 0
        if kind == "class":
            receiver = "inst", target[1]
            for name in ("__init__", "__new__", "__post_init__"):
                for item in self.class_member(target[1], name, receiver):
                    if item[0] in {"bound", "func"}:
                        self.call(("bound", item[1], receiver), arguments, keywords, caller, line, "constructor")
            return
        if kind == "inst":
            for item in self.class_member(target[1], "__call__", target):
                if item[0] == "bound":
                    self.call(item, arguments, keywords, caller, line, why)
            return
        row = self.p.functions.get(target[1])
        if row is None:
            return
        if kind == "bound":
            receiver, shift = target[2], 1
            if row["params"]:
                self.store(("p", target[1], row["params"][0]), [receiver])
            if row["class"]:
                self.store(("self", row["class"]), [receiver])
        if self.typed:
            for number, e in enumerate(arguments, shift):
                name = row["params"][number] if number < len(row["params"]) else row["star"][0]
                if name:
                    self.store(("p", target[1], name), self.eval(e))
            for name, e in keywords.items():
                name = name if name in row["params"] or name in row["keyword"] else row["star"][1]
                if name:
                    self.store(("p", target[1], name), self.eval(e))
        self.reach(target[1], caller, line, why)

    def process(self, function: str) -> None:
        row = self.p.functions[function]
        if not self.silent:
            for line, callee, external in self.p.direct(function) if self.resolved else ():
                if not external:
                    self.reach(callee, function, line, "resolved")
                    continue
                values = [v for v in self.resolve(callee) if v[0] in {"func", "class"}]
                for value in values:
                    self.call(value, [], {}, function, line, "name")
                if self.native_tail and not values:
                    self.tail(callee, function, line)
            if self.typed:
                for e in row["decorators"]:
                    self.decorate(function, row, e)
        for site in row["sites"]:
            self.site(function, site)
        if self.typed and not self.silent:
            for line, e, name in row["reads"]:
                values = self.eval(e)
                for value in values:
                    if value[0] == "inst":
                        for item in self.class_member(value[1], name, value):
                            if item[0] == "prop":
                                self.call(("bound", item[1], value), [], {}, function, line, "property")
                if not values:
                    self.guess(function, line, name, properties=True)

    def site(self, function: str, site: list) -> None:
        line, e, arguments, keywords, name, is_attribute, _star = site
        settled = False
        for value in self.eval(e):
            kind = value[0]
            if not self.typed and not (kind in {"func", "class", "ext", "prim"}
                                       or kind == "bound" and value[2][0] == "class"):
                continue
            settled = settled or kind not in {"mod", "super"}
            if kind in {"func", "bound", "class", "inst"}:
                self.call(value, arguments, keywords, function, line, "name" if e[0] == "g" else "receiver")
            elif kind == "ext" and self.typed and not self.silent:
                self.hand_over(value[1], [*arguments, *keywords.values()], function, line)
        if settled or self.silent or is_attribute and self.typed and self.absent(e):
            return
        if not is_attribute or not self.guess(function, line, name):
            self.open[function, line, name] = "unknown receiver" if is_attribute else "unknown callee"

    def absent(self, e: list) -> bool:
        """The receiver is known and nothing in the scope defines this method on it."""
        values = self.eval(e[1]) if e[0] == "a" else ()
        return bool(values) and all(value[0] in {"prim", "ext", "made", "mod"}
                                    or value[0] in {"inst", "class"} and self.order(value[1])[1] for value in values)

    def visible(self, module: str) -> frozenset:
        """Import roots the module names, and its own."""
        if module not in self.visible_roots:
            roots = {item.partition(".")[0] for item in self.p.modules[module]["imports"]} & set(self.p.keys)
            self.visible_roots[module] = frozenset(roots | {self.p.package_of[module]})
        return self.visible_roots[module]

    def guess(self, caller: str, line: int, name: str, properties: bool = False) -> bool:
        if self.fallback is None or name in OBJECT_METHODS:
            return False
        module, found = self.p.functions[caller]["module"], []
        for root in self.visible(module) if self.fallback == "visible" else {"", *self.p.keys}:
            if root not in self.p.loaded:
                self.p.load(root, self.p.keys[root])
            found += self.p.members[root].get(name, ())
        if properties:
            found = [item for item in found if self.p.functions[item]["kind"] == "property"]
        if not found or len(found) > self.cap:
            return False
        for item in sorted(found):
            self.guessed.add((caller, line, item))
            self.reach(item, caller, line, "same name")
        return True

    def hand_over(self, dotted: str, expressions: list, caller: str, line: int) -> None:
        """The standard library runs the functions it is given."""
        top = dotted.partition(".")[0]
        if top not in STDLIB or top in SILENT_LIBRARIES:
            return
        for value in self.union(expressions):
            if value[0] in {"func", "bound"}:
                self.call(value, [], {}, caller, line, "callback")
            elif value[0] in {"inst", "class"} and top in RUNS_HANDLER:
                for name in HANDLER_METHODS:
                    for item in self.class_member(value[1], name, ("inst", value[1])):
                        if item[0] == "bound":
                            self.call(item, [], {}, caller, line, "callback")

    def decorate(self, function: str, row: dict, e: list) -> None:
        """Calling a decorated function runs the wrapper its decorator returned."""
        me = ("bound", function, ("inst", row["class"])) if row["class"] and row["kind"] == "plain" else ("func", function)
        for value in self.eval(e):
            decorator = self.p.functions.get(value[1]) if value[0] in {"func", "bound"} else None
            place = decorator["params"][1 if value[0] == "bound" else 0:][:1] if decorator else []
            if place:
                self.store(("p", value[1], place[0]), [me])
                for wrapper in self.returned(value[1]):
                    if wrapper[0] in {"func", "bound"} and wrapper[1] != function:
                        self.reach(wrapper[1], function, row["line"], "decorator")

    def tail(self, dotted: str, caller: str, line: int) -> None:
        root, _, rest = dotted.partition(".")
        if root not in self.p.keys or not rest:
            return
        if root not in self.tails:
            table = self.tails[root] = defaultdict(list)
            for name, row in self.p.functions.items():
                if row["root"] == root and row["kind"] != "module":
                    table[name.rpartition(".")[2]].append(name)
        found = self.tails[root].get(rest.rpartition(".")[2], [])
        for name in [name for name in found if name.endswith("." + rest)] or found:
            self.reach(name, caller, line, "same tail")

    def run(self, starts: list[str], max_functions: int) -> None:
        for start in starts:
            self.reach(start, None, 0, "entry")
        while self.queue:
            item = self.queue.popleft()
            self.queued.discard(item)
            if time.perf_counter() > self.deadline:
                raise Limit("TIMEOUT")
            if len(self.parent) > max_functions:
                raise Limit("SIZE_LIMIT")
            self.silent = isinstance(item, tuple)
            self.reading = [("run", item)]
            self.process(item[0] if self.silent else item)

    def witness(self, function: str | None) -> list:
        path = []
        while function is not None:
            caller, line, why = self.parent[function]
            path.append([function, line, why])
            function = caller
        return path[::-1]


def analyse(program: Program, starts: list[str], targets: set[str], config: str, *, cap: int = 5,
            seconds: float = 120, wide: int = WIDE, max_functions: int = 300_000) -> dict:
    """What the entry points reach under one configuration, with a path to each target."""
    sys.setrecursionlimit(50_000)
    started = time.perf_counter()
    linker = Linker(program, cap=cap, deadline=started + seconds, wide=wide, **CONFIGS[config])
    status, matched = "DONE", [start for name in starts if (start := program.start(name))]
    try:
        linker.run(matched, max_functions)
    except Limit as limit:
        status = str(limit)
    return {"status": status, "seconds": round(time.perf_counter() - started, 2), "starts": len(set(matched)),
            "functions": len(linker.parent), "open_calls": len(linker.open), "guessed_edges": len(linker.guessed),
            "guessed_calls": len({item[:2] for item in linker.guessed}),
            "paths": {name: linker.witness(name) for name in sorted(targets) if name in linker.parent}}
