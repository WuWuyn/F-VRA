"""T1 with context from the application: what a package function is given stays apart per application caller.

T1 joins the arguments of every call of a function. Here the context of package code is the application
function (or module) that last called into a package, and it is kept through the whole chain of package calls:

  * parameters, locals and results of a package function are kept per context;
  * an object remembers the context it was made in, and its attributes are read from the contexts in which
    its own methods ran, so two objects of one class keep their own hooks and adapters;
  * the application itself is not split: its functions are analysed once, as in T1.

A function met in more than CONTEXTS contexts runs the remaining ones joined, as T1 does, so the cost is
bounded and nothing is dropped. The joined view always holds the values of every context.

Configuration C1 is T1 plus this. The rest of the linker is the frozen tools/pyshare_link.py, unchanged.
"""
from __future__ import annotations

from collections import defaultdict
import sys
import time

import pyshare_link as link

CONTEXTS = 16  # contexts of one package function before the remaining ones are joined


def plain(value: tuple) -> tuple:
    """The value without the context its object was made in."""
    if value[0] == "inst":
        return "inst", value[1], None
    if value[0] == "bound":
        return "bound", value[1], plain(value[2])
    return value


class ContextLinker(link.Linker):
    """Instances are ("inst", class, context made in); None is the joined context."""

    def __init__(self, program, *, contexts: int = CONTEXTS, **options):
        super().__init__(program, **options)
        self.most = contexts
        self.context: str | None = None  # of the code being evaluated
        self.contexts: dict[str, set] = defaultdict(set)
        self.here: tuple | None = None  # (function, context) being processed
        self.joined: set[str] = set()

    # -- contexts ------------------------------------------------------------
    def within(self, context: str | None, compute):
        before, self.context = self.context, context
        try:
            return compute()
        finally:
            self.context = before

    def ours(self, function: str) -> bool:
        row = self.p.functions.get(function)
        return row is not None and row["root"] == ""

    def enter(self, function: str) -> str | None:
        """Context in which a function called from here runs."""
        context = self.context
        if context is None or self.ours(function):
            return None
        known = self.contexts[function]
        if context not in known:
            if len(known) >= self.most:
                self.joined.add(function)
                return None
            known.add(context)
            self.changed(("has", function, context))
        return context

    def seen_from(self, function: str) -> str | None:
        """Context in which to read a variable of a function, perhaps one enclosing the running function."""
        if self.context is None or self.ours(function):
            return None
        if self.reading:
            self.readers["has", function, self.context].add(self.reading[-1])
        return self.context if self.context in self.contexts.get(function, ()) else None

    def body(self, function: str, context: str | None) -> str | None:
        """Context of the calls a function makes: an application function opens its own."""
        return function if self.ours(function) else context

    # -- values --------------------------------------------------------------
    def fit(self, values) -> set:
        if len(values) <= self.wide:
            return set(values)
        values = {plain(value) for value in values}
        return values if len(values) <= self.wide else set()

    def note(self, key: tuple, values) -> None:
        known = self.variables[key]
        fresh = set(values) - known
        if fresh and (len(known) <= self.wide or len({plain(value) for value in known}) <= self.wide):
            known |= fresh
            self.changed(key)

    def give(self, kind: str, owner: str, name: str | None, context: str | None, values, split: bool = False) -> None:
        """Store under the context and in the joined view; the application's own variables stay exact."""
        if context is not None:
            self.note((kind, owner, name, context), values)
        self.note((kind, owner, name, None), values if split else {plain(value) for value in values})

    def variable(self, key: tuple) -> set:
        if self.reading:
            self.readers[key].add(self.reading[-1])
        return self.fit(self.variables.get(key, ()))

    def lazy(self, key: tuple, compute) -> set:
        # As in the base class, except that too many values first lose the context of their objects.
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
        found = frozenset(self.fit(frozenset(found) | before))
        self.last[key] = found
        if key in self.partial:
            self.partial.discard(key)
            if not found <= before:
                self.changed(key)
        if key in self.stale:
            self.stale.discard(key)
        else:
            self.values[key] = found
        if self.reading:
            self.readers[key].add(self.reading[-1])
        return set(found)

    def eval(self, e: list, depth: int = 0) -> set:
        if e[0] == "l" and depth <= 25:
            row = self.p.functions.get(e[1])
            if row is None:
                return set()
            context = self.seen_from(e[1])
            return self.lazy(("l", e[1], e[2], context), lambda: self.within(
                self.body(e[1], context), lambda: self.union(row["locals"].get(e[2], ()))))
        if e[0] == "t" and depth <= 25:
            found = set()
            for value in self.eval(e[1], depth + 1):
                found |= {plain(item) for item in self.result(value)}  # declared, not made here
                if value[0] == "class":
                    found |= {("inst", name, None) for name in self.p.subclasses(value[1], self)}
            return found
        return super().eval(e, depth)

    def parameter(self, function: str, name: str) -> set:
        row = self.p.functions.get(function)
        if row is None:
            return set()
        context = self.seen_from(function)
        found = self.variable(("p", function, name, context))
        if row["class"] and row["kind"] != "static" and row["params"][:1] == [name]:
            return found or {("class", row["class"]) if row["kind"] == "class" else ("inst", row["class"], None)}
        found |= self.lazy(("t", function, name), lambda: self.within(None, lambda: self.union(
            e for e in (row["types"].get(name), row["defaults"].get(name)) if e)))
        return found or (self.request(row["module"]) if name == "request" else found)

    def request(self, module: str) -> set:
        return {(*value[:2], None) for value in super().request(module)}

    def resolve(self, dotted: str) -> set:
        return self.within(None, lambda: super(ContextLinker, self).resolve(dotted))

    def member(self, module: str, name: str) -> set:
        context = (module or "<root>") if self.p.package_of.get(module) == "" else None
        return self.within(context, lambda: super(ContextLinker, self).member(module, name))

    def order(self, klass: str) -> tuple[list, bool]:
        return self.within(None, lambda: super(ContextLinker, self).order(klass))

    def class_member(self, klass: str, name: str, receiver: tuple, after: str | None = None) -> set:
        order = self.order(klass)[0]
        if after in order:
            order = order[order.index(after) + 1:]
        made = receiver[2] if receiver[0] == "inst" else None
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
                for value in self.lazy(("i", owner, name, made), lambda rows=rows: self.assigned(rows, made)):
                    if value[0] == "func" and receiver[0] == "inst" and self.p.functions[value[1]]["class"]:
                        value = ("bound", value[1], receiver)
                    found.add(value)
                if found:
                    return found
        return set()

    def assigned(self, rows: list, made: str | None) -> set:
        """Values the methods that ran on objects of one context put in an attribute."""
        found = set()
        for function, e in rows:
            if function not in self.p.functions or self.ours(function):
                contexts = {function if function in self.p.functions else None}
            elif made is None:
                contexts = {None}
            else:
                contexts = self.ran_on(function, made)
                if self.ran_on(function, None) or not contexts and not self.ran_on(function, "*"):
                    contexts = contexts | {None}
            for context in contexts:
                found |= self.within(context, lambda: self.eval(e))
        return found

    def ran_on(self, function: str, made: str | None) -> set:
        key = "on", function, made
        if self.reading:
            self.readers[key].add(self.reading[-1])
        return set(self.variables.get(key, ()))

    def attribute(self, value: tuple, name: str) -> set:
        if value[0] == "super":
            context = self.context if self.variables.get(("self", value[1], None, self.context)) else None
            receivers = self.variable(("self", value[1], None, context)) or {("inst", value[1], None)}
            found = set()
            for one in receivers:
                for item in self.class_member(one[1], name, one, value[1]):
                    found |= self.returned(item[1]) if item[0] == "prop" else {item}
            return found
        return super().attribute(value, name)

    def returned(self, function: str) -> set:
        row = self.p.functions.get(function)
        if row is None:
            return set()
        context = self.enter(function)
        return self.lazy(("r", function, context), lambda: self.within(
            self.body(function, context), lambda: self.union([*row["returns"], row["result"]])))

    def result(self, value: tuple) -> set:
        if value[0] == "class":
            return {("inst", value[1], self.context)} if value[1] in self.p.classes else set()
        return super().result(value)

    # -- running -------------------------------------------------------------
    def configure(self, module: str) -> None:
        if module not in self.configured:
            self.configured.add(module)
            body = self.p.functions.get(module or "<root>")
            if body and len(body["sites"]) <= 400:
                self.push((module or "<root>", None, True))

    def reach(self, function: str, caller: str | None, line: int, why: str, context: str | None = None) -> None:
        item = function, context
        if self.silent:
            if why == "constructor" and (*item, True) not in self.configured:
                self.configured.add((*item, True))
                self.push((*item, True))
        elif item not in self.parent:
            self.parent[item] = self.here, line, why
            self.push((*item, False))

    def call(self, target: tuple, arguments: list, keywords: dict, caller: str, line: int, why: str) -> None:
        kind, receiver, shift = target[0], None, 0
        if kind == "class":
            receiver = "inst", target[1], self.context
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
        function = target[1]
        row = self.p.functions.get(function)
        if row is None:
            return
        context, split = self.enter(function), self.ours(function)
        if kind == "bound":
            receiver, shift = target[2], 1
            if receiver[0] == "inst":
                for made in (receiver[2], "*"):
                    if context not in self.variables["on", function, made]:
                        self.variables["on", function, made].add(context)
                        self.changed(("on", function, made))
            if row["params"]:
                self.give("p", function, row["params"][0], context, {receiver}, split)
            if row["class"]:
                self.give("self", row["class"], None, context, {receiver}, split)
        for number, e in enumerate(arguments, shift):
            name = row["params"][number] if number < len(row["params"]) else row["star"][0]
            if name:
                self.give("p", function, name, context, self.eval(e), split)
        for name, e in keywords.items():
            name = name if name in row["params"] or name in row["keyword"] else row["star"][1]
            if name:
                self.give("p", function, name, context, self.eval(e), split)
        self.reach(function, caller, line, why, context)

    def hand_over(self, dotted: str, expressions: list, caller: str, line: int) -> None:
        top = dotted.partition(".")[0]
        if top not in link.STDLIB or top in link.SILENT_LIBRARIES:
            return
        for value in self.union(expressions):
            if value[0] in {"func", "bound"}:
                self.call(value, [], {}, caller, line, "callback")
            elif value[0] in {"inst", "class"} and top in link.RUNS_HANDLER:
                made = value if value[0] == "inst" else ("inst", value[1], self.context)
                for name in link.HANDLER_METHODS:
                    for item in self.class_member(value[1], name, made):
                        if item[0] == "bound":
                            self.call(item, [], {}, caller, line, "callback")

    def decorate(self, function: str, row: dict, e: list) -> None:
        me = ("bound", function, ("inst", row["class"], None)) if row["class"] and row["kind"] == "plain" \
            else ("func", function)
        for value in self.eval(e):
            decorator = self.p.functions.get(value[1]) if value[0] in {"func", "bound"} else None
            place = decorator["params"][1 if value[0] == "bound" else 0:][:1] if decorator else []
            if place:
                self.give("p", value[1], place[0], self.enter(value[1]), {me}, self.ours(value[1]))
                for wrapper in self.returned(value[1]):
                    if wrapper[0] in {"func", "bound"} and wrapper[1] != function:
                        self.reach(wrapper[1], function, row["line"], "decorator", self.enter(wrapper[1]))

    def run(self, starts: list[str], max_functions: int) -> None:
        for start in starts:
            self.reach(start, None, 0, "entry")
        while self.queue:
            item = self.queue.popleft()
            self.queued.discard(item)
            if time.perf_counter() > self.deadline:
                raise link.Limit("TIMEOUT")
            if len(self.parent) > max_functions:
                raise link.Limit("SIZE_LIMIT")
            function, context, self.silent = item
            self.here = function, context
            self.reading = [("run", item)]
            self.context = self.body(function, context)
            self.process(function)

    def witness(self, item: tuple | None) -> list:
        path = []
        while item is not None:
            caller, line, why = self.parent[item]
            path.append([item[0], line, why, item[1]])
            item = caller
        return path[::-1]


def analyse(program, starts: list[str], targets: set[str], *, seconds: float = 120, wide: int = link.WIDE,
            contexts: int = CONTEXTS, max_functions: int = 2_000_000) -> dict:
    """Like pyshare_link.analyse; a step of a path also names its context."""
    sys.setrecursionlimit(50_000)
    started = time.perf_counter()
    linker = ContextLinker(program, contexts=contexts, cap=0, deadline=started + seconds, wide=wide, **link.CONFIGS["T1"])
    status, matched = "DONE", [start for name in starts if (start := program.start(name))]
    try:
        linker.run(matched, max_functions)
    except link.Limit as limit:
        status = str(limit)
    reached = {}
    for item in linker.parent:
        reached.setdefault(item[0], item)
    return {"status": status, "seconds": round(time.perf_counter() - started, 2), "starts": len(set(matched)),
            "functions": len(reached), "function_contexts": len(linker.parent),
            "joined_functions": len(linker.joined), "open_calls": len(linker.open),
            "guessed_edges": 0, "guessed_calls": 0,
            "paths": {name: linker.witness(reached[name]) for name in sorted(targets) if name in reached}}
