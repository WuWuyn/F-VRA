"""Contextual overlay for the pinned 50,000-iteration graph experiment."""

from __future__ import annotations

import ast
from collections import Counter, defaultdict, deque
from functools import lru_cache
from hashlib import sha256
import io
from pathlib import Path
import tokenize

from basic_graph_stitch_873 import digest, node


def site_key(owner, row):
    return owner, row.get("callsite_id")


def fact_key(owner, row):
    return (*site_key(owner, row), row.get("caller"), row.get("callee"), row.get("source_sha256"))


@lru_cache(maxsize=96)
def source_index(path: Path, expected: str):
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != expected:
        raise ValueError(f"SOURCE_DIGEST_DRIFT:{path}")
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
        tree = ast.parse(raw.decode(encoding))
    except (SyntaxError, UnicodeError, LookupError):
        return None, {}, {}, {}
    parents = {child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)}
    functions, calls = {}, defaultdict(list)
    for item in parents:
        if not isinstance(item, (ast.Call, ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        scope, ancestor = [], parents[item]
        while ancestor in parents:
            if isinstance(ancestor, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                scope.append(ancestor)
            ancestor = parents[ancestor]
        if isinstance(item, ast.Call):
            calls[item.lineno, item.col_offset].append((item, tuple(scope)))
        else:
            functions[tuple(entry.name for entry in reversed(scope)) + (item.name,)] = item
    return tree, functions, calls, parents


class Sources:
    def __init__(self, roots, file_hashes):
        self.roots = roots
        self.hashes = file_hashes

    def index(self, owner, relative, expected=None):
        saved = self.hashes.get(owner, {}).get(relative)
        if not saved or (expected is not None and saved != expected):
            return None, {}, {}, {}
        return source_index(self.roots[owner] / relative, saved)

    def at_site(self, owner, row, caller=None):
        site = row.get("callsite_id") or ""
        fields = site.rsplit(":", 3)
        if len(fields) != 4 or not fields[1].isdigit() or not fields[2].isdigit():
            return None, (), {}
        relative, line, column, _ = fields
        if row.get("source_path") and row["source_path"] != relative:
            return None, (), {}
        _, _, calls, parents = self.index(owner, relative, row.get("source_sha256"))
        items = calls.get((int(line), int(column)), ())
        if len(items) != 1:
            return None, (), {}
        call, scope = items[0]
        suffix = ".".join(entry.name for entry in reversed(scope))
        if caller and suffix and not caller.endswith("." + suffix):
            return None, (), {}
        return call, scope, parents

    def definition(self, owner, symbol):
        fields = symbol.split(".")
        for count in range(len(fields) - 1, 0, -1):
            prefix = "/".join(fields[:count])
            for relative in (prefix + ".py", prefix + "/__init__.py"):
                tree, functions, _, _ = self.index(owner, relative)
                function = functions.get(tuple(fields[count:]))
                if function is not None:
                    return relative, tree, function
        return None, None, None


def formal_call(sources, owner, row):
    """Recognize a direct read of an unchanged formal at an observed callsite."""
    call, scope, _ = sources.at_site(owner, row, row.get("caller"))
    if call is None or not scope or not isinstance(scope[0], (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    function = scope[0]
    formals = {arg.arg for arg in (*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs)}
    if isinstance(call.func, ast.Name):
        name, member = call.func.id, None
    elif isinstance(call.func, ast.Attribute) and isinstance(call.func.value, ast.Name):
        name, member = call.func.value.id, call.func.attr
    else:
        return None
    # Reject assignments, pattern captures, or imports that might replace the formal.
    shadowed = {item.id for item in ast.walk(function) if isinstance(item, ast.Name)
                and isinstance(item.ctx, (ast.Store, ast.Del))}
    shadowed.update(item.asname or item.name.split(".", 1)[0] for item in ast.walk(function)
                    if isinstance(item, ast.alias))
    shadowed.update(item.name for item in ast.walk(function)
                    if isinstance(item, (ast.MatchAs, ast.MatchStar, ast.ExceptHandler)))
    shadowed.update(item.rest for item in ast.walk(function) if isinstance(item, ast.MatchMapping))
    shadowed.update(item.name for item in ast.walk(function) if item is not function
                    and isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)))
    return (name, member) if name in formals and name not in shadowed else None


def abstract_target(value, member):
    kind, _, name = value.partition(":")
    if kind == "func" and member is None:
        return name
    if kind == "instance" and member and "|" not in name:
        return f"{name}.{member}"
    return None


class SignalRegistry:
    """Check the Django Signal protocol by source, including its weakref reads."""

    DISPATCH = "django.dispatch.dispatcher.Signal"

    def __init__(self, sources):
        self.sources = sources

    @staticmethod
    def imported(tree, relative, names):
        package = Path(relative).parts[:-1]
        alternatives = defaultdict(set)
        for row in tree.body:
            if not isinstance(row, ast.ImportFrom) or row.level > len(package):
                continue
            prefix = package[:len(package) - row.level + 1] if row.level else ()
            parts = (*prefix, *row.module.split(".")) if row.module else prefix
            for alias in row.names:
                name = alias.asname or alias.name
                if name in names:
                    alternatives[name].add(".".join((*parts, alias.name)))
        reassigned = {item.id for item in ast.walk(tree) if isinstance(item, ast.Name)
                      and isinstance(item.ctx, (ast.Store, ast.Del)) and item.id in names}
        return {name: next(iter(values)) for name, values in alternatives.items()
                if len(values) == 1 and name not in reassigned}

    @lru_cache(maxsize=128)
    def singleton(self, owner, symbol):
        module, _, name = symbol.rpartition(".")
        parts = module.replace(".", "/")
        for relative in (parts + ".py", parts + "/__init__.py"):
            tree, _, _, _ = self.sources.index(owner, relative)
            if tree is None:
                continue
            constructors = self.imported(tree, relative, {"Signal"})
            writes = [item for item in ast.walk(tree) if isinstance(item, ast.Name) and item.id == name
                      and isinstance(item.ctx, (ast.Store, ast.Del))]
            if len(writes) != 1:
                continue
            for item in tree.body:
                if (isinstance(item, ast.Assign) and len(item.targets) == 1 and item.targets[0] is writes[0]
                        and isinstance(item.value, ast.Call) and isinstance(item.value.func, ast.Name)
                        and constructors.get(item.value.func.id) in {"django.dispatch.Signal", self.DISPATCH}):
                    return symbol, relative, item.lineno, self.sources.hashes[owner][relative]
        return None

    @lru_cache(maxsize=1024)
    def registrations(self, owner, symbol):
        relative, tree, function = self.sources.definition(owner, symbol)
        if function is None or function not in tree.body:
            return ()
        result = []
        for dec in function.decorator_list:
            if (not isinstance(dec, ast.Call) or not isinstance(dec.func, ast.Name)
                    or not dec.args or not isinstance(dec.args[0], ast.Name)):
                continue
            name = dec.args[0].id
            imports = self.imported(tree, relative, {dec.func.id, name})
            if imports.get(dec.func.id) != "django.dispatch.receiver" or name not in imports:
                continue
            signal = self.singleton(owner, imports[name])
            if signal:
                result.append({"signal": signal, "source_path": relative, "line": dec.lineno,
                               "source_sha256": self.sources.hashes[owner][relative]})
        return tuple(result)

    def next_receiver(self, edge, receiver):
        callee = edge["callee"]
        owner = edge["owner"]
        if owner != edge["target_owner"] or not callee.startswith(self.DISPATCH + "."):
            return None
        call, scope, _ = self.sources.at_site(owner, edge, edge["caller"])
        if call is None or not isinstance(call.func, ast.Attribute) or not isinstance(call.func.value, ast.Name):
            return None
        name = call.func.value.id
        if name == "self" and edge["caller"].startswith(self.DISPATCH + "."):
            return receiver
        if not scope or callee.rsplit(".", 1)[-1] != call.func.attr:
            return None
        if any(isinstance(item, ast.Name) and item.id == name and isinstance(item.ctx, (ast.Store, ast.Del))
               or isinstance(item, ast.arg) and item.arg == name for item in ast.walk(scope[0])):
            return None
        tree, _, _, _ = self.sources.index(owner, edge["source_path"], edge.get("source_sha256"))
        imported = self.imported(tree, edge["source_path"], {name}).get(name) if tree else None
        return self.singleton(owner, imported) if imported else None

    @staticmethod
    def weakref_check(test, value):
        return (isinstance(test, ast.Call) and isinstance(test.func, ast.Name) and test.func.id == "isinstance"
                and len(test.args) == 2 and ast.dump(test.args[0]) == ast.dump(value)
                and isinstance(test.args[1], ast.Attribute) and test.args[1].attr == "ReferenceType"
                and isinstance(test.args[1].value, ast.Name) and test.args[1].value.id == "weakref")

    def guard(self, edge, receiver):
        owner, caller = edge["owner"], edge["caller"]
        if not caller.startswith(self.DISPATCH + "."):
            return None
        registrations = self.registrations(owner, edge["callee"])
        if not registrations:
            return None
        call, _, parents = self.sources.at_site(owner, edge, caller)
        if call is None:
            return None
        current = call
        while current in parents:
            parent = parents[current]
            if (isinstance(parent, ast.If) and current in parent.body
                    and self.weakref_check(parent.test, call.func)):
                return {"rule": "WEAKREF_DEREFERENCE", "registrations": registrations}
            if isinstance(parent, ast.BoolOp) and isinstance(parent.op, ast.And) and current in parent.values:
                prior = parent.values[:parent.values.index(current)]
                if any(self.weakref_check(test, call.func) for test in prior):
                    return {"rule": "WEAKREF_DEREFERENCE", "registrations": registrations}
            if (isinstance(parent, (ast.For, ast.comprehension))
                    and isinstance(parent.target, ast.Name) and isinstance(call.func, ast.Name)
                    and parent.target.id == call.func.id and isinstance(parent.iter, ast.Name)
                    and parent.iter.id in {"sync_receivers", "async_receivers"}):
                _, _, method = self.sources.definition(owner, caller)
                if method and any(isinstance(item, ast.Assign) and isinstance(item.value, ast.Call)
                                  and isinstance(item.value.func, ast.Attribute)
                                  and item.value.func.attr == "_live_receivers"
                                  and isinstance(item.value.func.value, ast.Name) and item.value.func.value.id == "self"
                                  and any(isinstance(target, ast.Tuple) and any(isinstance(value, ast.Name)
                                          and value.id == parent.iter.id for value in target.elts) for target in item.targets)
                                  for item in method.body):
                    if receiver is None:
                        return {"rule": "RECEIVER_IDENTITY_UNVERIFIED", "registrations": registrations}
                    if all(receiver != item["signal"] for item in registrations):
                        return {"rule": "RECEIVER_REGISTRATION_MISMATCH", "receiver": receiver,
                                "registrations": registrations}
            current = parent
        return None


def traversal(roots, edges, contextual, registry):
    """Walk legacy edges plus input-bound alternatives, replaying receiver guards."""
    outgoing = defaultdict(list)
    for edge in sorted(edges, key=lambda row: row["edge_id"]):
        outgoing[edge["caller_node"]].append(edge)
    parents = {(root, None, None): None for root in sorted(roots)}
    queue = deque(parents)
    reached_edges, rejected, adjacency = {}, {}, defaultdict(set)
    while queue:
        state = queue.popleft()
        caller, receiver, arrival = state
        for edge in (*outgoing[caller], *contextual.get(arrival, ())):
            if edge["caller_node"] != caller:
                continue
            verdict = registry.guard(edge, receiver)
            if verdict:
                rejected[digest([edge["edge_id"], verdict])] = {"edge": edge, **verdict}
                continue
            edge_id = edge["edge_id"]
            child = (edge["callee_node"], registry.next_receiver(edge, receiver),
                     edge_id if edge_id in contextual else None)
            adjacency[state].add(child)
            reached_edges[edge_id] = edge
            if child not in parents:
                parents[child] = (state, edge)
                queue.append(child)
    return parents, reached_edges, rejected, adjacency


def witness(parents, targets):
    for endpoint in parents:
        if endpoint[0] not in targets:
            continue
        path, contexts = [], [endpoint]
        current = endpoint
        while parents[current] is not None:
            current, edge = parents[current]
            contexts.append(current)
            path.append(edge)
        return {"root_node": current[0], "edges": path[::-1], "states": contexts[::-1]}
    return None


def frontier_slice(rows, reached, reached_edges, rejected, attribution):
    """Recover native caller identities and discharge only the matching body obligation."""
    linked = {fact_key(e["owner"], e)[:4] for e in reached_edges.values()}
    owners = {entry.split("|", 1)[0] for entry in reached}
    counts = Counter()
    keep = []
    for row in rows:
        owner = row["owner"]
        caller = row.get("caller")
        if not caller:
            candidates = attribution.get(site_key(owner, row), set())
            if len(candidates) == 1:
                caller = next(iter(candidates))
                row = {**row, "caller": caller, "caller_attributed_from_pinned_facts": True}
                counts["caller_recovered"] += 1
        if caller and node(owner, caller) not in reached:
            counts["outside_reached_callers"] += 1
            continue
        if not caller and owner not in owners:
            counts["outside_reached_owners"] += 1
            continue
        if ((row.get("kind") or row["reason"]) == "body_missing" and row.get("callsite_id")
                and fact_key(owner, row)[:4] in linked):
            counts["exact_target_body_linked"] += 1
            continue
        keep.append(row)
    for row in rejected.values():
        edge = row["edge"]
        keep.append({"owner": edge["owner"], "caller": edge["caller"], "callee": edge["callee"],
                     "callsite_id": edge["callsite_id"], "reason": "REGISTRY_CANDIDATE_UNVERIFIED",
                     "candidate_node": edge["callee_node"], "rejected_candidate": row["rule"]})
    return keep, counts


def frontier_support(rows, edges, targets, reached, alternative_edges=()):
    """A finite frontier may be irrelevant only if its continuation is closed and disjoint."""
    outgoing, reverse, by_site = defaultdict(list), defaultdict(set), defaultdict(list)
    open_nodes, finite, top = set(), [], []
    for edge in edges.values():
        src, dst = edge["caller_node"], edge["callee_node"]
        outgoing[src].append(dst)
        reverse[dst].add(src)
        by_site[site_key(edge["owner"], edge)].append(edge)
    for edge in alternative_edges:
        # A continuation reopened by a different receiver may take an alternative arc.
        reverse[edge["callee_node"]].add(edge["caller_node"])
    for row in rows:
        candidates = by_site[site_key(row["owner"], row)] if row.get("callsite_id") else ()
        row_targets = {edge["callee_node"] for edge in candidates}
        caller = row.get("caller")
        if row["reason"] == "REGISTRY_CANDIDATE_UNVERIFIED":
            finite.append((row, {row["candidate_node"]}))
        elif (row["reason"] == "INCOMPLETE_TARGET_SET" and row_targets and caller
                and all(edge["caller"] == caller and edge.get("possible_targets_complete") is True
                        for edge in candidates)):
            finite.append((row, row_targets))
        else:
            top.append(row)
            if caller:
                open_nodes.add(node(row["owner"], caller))
    if any(not row.get("caller") for row in top):
        # The unattributed frontier can still connect any of this owner's continuations.
        unknown_owners = {row["owner"] for row in top if not row.get("caller")}
        open_nodes.update(key for key in outgoing.keys() | reverse.keys()
                          if key.partition("|")[0] in unknown_owners)
    # A newly possible continuation outside the traversed graph stays open.
    missing_bodies = {target for _, possible in finite for target in possible if target not in reached}
    influences = set(targets) | open_nodes | missing_bodies
    queue = deque(influences)
    while queue:
        for pred in reverse[queue.popleft()] - influences:
            influences.add(pred)
            queue.append(pred)
    relevant = top + [row for row, possible in finite if possible & influences]
    return Counter(row["reason"] for row in relevant), len(rows) - len(relevant)
