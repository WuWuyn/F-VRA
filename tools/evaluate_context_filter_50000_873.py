"""Replay receiver and callback guards over the frozen member-expansion graph."""

from __future__ import annotations

import argparse
import ast
import builtins
from collections import Counter, defaultdict, deque
from concurrent.futures import ProcessPoolExecutor
import csv
from dataclasses import dataclass
import gzip
import json
from pathlib import Path
from time import perf_counter

import compare_verified_stitch_50000_873 as pair
from audit_b1_callsite_coverage_50000_873 import explicit_calls
from declarative_di_binding import FUNCTION, parts, stores
from evaluate_recall_first_stitch_50000_873 import FunctionBodies, MEMBER, OUT as BASELINE
from index_vf_frontiers_50000_873 import BATCH, LIMIT, OUT as REVIEW, read_base
from review_vf_frontier_batch_50000_873 import pinned_source


OUT = pair.basic.ART / "context_filter_50000_v1"
BASE, FILTERED = "member_expansion", "context_filtered"
ARMS = (BASE, FILTERED)
LIMIT_PER_FUNCTION = 16
BUILTIN = "builtin|"
ROOT = ()


@dataclass
class Scope:
    module: object
    fn: ast.FunctionDef | ast.AsyncFunctionDef
    cls: str | None
    positional: tuple[str, ...]
    formals: set[str]
    local: set[str]
    writes: Counter
    assignments: dict
    calls: dict
    start_positions: dict


class Evidence:
    def __init__(self, sources, index):
        self.sources = sources
        self.bodies = FunctionBodies(sources)
        self.owners = defaultdict(set)
        self.scopes = defaultdict(set)
        for owner, manifest in sources.hashes.items():
            for path in manifest:
                self.owners[path.split('/', 1)[0].removesuffix('.py')].add(owner)
        for owner, symbols in index["scope_symbols"].items():
            for symbol in symbols:
                self.scopes[symbol].add(pair.node(owner, symbol))
        self.module_cache, self.declarations, self.scope_cache = {}, {}, {}
        self.mros = {}

    def module(self, owner, name):
        key = owner, name
        if key not in self.module_cache:
            stem = name.replace('.', '/')
            value = None
            for path in (stem + '.py', stem + '/__init__.py'):
                if path in self.sources.hashes[owner]:
                    fkey = owner, path
                    if fkey not in self.bodies.files:
                        tree, definitions, _, _ = self.sources.index(owner, path)
                        self.bodies.files[fkey] = tree, definitions
                    tree, _ = self.bodies.files[fkey]
                    if tree is not None:
                        value = self.bodies.module(owner, path, tree)
                        break
            self.module_cache[key] = value
        return self.module_cache[key]

    def classes(self, owner, symbol):
        """Find an unambiguous class declaration through pinned import re-exports."""
        key = owner, symbol
        if key in self.declarations:
            return self.declarations[key]
        self.declarations[key] = None  # Also closes import cycles.
        names = symbol.split('.')
        candidates = []
        for size in range(len(names) - 1, 0, -1):
            prefix = '.'.join(names[:size])
            for other in sorted(self.owners[names[0]] | {owner}):
                mod = self.module(other, prefix)
                if mod is None:
                    continue
                tail = names[size:]
                if len(tail) == 1:
                    resolved = mod.bindings.get(tail[0])
                    if resolved and resolved != symbol:
                        remote = self.classes(other, resolved)
                        if remote:
                            candidates.append(remote)
                        continue
                body = mod.tree.body
                current = None
                for name in tail:
                    matches = [node for node in body if isinstance(node, ast.ClassDef) and node.name == name]
                    if len(matches) != 1:
                        current = None
                        break
                    current = matches[0]
                    body = current.body
                if current is not None:
                    candidates.append((pair.node(other, symbol), mod, current))
            if candidates:
                break
        unique = {row[0]: row for row in candidates}
        value = next(iter(unique.values())) if len(unique) == 1 else None
        self.declarations[key] = value
        return value

    def scope(self, state):
        if state in self.scope_cache:
            return self.scope_cache[state]
        selected = self.bodies.definition(state)
        if selected is None:
            self.scope_cache[state] = None
            return None
        owner, path, tree, fn = selected
        symbol = state.partition('|')[2]
        mod = self.bodies.module(owner, path, tree)
        parent = self.classes(owner, symbol.rpartition('.')[0])
        cls = parent[0] if parent and parent[0] == state.rpartition('.')[0] and fn in parent[2].body else None
        positional = tuple(arg.arg for arg in (*fn.args.posonlyargs, *fn.args.args))
        formals = set(positional) | {arg.arg for arg in (*fn.args.kwonlyargs, fn.args.vararg, fn.args.kwarg)
                                     if arg is not None}
        writes = Counter(stores(fn))
        local = formals | set(writes)
        local.update(node.asname or node.name.partition('.')[0] for node in ast.walk(fn) if isinstance(node, ast.alias))
        local.update(node.name for node in ast.walk(fn) if node is not fn and isinstance(node, (ast.ClassDef, *FUNCTION)))
        assignments = {}
        for stmt in fn.body:
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                target, value = stmt.targets[0], stmt.value
            elif isinstance(stmt, ast.AnnAssign):
                target, value = stmt.target, stmt.value
            else:
                continue
            if isinstance(target, ast.Name) and writes[target.id] == 1 and target.id not in formals:
                assignments[target.id] = (stmt.end_lineno, value)
        calls = {coordinates(call): call for call in explicit_calls(fn)}
        start_positions = defaultdict(list)
        for location, call in calls.items():
            start_positions[location[:2]].append(call)
        value = Scope(mod, fn, cls, positional, formals, local, writes, assignments, calls, start_positions)
        self.scope_cache[state] = value
        return value

    def mro(self, class_id):
        if class_id.startswith(BUILTIN):
            name = class_id.removeprefix(BUILTIN)
            return tuple(BUILTIN + cls.__name__ for cls in vars(builtins)[name].__mro__)
        if class_id not in self.mros:
            self.mros[class_id] = None
            owner, _, symbol = class_id.partition('|')
            row = self.classes(owner, symbol)
            if row is None:
                return None
            _, mod, cls = row
            if cls.keywords or cls.decorator_list:
                return None
            bases = []
            for expression in cls.bases:
                ref = mod.resolve(expression)
                found = self.classes(owner, ref) if ref else None
                if found:
                    bases.append(found[0])
                elif isinstance(expression, ast.Name) and ref is None and isinstance(vars(builtins).get(expression.id), type):
                    bases.append(BUILTIN + expression.id)
                else:
                    return None
            heads = [self.mro(base) for base in bases]
            if any(value is None for value in heads):
                return None
            merged = merge_mro([*heads, tuple(bases or [BUILTIN + 'object'])])
            if merged is not None:
                self.mros[class_id] = (class_id, *merged)
        return self.mros[class_id]

    def value(self, owner, scope, expr, env, line, seen=frozenset()):
        if isinstance(expr, ast.Name):
            if expr.id in seen:
                return None
            if expr.id in scope.formals:
                return env.get(expr.id) if scope.writes[expr.id] == 0 else None
            if expr.id in scope.assignments:
                end, assigned = scope.assignments[expr.id]
                if end < line:
                    return self.value(owner, scope, assigned, env, end, seen | {expr.id})
        if isinstance(expr, ast.Call):
            constructor = self.value(owner, scope, expr.func, env, line, seen)
            if constructor and constructor[0] == 'class':
                return 'instance', constructor[1]
            return None
        literal = {ast.List: 'list', ast.ListComp: 'list', ast.Dict: 'dict', ast.DictComp: 'dict',
                   ast.Set: 'set', ast.SetComp: 'set', ast.Tuple: 'tuple', ast.JoinedStr: 'str'}.get(type(expr))
        if isinstance(expr, ast.Constant):
            name = type(expr.value).__name__
            literal = name if isinstance(vars(builtins).get(name), type) else None
        if literal:
            return 'instance', BUILTIN + literal
        name, attrs = parts(expr)
        if not name or name in scope.local or scope.module.wildcard:
            return None
        if ref := scope.module.bindings.get(name):
            symbol = '.'.join((ref, *attrs))
            if declared := self.classes(owner, symbol):
                return 'class', declared[0]
            functions = [state for state in sorted(self.scopes[symbol]) if self.bodies.definition(state)]
            if len(functions) == 1:
                return 'function', functions[0]
        elif not attrs and isinstance(vars(builtins).get(name), type):
            return 'class', BUILTIN + name
        return None

    def lookup(self, class_id, member, after=None):
        """Known empty is a native boundary. None leaves dynamic behavior open."""
        lineage = self.mro(class_id)
        if lineage is None or (after and after not in lineage):
            return None
        if after:
            lineage = lineage[lineage.index(after) + 1:]
        for cls_id in lineage:
            if cls_id.startswith(BUILTIN):
                builtin = vars(builtins)[cls_id.removeprefix(BUILTIN)]
                if member in vars(builtin):
                    return ()
                continue
            owner, _, symbol = cls_id.partition('|')
            decl = self.classes(owner, symbol)
            if decl is None:
                return None
            _, _, cls = decl
            if any(isinstance(node, FUNCTION) and node.name in {'__getattribute__', '__getattr__', '__new__'}
                   for node in cls.body) and not after:
                return None
            found = [node for node in cls.body if isinstance(node, FUNCTION) and node.name == member]
            if len(found) == 1 and not found[0].decorator_list:
                return (cls_id + '.' + member,)
            if found or member in {name for name in stores(cls)}:
                return None
        return None


def merge_mro(sequences):
    remaining = [list(seq) for seq in sequences if seq]
    result = []
    while remaining:
        head = next((row[0] for row in remaining if not any(row[0] in alt[1:] for alt in remaining)), None)
        if head is None:
            return None
        result.append(head)
        for row in remaining:
            if row[0] == head:
                row.pop(0)
        remaining = [row for row in remaining if row]
    return tuple(result)


def coordinates(call):
    return call.lineno, call.col_offset, call.end_lineno, call.end_col_offset


class Filter:
    def __init__(self, graph, overlay, evidence):
        self.graph, self.overlay, self.evidence = graph, overlay, evidence
        self.native = defaultdict(dict)
        self.direct = defaultdict(dict)
        for edge in graph['baseline_reachable_edges']:
            self.native[edge['caller_node']].setdefault(edge['callee_node'], edge)
        for caller, row in overlay['outgoing'].items():
            self.direct[caller].update((edge['callee_node'], edge) for edge in row['candidates'])
        self.counts = Counter()
        self.guard_cache = {}
        self.group_sets = {}

    @staticmethod
    def site(scope, edge):
        if not scope or scope.module.path != edge.get('source_path') or scope.module.sha != edge.get('source_sha256'):
            return None
        if position := edge.get('position'):
            return scope.calls.get(tuple(position))
        parts_ = (edge.get('callsite_id') or '').rsplit(':', 3)
        if len(parts_) != 4 or parts_[0] != scope.module.path or not all(p.isdecimal() for p in parts_[1:3]):
            return None
        hits = scope.start_positions[tuple(map(int, parts_[1:3]))]
        return hits[0] if len(hits) == 1 else None

    def guard(self, caller, scope, env, call):
        if call is None:
            return None
        key = caller, tuple(sorted(env.items())), coordinates(call)
        if key in self.guard_cache:
            return self.guard_cache[key]
        owner = caller.partition('|')[0]
        value = self.evidence.value(owner, scope, call.func, env, call.lineno)
        decision = None
        if value and value[0] == 'function':
            # A source-visible callable actual constrains a formal/local call.
            kind = 'BOUND_CALLBACK' if isinstance(call.func, ast.Name) and call.func.id in scope.local else 'QUALIFIED_FUNCTION'
            decision = kind, (value[1],), None
        elif value and value[0] == 'class':
            hit = self.evidence.lookup(value[1], '__init__')
            if hit is not None:
                decision = 'KNOWN_CONSTRUCTOR', hit, ('instance', value[1])
        elif isinstance(call.func, ast.Attribute):
            expr, member = call.func.value, call.func.attr
            receiver = self.evidence.value(owner, scope, expr, env, call.lineno)
            if receiver and receiver[0] == 'function' and member == '__call__':
                decision = 'BOUND_CALLBACK', (receiver[1],), None
            elif receiver and receiver[0] in ('instance', 'class'):
                hit = self.evidence.lookup(receiver[1], member)
                if hit is not None:
                    decision = 'EXACT_RECEIVER', hit, receiver if receiver[0] == 'instance' else None
            elif ((isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == 'super')
                  and not expr.args and not expr.keywords and scope.cls and scope.positional
                  and 'super' not in scope.local and 'super' not in scope.module.bindings):
                receiver = env.get(scope.positional[0]) or ('instance', scope.cls)
                hit = self.evidence.lookup(receiver[1], member, after=scope.cls) if receiver[0] == 'instance' else None
                if hit is not None:
                    decision = 'BOUND_SUPER' if scope.positional[0] in env else 'LEXICAL_SUPER', hit, receiver
        self.guard_cache[key] = decision
        return decision

    def child(self, caller, scope, env, call, target, guard):
        if not guard or target not in guard[1] or call is None:
            return ROOT
        selected = self.evidence.scope(target)
        if selected is None or selected.fn.decorator_list:
            return ROOT
        if any(isinstance(arg, ast.Starred) for arg in call.args) or any(kw.arg is None for kw in call.keywords):
            return ROOT
        owner = caller.partition('|')[0]
        names = selected.positional
        collected = {}
        if guard[2] and selected.cls and names:
            collected[names[0]] = guard[2]
            names = names[1:]
        if len(call.args) > len(names):
            return ROOT
        keywords = selected.formals - {arg.arg for arg in selected.fn.args.posonlyargs}
        assigned = {*names[:len(call.args)], *collected}
        for kw in call.keywords:
            if kw.arg not in keywords or kw.arg in assigned:
                return ROOT
            assigned.add(kw.arg)
        for name, expr in (*zip(names, call.args), *((kw.arg, kw.value) for kw in call.keywords)):
            if selected.writes[name] == 0 and (value := self.evidence.value(owner, scope, expr, env, call.lineno)):
                collected[name] = value
        return tuple(sorted(collected.items()))

    @staticmethod
    def conflict(edge, guard):
        # Callback guards use the matched AST position and only restrict projected edges.
        # Keep original PyFlow transitions and source-qualified export bridges.
        return guard is not None and ('edge_id' not in edge and edge['callee_node'] not in guard[1]
                                      and guard[0] != 'QUALIFIED_FUNCTION')

    def walk(self):
        parents = {(root, ROOT): None for root in self.graph['roots']}
        queue = deque(parents)
        used_groups = set()
        contexts = defaultdict(set)
        endpoints = {root: (root, ROOT) for root in self.graph['roots']}

        def step(previous, target, edge, context):
            if context and len(contexts[target]) >= LIMIT_PER_FUNCTION and context not in contexts[target]:
                self.counts['CONTEXT_LIMIT_FALLBACK'] += 1
                context = ROOT
            key = target, context
            if key not in parents:
                parents[key] = previous, edge
                contexts[target].add(context)
                endpoints.setdefault(target, key)
                queue.append(key)

        while queue:
            previous = queue.popleft()
            caller, context = previous
            env, scope = dict(context), self.evidence.scope(caller)
            for outgoing in (self.native[caller], self.direct[caller]):
                for target, edge in outgoing.items():
                    call = self.site(scope, edge)
                    guard = self.guard(caller, scope, env, call)
                    if self.conflict(edge, guard):
                        self.counts[guard[0] + '_DIRECT_REJECTED'] += 1
                    else:
                        step(previous, target, edge, self.child(caller, scope, env, call, target, guard))
            for group, sites in self.overlay['outgoing'].get(caller, {}).get('groups', {}).items():
                if not group.startswith(MEMBER):
                    continue
                group_targets = self.overlay['group_targets'][group]
                for edge in sites:
                    call = self.site(scope, edge)
                    guard = self.guard(caller, scope, env, call)
                    if guard is None or guard[0] == 'QUALIFIED_FUNCTION':
                        if group in used_groups:
                            continue
                        used_groups.add(group)
                        targets = group_targets
                    else:
                        targets = self.members_in(group, guard[1])
                        self.counts[guard[0] + '_GROUP_SITES'] += 1
                        self.counts[guard[0] + '_GROUP_CANDIDATES_REJECTED'] += len(group_targets) - len(targets)
                    for target in targets:
                        candidate = {**edge, 'origin': group, 'callee_node': target, 'possible_targets_complete': False}
                        if guard and guard[0] != 'QUALIFIED_FUNCTION':
                            candidate['guard'] = guard
                        step(previous, target, candidate, self.child(caller, scope, env, call, target, guard))
        return parents, endpoints

    def members_in(self, group, allowed):
        if group not in self.group_sets:
            self.group_sets[group] = set(self.overlay['group_targets'][group])
        return tuple(target for target in allowed if target in self.group_sets[group])

    def inspect_path(self, witness):
        if not witness:
            return None
        bind = ROOT
        for index, edge in enumerate(witness['edges']):
            caller, target = edge['caller_node'], edge['callee_node']
            scope = self.evidence.scope(caller)
            call = self.site(scope, edge)
            guard = self.guard(caller, scope, dict(bind), call)
            if self.conflict(edge, guard):
                return {'edge_index': index, 'reason': guard[0], 'accepted_targets': list(guard[1]),
                        'entry_binding': bind, 'edge': edge}
            bind = self.child(caller, scope, dict(bind), call, target, guard)
        return None


def path_to(parents, endpoints, targets):
    chosen = targets & endpoints.keys()
    if not chosen:
        return None
    state = endpoints[min(chosen)]
    states, edges = [state], []
    while (step := parents[state]) is not None:
        state, edge = step
        states.append(state)
        edges.append(edge)
    return {'root_node': state[0], 'edges': edges[::-1], 'states': states[::-1]}


def read_gzip(path, digest):
    with gzip.open(pair.check(path, digest), 'rt', encoding='utf-8') as stream:
        return json.load(stream)


def project_run(project, baseline_sha, out):
    start = perf_counter()
    path = BASELINE / 'projects' / f'{project}.json'
    base = pair.read(pair.check(path, baseline_sha))
    overlay = read_gzip(path.with_suffix('.overlay.json.gz'), base['overlay_sha256'])
    receipt, graph = read_base(project)
    if receipt['graph_sha256'] != base['baseline_graph_sha256'] or graph['roots'] != overlay['roots']:
        raise ValueError(f'BASELINE_GRAPH_DRIFT:{project}')
    index = read_gzip(REVIEW / 'projects' / f'{project}.index.json.gz', base['source_index_sha256'])
    model = Filter(graph, overlay, Evidence(pinned_source(project, receipt), index))
    parents, endpoints = model.walk()
    records = []
    for row in base['records']:
        before = row[BASE]['graph']
        targets = set(row['targets'])
        after = ('UNKNOWN' if before == 'UNKNOWN' else
                 'Reachable' if targets & endpoints.keys() else 'Unreachable')
        if before != 'Reachable' and after == 'Reachable':
            raise ValueError(f'FILTER_CREATED_PATH:{row["record_id"]}')
        witness = row[BASE]['new_witness']
        rejected = model.inspect_path(witness)
        if before == 'Reachable' and after == 'Unreachable' and rejected is None:
            raise ValueError(f'BASELINE_WITNESS_LOST_WITHOUT_GUARD:{row["record_id"]}')
        records.append({'record_id': row['record_id'], 'project_id': project, 'stage': row['stage'],
                        BASE: {'graph': before}, FILTERED: {'graph': after},
                        'baseline_witness_rejection': rejected, 'baseline_has_expansion_witness': bool(witness),
                        'retained_witness': path_to(parents, endpoints, targets) if after == 'Reachable' else None})
    report = {'project_id': project, 'baseline_sha256': baseline_sha, 'model_counts': model.counts,
              'states_reached': len(parents), 'symbols_reached': len(endpoints), 'seconds': perf_counter() - start,
              'records': records}
    pair.write(out / 'projects' / f'{project}.json', report)
    pair.basic.progress(project=project, queries=len(records),
                        dropped=sum(row[BASE]['graph'] != row[FILTERED]['graph'] for row in records),
                        seconds=report['seconds'])
    return report


def audit_status(row):
    if row[FILTERED]['graph'] == 'Unreachable':
        return 'CANDIDATE_PATHS_REMOVED'
    if row['baseline_witness_rejection']:
        return 'BASELINE_WITNESS_REJECTED_ALTERNATIVE_REMAINS'
    return 'EXPANSION_WITNESS_SURVIVES' if row['baseline_has_expansion_witness'] else 'NATIVE_B1_PATH_SURVIVES'


def main():
    start = perf_counter()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=OUT)
    parser.add_argument('--workers', type=int, default=6)
    args = parser.parse_args()
    out = args.out.resolve()
    baseline_file = BASELINE / 'summary.json'
    baseline = pair.read(baseline_file)
    if (baseline['max_iterations'] != LIMIT or baseline['metrics']['pooled'][BASE]['FP'] != 487
            or baseline['metrics']['pooled'][BASE]['n'] != 810 or baseline['pyflow_invoked']):
        raise ValueError('BASELINE_PROTOCOL_DRIFT')
    plan = pair.read(pair.check(BATCH / 'plan.json', baseline['baseline_plan_sha256']))
    (out / 'projects').mkdir(parents=True, exist_ok=True)
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        jobs = [pool.submit(project_run, project, digest, out) for project, digest in baseline['projects'].items()]
        projects = [job.result() for job in jobs]
    # Labels are opened after sealing predictions for every project.
    benchmark = {row['record_id']: row for row in pair.basic.b1.rows(pair.check(pair.BENCHMARK, plan['benchmark_sha256']))}
    rows = {row['record_id']: {**row, 'label': 'Reachable' if benchmark[row['record_id']]['ground_truth']['reachable'] == 'true' else 'Unreachable'}
            for project in projects for row in project['records']}
    cohorts = {'pooled': list(rows.values()), **{stage: [row for row in rows.values() if row['stage'] == stage]
                                               for stage in plan['stages']}}
    metrics = {stage: {arm: pair.score(cohort, arm, 'graph') for arm in ARMS} for stage, cohort in cohorts.items()}
    if metrics['pooled'][BASE] != baseline['metrics']['pooled'][BASE] or len(rows) != 810 or len(benchmark) != 873:
        raise ValueError('REPRODUCED_BASELINE_DRIFT')
    false_positives = [row for row in rows.values() if row['label'] == 'Unreachable' and row[BASE]['graph'] == 'Reachable']
    with (out / 'false_positive_audit.jsonl').open('w', encoding='utf-8') as stream:
        for row in false_positives:
            stream.write(json.dumps({**row, 'audit': audit_status(row)}, sort_keys=True) + '\n')
    with (BASELINE / 'accounting_873.csv').open(encoding='utf-8', newline='') as stream:
        ledger = list(csv.DictReader(stream))
    if len(ledger) != 873 or {row['record_id'] for row in ledger} != benchmark.keys():
        raise ValueError('CANONICAL_ACCOUNTING_DRIFT')
    with (out / 'accounting_873.csv').open('w', encoding='utf-8', newline='') as stream:
        fields = ['record_id', 'project_id', 'work_queue', 'input_status', 'benchmark_label', *ARMS, 'first_reject_rule']
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for entry in ledger:
            row = rows.get(entry['record_id'])
            writer.writerow({key: entry[key] for key in fields[:5]} | {
                arm: row[arm]['graph'] if row else 'NOT_IN_REPLAY' for arm in ARMS} | {
                'first_reject_rule': (row['baseline_witness_rejection'] or {}).get('reason') if row else None})
    report = {'metrics': metrics, 'baseline_sha256': pair.sha(baseline_file), 'code_sha256': pair.sha(Path(__file__)),
              'max_iterations': LIMIT, 'canonical_ids': len(benchmark), 'pyflow_invoked': False,
              'scope': 'graph_predictions', 'reference': 'canonical_benchmark_annotations',
              'baseline_false_positive_audit': Counter(audit_status(row) for row in false_positives),
              'first_reject_on_false_positive_witness': Counter(row['baseline_witness_rejection']['reason']
                                                               for row in false_positives if row['baseline_witness_rejection']),
              'guards': sum((Counter(project['model_counts']) for project in projects), Counter()),
              'projects': {project['project_id']: pair.sha(out / 'projects' / f"{project['project_id']}.json")
                           for project in projects},
              'false_positive_audit_sha256': pair.sha(out / 'false_positive_audit.jsonl'),
              'seconds': perf_counter() - start}
    pair.write(out / 'summary.json', report)
    pair.basic.progress(output=str(out), metrics=metrics, audit=report['baseline_false_positive_audit'],
                        guard_counts=report['guards'], seconds=report['seconds'])


if __name__ == '__main__':
    main()
