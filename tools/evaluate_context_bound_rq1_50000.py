"""Measure source-bound receiver/callback stitching on the sealed RQ1 cohort."""

from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict, deque
from concurrent.futures import ProcessPoolExecutor, as_completed
import csv
from importlib.util import resolve_name
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from contextual_stitch_50000 import Sources, source_index
from declarative_di_binding import APP, parts
from evaluate_alert_triage_50000_873 import load_inputs
from evaluate_context_filter_50000_873 import LIMIT_PER_FUNCTION, ROOT, coordinates, path_to
from evaluate_recall_first_stitch_50000_873 import ALL_CALLABLES
from evaluate_receiver_fallback_50000_873 import (
    CONTEXT, EXPANSION, FILTERED, MEMBER, OUT as FALLBACK, Evidence, ReceiverHints, ScopedFilter, pair,
)
from review_vf_frontier_batch_50000_873 import pinned_source


ART = pair.basic.ART
REPLAY = ART / 'rq1_internal_replay_50000_v1'
OUT = ART / 'rq1_context_bound_50000_v3'
BASELINE = 'priority_import'
WITH_FALLBACK = 'context_with_fallback'
NO_FALLBACK = 'context_without_same_name_fallback'
OLD_NO_FALLBACK = 'prior_without_same_name_fallback'
ARMS = (BASELINE, WITH_FALLBACK, OLD_NO_FALLBACK, NO_FALLBACK)
LIMIT = 50_000


class ContextEvidence(Evidence):
    def __init__(self, sources, index):
        super().__init__(sources, index)
        self.import_bindings = {}
        self.analyzed = {pair.node(owner, name) for owner, names in index['scope_symbols'].items() for name in names}

    def local_imports(self, scope):
        if scope.fn not in self.import_bindings:
            counts = Counter(item.asname or item.name.partition('.')[0]
                             for item in ast.walk(scope.fn) if isinstance(item, ast.alias))
            declarations = {name for item in ast.walk(scope.fn) if isinstance(item, (ast.Global, ast.Nonlocal))
                            for name in item.names}
            nested = {item.name for item in ast.walk(scope.fn) if item is not scope.fn
                      and isinstance(item, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))}
            safe = {}
            for statement in scope.fn.body:
                if not isinstance(statement, (ast.Import, ast.ImportFrom)):
                    continue
                module = ''
                if isinstance(statement, ast.ImportFrom):
                    module = statement.module or ''
                    if statement.level:
                        package = (scope.module.name if scope.module.path.endswith('/__init__.py')
                                   else scope.module.name.rpartition('.')[0])
                        if not package:
                            continue
                        try:
                            module = resolve_name('.' * statement.level + module, package)
                        except ImportError:
                            continue
                for alias in statement.names:
                    local = alias.asname or alias.name.partition('.')[0]
                    if (local == '*' or counts[local] != 1 or scope.writes[local] or local in scope.formals
                            or local in declarations or local in nested):
                        continue
                    reference = (f'{module}.{alias.name}' if module else (alias.name if alias.asname else local))
                    safe[local] = statement.end_lineno, reference
            self.import_bindings[scope.fn] = safe
        return self.import_bindings[scope.fn]

    def value(self, owner, scope, expr, env, line, seen=frozenset()):
        if result := super().value(owner, scope, expr, env, line, seen):
            return result
        name, attrs = parts(expr)
        if name in scope.local and name not in seen:
            local = self.local_imports(scope).get(name)
            if local is not None and local[0] < line:
                symbol = '.'.join((local[1], *attrs))
                if declaration := self.classes(owner, symbol):
                    return 'class', declaration[0]
                functions = [target for target in sorted(self.scopes[symbol]) if self.bodies.definition(target)]
                if len(functions) == 1:
                    return 'function', functions[0]
        if isinstance(expr, ast.Attribute):
            receiver = self.value(owner, scope, expr.value, env, line, seen)
            if receiver and receiver[0] == 'instance':
                targets = self.lookup(receiver[1], expr.attr)
                if targets and len(targets) == 1 and targets[0] in self.analyzed:
                    return 'bound_method', targets[0], receiver[1]
        return None


class ContextStitch(ScopedFilter):
    def __init__(self, graph, overlay, evidence, hints, *, keep_fallback):
        super().__init__(graph, overlay, evidence, hints, BASELINE)
        self.keep_fallback = keep_fallback
        self.edges = defaultdict(dict)
        for edge in graph['baseline_reachable_edges']:
            self.add_callsite(edge)
        for outgoing in overlay['outgoing'].values():
            for edge in outgoing['candidates']:
                self.add_callsite(edge)

    def add_callsite(self, edge):
        # Each AST position can carry different actual parameters for the same callee.
        key = (edge['callee_node'], edge.get('source_path'), edge.get('source_sha256'),
               edge.get('callsite_id'), tuple(edge.get('position') or ()))
        self.edges[edge['caller_node']].setdefault(key, edge)

    def guard(self, caller, scope, env, call):
        if call is None:
            return None
        key = caller, tuple(sorted(env.items())), coordinates(call)
        if key in self.guard_cache:
            return self.guard_cache[key]
        decision = super().guard(caller, scope, env, call)
        if decision is None and isinstance(call.func, (ast.Name, ast.Attribute)):
            owner = caller.partition('|')[0]
            value = self.evidence.value(owner, scope, call.func, env, call.lineno)
            if value and value[0] == 'bound_method':
                decision = 'BOUND_METHOD_CALLBACK', (value[1],), ('instance', value[2])
        self.guard_cache[key] = decision
        return decision

    def walk(self):
        parents = dict.fromkeys((root, ROOT) for root in self.graph['roots'])
        pending = deque(parents)
        endpoints = {root: (root, ROOT) for root in self.graph['roots']}
        contexts, used_groups = defaultdict(set), set()

        def visit(previous, target, edge, child=ROOT):
            if child and len(contexts[target]) >= LIMIT_PER_FUNCTION and child not in contexts[target]:
                self.counts['CONTEXT_LIMIT_FALLBACK'] += 1
                child = ROOT
            state = target, child
            if state not in parents:
                parents[state] = previous, edge
                contexts[target].add(child)
                endpoints.setdefault(target, state)
                pending.append(state)

        while pending:
            previous = pending.popleft()
            caller, bindings = previous
            env, scope = dict(bindings), self.evidence.scope(caller)
            for edge in self.edges[caller].values():
                target = edge['callee_node']
                call = self.site(scope, edge)
                guard = self.guard(caller, scope, env, call)
                if self.conflict(edge, guard) or (guard and guard[0] == 'QUALIFIED_FUNCTION'
                        and edge.get('origin') == 'PERSISTED_NAMED_CANDIDATE' and target not in guard[1]):
                    self.counts['CONTEXT_REJECTED_PROJECTED_EDGE'] += 1
                    continue
                child = self.child(caller, scope, env, call, target, guard)
                if child:
                    self.counts['PROPAGATED_CALL_CONTEXT'] += 1
                visit(previous, target, edge, child)
            for group, sites in self.overlay['outgoing'].get(caller, {}).get('groups', {}).items():
                for site in sites:
                    call = self.site(scope, site)
                    guard = self.guard(caller, scope, env, call)
                    if guard:
                        for target in guard[1]:
                            if target not in self.evidence.analyzed or not self.evidence.bodies.definition(target):
                                self.counts['BOUND_TARGET_BODY_MISSING'] += 1
                                continue
                            self.counts[f'CONTEXT_RESOLVED_{guard[0]}'] += 1
                            if group == ALL_CALLABLES:
                                self.counts['CONTEXT_RESOLVED_OPEN_CALLBACK_SITE'] += 1
                            edge = {**site, 'origin': 'SOURCE_CONTEXT_BOUND_CALLEE', 'guard': guard,
                                    'callee_node': target, 'possible_targets_complete': False}
                            visit(previous, target, edge, self.child(caller, scope, env, call, target, guard))
                        continue
                    if not self.keep_fallback or group == ALL_CALLABLES:
                        self.counts['UNRESOLVED_CALLBACK_SITE' if group == ALL_CALLABLES
                                    else 'UNRESOLVED_SAME_NAME_SITE'] += 1
                        continue
                    hint = self.fallback(caller, scope, call, group)
                    key = (group, hint[0], hint[2]) if hint else (group, None, None)
                    if key in used_groups:
                        continue
                    used_groups.add(key)
                    targets = hint[1] if hint else self.overlay['group_targets'][group]
                    for target in targets:
                        edge = {**site, 'origin': group, 'callee_node': target, 'possible_targets_complete': False}
                        if hint:
                            edge['fallback'] = {'rule': hint[0], 'evidence': sorted(hint[2])}
                        visit(previous, target, edge)
        return parents, endpoints


class PreviousWithoutFallback(ScopedFilter):
    def fallback(self, caller, scope, call, group):
        return 'SUPPRESS_UNBOUND_SAME_NAME', (), ()


def observation(graph, witness):
    entry = {'graph': graph}
    if witness:
        edges = witness['edges']
        entry['unbound_same_name_edges'] = sum(edge.get('origin', '').startswith(MEMBER) and 'guard' not in edge
                                              for edge in edges)
        entry['source_bound_context_edges'] = sum(edge.get('origin') == 'SOURCE_CONTEXT_BOUND_CALLEE' for edge in edges)
        entry['path'] = witness
    return entry


def canary():
    module = '''class Safe:
    def run(self):
        pass

class Other:
    def run(self):
        pass

def invoke(callback):
    callback()

def relay(worker):
    from lib import invoke as call
    call(worker.run)

def entry(unknown):
    relay(Safe())
    relay(Other())
    unknown()
'''
    symbols = {name: pair.node(APP, f'lib.{name}')
               for name in ('Safe.run', 'Other.run', 'invoke', 'relay', 'entry')}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        path = root / 'lib.py'
        path.write_text(module, encoding='utf-8')
        identity = pair.sha(path)
        sources = Sources({APP: root}, {APP: {'lib.py': identity}})
        evidence = ContextEvidence(sources, {'scope_symbols': {APP: [s.partition('|')[2] for s in symbols.values()]}})

        def sites(function, callee):
            scope = evidence.scope(symbols[function])
            return [{'caller_node': symbols[function], 'owner': APP, 'source_path': 'lib.py',
                     'source_sha256': identity, 'position': coordinates(call)}
                    for call in scope.calls.values() if isinstance(call.func, ast.Name) and call.func.id == callee]

        roots = [symbols['entry']]
        graph = {'roots': roots, 'baseline_reachable_edges': [
            {**site, 'callee_node': symbols['relay'], 'edge_id': f'entry-{i}', 'origin': 'PYFLOW_NATIVE'}
            for i, site in enumerate(sites('entry', 'relay'))]}
        overlay = {'roots': roots, 'group_targets': {ALL_CALLABLES: list(symbols.values())}, 'outgoing': {
            symbols[fn]: {'candidates': [], 'groups': {ALL_CALLABLES: sites(fn, name)}}
            for fn, name in (('relay', 'call'), ('invoke', 'callback'), ('entry', 'unknown'))}}
        engine = ContextStitch(graph, overlay, evidence, ReceiverHints(evidence, overlay), keep_fallback=False)
        parents, endpoints = engine.walk()
        for name in ('Safe.run', 'Other.run'):
            path = path_to(parents, endpoints, {symbols[name]})
            receiver = pair.node(APP, 'lib.' + name.partition('.')[0])
            if (path is None or [row[0] for row in path['states']] != [symbols[k] for k in ('entry', 'relay', 'invoke', name)]
                    or path['states'][1][1] != (('worker', ('instance', receiver)),)
                    or path['states'][2][1] != (('callback', ('bound_method', symbols[name], receiver)),)
                    or path['edges'][-1]['guard'][0] != 'BOUND_METHOD_CALLBACK'):
                raise ValueError(f'CONTEXT_CANARY_FAILED:{name}')
        origins = {state[0]: parent[1] for state, parent in parents.items() if parent and state[0] in {
            symbols['Safe.run'], symbols['Other.run']}}
        if (len(origins) != 2 or engine.counts['UNRESOLVED_CALLBACK_SITE'] != 1
                or {edge['guard'][1][0] for edge in origins.values()} != {symbols['Safe.run'], symbols['Other.run']}):
            raise ValueError('CROSS_CONTEXT_OR_UNBOUND_CALLBACK_CANARY_FAILED')
    source_index.cache_clear()
    return {'different_receivers_at_two_callsites': True, 'local_import_forwarded': True,
            'bound_method_callbacks': 2, 'unresolved_callback_retained': True}


def project_run(out, project, sources, expected, replay_sha):
    source_index.cache_clear()
    started = perf_counter()
    receipt, graph, overlay, index, context, previous, expanded = load_inputs(project, sources)
    replayed = pair.read(pair.check(REPLAY / 'projects' / f'{project}.json', replay_sha))
    baseline = {row['record_id']: row[BASELINE] for row in previous}
    if (len(expanded) != len(expected) or {row['record_id'] for row in expanded} != set(expected)
            or len({row['record_id'] for row in context}) != len(expected)
            or {r['record_id']: r[BASELINE]['graph'] for r in replayed['records']} != expected
            or {rid: row['graph'] for rid, row in baseline.items()} != expected
            or any(row['max_iterations'] != LIMIT for row in receipt['package_bindings'].values())):
        raise ValueError(f'FROZEN_PROJECT_DRIFT:{project}')
    evidence = ContextEvidence(pinned_source(project, receipt), index)
    hints = ReceiverHints(evidence, overlay)
    rows = {rid: {'record_id': rid, BASELINE: observation(status, baseline[rid]['witness'])}
            for rid, status in expected.items()}
    diagnostics = {}
    for arm in ARMS[1:]:
        if arm == OLD_NO_FALLBACK:
            previous_evidence = Evidence(evidence.sources, index)
            engine = PreviousWithoutFallback(graph, overlay, previous_evidence, ReceiverHints(previous_evidence, overlay), BASELINE)
        else:
            engine = ContextStitch(graph, overlay, evidence, hints, keep_fallback=arm == WITH_FALLBACK)
        parents, endpoints = engine.walk()
        for record in expanded:
            rid = record['record_id']
            witness = (path_to(parents, endpoints, set(record['targets'])) if expected[rid] != 'UNKNOWN' else None)
            result = 'UNKNOWN' if expected[rid] == 'UNKNOWN' else 'Reachable' if witness else 'Unreachable'
            rows[rid][arm] = observation(result, witness)
        diagnostics[arm] = {'states': len(parents), **engine.counts}
    result = {'project_id': project, 'records': list(rows.values()), 'diagnostics': diagnostics,
              'seconds': perf_counter() - started}
    pair.write(out / 'projects' / f'{project}.json', result)
    pair.basic.progress(project=project, queries=len(rows), seconds=result['seconds'],
                        positive={arm: sum(row[arm]['graph'] == 'Reachable' for row in rows.values()) for arm in ARMS})
    return project


def summarize(rows, arm):
    score = pair.score(rows, arm, 'graph')
    directions = Counter((row[BASELINE]['graph'], row[arm]['graph'], row['label']) for row in rows
                         if row[BASELINE]['graph'] != row[arm]['graph'])
    return {**score, 'priority_alerts': score['TP'] + score['FP'],
            'unknown': score['unknown_positive'] + score['unknown_negative'],
            'witnesses_with_unbound_same_name_edge': sum(row[arm].get('unbound_same_name_edges', 0) > 0 for row in rows),
            'witnesses_with_source_bound_context_edge': sum(row[arm].get('source_bound_context_edges', 0) > 0 for row in rows),
            'prediction_changes': [{'from': a, 'to': b, 'label': label, 'count': n}
                                   for (a, b, label), n in sorted(directions.items())]}


def compare_binding_only(rows):
    return dict(Counter(f'{row["label"]}:{row[OLD_NO_FALLBACK]["graph"]}->{row[NO_FALLBACK]["graph"]}'
                        for row in rows if row[OLD_NO_FALLBACK]['graph'] != row[NO_FALLBACK]['graph']))


def run(out, workers):
    fixture = canary()
    replay = pair.read(REPLAY / 'summary.json')
    selection = pair.read(pair.check(REPLAY / 'selection.json', replay['selection_sha256']))
    plan = pair.read(pair.check(REPLAY / 'plan.json', selection['plan_sha256']))
    ledger_path = pair.check(REPLAY / 'accounting_873.csv', replay['accounting_sha256'])
    with ledger_path.open(encoding='utf-8', newline='') as stream:
        ledger = [r for r in csv.DictReader(stream) if r['input_status'] == 'EXECUTED']
    if (len({row['record_id'] for row in ledger}) != len(ledger) or len(ledger) != 810
            or sum(r[BASELINE] == 'UNKNOWN' for r in ledger) != 22 or plan['max_iterations'] != LIMIT
            or replay['pyflow_invoked'] or selection['selected_policy'] != BASELINE):
        raise ValueError('FROZEN_REPLAY_DRIFT')
    packages = {}
    for folder in (CONTEXT, FALLBACK, EXPANSION):
        path = pair.check(folder / 'summary.json', plan['input_sha256'][f'{folder.name}/summary.json'])
        packages[folder] = pair.read(path)['projects']
    arm_plan = {'arms': ARMS, 'max_iterations': LIMIT, 'pyflow_invoked': False, 'sealed_policy_sha256': replay['selection_sha256'],
                'sealed_predictions_sha256': replay['accounting_sha256'], 'fixture': fixture,
                'holdout_projects': plan['holdout_projects'], 'code_sha256': pair.sha(Path(__file__)),
                'historical_control_has_path': True, 'no_holdout_selection': True}
    (out / 'projects').mkdir(parents=True, exist_ok=False)
    pair.write(out / 'plan.json', arm_plan)
    pair.basic.progress(action='CANARY_PASSED', **fixture)
    before = perf_counter()
    with ProcessPoolExecutor(max_workers=workers) as pool:
        jobs = [pool.submit(project_run, out, project,
                            {folder: inputs[project] for folder, inputs in packages.items()},
                            {r['record_id']: r[BASELINE] for r in ledger if r['project_id'] == project}, digest)
                for project, digest in replay['projects'].items()]
        for job in as_completed(jobs):
            job.result()
    receipts = {file.stem: pair.read(file) for file in (out / 'projects').glob('*.json')}
    predictions = {row['record_id']: row for project in receipts.values() for row in project['records']}
    if len(predictions) != len(ledger) or receipts.keys() != replay['projects'].keys():
        raise ValueError('SUPPLEMENTAL_COHORT_DRIFT')
    pair.write(out / 'prediction_receipt.json', {project: pair.sha(out / 'projects' / f'{project}.json')
                                              for project in sorted(receipts)})
    reference = {r['record_id']: r['ground_truth']['reachable'] for r in pair.basic.b1.rows(
        pair.check(pair.BENCHMARK, plan['benchmark_sha256']))}
    rows = []
    for row in ledger:
        rid = row['record_id']
        label = 'Reachable' if reference[rid] == 'true' else 'Unreachable'
        predicted = predictions[rid]
        if reference[rid] != row['benchmark_label'] or any((predicted[arm]['graph'] == 'UNKNOWN') != (
                row[BASELINE] == 'UNKNOWN') for arm in ARMS):
            raise ValueError(f'LABEL_OR_ABSTENTION_DRIFT:{rid}')
        rows.append({**predicted, 'label': label, 'partition': row['partition'], 'project_id': row['project_id']})
    splits = {'pooled': rows, **{name: [row for row in rows if row['partition'] == name]
                               for name in ('development', 'holdout')}}
    scores = {name: {arm: summarize(group, arm) for arm in ARMS} for name, group in splits.items()}
    for name in splits:
        reference_metrics = replay['metrics'][name][BASELINE]
        if any(scores[name][BASELINE][cell] != reference_metrics[cell] for cell in ('TP', 'FP', 'FN', 'TN', 'unknown')):
            raise ValueError(f'BASELINE_METRICS_DRIFT:{name}')
    diagnostics = {arm: dict(sum((Counter(p['diagnostics'][arm]) for p in receipts.values()), Counter())) for arm in ARMS[1:]}
    summary = {'metrics': scores, 'diagnostics': diagnostics, 'query_count': len(rows), 'projects': len(receipts),
               'binding_only_changes': {name: compare_binding_only(group) for name, group in splits.items()},
               'same_unknown_ids': [row['record_id'] for row in rows if row[BASELINE]['graph'] == 'UNKNOWN'],
               'holdout_by_project': {project: {arm: summarize([row for row in splits['holdout']
                                                                if row['project_id'] == project], arm) for arm in ARMS}
                                      for project in plan['holdout_projects']},
               'seconds': perf_counter() - before, 'plan_sha256': pair.sha(out / 'plan.json')}
    pair.write(out / 'summary.json', summary)
    pair.basic.progress(action='RQ1_REPLAY_VERIFIED', query_count=len(rows), seconds=summary['seconds'],
                        output=str(out / 'summary.json'))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=OUT)
    parser.add_argument('--workers', type=int, default=3)
    parser.add_argument('--canary-only', action='store_true')
    args = parser.parse_args()
    if args.canary_only:
        print(canary())
    else:
        run(args.out.resolve(), args.workers)
