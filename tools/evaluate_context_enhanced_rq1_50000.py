"""Evaluate demand-driven contextual binding and path dependence on same-name fallback."""

from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
import csv
from heapq import heappop, heappush
from itertools import count
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from declarative_di_binding import APP, stores
from evaluate_context_bound_rq1_50000 import (
    ART, BASELINE, CONTEXT, EXPANSION, FALLBACK, LIMIT, LIMIT_PER_FUNCTION, MEMBER, REPLAY, ROOT,
    ContextEvidence, ContextStitch, ReceiverHints, Sources, coordinates, load_inputs, pair, path_to, source_index,
)
from review_vf_frontier_batch_50000_873 import pinned_source


OUT = ART / 'rq1_context_enhanced_50000_v1'
THRESHOLDS = {'enhanced_unrestricted': None, 'enhanced_one_fallback': 1,
              'enhanced_two_fallbacks': 2, 'enhanced_no_fallback': 0}
RECALL_FLOOR = 84


class EnhancedEvidence(ContextEvidence):
    def __init__(self, sources, index):
        super().__init__(sources, index)
        self.return_summaries = {}
        self.return_values = {}
        self.active_returns = set()
        self.type_branches = {}
        self.module_writes = {}
        self.inferences = Counter()

    def return_expression(self, target):
        if target not in self.return_summaries:
            scope = self.scope(target)
            result = None
            if scope and isinstance(scope.fn, ast.FunctionDef) and not scope.fn.decorator_list:
                *prefix, last = scope.fn.body
                if isinstance(last, ast.Return) and last.value and all(
                    isinstance(stmt, (ast.Import, ast.ImportFrom))
                    or isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
                    or isinstance(stmt, ast.Assign) and all(isinstance(node, ast.Name) for node in stmt.targets)
                    or isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)
                    for stmt in prefix
                ) and not any(isinstance(node, (ast.Yield, ast.YieldFrom)) for node in ast.walk(scope.fn)):
                    result = scope, last
            self.return_summaries[target] = result
        return self.return_summaries[target]

    def value(self, owner, scope, expr, env, line, seen=frozenset()):
        bound = super().value(owner, scope, expr, env, line, seen)
        if bound is not None or not isinstance(expr, ast.Call) or len(self.active_returns) >= 3:
            return bound
        callee = self.value(owner, scope, expr.func, env, line, seen)
        if not callee or callee[0] not in ('function', 'bound_method') or not self.return_expression(callee[1]):
            return None
        if any(isinstance(arg, ast.Starred) for arg in expr.args) or any(kw.arg is None for kw in expr.keywords):
            return None
        target = callee[1]
        target_scope, return_node = self.return_expression(target)
        signature = target_scope.fn.args
        positional = target_scope.positional
        arguments = {}
        if callee[0] == 'bound_method':
            if not positional:
                return None
            arguments[positional[0]] = ('instance', callee[2])
            positional = positional[1:]
        keyword_names = {arg.arg for arg in (*signature.args, *signature.kwonlyargs)}
        keys = [*positional[:len(expr.args)], *(kw.arg for kw in expr.keywords), *arguments]
        all_positional = target_scope.positional
        required = set(all_positional[:len(all_positional) - len(signature.defaults)]) | {
            arg.arg for arg, default in zip(signature.kwonlyargs, signature.kw_defaults, strict=True) if default is None}
        if (len(expr.args) > len(positional) or len(keys) != len(set(keys)) or not required <= set(keys)
                or any(kw.arg not in keyword_names for kw in expr.keywords)):
            return None
        for name, actual in (*zip(positional, expr.args), *((kw.arg, kw.value) for kw in expr.keywords)):
            if value := self.value(owner, scope, actual, env, line, seen):
                arguments[name] = value
        key = target, tuple(sorted(arguments.items()))
        if key in self.active_returns:
            return None
        if key not in self.return_values:
            self.active_returns.add(key)
            try:
                inferred = self.value(target.partition('|')[0], target_scope, return_node.value,
                                      arguments, return_node.lineno)
                self.return_values[key] = inferred
                if inferred:
                    self.inferences['resolved_return_contexts'] += 1
            finally:
                self.active_returns.remove(key)
        return self.return_values[key]

    def branch_context(self, owner, scope, call, env):
        if call is None:
            return env
        if scope.module.tree not in self.module_writes:
            self.module_writes[scope.module.tree] = set(stores(scope.module.tree))
        if ('type' in scope.local or 'type' in scope.module.bindings or scope.module.wildcard
                or 'type' in self.module_writes[scope.module.tree]):
            return env
        if scope.fn not in self.type_branches:
            guards = []
            for stmt in scope.fn.body:
                if (not isinstance(stmt, ast.If) or not isinstance(stmt.test, ast.Compare)
                        or len(stmt.test.ops) != 1 or not isinstance(stmt.test.ops[0], ast.Is)):
                    continue
                check = stmt.test.left
                if (isinstance(check, ast.Call) and isinstance(check.func, ast.Name) and check.func.id == 'type'
                        and len(check.args) == 1 and not check.keywords and isinstance(check.args[0], ast.Name)
                        and check.args[0].id in scope.formals and not scope.writes[check.args[0].id]):
                    guards.append((stmt.body[0].lineno, stmt.body[-1].end_lineno, check.args[0].id,
                                   stmt.test.comparators[0], stmt.lineno))
            self.type_branches[scope.fn] = guards
        for first, last, name, expr, line in self.type_branches[scope.fn]:
            if first <= call.lineno <= last:
                cls = self.value(owner, scope, expr, env, line)
                if cls and cls[0] == 'class':
                    bound = ('instance', cls[1])
                    if name in env and env[name] != bound:
                        return None
                    return {**env, name: bound}
        return env


class EnhancedStitch(ContextStitch):
    def __init__(self, graph, overlay, evidence, hints):
        super().__init__(graph, overlay, evidence, hints, keep_fallback=True)

    def walk(self):
        current = count()
        pending, parents, best, endpoints = [], {}, {}, {}
        contexts, group_costs = defaultdict(set), {}

        def enqueue(target, bindings, cost, parent):
            if bindings and len(contexts[target]) >= LIMIT_PER_FUNCTION and bindings not in contexts[target]:
                self.counts['context_limit_fallback'] += 1
                bindings = ROOT
            state = target, bindings
            if state in best and best[state] <= cost:
                return
            contexts[target].add(bindings)
            best[state] = cost
            parents[state] = parent
            heappush(pending, (cost, next(current), state))

        for root in self.graph['roots']:
            enqueue(root, ROOT, 0, None)
        while pending:
            cost, _, previous = heappop(pending)
            if cost != best[previous]:
                continue
            caller, bindings = previous
            endpoints.setdefault(caller, previous)
            owner = caller.partition('|')[0]
            env, scope = dict(bindings), self.evidence.scope(caller)
            overlay_groups = self.overlay['outgoing'].get(caller, {}).get('groups', {})
            contexts_at_site = {}

            def binding_at(call):
                if call not in contexts_at_site:
                    local = self.evidence.branch_context(owner, scope, call, env)
                    contexts_at_site[call] = (local, self.guard(caller, scope, local, call) if local is not None else None)
                return contexts_at_site[call]

            for edge in self.edges[caller].values():
                call = self.site(scope, edge)
                local, guard = binding_at(call)
                if local is None or self.conflict(edge, guard) or (
                    guard and guard[0] == 'QUALIFIED_FUNCTION' and edge.get('origin') == 'PERSISTED_NAMED_CANDIDATE'
                    and edge['callee_node'] not in guard[1]
                ):
                    self.counts['context_rejected_projected_edge'] += 1
                    continue
                target = edge['callee_node']
                enqueue(target, self.child(caller, scope, local, call, target, guard), cost, (previous, edge))

            if scope:
                for site, call in scope.calls.items():
                    local, guard = binding_at(call)
                    if not guard:
                        continue
                    for target in guard[1]:
                        if target not in self.evidence.analyzed or not self.evidence.bodies.definition(target):
                            self.counts['bound_target_body_missing'] += 1
                            continue
                        edge = {'origin': 'SOURCE_CONTEXT_BOUND_CALLEE', 'owner': owner, 'caller_node': caller,
                                'callee_node': target, 'source_path': scope.module.path, 'source_sha256': scope.module.sha,
                                'position': site, 'guard': guard, 'possible_targets_complete': False}
                        self.counts['resolved_' + guard[0].lower()] += 1
                        if local != env:
                            edge['exact_type_branch_bindings'] = sorted(local.items())
                            self.counts['resolved_exact_type_branch'] += 1
                        enqueue(target, self.child(caller, scope, local, call, target, guard), cost, (previous, edge))

            for group, sites in overlay_groups.items():
                for site in sites:
                    call = self.site(scope, site)
                    local, guard = binding_at(call)
                    if guard or local is None:
                        continue
                    if not group.startswith(MEMBER):
                        self.counts['unresolved_callback_sites'] += 1
                        continue
                    hint = self.fallback(caller, scope, call, group)
                    key = (group, hint[0], hint[2]) if hint else (group, None, None)
                    if key in group_costs and group_costs[key] <= cost:
                        continue
                    group_costs[key] = cost
                    targets = hint[1] if hint else self.overlay['group_targets'][group]
                    for target in targets:
                        edge = {**site, 'origin': group, 'callee_node': target, 'possible_targets_complete': False}
                        if hint:
                            edge['fallback'] = {'rule': hint[0], 'evidence': sorted(hint[2])}
                        enqueue(target, ROOT, cost + 1, (previous, edge))
        return parents, endpoints, best


def canary():
    source = '''class Good:
    def run(self):
        pass

class Other:
    def run(self):
        pass

def build():
    return Good()

def invoke(callback):
    callback()

def entry(worker, unknown):
    invoke(build().run)
    if type(worker) is Other:
        worker.run()
    unknown()
'''
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        file = folder / 'case.py'
        file.write_text(source, encoding='utf-8')
        names = ('Good.run', 'Other.run', 'build', 'invoke', 'entry')
        node = {name: pair.node(APP, f'case.{name}') for name in names}
        sources = Sources({APP: folder}, {APP: {'case.py': pair.sha(file)}})
        evidence = EnhancedEvidence(sources, {'scope_symbols': {APP: [f'case.{name}' for name in names]}})
        graph = {'roots': [node['entry']], 'baseline_reachable_edges': []}
        overlay = {'group_targets': {}, 'outgoing': {}}
        stitch = EnhancedStitch(graph, overlay, evidence, ReceiverHints(evidence, overlay))
        parents, endpoints, costs = stitch.walk()
        good = path_to(parents, endpoints, {node['Good.run']})
        other = path_to(parents, endpoints, {node['Other.run']})
        if (not good or not other or costs[endpoints[node['Good.run']]] != 0 or costs[endpoints[node['Other.run']]] != 0
                or good['edges'][-1]['guard'][0] != 'BOUND_METHOD_CALLBACK'
                or 'exact_type_branch_bindings' not in other['edges'][-1]
                or other['edges'][-1]['caller_node'] != node['entry'] or len(good['edges']) != 2):
            raise ValueError('CONTEXTUAL_BINDING_CANARY_FAILED')
    source_index.cache_clear()
    return {'resolves_factory_return_into_callback': True, 'refines_exact_type_branch': True,
            'discovers_calls_with_empty_overlay': True}


def project_run(out, project, inputs, expected):
    source_index.cache_clear()
    started = perf_counter()
    receipt, graph, overlay, index, _, _, expanded = load_inputs(project, inputs)
    if ({row['record_id'] for row in expanded} != expected.keys()
            or any(row['max_iterations'] != LIMIT for row in receipt['package_bindings'].values())):
        raise ValueError(f'PROJECT_FREEZE_DRIFT:{project}')
    evidence = EnhancedEvidence(pinned_source(project, receipt), index)
    stitch = EnhancedStitch(graph, overlay, evidence, ReceiverHints(evidence, overlay))
    parents, endpoints, costs = stitch.walk()
    rows = []
    for entry in expanded:
        rid = entry['record_id']
        candidates = set(entry['targets']) & endpoints.keys() if expected[rid] != 'UNKNOWN' else set()
        target = min(candidates, key=lambda name: (costs[endpoints[name]], name)) if candidates else None
        witness = path_to(parents, endpoints, {target}) if target else None
        cost = costs[endpoints[target]] if target else None
        if witness and cost != sum(edge.get('origin', '').startswith(MEMBER) and not edge.get('guard')
                                   for edge in witness['edges']):
            raise ValueError(f'PATH_COST_OR_PROVENANCE_DRIFT:{rid}')
        rows.append({'record_id': rid, 'project_id': project, 'unknown': expected[rid] == 'UNKNOWN',
                     'min_same_name_fallbacks': cost, 'path': witness,
                     'uses_source_context': bool(witness and any(edge.get('origin') == 'SOURCE_CONTEXT_BOUND_CALLEE'
                                                                 for edge in witness['edges']))})
    diagnostics = dict(stitch.counts | evidence.inferences)
    pair.write(out / 'projects' / f'{project}.json', {'rows': rows, 'diagnostics': diagnostics})
    pair.basic.progress(project=project, queries=len(rows), paths=sum(row['path'] is not None for row in rows),
                       seconds=round(perf_counter() - started, 2))
    return project


def score(rows, policies):
    result = {}
    for policy in policies:
        counts = pair.score(rows, policy, 'graph')
        result[policy] = {**counts, 'priority_alerts': counts['TP'] + counts['FP'],
                          'unknown': counts['unknown_positive'] + counts['unknown_negative']}
    return result


def run(out, workers):
    started = perf_counter()
    fixture = canary()
    original = pair.read(REPLAY / 'summary.json')
    selection = pair.read(pair.check(REPLAY / 'selection.json', original['selection_sha256']))
    plan = pair.read(pair.check(REPLAY / 'plan.json', selection['plan_sha256']))
    with pair.check(REPLAY / 'accounting_873.csv', original['accounting_sha256']).open(encoding='utf-8', newline='') as stream:
        ledger = [row for row in csv.DictReader(stream) if row['input_status'] == 'EXECUTED']
    if (len(ledger) != 810 or len({row['record_id'] for row in ledger}) != 810
            or sum(row[BASELINE] == 'UNKNOWN' for row in ledger) != 22 or plan['max_iterations'] != LIMIT):
        raise ValueError('REPLAY_POPULATION_DRIFT')
    projects = original['projects']
    sources = {folder: pair.read(pair.check(folder / 'summary.json', plan['input_sha256'][
        f'{folder.name}/summary.json']))['projects'] for folder in (CONTEXT, FALLBACK, EXPANSION)}
    (out / 'projects').mkdir(parents=True, exist_ok=False)
    pair.write(out / 'plan.json', {'code_sha256': pair.sha(Path(__file__)), 'saved_plan_sha256': selection['plan_sha256'],
              'saved_query_ledger_sha256': original['accounting_sha256'], 'max_iterations': LIMIT, 'pyflow_invoked': False,
              'thresholds': THRESHOLDS, 'canary': fixture, 'holdout_projects': plan['holdout_projects']})
    pair.basic.progress(action='CANARY_PASSED', fixture=fixture)
    with ProcessPoolExecutor(max_workers=workers) as pool:
        jobs = [pool.submit(project_run, out, project, {folder: by_project[project] for folder, by_project in sources.items()},
                            {row['record_id']: row[BASELINE] for row in ledger if row['project_id'] == project})
                for project in projects]
        for job in as_completed(jobs):
            job.result()
    receipts = {project: out / 'projects' / f'{project}.json' for project in projects}
    pair.write(out / 'prediction_receipt.json', {project: pair.sha(path) for project, path in receipts.items()})
    predictions = {row['record_id']: row for path in receipts.values() for row in pair.read(path)['rows']}
    policies = (BASELINE, *THRESHOLDS)
    data = []
    for row in ledger:
        prediction = predictions[row['record_id']]
        cost = prediction['min_same_name_fallbacks']
        entry = {'record_id': row['record_id'], 'project_id': row['project_id'], 'partition': row['partition'],
                 'label': 'Reachable' if row['benchmark_label'] == 'true' else 'Unreachable',
                 BASELINE: {'graph': row[BASELINE]}}
        for arm, threshold in THRESHOLDS.items():
            graph = 'UNKNOWN' if prediction['unknown'] else 'Reachable' if cost is not None and (
                threshold is None or cost <= threshold) else 'Unreachable'
            entry[arm] = {'graph': graph}
        data.append(entry)
    development = [row for row in data if row['partition'] == 'development']
    holdout = [row for row in data if row['partition'] == 'holdout']
    if (len(development), len(holdout), len(predictions)) != (594, 216, 810):
        raise ValueError('SPLIT_OR_PREDICTION_DRIFT')
    if {row['project_id'] for row in holdout} != set(plan['holdout_projects']):
        raise ValueError('HOLDOUT_PROJECT_DRIFT')
    dev_metrics = score(development, policies)
    eligible = {arm: stats for arm, stats in dev_metrics.items() if arm in THRESHOLDS
                and 100 * stats['TP'] >= RECALL_FLOOR * (stats['TP'] + stats['FN'])}
    chosen = min(eligible, key=lambda arm: (eligible[arm]['priority_alerts'], -eligible[arm]['TP'], arm)) if eligible else None
    pair.write(out / 'selection.json', {'selected_on_development': chosen, 'recall_floor': RECALL_FLOOR,
               'development_metrics': dev_metrics, 'predictions_sha256': pair.sha(out / 'prediction_receipt.json')})
    metrics = {'development': dev_metrics, 'holdout': score(holdout, policies), 'pooled': score(data, policies)}
    deltas = {arm: [row['record_id'] for row in data if row[arm]['graph'] != row[BASELINE]['graph']] for arm in THRESHOLDS}
    pair.write(out / 'summary.json', {'query_count': len(data), 'metrics': metrics, 'selected_on_development': chosen,
              'holdout_by_project': {project: score([r for r in holdout if r['project_id'] == project], policies)
                                     for project in plan['holdout_projects']}, 'changed_record_ids': deltas,
              'min_fallback_distribution': Counter(str(r['min_same_name_fallbacks']) for r in predictions.values()),
              'paths_using_source_context': sum(r['uses_source_context'] for r in predictions.values()),
              'seconds': round(perf_counter() - started, 2)})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=OUT)
    parser.add_argument('--workers', type=int, default=4)
    parser.add_argument('--canary-only', action='store_true')
    args = parser.parse_args()
    if args.canary_only:
        print(canary())
    else:
        run(args.out.resolve(), args.workers)
