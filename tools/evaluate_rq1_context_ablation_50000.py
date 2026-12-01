"""Isolate receiver binding and interprocedural context in one frozen PyShare stitcher."""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
import csv
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from declarative_di_binding import parts
import evaluate_context_enhanced_rq1_50000 as replay
from evaluate_context_local_suites_rq1_50000 import OUT as REFERENCE, SuiteEvidence
from evaluate_context_native_receivers_rq1_50000 import NativeReceiverStitch


OUT = replay.ART / 'rq1_context_ablation_50000_v1'
SOURCE = 'qualified_symbols'
LOCAL = 'local_receiver_callback'
FULL = 'caller_context'
ARMS = (SOURCE, LOCAL, FULL)
pair = replay.pair


class AblationEvidence(SuiteEvidence):
    def __init__(self, sources, index, mode):
        super().__init__(sources, index)
        self.mode = mode

    def branch_context(self, owner, scope, call, env):
        if self.mode == SOURCE:
            return env
        return super().branch_context(owner, scope, call, env)


class AblationStitch(NativeReceiverStitch):
    def __init__(self, graph, overlay, evidence):
        super().__init__(graph, overlay, evidence, replay.ReceiverHints(evidence, overlay))
        self.mode = evidence.mode
        self.sites = {}
        self.recorded = set()

    def child(self, caller, scope, env, call, target, guard):
        if self.mode != FULL:
            return replay.ROOT
        return super().child(caller, scope, env, call, target, guard)

    def guard(self, caller, scope, env, call):
        guard = super().guard(caller, scope, env, call)
        if call is None:
            return guard
        position = replay.coordinates(call)
        bindings = tuple(sorted(env.items()))
        if self.mode == SOURCE and guard:
            name, _ = parts(call.func)
            local = self.evidence.local_imports(scope).get(name) if name in scope.local else None
            qualified = scope.module.resolve(call.func, scope.fn) or (local and local[0] < call.lineno)
            if not qualified or guard[0] not in ('QUALIFIED_FUNCTION', 'KNOWN_CONSTRUCTOR'):
                guard = None
        site = caller, scope.module.path, scope.module.sha, position
        key = site, bindings
        if key not in self.recorded:
            self.recorded.add(key)
            values = self.sites.setdefault(site, {})
            values[bindings] = guard[:2] if guard else None
        return guard


def canary():
    source = '''class Alpha:
    def run(self):
        pass

class Beta:
    def run(self):
        pass

def dispatch(worker):
    worker.run()

def one():
    dispatch(Alpha())

def two():
    dispatch(Beta())
'''
    with TemporaryDirectory() as temporary:
        root = Path(temporary)
        path = root / 'example.py'
        path.write_text(source, encoding='utf-8')
        symbols = {name: pair.node(replay.APP, f'example.{name}')
                   for name in ('Alpha.run', 'Beta.run', 'dispatch', 'one', 'two')}
        index = {'scope_symbols': {replay.APP: [f'example.{name}' for name in symbols]}}
        sources = replay.Sources({replay.APP: root}, {replay.APP: {'example.py': pair.sha(path)}})
        for caller, expected in (('one', 'Alpha.run'), ('two', 'Beta.run')):
            for mode in ARMS:
                evidence = AblationEvidence(sources, index, mode)
                scope = evidence.scope(symbols['dispatch'])
                site = {'owner': replay.APP, 'caller_node': symbols['dispatch'], 'source_path': 'example.py',
                        'source_sha256': pair.sha(path), 'position': next(iter(scope.calls))}
                candidates = {symbols['Alpha.run'], symbols['Beta.run']}
                group = replay.MEMBER + 'run'
                graph = {'roots': [symbols[caller]], 'baseline_reachable_edges': []}
                overlay = {'group_targets': {group: sorted(candidates)}, 'outgoing': {
                    symbols['dispatch']: {'groups': {group: [site]}, 'candidates': []}}}
                engine = AblationStitch(graph, overlay, evidence)
                _, endpoints, costs = engine.walk()
                reached = {name: costs[endpoints[name]] for name in candidates if name in endpoints}
                wanted = {symbols[expected]: 0} if mode == FULL else dict.fromkeys(candidates, 1)
                if reached != wanted:
                    raise ValueError(f'SAME_STITCHER_CONTEXT_CANARY_FAILED:{caller}:{mode}:{reached}')
    replay.source_index.cache_clear()
    return {'same_callsite_separates_receivers': True, 'source_and_fallback_held_fixed': True}


def site_observation(contexts):
    targets = {target for guard in contexts.values() if guard for target in guard[1]}
    options = {guard[1] for guard in contexts.values() if guard}
    return targets, options


def compare_sites(before, after):
    common = before.keys() & after.keys()
    changes = Counter()
    samples = []
    for site in sorted(common):
        left, _ = site_observation(before[site])
        right, options = site_observation(after[site])
        if right - left:
            changes['sites_with_added_resolved_targets'] += 1
            changes['added_resolved_site_target_pairs'] += len(right - left)
        if left - right:
            changes['sites_with_removed_resolved_targets'] += 1
            changes['removed_resolved_site_target_pairs'] += len(left - right)
        if left != right:
            changes['sites_where_resolved_target_set_changed'] += 1
        if left != right or len(options) > 1:
            caller, path, source_hash, position = site
            samples.append({'caller': caller, 'source_path': path, 'source_sha256': source_hash,
                            'position': position, 'before': sorted(left), 'after': sorted(right),
                            'after_contexts': [{'bindings': context, 'guard': guard}
                                               for context, guard in after[site].items() if guard]})
        if len(options) > 1:
            changes['sites_resolved_to_different_targets_by_context'] += 1
    return {'common_callsites': len(common), 'before_only_callsites': len(before.keys() - after.keys()),
            'after_only_callsites': len(after.keys() - before.keys()), 'counts': dict(changes), 'samples': samples}


def project_run(out, project, inputs, reference_sha, expected):
    replay.source_index.cache_clear()
    started = perf_counter()
    receipt, graph, overlay, index, _, _, expanded = replay.load_inputs(project, inputs)
    previous = pair.read(pair.check(REFERENCE / 'projects' / f'{project}.json', reference_sha))
    prior = {row['record_id']: row for row in previous['rows']}
    if ({row['record_id'] for row in expanded} != expected.keys() or prior.keys() != expected.keys()
            or any(row['max_iterations'] != replay.LIMIT for row in receipt['package_bindings'].values())):
        raise ValueError(f'PROJECT_FREEZE_DRIFT:{project}')
    sources = replay.pinned_source(project, receipt)
    rows = {row['record_id']: {'record_id': row['record_id']} for row in expanded}
    diagnostics, sites = {}, {}
    for mode in ARMS:
        evidence = AblationEvidence(sources, index, mode)
        engine = AblationStitch(graph, overlay, evidence)
        parents, endpoints, costs = engine.walk()
        for record in expanded:
            rid = record['record_id']
            unknown = expected[rid] == 'UNKNOWN'
            targets = set(record['targets']) & endpoints.keys() if not unknown else set()
            target = min(targets, key=lambda x: (costs[endpoints[x]], x)) if targets else None
            cost = costs[endpoints[target]] if target else None
            path = replay.path_to(parents, endpoints, {target}) if target else None
            status = 'UNKNOWN' if unknown else 'Reachable' if path else 'Unreachable'
            rows[rid][mode] = {'graph': status, 'minimum_same_name_edges': cost, 'path': path}
            if mode == FULL and (cost != prior[rid]['min_same_name_fallbacks'] or unknown != prior[rid]['unknown']):
                raise ValueError(f'FULL_MODE_CHANGED_FROZEN_RESULT:{rid}')
        sites[mode] = engine.sites
        diagnostics[mode] = {'visited_states': len(parents), 'callsites': len(engine.sites),
                             **dict(engine.counts), **dict(evidence.inferences)}
        del parents, endpoints, costs, engine, evidence
    changes = {f'{before}_to_{after}': compare_sites(sites[before], sites[after])
               for before, after in ((SOURCE, LOCAL), (LOCAL, FULL))}
    pair.write(out / 'projects' / f'{project}.json', {'rows': list(rows.values()),
               'diagnostics': diagnostics, 'same_callsite_changes': changes})
    pair.basic.progress(project=project, queries=len(rows), seconds=round(perf_counter()-started, 2),
                       candidate_positive={mode: sum(row[mode]['graph'] == 'Reachable' for row in rows.values()) for mode in ARMS})
    return project


def query_changes(rows, before, after):
    changes = [row for row in rows if row[before]['graph'] != row[after]['graph']]
    counts = Counter(f'{row["label"]}:{row[before]["graph"]}->{row[after]["graph"]}' for row in changes)
    return {'counts': dict(counts), 'record_ids': [row['record_id'] for row in changes]}


def run(out, workers):
    started = perf_counter()
    fixture = canary()
    baseline = pair.read(replay.REPLAY / 'summary.json')
    selection = pair.read(pair.check(replay.REPLAY / 'selection.json', baseline['selection_sha256']))
    plan = pair.read(pair.check(replay.REPLAY / 'plan.json', selection['plan_sha256']))
    receipt = pair.read(REFERENCE / 'suite_extension_receipt.json')
    reference_plan = pair.read(pair.check(REFERENCE / 'plan.json', receipt['plan_sha256']))
    pair.check(REFERENCE / 'summary.json', receipt['summary_sha256'])
    pair.check(Path(replay.__file__), reference_plan['code_sha256'])
    for name, digest in receipt['code_sha256'].items():
        pair.check(Path(__file__).with_name(name), digest)
    if (plan['max_iterations'] != reference_plan['max_iterations'] or plan['max_iterations'] != replay.LIMIT
            or baseline['accounting_sha256'] != reference_plan['saved_query_ledger_sha256']):
        raise ValueError('FROZEN_INPUT_SCOPE_DRIFT')
    with pair.check(replay.REPLAY / 'accounting_873.csv', baseline['accounting_sha256']).open(encoding='utf-8', newline='') as f:
        ledger = [row for row in csv.DictReader(f) if row['input_status'] == 'EXECUTED']
    if len(ledger) != 810 or len({row['record_id'] for row in ledger}) != 810:
        raise ValueError('QUERY_ID_DRIFT')
    sources = {folder: pair.read(pair.check(folder / 'summary.json', plan['input_sha256'][
               f'{folder.name}/summary.json']))['projects'] for folder in (replay.CONTEXT, replay.FALLBACK, replay.EXPANSION)}
    reference = pair.read(REFERENCE / 'prediction_receipt.json')
    if reference.keys() != baseline['projects'].keys():
        raise ValueError('PROJECT_ID_DRIFT')
    (out / 'projects').mkdir(parents=True, exist_ok=False)
    pair.write(out / 'plan.json', {'arms': ARMS, 'canary': fixture, 'pyflow_invoked': False, 'max_iterations': replay.LIMIT,
              'saved_query_ledger_sha256': baseline['accounting_sha256'], 'holdout_projects': plan['holdout_projects'],
              'reference_receipt_sha256': pair.sha(REFERENCE / 'prediction_receipt.json'),
              'source_sha256': pair.sha(Path(__file__)), 'same_fallback_and_traversal': True})
    pair.basic.progress(action='CONTEXT_ABLATION_CANARY_PASSED', **fixture)
    with ProcessPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(project_run, out, project,
                   {folder: manifest[project] for folder, manifest in sources.items()}, digest,
                   {row['record_id']: row[replay.BASELINE] for row in ledger if row['project_id'] == project})
                   for project, digest in reference.items()]
        for future in as_completed(futures):
            future.result()
    paths = {project: out / 'projects' / f'{project}.json' for project in reference}
    pair.write(out / 'prediction_receipt.json', {project: pair.sha(path) for project, path in paths.items()})
    results = {project: pair.read(path) for project, path in paths.items()}
    predictions = {row['record_id']: row for result in results.values() for row in result['rows']}
    if len(predictions) != 810:
        raise ValueError('PREDICTED_POPULATION_DRIFT')
    rows = [{**predictions[row['record_id']], 'project': row['project_id'], 'partition': row['partition'],
             'label': 'Reachable' if row['benchmark_label'] == 'true' else 'Unreachable'} for row in ledger]
    splits = {'pooled': rows, **{name: [r for r in rows if r['partition'] == name] for name in ('development', 'holdout')}}
    effects = {}
    for before, after in ((SOURCE, LOCAL), (LOCAL, FULL), (SOURCE, FULL)):
        key = f'{before}_to_{after}'
        value = {split: query_changes(records, before, after) for split, records in splits.items()}
        if key != f'{SOURCE}_to_{FULL}':
            comparisons = [result['same_callsite_changes'][key] for result in results.values()]
            totals = Counter()
            for result in comparisons:
                totals.update(result['counts'])
            value['callsite_counts'] = dict(totals) | {'common_callsites': sum(r['common_callsites'] for r in comparisons)}
        effects[key] = value
    pair.write(out / 'summary.json', {'metrics': {split: replay.score(records, ARMS) for split, records in splits.items()},
               'effects': effects, 'holdout_projects': plan['holdout_projects'], 'query_count': len(rows),
               'pyflow_invoked': False, 'max_iterations': replay.LIMIT, 'seconds': round(perf_counter()-started, 2)})


if __name__ == '__main__':
    command = argparse.ArgumentParser(description=__doc__)
    command.add_argument('--out', type=Path, default=OUT)
    command.add_argument('--workers', type=int, default=4)
    command.add_argument('--canary-only', action='store_true')
    args = command.parse_args()
    if args.canary_only:
        print(canary())
    else:
        run(args.out.resolve(), args.workers)
