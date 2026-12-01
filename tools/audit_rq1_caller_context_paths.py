"""Trace the frozen RQ1 caller-context ablation without editing its stitcher."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict, deque
from concurrent.futures import ProcessPoolExecutor, as_completed
import csv
from pathlib import Path
import sys
from types import CodeType

import evaluate_rq1_context_ablation_50000 as ablation


replay = ablation.replay
pair = ablation.pair
OUT = replay.ART / 'rq1_caller_context_path_audit_v1'
COMPARISON = f'{ablation.LOCAL}_to_{ablation.FULL}'
DISTINCT = 1
CHANGED = 2


def require(condition, message):
    if not condition:
        raise ValueError(message)


def group_sites(samples):
    sites = {}
    for sample in samples:
        site = (sample['caller'], sample['source_path'], sample['source_sha256'], tuple(sample['position']))
        options = {tuple(item['guard'][1]) for item in sample['after_contexts']}
        distinct = len(options) > 1
        changed = sample['before'] != sample['after']
        mask = (DISTINCT if distinct else 0) | (CHANGED if changed else 0)
        require(mask and site not in sites, f'Duplicate or out-of-scope callsite: {site}')
        sites[site] = mask, set(sample['after']), sample
    return sites


class Trace:
    def __init__(self, sites):
        self.sites = sites
        self.site_prefixes = {site[:3] for site in sites}
        self.state_ids = {}
        self.states = []
        self.roots = set()
        self.outgoing = defaultdict(dict)
        self.bound_edges = defaultdict(set)

    def state_id(self, state):
        node = self.state_ids.setdefault(state, len(self.states))
        if node == len(self.states):
            self.states.append(state)
        return node

    def capture(self, _code, _offset, _result):
        frame = sys._getframe(1)
        locals_ = frame.f_locals
        dst = self.state_id(locals_['state'])
        parent = locals_['parent']
        if parent is None:
            self.roots.add(dst)
            return
        previous, edge = parent
        src = self.state_id(previous)
        mask = 0
        prefix = previous[0], edge.get('source_path'), edge.get('source_sha256')
        if prefix in self.site_prefixes:
            walk = frame.f_back.f_locals
            call, guard = walk['call'], walk['guard']
            if call is not None and guard and locals_['target'] in guard[1]:
                site = *prefix, replay.coordinates(call)
                if site in self.sites:
                    mask, targets, _ = self.sites[site]
                    require(locals_['target'] in targets, f'Resolver target drift: {site}')
                    self.bound_edges[site].add((src, dst))
        # Preserve an unmarked parallel edge between the same two states.
        neighbors = self.outgoing[src]
        neighbors[dst] = neighbors.get(dst, mask) & mask

    def run(self, engine):
        code = next(part for part in engine.walk.__code__.co_consts
                    if isinstance(part, CodeType) and part.co_name == 'enqueue')
        monitor = sys.monitoring
        tool_id = 5
        event = monitor.events.PY_RETURN
        monitor.use_tool_id(tool_id, 'rq1 caller context path audit')
        try:
            monitor.register_callback(tool_id, event, self.capture)
            monitor.set_local_events(tool_id, code, event)
            return engine.walk()
        finally:
            monitor.set_local_events(tool_id, code, 0)
            monitor.register_callback(tool_id, event, None)
            monitor.free_tool_id(tool_id)

    def reachable(self, exclude=0):
        seen = set(self.roots)
        pending = deque(seen)
        while pending:
            src = pending.popleft()
            for dst, mask in self.outgoing.get(src, {}).items():
                if not mask & exclude and dst not in seen:
                    seen.add(dst)
                    pending.append(dst)
        return seen

    def reverse_queries(self, endpoints):
        incoming = defaultdict(list)
        for src, neighbors in self.outgoing.items():
            for dst in neighbors:
                incoming[dst].append(src)
        support = defaultdict(int)
        for bit, nodes in enumerate(endpoints):
            for node in nodes:
                support[node] |= 1 << bit
        pending = deque(support)
        queued = set(pending)
        while pending:
            dst = pending.popleft()
            queued.remove(dst)
            for src in incoming[dst]:
                update = support[src] | support[dst]
                if update != support[src]:
                    support[src] = update
                    if src not in queued:
                        queued.add(src)
                        pending.append(src)
        return support

    def route(self, start, endings):
        parents = {start: None}
        pending = deque([start])
        while pending:
            src = pending.popleft()
            if src in endings:
                path = [src]
                while parents[src] is not None:
                    src = parents[src]
                    path.append(src)
                return [self.states[node] for node in reversed(path)]
            for dst in self.outgoing.get(src, ()):
                if dst not in parents:
                    parents[dst] = src
                    pending.append(dst)
        raise ValueError('A reverse-reachable query target lacks a forward route')


def canary():
    class Fixture:
        def walk(self):
            def enqueue(target, parent):
                state = target, ()
                return state

            call, guard = None, None
            root = enqueue('root', None)
            first = enqueue('first', (root, {}))
            second = enqueue('second', (root, {}))
            end = enqueue('vf', (first, {}))
            enqueue('vf', (second, {}))
            return end

    trace = Trace({})
    end = trace.state_ids.get(trace.run(Fixture()))
    first = trace.state_ids['first', ()]
    second = trace.state_ids['second', ()]
    trace.outgoing[first][end] = DISTINCT
    require(trace.reverse_queries([{end}])[first] == trace.reverse_queries([{end}])[second] == 1,
            'Did not capture both incoming edges')
    require(end in trace.reachable(DISTINCT), 'Alternate path disappeared')
    trace.outgoing[second][end] = DISTINCT
    require(end not in trace.reachable(DISTINCT), 'Removed path survived')
    return {'duplicate_destinations_traced': True, 'alternate_paths_checked': True}


def project_audit(project, project_file, digest, inputs):
    replay.source_index.cache_clear()
    saved = pair.read(pair.check(project_file, digest))
    comparison = saved['same_callsite_changes'][COMPARISON]
    sites = group_sites(comparison['samples'])
    rows = {row['record_id']: row for row in saved['rows']}
    receipt, graph, overlay, index, _, _, expanded = replay.load_inputs(project, inputs)
    require({row['record_id'] for row in expanded} == rows.keys() and
            all(row['max_iterations'] == replay.LIMIT for row in receipt['package_bindings'].values()),
            f'Frozen inputs differ for {project}')
    evidence = ablation.AblationEvidence(replay.pinned_source(project, receipt), index, ablation.FULL)
    engine = ablation.AblationStitch(graph, overlay, evidence)
    trace = Trace(sites)
    parents, endpoints, costs = trace.run(engine)
    require(len(parents) == saved['diagnostics'][ablation.FULL]['visited_states'] and
            trace.reachable() == set(trace.state_ids.values()) and set(trace.states) == parents.keys(),
            f'Forward traversal differs for {project}')
    by_symbol = defaultdict(set)
    for node, (symbol, _) in enumerate(trace.states):
        by_symbol[symbol].add(node)
    queries, query_endings = [], []
    retained_distinct = trace.reachable(DISTINCT)
    retained_changed = trace.reachable(CHANGED)
    for record in expanded:
        rid = record['record_id']
        local = rows[rid][ablation.LOCAL]
        full = rows[rid][ablation.FULL]
        targets = set(record['targets'])
        unknown = full['graph'] == 'UNKNOWN'
        found = targets.intersection(endpoints) if not unknown else set()
        cost = min((costs[endpoints[target]] for target in found), default=None)
        status = 'UNKNOWN' if unknown else 'Reachable' if found else 'Unreachable'
        require(status == full['graph'] == local['graph'] and cost == full['minimum_same_name_edges'],
                f'Prediction or path cost differs for {rid}')
        endings = set().union(*(by_symbol[target] for target in found))
        query_endings.append(endings)
        queries.append({'record_id': rid, 'graph': status, 'without_distinct_bindings': bool(endings & retained_distinct),
                        'without_changed_bindings': bool(endings & retained_changed)})
    support = trace.reverse_queries(query_endings)
    evidence_rows = []
    changed_emitting = changed_touching = 0
    for site, (mask, targets, sample) in sites.items():
        _, options = ablation.site_observation(engine.sites[site])
        resolved, _ = ablation.site_observation(engine.sites[site])
        require(resolved == targets and (len(options) > 1) == bool(mask & DISTINCT),
                f'Resolution differs for {project}: {site}')
        emitted = trace.bound_edges.get(site, ())
        hit = 0
        touching = []
        for src, dst in sorted(emitted):
            if bits := support[dst]:
                touching.append((src, dst, bits))
                hit |= bits
        if mask & CHANGED:
            changed_emitting += bool(emitted)
            changed_touching += bool(hit)
        for ordinal, query in enumerate(queries):
            if hit & (1 << ordinal):
                if mask & DISTINCT:
                    query['via_distinct_binding'] = True
                if mask & CHANGED:
                    query['via_changed_binding'] = True
        if not mask & DISTINCT:
            continue
        row = {**sample, 'project_id': project,
               'traversable_targets': sorted({trace.states[dst][0] for _, dst in emitted}),
               'vf_path_targets': sorted({trace.states[dst][0] for _, dst, _ in touching}),
               'queries_on_vf_route': [q['record_id'] for i, q in enumerate(queries) if hit & (1 << i)]}
        if touching:
            src, dst, bits = touching[0]
            query_index = (bits & -bits).bit_length() - 1
            state = trace.states[src]
            prefix = replay.path_to(parents, {state[0]: state}, {state[0]})['states']
            row['example_route'] = {'record_id': queries[query_index]['record_id'], 'prefix': prefix,
                                    'suffix': trace.route(dst, query_endings[query_index])}
        evidence_rows.append(row)
    totals = {'distinct': len(evidence_rows), 'distinct_with_bound_edge': sum(bool(r['traversable_targets']) for r in evidence_rows),
              'distinct_on_vf_route': sum(bool(r['vf_path_targets']) for r in evidence_rows),
              'changed': sum(bool(mask & CHANGED) for mask, _, _ in sites.values()),
              'changed_with_bound_edge': changed_emitting, 'changed_on_vf_route': changed_touching}
    return project, totals, evidence_rows, queries


def run(out, workers):
    canary_result = canary()
    experiment_plan = pair.read(ablation.OUT / 'plan.json')
    pair.check(Path(ablation.__file__), experiment_plan['source_sha256'])
    pair.check(ablation.REFERENCE / 'prediction_receipt.json', experiment_plan['reference_receipt_sha256'])
    baseline = pair.read(replay.REPLAY / 'summary.json')
    selection_path = pair.check(replay.REPLAY / 'selection.json', baseline['selection_sha256'])
    plan = pair.read(pair.check(replay.REPLAY / 'plan.json', pair.read(selection_path)['plan_sha256']))
    ledger_path = pair.check(replay.REPLAY / 'accounting_873.csv', experiment_plan['saved_query_ledger_sha256'])
    with ledger_path.open(encoding='utf-8', newline='') as stream:
        ledger = [row['record_id'] for row in csv.DictReader(stream) if row['input_status'] == 'EXECUTED']
    manifests = {folder: pair.read(pair.check(folder / 'summary.json', plan['input_sha256'][
        f'{folder.name}/summary.json']))['projects'] for folder in (replay.CONTEXT, replay.FALLBACK, replay.EXPANSION)}
    receipts = pair.read(ablation.OUT / 'prediction_receipt.json')
    require(receipts.keys() == baseline['projects'].keys() and len(ledger) == len(set(ledger)) == 810,
            'Frozen RQ1 cohort differs')
    totals, sites, queries, per_project = Counter(), {}, {}, {}
    with ProcessPoolExecutor(max_workers=workers) as pool:
        jobs = [pool.submit(project_audit, project, ablation.OUT / 'projects' / f'{project}.json', digest,
                            {folder: manifest[project] for folder, manifest in manifests.items()})
                for project, digest in receipts.items()]
        for job in as_completed(jobs):
            project, counts, site_rows, query_rows = job.result()
            totals.update(counts)
            sites[project] = site_rows
            per_project[project] = counts
            for row in query_rows:
                require(row['record_id'] not in queries, f'Duplicate query in {project}')
                queries[row['record_id']] = row
            print(project, counts, flush=True)
    require(queries.keys() == set(ledger) and totals['distinct'] == 89 and totals['changed'] == 10908,
            'RQ1 callsite or query accounting differs')
    query_totals = Counter(row['graph'] for row in queries.values())
    require(query_totals == {'Reachable': 575, 'Unreachable': 213, 'UNKNOWN': 22},
            'RQ1 graph result totals differ')
    for row in queries.values():
        for group in ('distinct', 'changed'):
            if row['graph'] == 'Reachable' and not row[f'without_{group}_bindings']:
                require(row.get(f'via_{group}_binding'), f'Path cut lacks a matching edge: {row}')
    out.mkdir(parents=True, exist_ok=False)
    pair.write(out / 'sites.json', [row for project in sorted(sites) for row in sites[project]])
    pair.write(out / 'queries.json', [queries[rid] for rid in ledger])
    pair.write(out / 'summary.json', {'sites': dict(totals), 'queries': dict(query_totals),
               'via_distinct_binding': sum(r.get('via_distinct_binding', False) for r in queries.values()),
               'via_changed_binding': sum(r.get('via_changed_binding', False) for r in queries.values()),
               'reachable_without_distinct_bindings': sum(r['without_distinct_bindings'] for r in queries.values()),
               'reachable_without_changed_bindings': sum(r['without_changed_bindings'] for r in queries.values()),
               'by_project': per_project, 'canary': canary_result, 'code_sha256': pair.sha(Path(__file__)),
               'ablation_plan_sha256': pair.sha(ablation.OUT / 'plan.json'),
               'ablation_receipt_sha256': pair.sha(ablation.OUT / 'prediction_receipt.json'),
               'frozen_query_ledger_sha256': pair.sha(ledger_path), 'pyflow_invoked': False})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=OUT)
    parser.add_argument('--workers', type=int, default=5)
    parser.add_argument('--canary-only', action='store_true')
    args = parser.parse_args()
    if args.canary_only:
        print(canary())
    else:
        run(args.out.resolve(), args.workers)
