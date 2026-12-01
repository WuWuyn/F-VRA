"""Compare import and inheritance fallback for unbound same-member call edges."""

from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict, deque
from concurrent.futures import ProcessPoolExecutor
import csv
import json
from importlib.util import resolve_name
from pathlib import Path
from time import perf_counter

import compare_verified_stitch_50000_873 as pair
from evaluate_context_filter_50000_873 import (
    BUILTIN, FILTERED, LIMIT_PER_FUNCTION, MEMBER, OUT as CONTEXT, ROOT, Evidence, Filter, path_to, read_gzip,
)
from evaluate_recall_first_stitch_50000_873 import OUT as EXPANSION
from index_vf_frontiers_50000_873 import BATCH, LIMIT, OUT as INDEX, read_base
from review_vf_frontier_batch_50000_873 import pinned_source


OUT = pair.basic.ART / 'receiver_fallback_50000_v1'
PRIORITY = frozenset({'run', '__init__', 'close', 'get'})
MODES = {
    'priority_import': (True, False, PRIORITY),
    'priority_inheritance': (False, True, PRIORITY),
    'priority_combined': (True, True, PRIORITY),
    'all_members_combined': (True, True, None),
}
ARMS = (FILTERED, *MODES)


class ReceiverHints:
    def __init__(self, evidence, overlay):
        self.evidence = evidence
        self.groups = overlay['group_targets']
        self.import_cache, self.module_cache, self.owner_groups = {}, {}, {}
        self.family_groups, self.declaring_classes = {}, {}

    def module_owners(self, module):
        if module not in self.module_cache:
            root = module.partition('.')[0]
            stem = module.replace('.', '/')
            self.module_cache[module] = {owner for owner in self.evidence.owners.get(root, ())
                                         if any(path == stem + '.py' or path.startswith(stem + '/')
                                                for path in self.evidence.sources.hashes[owner])}
        return self.module_cache[module]

    def imports(self, owner, scope):
        module = scope.module
        key = owner, module.path
        if key not in self.import_cache:
            package = module.name if module.path.endswith('/__init__.py') else module.name.rpartition('.')[0]
            modules = set()
            for item in ast.walk(module.tree):
                if isinstance(item, ast.Import):
                    modules.update(alias.name for alias in item.names)
                elif isinstance(item, ast.ImportFrom):
                    name = item.module or ''
                    if item.level:
                        try:
                            name = resolve_name('.' * item.level + name, package)
                        except ImportError:
                            continue
                    if name:
                        modules.add(name)
            relevant = {p for mod in modules for p in self.module_owners(mod)} | {owner}
            self.import_cache[key] = frozenset(relevant)
        return self.import_cache[key]

    def family(self, owner, scope, expr):
        # Lexical self/cls and super preserve nominal class information when the
        # concrete receiver binding was unavailable at this entry.
        if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name) and expr.func.id == 'super':
            if (scope.cls and not expr.args and not expr.keywords and 'super' not in scope.local
                    and 'super' not in scope.module.bindings):
                return scope.cls, True
        if not isinstance(expr, ast.Name) or scope.writes[expr.id]:
            return None
        if scope.cls and scope.positional and expr.id == scope.positional[0] and expr.id in {'self', 'cls'}:
            return scope.cls, False
        args = (*scope.fn.args.posonlyargs, *scope.fn.args.args, *scope.fn.args.kwonlyargs)
        for arg in args:
            if arg.arg != expr.id or not isinstance(arg.annotation, (ast.Name, ast.Attribute)):
                continue
            if ref := scope.module.resolve(arg.annotation):
                if declaration := self.evidence.classes(owner, ref):
                    # Require a resolved nominal lineage. Structural protocols and
                    # unresolved bases leave the receiver family open.
                    if self.evidence.mro(declaration[0]) and not self.is_structural(declaration[0]):
                        return declaration[0], False
        return None

    def is_structural(self, cls):
        lineage = self.evidence.mro(cls) or ()
        return any(item.partition('|')[2] in {'typing.Protocol', 'typing_extensions.Protocol'} for item in lineage)

    def declaring_class(self, candidate):
        if candidate not in self.declaring_classes:
            owner, _, symbol = candidate.partition('|')
            declaration = self.evidence.classes(owner, symbol.rpartition('.')[0])
            function = self.evidence.bodies.definition(candidate)
            self.declaring_classes[candidate] = (declaration[0] if declaration and function
                                                 and function[3] in declaration[2].body else None)
        return self.declaring_classes[candidate]

    def by_family(self, group, family):
        key = group, family
        if key not in self.family_groups:
            receiver, super_only = family
            lineage = self.evidence.mro(receiver)
            if lineage is None or self.is_structural(receiver):
                self.family_groups[key] = None
            else:
                ancestors = set(lineage[1:] if super_only else lineage)
                result = []
                for candidate in self.groups[group]:
                    declaring = self.declaring_class(candidate)
                    if not declaring:
                        continue  # No class receiver evidence for a free/nested helper.
                    if declaring in ancestors:
                        result.append(candidate)
                    elif not super_only:
                        child = self.evidence.mro(declaring)
                        # Some nominal classes have open bases. Keep those alternatives.
                        if child is None or receiver in child:
                            result.append(candidate)
                self.family_groups[key] = tuple(result)
        return self.family_groups[key]

    def by_owner(self, group, owners):
        key = group, owners
        if key not in self.owner_groups:
            self.owner_groups[key] = tuple(t for t in self.groups[group] if t.partition('|')[0] in owners)
        return self.owner_groups[key]


class ScopedFilter(Filter):
    def __init__(self, graph, overlay, evidence, hints, mode):
        super().__init__(graph, overlay, evidence)
        self.hints = hints
        self.use_imports, self.use_family, self.methods = MODES[mode]

    def fallback(self, caller, scope, call, group):
        if (call is None or not isinstance(call.func, ast.Attribute)
                or (self.methods is not None and call.func.attr not in self.methods)):
            return None
        owner = caller.partition('|')[0]
        family = self.hints.family(owner, scope, call.func.value) if self.use_family else None
        targets = self.hints.by_family(group, family) if family else None
        if targets is not None:
            return 'NOMINAL_RECEIVER_FAMILY', targets, family
        if self.use_imports:
            owners = self.hints.imports(owner, scope)
            return 'IMPORT_VISIBLE_OWNERS', self.hints.by_owner(group, owners), owners
        return None

    def walk(self):
        parents = {(root, ROOT): None for root in self.graph['roots']}
        queue = deque(parents)
        endpoints = {root: (root, ROOT) for root in self.graph['roots']}
        contexts, used_groups = defaultdict(set), set()

        def step(previous, target, edge, context):
            if context and len(contexts[target]) >= LIMIT_PER_FUNCTION and context not in contexts[target]:
                self.counts['CONTEXT_LIMIT_FALLBACK'] += 1
                context = ROOT
            state = target, context
            if state not in parents:
                parents[state] = previous, edge
                contexts[target].add(context)
                endpoints.setdefault(target, state)
                queue.append(state)

        while queue:
            prev = queue.popleft()
            caller, context = prev
            env, scope = dict(context), self.evidence.scope(caller)
            for outgoing in (self.native[caller], self.direct[caller]):
                for target, edge in outgoing.items():
                    call = self.site(scope, edge)
                    guard = self.guard(caller, scope, env, call)
                    if not self.conflict(edge, guard):
                        step(prev, target, edge, self.child(caller, scope, env, call, target, guard))
            for group, sites in self.overlay['outgoing'].get(caller, {}).get('groups', {}).items():
                if not group.startswith(MEMBER):
                    continue
                all_targets = self.overlay['group_targets'][group]
                for site in sites:
                    call = self.site(scope, site)
                    guard = self.guard(caller, scope, env, call)
                    exact = guard is not None and guard[0] != 'QUALIFIED_FUNCTION'
                    hint = None if exact else self.fallback(caller, scope, call, group)
                    if exact:
                        targets = self.members_in(group, guard[1])
                    else:
                        # Every destination in this group gets the same unknown
                        # actuals. Visit a fallback group/partition only once.
                        key = (group, hint[0], hint[2]) if hint else (group, None, None)
                        if hint:
                            self.counts[f'{hint[0]}:{group.removeprefix(MEMBER)}:sites'] += 1
                        if key in used_groups:
                            continue
                        used_groups.add(key)
                        targets = hint[1] if hint else all_targets
                    for target in targets:
                        candidate = {**site, 'origin': group, 'callee_node': target, 'possible_targets_complete': False}
                        if exact:
                            candidate['guard'] = guard
                        if hint:
                            candidate['fallback'] = {'rule': hint[0], 'evidence': sorted(hint[2]) if isinstance(hint[2], frozenset) else hint[2]}
                        child = self.child(caller, scope, env, call, target, guard) if exact else ROOT
                        step(prev, target, candidate, child)
        return parents, endpoints

    def inspect_prior(self, witness):
        if not witness:
            return None
        for index, ((caller, binding), edge) in enumerate(zip(witness['states'], witness['edges'])):
            group = edge.get('origin', '')
            if not group.startswith(MEMBER) or 'guard' in edge:
                continue
            scope = self.evidence.scope(caller)
            call = self.site(scope, edge)
            hint = self.fallback(caller, scope, call, group)
            if hint and edge['callee_node'] not in hint[1]:
                provenance = sorted(hint[2]) if isinstance(hint[2], frozenset) else hint[2]
                return {'edge_index': index, 'rule': hint[0], 'evidence': provenance,
                        'retained_candidates': len(hint[1]), 'edge': edge}
        return None


def project_run(project, prior_sha, expanded_sha, out):
    start = perf_counter()
    prior_path = CONTEXT / 'projects' / f'{project}.json'
    previous = pair.read(pair.check(prior_path, prior_sha))
    expanded_path = EXPANSION / 'projects' / prior_path.name
    expanded = pair.read(pair.check(expanded_path, expanded_sha))
    if previous['baseline_sha256'] != expanded_sha:
        raise ValueError(f'CONTEXT_BASELINE_DRIFT:{project}')
    overlay = read_gzip(expanded_path.with_suffix('.overlay.json.gz'), expanded['overlay_sha256'])
    receipt, graph = read_base(project)
    if receipt['graph_sha256'] != expanded['baseline_graph_sha256'] or graph['roots'] != overlay['roots']:
        raise ValueError(f'INPUT_GRAPH_DRIFT:{project}')
    index = read_gzip(INDEX / 'projects' / f'{project}.index.json.gz', expanded['source_index_sha256'])
    evidence = Evidence(pinned_source(project, receipt), index)
    hints = ReceiverHints(evidence, overlay)
    targets = {row['record_id']: set(row['targets']) for row in expanded['records']}
    rows = [{'record_id': row['record_id'], 'project_id': project, 'stage': row['stage'],
             FILTERED: row[FILTERED]} for row in previous['records']]
    counts = {}
    for arm in MODES:
        model = ScopedFilter(graph, overlay, evidence, hints, arm)
        parents, endpoints = model.walk()
        for source, row in zip(previous['records'], rows, strict=True):
            vf = targets[row['record_id']]
            before = row[FILTERED]['graph']
            result = 'UNKNOWN' if before == 'UNKNOWN' else 'Reachable' if vf & endpoints.keys() else 'Unreachable'
            if result == 'Reachable' and before != 'Reachable':
                raise ValueError(f'FALLBACK_CREATED_PATH:{arm}:{row["record_id"]}')
            hit = model.inspect_prior(source['retained_witness'])
            if before == 'Reachable' and result == 'Unreachable' and hit is None:
                raise ValueError(f'PATH_LOST_WITHOUT_FALLBACK_REJECTION:{arm}:{row["record_id"]}')
            row[arm] = {'graph': result, 'first_blocked_edge': hit,
                        'witness': path_to(parents, endpoints, vf) if result == 'Reachable' else None}
        counts[arm] = dict(model.counts)
    report = {'project_id': project, 'input_sha256': prior_sha, 'counts': counts, 'records': rows,
              'seconds': perf_counter() - start}
    pair.write(out / 'projects' / prior_path.name, report)
    pair.basic.progress(project=project, queries=len(rows), seconds=report['seconds'],
                        path_removed={arm: sum(row[FILTERED]['graph'] == 'Reachable' and row[arm]['graph'] == 'Unreachable'
                                               for row in rows) for arm in MODES})
    return report


def disposition(row, arm):
    if row[arm]['graph'] == 'Unreachable':
        return 'PATHS_PRUNED'
    return 'ALTERNATIVE_PATH_REMAINS' if row[arm]['first_blocked_edge'] else 'PRIOR_PATH_SURVIVES'


def main():
    start = perf_counter()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=OUT)
    parser.add_argument('--workers', type=int, default=6)
    args = parser.parse_args()
    out = args.out.resolve()
    context_path = CONTEXT / 'summary.json'
    context = pair.read(context_path)
    expanded = pair.read(pair.check(EXPANSION / 'summary.json', context['baseline_sha256']))
    if (context['max_iterations'] != LIMIT or context['pyflow_invoked']
            or context['metrics']['pooled'][FILTERED]['FP'] != 481 or context['projects'].keys() != expanded['projects'].keys()):
        raise ValueError('CONTEXT_PROTOCOL_DRIFT')
    plan = pair.read(pair.check(BATCH / 'plan.json', expanded['baseline_plan_sha256']))
    (out / 'projects').mkdir(parents=True, exist_ok=True)
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        jobs = [pool.submit(project_run, project, digest, expanded['projects'][project], out)
                for project, digest in context['projects'].items()]
        projects = [job.result() for job in jobs]
    # Join reference labels after the four graph predictions have been sealed.
    benchmark = {r['record_id']: r for r in pair.basic.b1.rows(pair.check(pair.BENCHMARK, plan['benchmark_sha256']))}
    rows = {row['record_id']: {**row, 'label': 'Reachable' if benchmark[row['record_id']]['ground_truth']['reachable'] == 'true' else 'Unreachable'}
            for project in projects for row in project['records']}
    cohorts = {'pooled': list(rows.values()), **{stage: [row for row in rows.values() if row['stage'] == stage]
                                               for stage in plan['stages']}}
    metrics = {stage: {arm: pair.score(group, arm, 'graph') for arm in ARMS} for stage, group in cohorts.items()}
    if metrics['pooled'][FILTERED] != context['metrics']['pooled'][FILTERED] or len(rows) != 810 or len(benchmark) != 873:
        raise ValueError('PAIRED_METRIC_DRIFT')
    false_positives = [row for row in rows.values() if row['label'] == 'Unreachable' and row[FILTERED]['graph'] == 'Reachable']
    audit_path = out / 'false_positive_audit.jsonl'
    with audit_path.open('w', encoding='utf-8') as stream:
        for row in false_positives:
            stream.write(json.dumps({**row, 'dispositions': {arm: disposition(row, arm) for arm in MODES}}, sort_keys=True) + '\n')
    with (CONTEXT / 'accounting_873.csv').open(encoding='utf-8', newline='') as stream:
        ledger = list(csv.DictReader(stream))
    if len(ledger) != len(benchmark) or {row['record_id'] for row in ledger} != benchmark.keys():
        raise ValueError('CANONICAL_ACCOUNTING_DRIFT')
    with (out / 'accounting_873.csv').open('w', encoding='utf-8', newline='') as stream:
        fields = ['record_id', 'project_id', 'work_queue', 'input_status', 'benchmark_label', *ARMS]
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for entry in ledger:
            row = rows.get(entry['record_id'])
            writer.writerow({key: entry[key] for key in fields[:5]} |
                            {arm: row[arm]['graph'] if row else 'NOT_IN_REPLAY' for arm in ARMS})
    report = {'metrics': metrics, 'context_sha256': pair.sha(context_path), 'code_sha256': pair.sha(Path(__file__)),
              'max_iterations': LIMIT, 'pyflow_invoked': False, 'canonical_ids': len(benchmark), 'scope': 'graph_predictions',
              'priority_members': sorted(PRIORITY), 'reference': 'canonical_benchmark_annotations',
              'false_positive_audit_sha256': pair.sha(audit_path),
              'false_positive_dispositions': {arm: Counter(disposition(row, arm) for row in false_positives) for arm in MODES},
              'first_rejected_members': {arm: Counter(row[arm]['first_blocked_edge']['edge']['origin'].removeprefix(MEMBER)
                                                     for row in false_positives if row[arm]['first_blocked_edge']) for arm in MODES},
              'projects': {p['project_id']: pair.sha(out / 'projects' / f"{p['project_id']}.json") for p in projects},
              'seconds': perf_counter() - start}
    pair.write(out / 'summary.json', report)
    pair.basic.progress(output=str(out), metrics=metrics['pooled'], dispositions=report['false_positive_dispositions'],
                        seconds=report['seconds'])


if __name__ == '__main__':
    main()
