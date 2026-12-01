"""Select an alert-priority policy at a fixed recall floor using a project holdout."""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
import csv
from hashlib import sha256
from pathlib import Path
from time import perf_counter

import compare_verified_stitch_50000_873 as pair
from evaluate_receiver_fallback_50000_873 import (
    CONTEXT, EXPANSION, FILTERED, INDEX, MEMBER, OUT as FALLBACK, PRIORITY, Evidence, ReceiverHints, ScopedFilter,
    read_base, read_gzip,
)
from index_vf_frontiers_50000_873 import BATCH, LIMIT
from review_vf_frontier_batch_50000_873 import pinned_source


OUT = pair.basic.ART / 'alert_triage_50000_v1'
RECALL_PERCENT = 84
HOLDOUT_SALT = 'pyshare-alert-triage-v1'
HOLDOUT_PROJECT_COUNT = 5
EXISTING = ('member_expansion', FILTERED, 'priority_import', 'priority_combined', 'all_members_combined',
            'open_callback_expansion')
# Minimum candidate group sizes are fixed before predictions are compared to labels.
POLICIES = {
    'imports_close': (['close'], 0, False),
    'imports_get': (['get'], 0, False),
    'imports_get_close': (['close', 'get'], 0, False),
    'imports_priority_keep_nonempty': (sorted(PRIORITY), 0, True),
    'imports_priority_fanout_128': (sorted(PRIORITY), 128, True),
    'imports_all_fanout_512': (None, 512, True),
}
ARMS = (*EXISTING, *POLICIES)


class ImportPolicy(ScopedFilter):
    def __init__(self, graph, overlay, evidence, hints, parameters):
        super().__init__(graph, overlay, evidence, hints, 'priority_import')
        members, self.minimum, self.keep_nonempty = parameters
        self.methods = frozenset(members) if members is not None else None

    def fallback(self, caller, scope, call, group):
        if len(self.overlay['group_targets'][group]) < self.minimum:
            return None
        permitted = super().fallback(caller, scope, call, group)
        if permitted and self.keep_nonempty and not permitted[1]:
            return None
        return permitted


def load_inputs(project, sources):
    filename = project + '.json'
    by_run = {}
    for folder, digest in sources.items():
        by_run[folder] = pair.read(pair.check(folder / 'projects' / filename, digest))
    context, fallback, expanded = (by_run[folder] for folder in (CONTEXT, FALLBACK, EXPANSION))
    if context['baseline_sha256'] != sources[EXPANSION] or fallback['input_sha256'] != sources[CONTEXT]:
        raise ValueError(f'PROJECTION_RECEIPT_DRIFT:{project}')
    receipt, graph = read_base(project)
    if receipt['graph_sha256'] != expanded['baseline_graph_sha256']:
        raise ValueError(f'GRAPH_DRIFT:{project}')
    overlay = read_gzip(EXPANSION / 'projects' / (project + '.overlay.json.gz'), expanded['overlay_sha256'])
    if overlay['roots'] != graph['roots']:
        raise ValueError(f'ROOT_DRIFT:{project}')
    index = read_gzip(INDEX / 'projects' / (project + '.index.json.gz'), expanded['source_index_sha256'])
    return receipt, graph, overlay, index, context['records'], fallback['records'], expanded['records']


def project_run(project, inputs, policies, out):
    started = perf_counter()
    receipt, graph, overlay, index, context, fallback, expanded = load_inputs(project, inputs)
    context = {row['record_id']: row for row in context}
    fallback = {row['record_id']: row for row in fallback}
    expected = {row['record_id'] for row in expanded}
    if context.keys() != expected or fallback.keys() != expected:
        raise ValueError(f'QUERY_SET_DRIFT:{project}')
    rows = []
    for item in expanded:
        rid = item['record_id']
        row = {'record_id': rid, 'project_id': project, 'stage': item['stage'],
               'input_gap_reasons': item['input_gap_reasons']}
        for arm in EXISTING:
            row[arm] = (context[rid][arm] if arm in context[rid] else
                        fallback[rid][arm] if arm in fallback[rid] else item[arm])
            row[arm] = {'graph': row[arm]['graph']}
        if len({row[arm]['graph'] == 'UNKNOWN' for arm in EXISTING}) != 1:
            raise ValueError(f'UNPAIRED_UNKNOWN_MASK:{rid}')
        rows.append(row)
    evidence = Evidence(pinned_source(project, receipt), index)
    hints = ReceiverHints(evidence, overlay)
    guard_cache = {}
    counts = {}
    for arm, parameters in policies.items():
        model = ImportPolicy(graph, overlay, evidence, hints, parameters)
        model.guard_cache = guard_cache
        _, endpoints = model.walk()
        for prior, row in zip(expanded, rows, strict=True):
            old = row[FILTERED]['graph']
            hit = any(target in endpoints for target in prior['targets'])
            value = 'UNKNOWN' if old == 'UNKNOWN' else ('Reachable' if hit else 'Unreachable')
            if value == 'Reachable' and old != 'Reachable':
                raise ValueError(f'FILTER_CREATED_PATH:{project}:{arm}:{row["record_id"]}')
            row[arm] = {'graph': value}
        counts[arm] = dict(model.counts)
    report = {'project_id': project, 'inputs': {folder.name: digest for folder, digest in inputs.items()},
              'records': rows, 'guard_counts': counts}
    pair.write(out / 'projects' / (project + '.json'), report)
    pair.basic.progress(project=project, queries=len(rows), seconds=perf_counter() - started,
                        graph_positives={arm: sum(row[arm]['graph'] == 'Reachable' for row in rows) for arm in policies})
    return report


def freeze_plan(out, batch, input_paths, projects):
    # The complete-package stratum was used in earlier development controls.
    # Select project IDs only from the open stratum using a published hash rule.
    ranked = sorted(batch['stages']['open'], key=lambda pid: sha256(f'{HOLDOUT_SALT}|{pid}'.encode()).digest())
    holdout = ranked[:HOLDOUT_PROJECT_COUNT]
    freeze = {'code_sha256': pair.sha(Path(__file__)), 'max_iterations': LIMIT, 'pyflow_invoked': False,
              'input_sha256': {path.parent.name + '/' + path.name: pair.sha(path) for path in input_paths},
              'benchmark_sha256': batch['benchmark_sha256'], 'recall_percent': RECALL_PERCENT,
              'objective': 'minimize_predicted_reachable_plus_unknown_subject_to_binary_recall_floor',
              'holdout_rule': {'stratum': 'open', 'count': HOLDOUT_PROJECT_COUNT, 'salt': HOLDOUT_SALT,
                               'rank': 'ascending_sha256(salt|project_id)'},
              'holdout_projects': holdout, 'development_projects': sorted(set(projects) - set(holdout)),
              'existing_arms': list(EXISTING), 'new_policies': POLICIES}
    pair.basic.b1.write_once(out / 'plan.json', pair.basic.campaign.encoded(freeze).decode())
    return freeze


def labeled(rows, benchmark_path):
    selected = {row['record_id']: row for row in rows}
    result = []
    for record in pair.basic.b1.rows(benchmark_path):
        rid = record['record_id']
        if rid not in selected:
            continue
        label = record['ground_truth']['reachable']
        if label not in {'true', 'false'}:
            raise ValueError(f'UNSUPPORTED_REFERENCE_LABEL:{rid}')
        result.append({**selected[rid], 'label': 'Reachable' if label == 'true' else 'Unreachable'})
    if len(result) != len(selected):
        raise ValueError('MISSING_REFERENCE_LABELS')
    return result


def metrics(rows):
    result = {}
    for arm in ARMS:
        item = pair.score(rows, arm, 'graph')
        unknown = item['unknown_positive'] + item['unknown_negative']
        prioritized = item['TP'] + item['FP']
        meets = bool(item['TP'] + item['FN'] and 100 * item['TP'] >= RECALL_PERCENT * (item['TP'] + item['FN']))
        result[arm] = {**item, 'unknown': unknown, 'priority_alerts': prioritized, 'review_queue_with_unknown': prioritized + unknown,
                       'low_priority_alerts': item['TN'] + item['FN'], 'recall_floor_met': meets}
    return result


def winner(scores):
    eligible = [name for name, result in scores.items() if result['recall_floor_met']]
    return min(eligible, key=lambda name: (scores[name]['review_queue_with_unknown'], scores[name]['FN'], name)) if eligible else None


def run(out, workers):
    started = perf_counter()
    context_path, fallback_path, expansion_path = (folder / 'summary.json' for folder in (CONTEXT, FALLBACK, EXPANSION))
    context = pair.read(context_path)
    fallback = pair.read(fallback_path)
    expansion = pair.read(pair.check(expansion_path, context['baseline_sha256']))
    pair.check(context_path, fallback['context_sha256'])
    pair.check(Path(__file__).with_name('evaluate_context_filter_50000_873.py'), context['code_sha256'])
    pair.check(Path(__file__).with_name('evaluate_receiver_fallback_50000_873.py'), fallback['code_sha256'])
    batch_path = pair.check(BATCH / 'plan.json', expansion['baseline_plan_sha256'])
    batch = pair.read(batch_path)
    if any(item['max_iterations'] != LIMIT or item['pyflow_invoked'] for item in (context, fallback, expansion, batch)):
        raise ValueError('FACT_BUDGET_DRIFT')
    projects = context['projects']
    if projects.keys() != fallback['projects'].keys() or projects.keys() != expansion['projects'].keys():
        raise ValueError('PROJECT_SET_DRIFT')
    (out / 'projects').mkdir(parents=True, exist_ok=True)
    plan = freeze_plan(out, batch, (context_path, fallback_path, expansion_path, batch_path), projects)
    pair.basic.progress(action='PLAN_FROZEN', holdout_projects=plan['holdout_projects'], recall_percent=RECALL_PERCENT)
    holdout = set(plan['holdout_projects'])
    completed = {}
    with ProcessPoolExecutor(max_workers=workers) as pool:
        jobs = {pool.submit(project_run, project, {CONTEXT: context['projects'][project],
                                                  FALLBACK: fallback['projects'][project],
                                                  EXPANSION: expansion['projects'][project]},
                            POLICIES, out): project for project in projects}
        for job in as_completed(jobs):
            completed[jobs[job]] = job.result()
    predictions = [row for pid in sorted(completed) for row in completed[pid]['records']]
    if len(predictions) != 810 or len({row['record_id'] for row in predictions}) != 810:
        raise ValueError('EVALUATION_POPULATION_DRIFT')
    project_sha256 = {pid: pair.sha(out / 'projects' / (pid + '.json')) for pid in sorted(projects)}
    benchmark_path = pair.check(pair.BENCHMARK, plan['benchmark_sha256'])
    dev = labeled([row for row in predictions if row['project_id'] not in holdout], benchmark_path)
    dev_scores = metrics(dev)
    selected = winner(dev_scores)
    selection = {'plan_sha256': pair.sha(out / 'plan.json'), 'development_metrics': dev_scores, 'selected_policy': selected,
                 'development_receipts': {pid: digest for pid, digest in project_sha256.items() if pid not in holdout},
                 'holdout_predictions_sealed': {pid: digest for pid, digest in project_sha256.items() if pid in holdout}}
    pair.basic.b1.write_once(out / 'selection.json', pair.basic.campaign.encoded(selection).decode())
    pair.basic.progress(action='POLICY_SELECTED_ON_DEVELOPMENT', policy=selected)
    # The held-out reference labels enter only after the selection is written.
    test = labeled([row for row in predictions if row['project_id'] in holdout], benchmark_path)
    test_scores, pooled = metrics(test), metrics([*dev, *test])
    chosen_by_id = {row['record_id']: row for row in [*dev, *test]}
    with (FALLBACK / 'accounting_873.csv').open(encoding='utf-8', newline='') as stream:
        ledger = list(csv.DictReader(stream))
    if len(ledger) != 873 or len({row['record_id'] for row in ledger}) != 873:
        raise ValueError('CANONICAL_LEDGER_DRIFT')
    with (out / 'accounting_873.csv').open('w', encoding='utf-8', newline='') as stream:
        fields = ['record_id', 'project_id', 'work_queue', 'input_status', 'benchmark_label', 'partition', *ARMS]
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for entry in ledger:
            row = chosen_by_id.get(entry['record_id'])
            partition = ('holdout' if entry['project_id'] in holdout else 'development') if row else 'outside_replay'
            writer.writerow({key: entry[key] for key in fields[:5]} | {'partition': partition} |
                            {arm: row[arm]['graph'] if row else 'NOT_IN_REPLAY' for arm in ARMS})
    selected_meets_holdout = test_scores[selected]['recall_floor_met'] if selected else False
    report = {'selected_policy': selected, 'selected_policy_meets_holdout_floor': selected_meets_holdout,
              'retrospective_pooled_winner': winner(pooled), 'recall_percent': RECALL_PERCENT,
              'max_iterations': LIMIT, 'pyflow_invoked': False, 'scope': 'graph_alert_prioritization',
              'context_source': 'pinned AST actuals and formal bindings with context-specific traversal',
              'internal_project_holdout': plan['holdout_projects'], 'selection_sha256': pair.sha(out / 'selection.json'),
              'metrics': {'development': dev_scores, 'holdout': test_scores, 'pooled': pooled},
              'unknown_reasons': Counter(reason for row in predictions for reason in row['input_gap_reasons']),
              'projects': project_sha256, 'accounting_sha256': pair.sha(out / 'accounting_873.csv'),
              'seconds': perf_counter() - started}
    pair.write(out / 'summary.json', report)
    pair.basic.progress(action='DONE', selected=selected, holdout_floor_met=selected_meets_holdout,
                        pooled_winner=report['retrospective_pooled_winner'], seconds=report['seconds'], output=str(out))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=OUT)
    parser.add_argument('--workers', type=int, default=6)
    args = parser.parse_args()
    run(args.out.resolve(), args.workers)


if __name__ == '__main__':
    main()
