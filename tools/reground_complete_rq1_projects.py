"""Reground saved RQ1 targets and paths on the converged project subset."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
import csv
from functools import cache
import gzip
import json
from pathlib import Path

from audit_b1_witnesses_873 import replay_edge
from audit_rq1_selected_import import POLICY, REPLAY
from audit_vf_frontiers_50000_873 import static_reference
from audit_vf_negative_closure_50000_873 import verify_anchor
from evaluate_context_bound_rq1_50000 import (
    CONTEXT, EXPANSION, FALLBACK, Evidence, PreviousWithoutFallback, ReceiverHints, load_inputs, pair, path_to,
)
from index_vf_frontiers_50000_873 import BATCH, LIMIT
from review_vf_frontier_batch_50000_873 import reviewed_repairs


OUT = pair.basic.ART / 'rq1_complete_project_reground_50000_v1'
PREFLIGHT = pair.basic.ART / 'declarative_di_binding_50000_v1/full_preflight.json'
VF = pair.basic.b1.VF


def require(condition, issue):
    if not condition:
        raise ValueError(issue)


def indexed(rows):
    by_id = {}
    for row in rows:
        record_id = row['record_id']
        require(record_id not in by_id, f'Duplicate record ID: {record_id}')
        by_id[record_id] = row
    return by_id


def ground_targets(sources, target):
    owner = pair.package_owner(target['distribution'], target['installed_version'])
    anchors = []
    for entry in target['target_set']:
        source = entry['source_identity']
        if owner not in sources.roots:
            disposition = 'PACKAGE_FACT_SOURCE_UNAVAILABLE'
        elif not verify_anchor(sources, owner, source):
            disposition = 'SOURCE_DEFINITION_UNVERIFIED'
        else:
            _, _, function = sources.definition(owner, source['symbol'])
            first_line = min([function.lineno, *(x.lineno for x in function.decorator_list)])
            disposition = ('SOURCE_ANCHOR_MATCHED' if first_line <= source['line'] <= function.end_lineno
                           else 'ANCHOR_LINE_OUTSIDE_DEFINITION')
        anchors.append({**source, 'node': pair.node(owner, source['symbol']), 'disposition': disposition})
    return anchors


def witness_audit(sources, raw_paths, app_path, app, di_edges, roots):
    root_facts = {pair.node('application', row['root_symbol']): row for row in app['root_runs']}

    @cache
    def application_raw(root):
        fact = root_facts[root]
        return pair.read(pair.check(app_path.parent / fact['fact_path'], fact['fact_sha256']))['raw']

    @cache
    def package_raw(owner):
        return pair.read(raw_paths[owner])

    def audit(path, ends):
        if not path:
            return None
        current = root = path['root_node']
        require(root in roots, f'Unknown root in witness: {root}')
        checks = []
        for edge in path['edges']:
            require(current == edge['caller_node'], 'Witness chain discontinuity')
            current = edge['callee_node']
            owner = edge['owner']
            pair.check(sources.roots[owner] / edge['source_path'], edge['source_sha256'])
            di = edge.get('edge_id') in di_edges and not edge.get('source_fact_id')
            if di:
                evidence = 'RECOMPOSED_DECLARATIVE_DI_BINDING'
            elif edge.get('source_fact_id'):
                origins = [root, *(other for other in root_facts if other != root)] if owner == 'application' else [owner]
                if root not in root_facts and owner == 'application':
                    origins = list(root_facts)
                evidence = None
                for origin in origins:
                    raw = application_raw(origin) if owner == 'application' else package_raw(origin)
                    try:
                        evidence = replay_edge(edge, raw, sources.roots[owner])
                    except ValueError:
                        continue
                    if owner == 'application' and origin != root:
                        evidence += '_OTHER_ROOT_FACT'
                    break
                evidence = evidence or 'NATIVE_PARENT_FACT_UNVERIFIED'
            else:
                caller = edge['caller_node'].split('|', 1)[1]
                callee = edge['callee_node'].split('|', 1)[1]
                checked = static_reference(sources, {**edge, 'caller': caller, 'callee': callee})
                evidence = checked['rule'] if checked else 'TARGET_BINDING_UNVERIFIED'
            checks.append({'caller': edge['caller_node'], 'callee': current, 'source': edge['source_path'],
                           'callsite': edge.get('callsite_id'), 'evidence': evidence})
        require(current in ends, 'Witness reaches an ungrounded VF')
        return {'root': root, 'target': current, 'edges': checks,
                'source_and_fact_checked': all(not row['evidence'].endswith('UNVERIFIED') for row in checks),
                'phase_f': 'NO_ATTESTED_A_TO_E_CHAIN'}

    return audit


def project_run(project, targets, source_inputs, out, repair):
    receipt, old_graph, overlay, index, _, _, expanded = load_inputs(project, source_inputs)
    path = out / 'composition/projects' / f'{project}.json'
    rebuilt = pair.read(path)
    with gzip.open(pair.check(path.with_suffix('.graph.json.gz'), rebuilt['graph_sha256']),
                   'rt', encoding='utf-8') as file:
        graph = json.load(file)
    require(rebuilt['app_receipt_sha256'] == receipt['app_receipt_sha256'] and
            rebuilt['package_bindings'] == receipt['package_bindings'] and graph == old_graph and
            not rebuilt['missing_packages'] and not rebuilt['root_obligations'],
            f'Complete composition differs for {project}')
    sources, raw_paths, app_path, app = pair.contextual.get_frozen_inputs(project, rebuilt)
    require(app['complete'] and all(row['status'] == 'BUILT' for row in app['root_runs']) and
            all(row['status'] == 'BUILT' and row['max_iterations'] == LIMIT
                for row in rebuilt['package_bindings'].values()), f'Graph inputs did not converge for {project}')
    for root in app['root_runs']:
        pair.check(app_path.parent / root['fact_path'], root['fact_sha256'])
    manifest = pair.read(sources.roots['application'].parent / 'manifest.json')
    sources.hashes['application'] = {r['graph_path']: r['sha256'] for r in manifest['source_files']}
    evidence = Evidence(sources, index)
    walker = PreviousWithoutFallback(graph, overlay, evidence, ReceiverHints(evidence, overlay), POLICY)
    parents, endpoints = walker.walk()
    graph_candidates = indexed(rebuilt['findings'])
    expanded_targets = {row['record_id']: set(row['targets']) for row in expanded}
    require(graph_candidates.keys() == expanded_targets.keys(), f'Query identity drift for {project}')
    repairs = reviewed_repairs(project, rebuilt, graph, sources, {project: repair} if repair else {})
    pure_di = set(graph['di_reached_edges']) - {edge['edge_id'] for edge in graph['baseline_reachable_edges']}
    audit = witness_audit(sources, raw_paths, app_path, app, pure_di, set(graph['roots']))
    rows = []
    for target in targets:
        rid = target['record_id']
        anchors = ground_targets(sources, target)
        grounded = {row['node'] for row in anchors if row['disposition'] == 'SOURCE_ANCHOR_MATCHED'}
        selected = grounded.intersection(expanded_targets.get(rid, ()))
        original = graph_candidates.get(rid)
        raw_strict = path_to(parents, endpoints, expanded_targets.get(rid, set())) if original else None
        filtered = path_to(parents, endpoints, selected)
        checks = {}
        if filtered:
            checks['no_unbound_fallback'] = audit(filtered, selected)
        if original and (di_path := original['di']['witness']):
            if (di_path['edges'][-1]['callee_node'] if di_path['edges'] else di_path['root_node']) in selected:
                checks['native_or_di'] = audit(di_path, selected)
        case_paths = [repairs[node] for node in sorted(selected & repairs.keys())]
        reasons = []
        if not selected:
            reasons.append('NO_GROUNDED_VF_IN_GRAPH_QUERY')
        if target['target_set_scope'] == 'UNADJUDICATED_SOURCE_CANDIDATES':
            reasons.append('FULL_VF_TARGET_SET_UNADJUDICATED')
        if target['target_set_scope'] == 'SOURCE_OPERATION_WITH_ADVISORY_RANGE_CONFLICT':
            reasons.append('ADVISORY_RANGE_CONFLICT')
        rows.append({'record_id': rid, 'project_id': project, 'in_comparison_104': bool(original),
                     'target_set_scope': target['target_set_scope'], 'operation_review_status': target['operation_review_status'],
                     'anchors': anchors, 'analyzed_grounded_targets': sorted(selected), 'source_path_checks': checks,
                     'case_guided_paths': case_paths, 'no_unbound_fallback_path_found': bool(raw_strict),
                     'with_grounded_target_path_found': bool(filtered), 'scope_reasons': reasons})
    return project, rows, {'app_roots': len(app['root_runs']), 'packages': len(raw_paths),
                           'app_receipt_sha256': rebuilt['app_receipt_sha256'],
                           'rebuilt_graph_sha256': rebuilt['graph_sha256'],
                           'prior_graph_sha256': receipt['graph_sha256']}


def graph_score(rows, outcome):
    counts = Counter()
    for row in rows:
        status = row[outcome]
        sign = row['label'] == 'true'
        category = ({'Reachable': 'TP', 'Unreachable': 'FN', 'UNKNOWN': 'unknown_positive'} if sign else
                    {'Reachable': 'FP', 'Unreachable': 'TN', 'UNKNOWN': 'unknown_negative'})
        counts[category[status]] += 1
    tp, fp, fn = (counts[key] for key in ('TP', 'FP', 'FN'))
    return {key: counts[key] for key in ('TP', 'FP', 'FN', 'TN', 'unknown_positive', 'unknown_negative')} | {
        'queries': len(rows), 'precision': tp / (tp + fp) if tp + fp else None,
        'recall': tp / (tp + fn) if tp + fn else None,
        'f1': 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None}


def run(out, workers):
    plan_path = out / 'composition/plan.json'
    batch_plan = pair.read(plan_path)
    require(batch_plan == pair.read(BATCH / 'plan.json') and batch_plan['max_iterations'] == LIMIT,
            'Complete stage composition plan drift')
    preflight = pair.read(pair.check(PREFLIGHT, batch_plan['input_sha256'][PREFLIGHT.relative_to(pair.BASE).as_posix()]))
    projects = batch_plan['stages']['complete']
    require(not pair.read(out / 'composition/complete.json')['errors'], 'Recomposition failed')
    all_targets = indexed(pair.basic.b1.rows(pair.check(VF, preflight['vf_ledger_sha256'])))
    require(len(all_targets) == 873 and len(preflight['projects']) == 28 and len(projects) == 10,
            'Frozen population differs')
    by_project = defaultdict(list)
    dispositions = {}
    for project, entry in preflight['projects'].items():
        reasons = []
        old = BATCH / 'projects' / f'{project}.json'
        if not entry['app_50000_receipt_ready']:
            reasons.append('APPLICATION_RECEIPT_UNAVAILABLE')
        if entry['dependency_obligations']:
            reasons.append('DEPENDENCY_INPUT_OBLIGATION')
        if old.exists():
            receipt = pair.read(old)
            if receipt['missing_packages']:
                reasons.append('MISSING_DEMANDED_PACKAGE_FACTS')
            if any(p['status'] != 'BUILT' for p in receipt['package_bindings'].values()):
                reasons.append('DEMANDED_PACKAGE_NONCONVERGED')
            if receipt['root_obligations']:
                reasons.append('ROOT_OBLIGATION')
        else:
            reasons.append('NO_RQ1_COMPOSED_GRAPH')
        require((not reasons) == (project in projects), f'Build scope drift for {project}: {reasons}')
        dispositions[project] = {'included': not reasons, 'reasons': reasons, 'canonical_records': entry['queries']}
    for target in all_targets.values():
        by_project[target['project_id']].append(target)
    replay = pair.read(REPLAY / 'summary.json')
    selection = pair.read(pair.check(REPLAY / 'selection.json', replay['selection_sha256']))
    rq1 = pair.read(pair.check(REPLAY / 'plan.json', selection['plan_sha256']))
    manifests = {folder: pair.read(pair.check(folder / 'summary.json', rq1['input_sha256'][
        f'{folder.name}/summary.json']))['projects'] for folder in (CONTEXT, FALLBACK, EXPANSION)}
    repairs = pair.read(out / 'receiver_repairs/comparison.json')['repairs']
    observed = {}
    with ProcessPoolExecutor(max_workers=workers) as pool:
        jobs = [pool.submit(project_run, p, by_project[p], {folder: rows[p] for folder, rows in manifests.items()},
                            out, repairs.get(p)) for p in sorted(projects)]
        for job in as_completed(jobs):
            project, rows, build = job.result()
            dispositions[project]['build'] = build
            observed.update(indexed(rows))
            print(project, len(rows), 'records regrounded', flush=True)
    reference_ids = {case['record_id'] for cases in projects.values() for case in cases}
    require(len(observed) == 106 and {rid for rid, row in observed.items() if row['in_comparison_104']} == reference_ids
            and len(reference_ids) == 104, 'Included query set differs')
    closure_path = out / 'closure/results.csv'
    with closure_path.open(encoding='utf-8', newline='') as file:
        closure = indexed(csv.DictReader(file))
    require(len(closure) == 99 and closure.keys() <= reference_ids, 'Closure subset incomplete')
    for rid, row in observed.items():
        row['negative_closure'] = closure[rid]['closure_decision'] if rid in closure else 'NOT_IN_CLOSURE_SLICE'
        has_path = any(check['source_and_fact_checked'] for check in row['source_path_checks'].values())
        row['replayed_evidence'] = ('SOURCE_OR_FACT_PATH' if has_path else 'CASE_GUIDED_SOURCE_PATH' if row['case_guided_paths']
                                   else 'NO_CHECKED_PATH')
        row['proof_verdict'] = ('UNREACHABLE_UNDER_MODEL' if row['negative_closure'] == 'UNREACHABLE_UNDER_MODEL'
                                else 'UNKNOWN')
    pair.write(out / 'observations.json', [observed[rid] for rid in all_targets if rid in observed])
    labels = indexed(pair.basic.b1.rows(pair.check(pair.BENCHMARK, batch_plan['benchmark_sha256'])))
    with pair.check(REPLAY / 'accounting_873.csv', replay['accounting_sha256']).open(encoding='utf-8', newline='') as file:
        prior = indexed(csv.DictReader(file))
    comparison = []
    accounting = []
    for rid, target in all_targets.items():
        project = target['project_id']
        if rid not in observed:
            accounting.append({'record_id': rid, 'project_id': project, 'scope': 'OUTSIDE_GRAPH_BUILD_SUBSET',
                               'reasons': dispositions[project]['reasons']})
            continue
        row = observed[rid]
        label = labels[rid]['ground_truth']['reachable']
        require(label == prior[rid]['benchmark_label'], f'Label drift: {rid}')
        scope = 'REPLAYED' if row['in_comparison_104'] else 'TARGET_REVIEW_ONLY'
        accounting.append({'record_id': rid, 'project_id': project, 'scope': scope, 'label': label,
                           'proof_verdict': row['proof_verdict'], 'replayed_evidence': row['replayed_evidence']})
        if row['in_comparison_104']:
            baseline = prior[rid][POLICY]
            strict = ('UNKNOWN' if baseline == 'UNKNOWN' else 'Reachable' if row['no_unbound_fallback_path_found']
                      else 'Unreachable')
            comparison.append({'record_id': rid, 'project_id': project, 'label': label, 'original': baseline,
                               'strict': strict, 'replayed_evidence': row['replayed_evidence']})
    evidence_by_label = Counter((row['replayed_evidence'], row['label']) for row in comparison)
    summary = {'accounted': len(accounting), 'included_projects': len(projects), 'included_canonical_records': len(observed),
               'graph_comparison_queries': len(comparison), 'closure_replayed_queries': len(closure),
               'scopes': dict(Counter(row['scope'] for row in accounting)), 'project_builds': dispositions,
               'anchors': dict(Counter(anchor['disposition'] for row in observed.values() for anchor in row['anchors'])),
               'rows_with_grounded_anchor': sum(any(a['disposition'] == 'SOURCE_ANCHOR_MATCHED' for a in r['anchors'])
                                                for r in observed.values()),
               'rows_with_analyzed_grounded_anchor': sum(bool(r['analyzed_grounded_targets']) for r in observed.values()),
               'graph_metrics': {arm: graph_score(comparison, arm) for arm in ('original', 'strict')},
               'source_evidence_comparison': [{ 'evidence': state, 'reference_label': label, 'count': count}
                                              for (state, label), count in sorted(evidence_by_label.items())],
               'proof_verdicts': dict(Counter(row['proof_verdict'] for row in observed.values())),
               'input_sha256': {str(p.relative_to(pair.BASE)): pair.sha(p) for p in
                                (plan_path, VF, pair.BENCHMARK, closure_path, out / 'receiver_repairs/comparison.json')},
               'observations_sha256': pair.sha(out / 'observations.json'), 'code_sha256': pair.sha(Path(__file__)),
               'pyflow_invoked': False}
    pair.write(out / 'accounting.json', accounting)
    pair.write(out / 'graph_comparison.json', comparison)
    pair.write(out / 'summary.json', summary)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=OUT)
    parser.add_argument('--workers', type=int, default=4)
    args = parser.parse_args()
    run(args.out.resolve(), args.workers)
