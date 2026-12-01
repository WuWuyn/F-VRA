"""Replay and audit the selected RQ1 import filter using sealed, label-free inputs."""

from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import csv
from functools import cache
import json
from pathlib import Path

from audit_vf_negative_closure_50000_873 import verify_anchor
from evaluate_alert_triage_50000_873 import (
    BATCH, CONTEXT, EXPANSION, FALLBACK, FILTERED, INDEX, LIMIT, load_inputs, pair,
)
from evaluate_receiver_fallback_50000_873 import Evidence, MODES, ReceiverHints, ScopedFilter, path_to
from pyshare.engine.query.query_may_closure import Frontier, MayQuery, digest, evaluate, verify
from review_vf_frontier_batch_50000_873 import pinned_source


ART = pair.basic.ART
REPLAY = ART / 'rq1_internal_replay_50000_v1'
OUT = ART / 'rq1_selected_import_audit_50000_v1'
QUEUE = ART / 'declarative_di_binding_50000_v1/full_work_queue.csv'
VF = pair.BASE / 'data/processed/reachability/vf_cve_operation_review_873_v2/records.jsonl'
POLICY = 'priority_import'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def by_id(rows):
    indexed = {row['record_id']: row for row in rows}
    require(len(indexed) == len(rows), 'Duplicate record identity')
    return indexed


def native_context(edge):
    # The legacy native edge can have a context tuple without a binding event
    # and a replayable native parent in the attested query.
    return (edge.get('source_fact_id') and edge.get('parent_pyflow_fact_id')
            and edge.get('binding_event') and edge.get('callee_context'))


def witness_checks(witness, target_anchors, roots, source_call):
    edges, states = witness['edges'], witness['states']
    require(len(states) == len(edges) + 1 and states[0][0] == witness['root_node']
            and states[0][0] in roots and states[-1][0] in target_anchors,
            'Candidate root, target or length drift')
    require(all(left[0] == edge['caller_node'] and right[0] == edge['callee_node']
                for (left, right), edge in zip(zip(states, states[1:]), edges, strict=True)),
            'Candidate chain discontinuity')
    reasons = []
    if not target_anchors[states[-1][0]]:
        reasons.append('VF_SOURCE_ANCHOR_UNVERIFIED')
    if any(not source_call(edge) for edge in edges):
        reasons.append('CALLSITE_SOURCE_UNVERIFIED')
    if any(edge.get('origin', '').startswith('same_member:') and not edge.get('guard') for edge in edges):
        reasons.append('UNBOUND_SAME_NAME_EDGE')
    if any(not edge.get('edge_id') for edge in edges):
        reasons.append('PROJECTED_EDGE_WITHOUT_ATTESTED_PARENT_LINEAGE')
    if any(edge.get('edge_id') and not native_context(edge) for edge in edges):
        reasons.append('NATIVE_CONTEXT_BINDING_UNATTESTED')
    if any(left.get('callee_context') != right.get('caller_context')
           for left, right in zip(edges, edges[1:]) if left.get('edge_id') and right.get('edge_id')):
        reasons.append('NATIVE_CONTEXT_JOIN_MISMATCH')
    return reasons


def root_frontier(index, roots, source_call):
    # A known incomplete or opaque site at a selected root is reached before
    # any heuristic edge is followed. Import visibility supplies no finite proof.
    for row in index['frontiers']:
        root = pair.node(row['owner'], row['caller']) if row['caller'] else None
        if root in roots and source_call({**row, 'caller_node': root}):
            return Frontier(digest(row), root, row['kind'], None, False)
    return None


def closure_checks(rid, identity, roots, root_set_complete, target_anchors, blocker):
    reasons = set()
    evidence = []
    for target, anchored in sorted(target_anchors.items()):
        query = MayQuery(rid, 'selected-import-root-obstruction-v1', identity, roots, target,
                         (), (blocker,) if blocker else (), environment_verified=False,
                         root_set_complete=root_set_complete, vf_anchor_verified=anchored,
                         source_scope_complete=False, edge_coverage_complete=False)
        result = evaluate(query)
        require(verify(query, result) and result.verdict == 'UNKNOWN'
                and result.certificate_sha256 is None, f'Unexpected partial closure result: {rid}')
        reasons.update(result.reasons)
        evidence.append(result.evidence_sha256)
    return reasons, evidence


def audit_project(project, expected, input_hashes, cases):
    rel = f'projects/{project}.json'
    sealed = pair.read(pair.check(REPLAY / rel, expected))
    receipt, graph, overlay, index, context, fallback, expanded = load_inputs(project, input_hashes)
    require(sealed['project_id'] == project and sealed['inputs'] == {
        path.name: sha for path, sha in input_hashes.items()}, f'Selected project input drift: {project}')
    original, prior, expansion, queries = map(by_id, (sealed['records'], fallback, expanded, cases))
    require(original.keys() == prior.keys() == expansion.keys() == queries.keys() == by_id(context).keys(),
            f'Selected query population drift: {project}')
    sources = pinned_source(project, receipt)
    evidence = Evidence(sources, index)
    model = ScopedFilter(graph, overlay, evidence, ReceiverHints(evidence, overlay), POLICY)
    parents, endpoints = model.walk()
    roots = tuple(sorted(set(graph['roots'])))
    require(bool(roots), f'Selected root set empty: {project}')
    scope = pair.frozen_scope(project)['root_scope']
    declared = {pair.node('application', symbol) for symbol in scope['root_symbols']}
    declared.update(pair.node(pair.package_owner(row['distribution'], row['version']), row['handler_symbol'])
                    for row in scope['dependency_entry_roots'])
    root_set_complete = declared == set(roots) and not receipt['root_obligations']

    @cache
    def callsite(caller, path, source_hash, position, site_id):
        owner, _, _ = caller.partition('|')
        if not path or not source_hash or sources.hashes.get(owner, {}).get(path) != source_hash:
            return False
        _, _, calls, _ = sources.index(owner, path, source_hash)
        if position:
            return any((call.lineno, call.col_offset, call.end_lineno, call.end_col_offset) == position
                       for call, _ in calls.get(position[:2], ()))
        parts = (site_id or '').rsplit(':', 3)
        return (len(parts) == 4 and parts[0] == path and all(x.isdecimal() for x in parts[1:3])
                and len(calls.get(tuple(map(int, parts[1:3])), ())) == 1)

    def source_call(row):
        return callsite(row['caller_node'], row.get('source_path'), row.get('source_sha256'),
                        tuple(row.get('position', ())), row.get('callsite_id'))

    blocker = root_frontier(index, roots, source_call)
    project_identity = digest({'policy': POLICY, 'sealed_project': expected,
                               'graph': receipt['graph_sha256'], 'inputs': sealed['inputs']})
    records = []
    for rid, row in original.items():
        case = queries[rid]
        owner = pair.package_owner(case['distribution'], case['version'])
        anchors = {pair.node(owner, target['symbol']): target for target in case['targets']}
        active_targets = set(expansion[rid]['targets'])
        require(bool(anchors) and active_targets <= anchors.keys(), f'Frozen target drift: {rid}')
        observed = row[POLICY]['graph']
        witness = path_to(parents, endpoints, active_targets) if prior[rid][FILTERED]['graph'] != 'UNKNOWN' else None
        replayed = ('UNKNOWN' if prior[rid][FILTERED]['graph'] == 'UNKNOWN' else
                    'Reachable' if witness else 'Unreachable')
        require(observed == prior[rid][POLICY]['graph'] == replayed and
                digest(witness) == digest(prior[rid][POLICY]['witness']), f'Selected replay drift: {rid}')
        reasons = {'ATTESTED_A_TO_E_CHAIN_UNAVAILABLE_FOR_SELECTED_ARM'}
        result = {'record_id': rid, 'project_id': project, 'graph_observation': observed,
                  'audit_verdict': 'UNKNOWN', 'accepted_proof_sha256': None}
        if witness:
            target = witness['states'][-1][0]
            checked_anchor = verify_anchor(sources, owner, anchors[target])
            reasons.update(witness_checks(witness, {**dict.fromkeys(anchors, False), target: checked_anchor},
                                          roots, source_call))
            result['candidate_path_sha256'] = digest(witness)
        elif observed == 'Unreachable':
            checked = {node: verify_anchor(sources, owner, anchor) for node, anchor in anchors.items()}
            blockers, proof_checks = closure_checks(rid, project_identity, roots, root_set_complete, checked, blocker)
            reasons.update(blockers)
            result['closure_gate_replay_sha256'] = digest(proof_checks)
            result['closure_target_attempts'] = len(proof_checks)
            result['open_root_frontier_sha256'] = blocker.site_id if blocker else None
        else:
            reasons.update(row['input_gap_reasons'])
        result['reason_codes'] = sorted(reasons)
        records.append(result)
    print(f'{project}: {len(records)} predictions and proof checks replayed', flush=True)
    return project, {'selected_inputs_sha256': project_identity, 'frozen_graph_sha256': receipt['graph_sha256'],
                     'root_count': len(roots), 'records': records}


def publish(out, workers):
    replay = pair.read(REPLAY / 'summary.json')
    selection = pair.read(pair.check(REPLAY / 'selection.json', replay['selection_sha256']))
    plan = pair.read(pair.check(REPLAY / 'plan.json', selection['plan_sha256']))
    require(selection['selected_policy'] == replay['selected_policy'] == POLICY and
            plan['max_iterations'] == LIMIT and MODES[POLICY] == (True, False, {'run', '__init__', 'close', 'get'}),
            'Selected method or budget drift')
    require(selection['development_receipts'] | selection['holdout_predictions_sealed'] == replay['projects'],
            'Selected project receipt drift')
    paths = [(CONTEXT, 'summary.json'), (FALLBACK, 'summary.json'), (EXPANSION, 'summary.json'), (BATCH, 'plan.json')]
    context, fallback, expansion, batch = [pair.read(pair.check(folder / name,
        plan['input_sha256'][f'{folder.name}/{name}'])) for folder, name in paths]
    require(plan['benchmark_sha256'] == batch['benchmark_sha256'] == pair.sha(pair.BENCHMARK), 'Benchmark drift')
    pair.check(Path(__file__).with_name('evaluate_receiver_fallback_50000_873.py'), fallback['code_sha256'])
    pair.check(Path(__file__).with_name('evaluate_context_filter_50000_873.py'), context['code_sha256'])
    pair.check(VF, batch['input_sha256'][VF.relative_to(pair.BASE).as_posix()])
    ordered = by_id(pair.basic.b1.rows(VF))
    with pair.check(QUEUE, batch['input_sha256'][QUEUE.relative_to(pair.BASE).as_posix()]).open(
            encoding='utf-8', newline='') as stream:
        queue = by_id(list(csv.DictReader(stream)))
    cases = {project: rows for stage in batch['stages'].values() for project, rows in stage.items()}
    require(len(ordered) == 873 and ordered.keys() == queue.keys() and cases.keys() == replay['projects'].keys(),
            'Frozen population drift')
    with ProcessPoolExecutor(max_workers=workers) as pool:
        jobs = [pool.submit(audit_project, project, replay['projects'][project],
                            {CONTEXT: context['projects'][project], FALLBACK: fallback['projects'][project],
                             EXPANSION: expansion['projects'][project]}, cases[project])
                for project in sorted(cases)]
        projects = dict(job.result() for job in jobs)
    audited = by_id([row for project in projects.values() for row in project['records']])
    require(len(audited) == 810 and audited.keys() <= ordered.keys(), 'Selected audit coverage drift')
    rows = []
    for rid, row in ordered.items():
        if rid in audited:
            require(audited[rid]['project_id'] == row['project_id'], f'Audited project drift: {rid}')
            rows.append(audited[rid])
        else:
            rows.append({'record_id': rid, 'project_id': row['project_id'], 'graph_observation': 'NOT_IN_REPLAY',
                         'audit_verdict': 'OUTSIDE_REPLAY', 'reason_codes': [queue[rid]['work_queue']]})
    observations = Counter(row['graph_observation'] for row in audited.values())
    verdicts = Counter(row['audit_verdict'] for row in audited.values())
    metrics = replay['metrics']['pooled'][POLICY]
    require(observations == {'Reachable': metrics['priority_alerts'], 'Unreachable': metrics['low_priority_alerts'],
                             'UNKNOWN': metrics['unknown']}, 'Pooled selected observations drift')
    require(all((row['audit_verdict'] == 'UNKNOWN') == (row['accepted_proof_sha256'] is None)
                for row in audited.values()), 'Verdict/proof mismatch')
    summary = {'schema': 'pyshare.rq1.selected-import-audit.1', 'policy': POLICY, 'max_iterations': LIMIT,
               'benchmark_sha256': plan['benchmark_sha256'], 'selection_sha256': replay['selection_sha256'],
               'audit_code_sha256': pair.sha(Path(__file__)), 'labels_used': False, 'pyflow_invoked': False,
               'canonical_records': len(rows), 'replayed_records': len(audited), 'projects': len(projects),
               'phase_f_receipts_available': 0, 'graph_observations': dict(observations),
               'accepted_positive_witnesses': verdicts['REACHABLE'], 'certified_negatives': verdicts['UNREACHABLE_UNDER_MODEL'],
               'audited_unknown': verdicts['UNKNOWN'], 'outside_replay': len(rows) - len(audited),
               'closure_target_attempts': sum(row.get('closure_target_attempts', 0) for row in audited.values()),
               'audited_by_observation': {observation: dict(Counter(reason for row in audited.values()
                   if row['graph_observation'] == observation for reason in row['reason_codes']))
                   for observation in observations},
               'unknown_by_partition': dict(Counter('holdout' if r['project_id'] in plan['holdout_projects'] else 'development'
                                                    for r in audited.values() if r['audit_verdict'] == 'UNKNOWN')),
               'project_audit_sha256': {project: digest(data) for project, data in projects.items()},
               'rows_sha256': digest(rows)}
    out.mkdir(parents=True, exist_ok=True)
    for path, data in [(out / 'summary.json', summary), (out / 'rows.json', rows),
                       (out / 'projects.json', projects)]:
        content = json.dumps(data, indent=2, sort_keys=True) + '\n'
        pair.basic.b1.write_once(path, content)
    print(json.dumps(summary, sort_keys=True), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=OUT)
    parser.add_argument('--workers', type=int, default=3)
    args = parser.parse_args()
    publish(args.out, args.workers)
