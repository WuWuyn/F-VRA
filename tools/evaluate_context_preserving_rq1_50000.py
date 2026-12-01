"""Replay argument-aware stitching without discarding context on duplicate candidates."""

from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import evaluate_context_branch_rq1_50000 as branch
import evaluate_context_enhanced_rq1_50000 as experiment


OUT = experiment.ART / 'rq1_context_enhanced_50000_v3'
pair = experiment.pair


class ContextPreservingStitch(branch.BranchStitch):
    def __init__(self, graph, overlay, evidence, hints):
        super().__init__(graph, overlay, evidence, hints)
        self.observed_self_calls = {}

    def fallback(self, caller, scope, call, group):
        hint = super().fallback(caller, scope, call, group)
        if scope is None or call is None:
            return hint
        if caller not in self.observed_self_calls:
            by_site = defaultdict(set)
            for edge in self.edges[caller].values():
                site = self.site(scope, edge)
                target = edge['callee_node']
                if edge.get('edge_id') and site and self.lexical_method_actuals(scope, site, target):
                    by_site[site].add(target)
            self.observed_self_calls[caller] = by_site
        observed = self.observed_self_calls[caller].get(call)
        if not observed:
            return hint
        targets = hint[1] if hint else self.overlay['group_targets'][group]
        duplicate = observed.intersection(targets)
        if not duplicate:
            return hint
        self.counts['duplicate_fallback_at_known_callsite'] += len(duplicate)
        # Include the affected target set in the fallback identity. Other
        # sites in the same group can still expose these as alternatives.
        evidence = (sorted(hint[2]) if hint else []) + sorted(duplicate)
        return 'PRESERVE_OBSERVED_CALLSITE_BINDING', tuple(target for target in targets if target not in duplicate), tuple(evidence)


def canary():
    source = '''def target():
    pass

class First:
    def entry(self):
        self.request()

    def request(self, files=None):
        if files:
            target()

class Other:
    def request(self):
        pass
'''
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        file = folder / 'case.py'
        file.write_text(source, encoding='utf-8')
        names = ('target', 'First.entry', 'First.request', 'Other.request')
        node = {name: pair.node(experiment.APP, f'case.{name}') for name in names}
        sources = experiment.Sources({experiment.APP: folder}, {experiment.APP: {'case.py': pair.sha(file)}})
        evidence = branch.BranchEvidence(sources, {'scope_symbols': {experiment.APP: [f'case.{name}' for name in names]}})
        scope = evidence.scope(node['First.entry'])
        site = {'owner': experiment.APP, 'caller_node': node['First.entry'], 'source_path': 'case.py',
                'source_sha256': pair.sha(file), 'position': next(iter(scope.calls))}
        group = experiment.MEMBER + 'request'
        graph = {'roots': [node['First.entry']], 'baseline_reachable_edges': [
            {**site, 'edge_id': 'fixture', 'callee_node': node['First.request']}]}
        overlay = {'group_targets': {group: [node['First.request'], node['Other.request']]},
                   'outgoing': {node['First.entry']: {'groups': {group: [site]}, 'candidates': []}}}
        stitch = ContextPreservingStitch(graph, overlay, evidence, experiment.ReceiverHints(evidence, overlay))
        _, endpoints, costs = stitch.walk()
        if (node['target'] in endpoints or costs[endpoints[node['Other.request']]] != 1
                or stitch.counts['duplicate_fallback_at_known_callsite'] != 1):
            raise ValueError('DUPLICATE_FALLBACK_OR_ALTERNATIVE_LOSS_CANARY_FAILED')
    experiment.source_index.cache_clear()
    return {**branch.canary(), 'context_erasing_duplicate_suppressed': True, 'other_fallback_candidate_retained': True}


def project_run(*args):
    with patch.multiple(experiment, EnhancedEvidence=branch.BranchEvidence, EnhancedStitch=ContextPreservingStitch):
        return branch.original_project_run(*args)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=OUT)
    parser.add_argument('--workers', type=int, default=4)
    parser.add_argument('--canary-only', action='store_true')
    args = parser.parse_args()
    if args.canary_only:
        print(canary())
    else:
        out = args.out.resolve()
        with patch.multiple(experiment, canary=canary, project_run=project_run):
            experiment.run(out, args.workers)
        pair.write(out / 'context_extension_receipt.json', {'code_sha256': pair.sha(Path(__file__)),
                   'branch_code_sha256': pair.sha(Path(branch.__file__)), 'plan_sha256': pair.sha(out / 'plan.json'),
                   'summary_sha256': pair.sha(out / 'summary.json')})
