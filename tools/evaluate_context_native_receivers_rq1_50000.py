"""Keep known standard-library receiver calls at their native boundary."""

from __future__ import annotations

import argparse
import ast
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from declarative_di_binding import parts
import evaluate_context_branch_rq1_50000 as branch
import evaluate_context_enhanced_rq1_50000 as experiment
import evaluate_context_preserving_rq1_50000 as preserving


OUT = experiment.ART / 'rq1_context_enhanced_50000_v4'
pair = experiment.pair
NATIVE_MEMBERS = {
    'socket.socket': frozenset({'connect', 'close', 'getsockname', 'getpeername', 'settimeout', 'send', 'recv'}),
    'contextvars.ContextVar': frozenset({'get', 'set', 'reset'}),
}


class NativeReceiverEvidence(branch.BranchEvidence):
    def value(self, owner, scope, expr, env, line, seen=frozenset()):
        if isinstance(expr, ast.Call):
            name, attrs = parts(expr.func)
            reference = scope.module.resolve(expr.func)
            if name in scope.local:
                binding = self.local_imports(scope).get(name)
                reference = '.'.join((binding[1], *attrs)) if binding and binding[0] < line else None
            if reference in NATIVE_MEMBERS and not self.owners.get(reference.partition('.')[0]):
                return 'native_instance', reference
        return super().value(owner, scope, expr, env, line, seen)


class NativeReceiverStitch(preserving.ContextPreservingStitch):
    def guard(self, caller, scope, env, call):
        if call is None:
            return None
        key = caller, tuple(sorted(env.items())), experiment.coordinates(call)
        if key in self.guard_cache:
            return self.guard_cache[key]
        if isinstance(call.func, ast.Attribute):
            owner = caller.partition('|')[0]
            value = self.evidence.value(owner, scope, call.func.value, env, call.lineno)
            if value and value[0] == 'native_instance' and call.func.attr in NATIVE_MEMBERS[value[1]]:
                # Leave effects at the native boundary open. This only excludes
                # unrelated direct targets introduced by same-member matching.
                result = 'SOURCE_KNOWN_NATIVE_RECEIVER', (), value
                self.guard_cache[key] = result
                self.counts['known_native_receiver_boundary_contexts'] += 1
                return result
        return super().guard(caller, scope, env, call)


def canary():
    source = '''from socket import socket as Socket

class Client:
    def connect(self):
        pass

def entry():
    sock = Socket()
    sock.connect(('example.test', 80))
'''
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        file = folder / 'case.py'
        file.write_text(source, encoding='utf-8')
        entry, other = (pair.node(experiment.APP, f'case.{name}') for name in ('entry', 'Client.connect'))
        sources = experiment.Sources({experiment.APP: folder}, {experiment.APP: {'case.py': pair.sha(file)}})
        index = {'scope_symbols': {experiment.APP: ['case.entry', 'case.Client.connect']}}
        evidence = NativeReceiverEvidence(sources, index)
        scope = evidence.scope(entry)
        call = next(call for call in scope.calls.values() if isinstance(call.func, ast.Attribute))
        group = experiment.MEMBER + 'connect'
        site = {'owner': experiment.APP, 'caller_node': entry, 'source_path': 'case.py',
                'source_sha256': pair.sha(file), 'position': experiment.coordinates(call)}
        graph = {'roots': [entry], 'baseline_reachable_edges': []}
        overlay = {'group_targets': {group: [other]}, 'outgoing': {entry: {'groups': {group: [site]}, 'candidates': []}}}
        stitch = NativeReceiverStitch(graph, overlay, evidence, experiment.ReceiverHints(evidence, overlay))
        _, endpoints, _ = stitch.walk()
        if other in endpoints or stitch.counts['known_native_receiver_boundary_contexts'] != 1:
            raise ValueError('STD_LIB_RECEIVER_CANARY_FAILED')
        shadow = folder / 'socket.py'
        shadow.write_text('class socket:\n    pass\n', encoding='utf-8')
        shadowed = experiment.Sources({experiment.APP: folder},
                                      {experiment.APP: {'case.py': pair.sha(file), 'socket.py': pair.sha(shadow)}})
        shadow_evidence = NativeReceiverEvidence(shadowed, index)
        shadow_scope = shadow_evidence.scope(entry)
        if shadow_evidence.value(experiment.APP, shadow_scope, call.func.value, {}, call.lineno) != (
                'instance', pair.node(experiment.APP, 'socket.socket')):
            raise ValueError('SHADOWED_NATIVE_RECEIVER_CANARY_FAILED')
    experiment.source_index.cache_clear()
    return {**preserving.canary(), 'known_native_receiver_contained': True, 'import_shadow_prevents_matching': True}


def project_run(*args):
    with patch.multiple(experiment, EnhancedEvidence=NativeReceiverEvidence, EnhancedStitch=NativeReceiverStitch):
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
        pair.write(out / 'native_receiver_extension_receipt.json', {
            'code_sha256': pair.sha(Path(__file__)), 'branch_code_sha256': pair.sha(Path(branch.__file__)),
            'duplicate_code_sha256': pair.sha(Path(preserving.__file__)),
            'plan_sha256': pair.sha(out / 'plan.json'), 'summary_sha256': pair.sha(out / 'summary.json')})
