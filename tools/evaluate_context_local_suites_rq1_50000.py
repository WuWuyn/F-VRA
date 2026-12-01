"""Bind a local only after its definition within the same statement suite."""

from __future__ import annotations

import argparse
import ast
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import evaluate_context_branch_rq1_50000 as branch
import evaluate_context_enhanced_rq1_50000 as experiment
import evaluate_context_native_receivers_rq1_50000 as native
import evaluate_context_preserving_rq1_50000 as preserving


OUT = experiment.ART / 'rq1_context_enhanced_50000_v5'
pair = experiment.pair


class SuiteEvidence(native.NativeReceiverEvidence):
    def __init__(self, sources, index):
        super().__init__(sources, index)
        self.suite_assignments = {}

    def local_suite_assignments(self, scope):
        if scope.fn in self.suite_assignments:
            return self.suite_assignments[scope.fn]
        nested = {}
        pending = list(scope.fn.body)
        while pending:
            item = pending.pop()
            if isinstance(item, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            for _, items in ast.iter_fields(item):
                if isinstance(items, ast.AST):
                    pending.append(items)
                elif isinstance(items, list):
                    pending.extend(node for node in items if isinstance(node, ast.AST))
                    if items and all(isinstance(node, ast.stmt) for node in items):
                        for statement in items[:-1]:
                            if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
                                lhs = statement.targets[0]
                            elif isinstance(statement, ast.AnnAssign) and statement.value is not None:
                                lhs = statement.target
                            else:
                                continue
                            if isinstance(lhs, ast.Name) and scope.writes[lhs.id] == 1 and lhs.id not in scope.formals:
                                nested[lhs.id] = statement.end_lineno, items[-1].end_lineno, statement.value
        self.suite_assignments[scope.fn] = nested
        return nested

    def value(self, owner, scope, expr, env, line, seen=frozenset()):
        if isinstance(expr, ast.Name) and expr.id not in seen and scope.writes[expr.id] == 1:
            assignment = self.local_suite_assignments(scope).get(expr.id)
            if assignment and assignment[0] < line <= assignment[1]:
                inferred = self.value(owner, scope, assignment[2], env, assignment[0], seen | {expr.id})
                if inferred is not None:
                    self.inferences['resolved_same_suite_local_uses'] += 1
                    return inferred
        return super().value(owner, scope, expr, env, line, seen)


def canary():
    source = '''import socket

def entry():
    try:
        client = socket.socket()
        client.connect(('example.test', 80))
    except OSError:
        pass
    client.close()
'''
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        file = folder / 'case.py'
        file.write_text(source, encoding='utf-8')
        node = pair.node(experiment.APP, 'case.entry')
        sources = experiment.Sources({experiment.APP: folder}, {experiment.APP: {'case.py': pair.sha(file)}})
        evidence = SuiteEvidence(sources, {'scope_symbols': {experiment.APP: ['case.entry']}})
        scope = evidence.scope(node)
        guards = {call.func.attr: evidence.value(experiment.APP, scope, call.func.value, {}, call.lineno)
                  for call in scope.calls.values() if isinstance(call.func, ast.Attribute)}
        if guards['connect'] != ('native_instance', 'socket.socket') or guards['close'] is not None:
            raise ValueError('SUITE_LOCAL_DOMINANCE_CANARY_FAILED')
    experiment.source_index.cache_clear()
    return {**native.canary(), 'same_suite_local_binding': True, 'conditional_binding_not_propagated_outside_suite': True}


def project_run(*args):
    with patch.multiple(experiment, EnhancedEvidence=SuiteEvidence, EnhancedStitch=native.NativeReceiverStitch):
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
        inputs = (Path(__file__), Path(native.__file__), Path(branch.__file__), Path(preserving.__file__))
        pair.write(out / 'suite_extension_receipt.json', {'code_sha256': {p.name: pair.sha(p) for p in inputs},
                   'plan_sha256': pair.sha(out / 'plan.json'), 'summary_sha256': pair.sha(out / 'summary.json')})
