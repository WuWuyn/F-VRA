"""Add default-argument propagation and branch filtering to the frozen RQ1 replay."""

from __future__ import annotations

import argparse
import ast
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import evaluate_context_enhanced_rq1_50000 as experiment


OUT = experiment.ART / 'rq1_context_enhanced_50000_v2'
original_project_run = experiment.project_run
original_canary = experiment.canary
pair = experiment.pair


def constant(expr):
    if isinstance(expr, ast.Constant) and (expr.value is None or isinstance(expr.value, bool)):
        return 'constant', expr.value
    return None


def inside(call, statements):
    if not statements:
        return False
    start, end = statements[0], statements[-1]
    return (start.lineno, start.col_offset) <= (call.lineno, call.col_offset) < (end.end_lineno, end.end_col_offset)


class BranchEvidence(experiment.EnhancedEvidence):
    def __init__(self, sources, index):
        super().__init__(sources, index)
        self.boolean_branches = {}

    def value(self, owner, scope, expr, env, line, seen=frozenset()):
        return constant(expr) or super().value(owner, scope, expr, env, line, seen)

    def branch_context(self, owner, scope, call, env):
        local = super().branch_context(owner, scope, call, env)
        if call is None or local is None:
            return local
        if scope.fn not in self.boolean_branches:
            tests = []
            for stmt in scope.fn.body:
                if not isinstance(stmt, ast.If):
                    continue
                expr = stmt.test
                invert = isinstance(expr, ast.UnaryOp) and isinstance(expr.op, ast.Not)
                if invert:
                    expr = expr.operand
                if isinstance(expr, ast.Name) and expr.id in scope.formals and not scope.writes[expr.id]:
                    tests.append((stmt, expr.id, invert))
            self.boolean_branches[scope.fn] = tests
        for stmt, name, invert in self.boolean_branches[scope.fn]:
            value = local.get(name)
            if not value or value[0] != 'constant':
                continue
            truth = bool(value[1]) != invert
            if inside(call, stmt.orelse if truth else stmt.body):
                self.inferences['callsite_contexts_rejected_by_known_argument'] += 1
                return None
        return local


class BranchStitch(experiment.EnhancedStitch):
    @staticmethod
    def lexical_method_actuals(scope, call, target):
        if not scope or not scope.cls or not scope.positional or not isinstance(call.func, ast.Attribute):
            return False
        receiver = call.func.value
        name = scope.positional[0]
        # An existing edge already selects this target. Map its arguments only
        # for direct same-class self calls, keeping the implicit receiver unknown.
        return (isinstance(receiver, ast.Name) and receiver.id == name == 'self' and not scope.writes[name]
                and f'{scope.cls}.{call.func.attr}' == target and not scope.fn.decorator_list)

    def child(self, caller, scope, env, call, target, guard):
        if call is None or any(isinstance(arg, ast.Starred) for arg in call.args) or any(kw.arg is None for kw in call.keywords):
            return experiment.ROOT
        selected = self.evidence.scope(target)
        if selected is None or selected.fn.decorator_list:
            return experiment.ROOT
        chosen = guard is not None and target in guard[1]
        lexical = not chosen and self.lexical_method_actuals(scope, call, target)
        if not (chosen or lexical):
            return experiment.ROOT
        receiver = guard[2] if chosen else None
        signature = selected.fn.args
        positional = selected.positional
        supplied = set()
        bound = {}
        if selected.cls and positional and (receiver or lexical):
            supplied.add(positional[0])
            if receiver and not selected.writes[positional[0]]:
                bound[positional[0]] = receiver
            positional = positional[1:]
        if len(call.args) > len(positional):
            return experiment.ROOT
        keyword_names = {arg.arg for arg in (*signature.args, *signature.kwonlyargs)}
        actuals = [*zip(positional, call.args), *((kw.arg, kw.value) for kw in call.keywords)]
        seen = [name for name, _ in actuals]
        if len(seen) != len(set(seen)) or supplied.intersection(seen) or any(kw.arg not in keyword_names for kw in call.keywords):
            return experiment.ROOT
        supplied.update(seen)
        defaults = dict(zip(reversed(selected.positional), reversed(signature.defaults)))
        defaults.update((arg.arg, raw) for arg, raw in zip(signature.kwonlyargs, signature.kw_defaults, strict=True)
                        if raw is not None)
        required = selected.formals - defaults.keys() - {a.arg for a in (signature.vararg, signature.kwarg) if a}
        if not required <= supplied:
            return experiment.ROOT
        owner = caller.partition('|')[0]
        for name, expr in actuals:
            if not selected.writes[name] and (value := self.evidence.value(owner, scope, expr, env, call.lineno)):
                bound[name] = value
        for name, expr in defaults.items():
            if name not in supplied and not selected.writes[name] and (value := constant(expr)):
                bound[name] = value
                self.counts['literal_defaults_forwarded'] += 1
        return tuple(sorted(bound.items()))


def canary():
    source = '''def target():
    pass

class Client:
    def request(self, files=None):
        if files:
            target()

    def omitted(self):
        self.request()

    def present(self):
        self.request(True)
'''
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        file = folder / 'case.py'
        file.write_text(source, encoding='utf-8')
        names = ('target', 'Client.request', 'Client.omitted', 'Client.present')
        node = {name: pair.node(experiment.APP, f'case.{name}') for name in names}
        sources = experiment.Sources({experiment.APP: folder}, {experiment.APP: {'case.py': pair.sha(file)}})
        for caller, expected in (('Client.omitted', False), ('Client.present', True)):
            evidence = BranchEvidence(sources, {'scope_symbols': {experiment.APP: [f'case.{name}' for name in names]}})
            scope = evidence.scope(node[caller])
            edge = {'edge_id': 'fixture', 'owner': experiment.APP, 'caller_node': node[caller],
                    'callee_node': node['Client.request'], 'source_path': 'case.py', 'source_sha256': pair.sha(file),
                    'position': next(iter(scope.calls))}
            graph = {'roots': [node[caller]], 'baseline_reachable_edges': [edge]}
            overlay = {'group_targets': {}, 'outgoing': {}}
            stitch = BranchStitch(graph, overlay, evidence, experiment.ReceiverHints(evidence, overlay))
            _, endpoints, _ = stitch.walk()
            if (node['target'] in endpoints) != expected:
                raise ValueError(f'DEFAULT_OR_BRANCH_CANARY_FAILED:{caller}')
            if not expected and not evidence.inferences['callsite_contexts_rejected_by_known_argument']:
                raise ValueError('OMITTED_DEFAULT_WAS_NOT_FORWARDED')
    experiment.source_index.cache_clear()
    return {**original_canary(), 'omitted_literal_default_blocks_dead_branch': True,
            'explicit_truthy_argument_preserves_branch': True}


def project_run(*args):
    with patch.multiple(experiment, EnhancedEvidence=BranchEvidence, EnhancedStitch=BranchStitch):
        return original_project_run(*args)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=OUT)
    parser.add_argument('--workers', type=int, default=4)
    parser.add_argument('--canary-only', action='store_true')
    args = parser.parse_args()
    if args.canary_only:
        print(canary())
        return
    out = args.out.resolve()
    with patch.multiple(experiment, canary=canary, project_run=project_run):
        experiment.run(out, args.workers)
    pair.write(out / 'branch_extension_receipt.json', {'code_sha256': pair.sha(Path(__file__)),
               'plan_sha256': pair.sha(out / 'plan.json'), 'summary_sha256': pair.sha(out / 'summary.json')})


if __name__ == '__main__':
    main()
