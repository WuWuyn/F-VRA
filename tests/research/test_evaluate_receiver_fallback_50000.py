import ast
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tools'))

from contextual_stitch_50000 import Sources  # noqa: E402
from evaluate_context_filter_50000_873 import Evidence, coordinates  # noqa: E402
from evaluate_receiver_fallback_50000_873 import ReceiverHints, ScopedFilter  # noqa: E402


def test_import_and_nominal_family_use_distinct_pinned_evidence(tmp_path):
    programs = {
        'app': ('entry.py', 'from declared import Child\n'
                'def imported(receiver):\n    receiver.run()\n'
                'def annotated(receiver: Child):\n    receiver.run()\n'),
        'declared': ('declared.py', 'from base import Parent\n'
                     'class Child(Parent):\n    def run(self):\n        pass\n'),
        'base': ('base.py', 'class Parent:\n    def run(self):\n        pass\n'),
        'other': ('other.py', 'class Unrelated:\n    def run(self):\n        pass\n'),
    }
    roots, hashes = {}, {}
    for owner, (relative, source) in programs.items():
        roots[owner] = tmp_path / owner
        roots[owner].mkdir()
        file = roots[owner] / relative
        file.write_text(source, encoding='utf-8')
        hashes[owner] = {relative: sha256(file.read_bytes()).hexdigest()}
    index = {'scope_symbols': {
        'app': ['entry.imported', 'entry.annotated'], 'declared': ['declared.Child.run'],
        'base': ['base.Parent.run'], 'other': ['other.Unrelated.run'],
    }}
    child, parent, unrelated = 'declared|declared.Child.run', 'base|base.Parent.run', 'other|other.Unrelated.run'
    calls = {item.lineno: item for item in ast.walk(ast.parse(programs['app'][1])) if isinstance(item, ast.Call)}
    group = 'same_member:run'

    def config(name, line):
        caller = 'app|entry.' + name
        site = {'owner': 'app', 'caller_node': caller, 'source_path': 'entry.py',
                'source_sha256': hashes['app']['entry.py'], 'position': coordinates(calls[line])}
        return {'roots': [caller], 'baseline_reachable_edges': []}, {
            'group_targets': {group: [child, parent, unrelated]},
            'outgoing': {caller: {'groups': {group: [site]}, 'candidates': []}},
        }

    evidence = Evidence(Sources(roots, hashes), index)
    graph, overlay = config('imported', 3)
    hints = ReceiverHints(evidence, overlay)
    _, allowed = ScopedFilter(graph, overlay, evidence, hints, 'priority_import').walk()
    assert {child, parent, unrelated} & allowed.keys() == {child}
    _, allowed = ScopedFilter(graph, overlay, evidence, hints, 'priority_inheritance').walk()
    assert {child, parent, unrelated} <= allowed.keys()

    graph, overlay = config('annotated', 5)
    hints = ReceiverHints(evidence, overlay)
    _, allowed = ScopedFilter(graph, overlay, evidence, hints, 'priority_combined').walk()
    assert {child, parent, unrelated} & allowed.keys() == {child, parent}
