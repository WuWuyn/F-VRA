import ast
from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

from contextual_stitch_50000 import Sources  # noqa: E402
from evaluate_context_filter_50000_873 import Evidence, Filter, coordinates  # noqa: E402


def test_known_actuals_filter_only_their_dispatch_context(tmp_path):
    source = """class Red:
    def run(self):
        pass
class Blue:
    def run(self):
        pass
def on_red():
    pass
def on_blue():
    pass
def dispatch(worker, finish):
    worker.run()
    finish()
def entry():
    dispatch(Red(), on_red)
"""
    path = tmp_path / 'code.py'
    path.write_text(source, encoding='utf-8')
    digest = sha256(path.read_bytes()).hexdigest()
    sources = Sources({'app': tmp_path}, {'app': {path.name: digest}})
    states = ('Red.run', 'Blue.run', 'on_red', 'on_blue', 'dispatch', 'entry')
    index = {'scope_symbols': {'app': ['code.' + name for name in states]}}
    red, blue, done_red, done_blue, dispatch, entry = ['app|code.' + name for name in states]
    callsites = {node.lineno: node for node in ast.walk(ast.parse(source)) if isinstance(node, ast.Call)
                 and not (isinstance(node.func, ast.Name) and node.func.id == 'Red')}

    def site(caller, line, **extra):
        return {'caller_node': caller, 'owner': 'app', 'source_path': path.name, 'source_sha256': digest,
                'position': coordinates(callsites[line]), **extra}

    overlay = {'group_targets': {'same_member:run': [red, blue]}, 'outgoing': {
        entry: {'groups': {}, 'candidates': [site(entry, 15, callee_node=dispatch)]},
        dispatch: {'groups': {'same_member:run': [site(dispatch, 12)]},
                   'candidates': [site(dispatch, 13, callee_node=target) for target in (done_red, done_blue)]},
    }}
    graph = {'roots': [entry], 'baseline_reachable_edges': []}
    guard = Filter(graph, overlay, Evidence(sources, index))
    _, endpoints = guard.walk()
    assert {red, done_red} <= endpoints.keys()
    assert not {blue, done_blue} & endpoints.keys()
    assert guard.counts['EXACT_RECEIVER_GROUP_CANDIDATES_REJECTED'] == 1
    assert guard.counts['BOUND_CALLBACK_DIRECT_REJECTED'] == 1

    # A separately exposed dispatch root has unknown actuals. It must keep both arms.
    exposed = Filter({**graph, 'roots': [entry, dispatch]}, overlay, Evidence(sources, index))
    _, endpoints = exposed.walk()
    assert {red, blue, done_red, done_blue} <= endpoints.keys()
