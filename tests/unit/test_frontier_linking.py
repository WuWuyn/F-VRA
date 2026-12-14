"""Frontier linking: values held at application calls drive package facts."""

from pathlib import Path
import sys

import pytest

from pyshare.engine.composition.frontier_linking import (
    ANNOTATION, HELD_VALUE, IMPORT, PACKAGE_VALUE, ProgramIndex, link_application)

REPO = Path(__file__).resolve().parents[2]

PACKAGE = {
    "kit/__init__.py": "from .core import dispatch, outer, fire, rebound, chained, Server, Sso\n",
    "kit/core.py": '''
def dispatch(worker):
    worker.run()

def outer(worker):
    dispatch(worker)

def fire(callback):
    callback()

def rebound(worker):
    worker = make()
    worker.run()

def make():
    return None

def chained(first, second):
    first.pick().go(second.run())

class Base:
    def serve(self):
        self.handle()

    def handle(self):
        sink()

    def login(self):
        sink()

class Server(Base):
    pass

class Sso(Base):
    def __init__(self, key):
        self.key = key

def sink():
    pass
''',
}

APPLICATION = {
    "shop.py": '''
from kit import dispatch, outer, fire, rebound, chained, Server, Sso

class Red:
    def run(self): pass

class Blue:
    def run(self): pass

class Mine(Server):
    def handle(self):
        own()

def own(): pass
def safe(): pass
def vuln(): pass

def red():
    dispatch(Red())
    fire(safe)

def blue():
    dispatch(Blue())
    fire(vuln)

def same_function():
    dispatch(Red())
    dispatch(Blue())

def deeper():
    outer(Red())

def branch(flag):
    if flag:
        dispatch(Red())

def reassigned():
    rebound(Red())

def second_argument():
    chained(Red(), Blue())

def inherited():
    Mine().serve()

def injected(sso: Sso):
    sso.login()

def untyped(sso):
    sso.login()
''',
    "boot.py": '''
import shop

shop.red()

def handler():
    pass

if __name__ == "__main__":
    shop.blue()
''',
}


def write(root: Path, files: dict) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


@pytest.fixture(scope="module")
def link(tmp_path_factory):
    """Link ``shop``/``boot`` entry points; package facts are built exactly once."""
    pytest.importorskip("networkx", reason="PyFlow needs networkx")
    patch = pytest.MonkeyPatch()
    patch.syspath_prepend(str(REPO / "vendor/pyflow/engine/src"))
    patch.syspath_prepend(str(REPO / "tools"))
    base = tmp_path_factory.mktemp("frontier")
    application, package = write(base / "app", APPLICATION), write(base / "pkg", PACKAGE)
    from frontier_link_v15 import package_facts
    facts = package_facts(package, base / "cache")

    def run(entry, *predictions, package_roots=(), **options):
        roots = {name: [name.partition(".")[0] + ".py"] for name in entry.split()}
        _, results = link_application(application, roots, [(package, facts)],
                                      {"only": {"predictions": predictions, **options}},
                                      package_roots)
        return results["only"]

    yield run
    patch.undo()


def reached(result, *names):
    return {name for name in names if f"shop.{name}" in result.parents}


def test_values_stay_with_their_callsite(link):
    names = ("Red.run", "Blue.run", "safe", "vuln")
    assert reached(link("shop.red"), *names) == {"Red.run", "safe"}
    assert reached(link("shop.blue"), *names) == {"Blue.run", "vuln"}


def test_two_calls_in_one_function_keep_both_targets(link):
    assert reached(link("shop.same_function"), "Red.run", "Blue.run") == {"Red.run", "Blue.run"}


@pytest.mark.parametrize("entry", ["shop.deeper", "shop.branch"])
def test_relay_and_branch(link, entry):
    assert reached(link(entry), "Red.run", "Blue.run") == {"Red.run"}


def test_path_names_the_origin_of_each_edge(link):
    steps = link("shop.deeper").path("shop.Red.run")
    assert [step["callee"] for step in steps] == [
        "kit.core.outer", "kit.core.dispatch", "shop.Red.run"]
    assert steps[0]["origin"] == HELD_VALUE
    assert steps[-1]["origin"] == PACKAGE_VALUE


def test_reassigned_formal_is_not_trusted(link):
    result = link("shop.reassigned")
    assert not reached(result, "Red.run")
    assert result.open_frontiers["package_call_without_target"]


def test_chained_calls_on_one_position_bind_the_right_argument(link):
    assert reached(link("shop.second_argument"), "Red.run", "Blue.run") == {"Blue.run"}


def test_inherited_package_method_calls_the_application_override(link):
    result = link("shop.inherited")
    assert "kit.core.Base.serve" in result.parents
    assert reached(result, "own", "Mine.handle") == {"own", "Mine.handle"}


def test_annotation_is_used_only_when_enabled(link):
    assert "kit.core.Base.login" not in link("shop.injected").parents
    steps = link("shop.injected", ANNOTATION).path("kit.core.sink")
    assert steps[0]["origin"] == ANNOTATION
    assert "kit.core.Base.login" not in link("shop.untyped", ANNOTATION).parents


def test_import_prediction_skips_the_main_block(link):
    assert not reached(link("boot.handler"), "Red.run")
    result = link("boot.handler", IMPORT)
    assert reached(result, "Red.run", "Blue.run") == {"Red.run"}
    assert result.path("shop.Red.run")[0]["origin"] == IMPORT


def test_missing_path_stays_unknown_while_a_frontier_is_open(link):
    result = link("shop.untyped")
    assert result.verdict(["kit.core.sink"]) == "UNKNOWN"
    assert link("shop.red").verdict(["shop.Red.run"]) == "CANDIDATE_PATH"


def test_unknown_prediction_is_rejected(link):
    with pytest.raises(ValueError):
        link("shop.red", "guess")


def test_reexport_lookup_ends_on_self_referencing_names(tmp_path):
    index = ProgramIndex()
    index.add_tree(write(tmp_path, {
        "pkg/__init__.py": "from .tool import tool\nfrom .gone import gone\nfrom .star import *\n",
        "pkg/tool.py": "def tool(): pass\n",
        "pkg/star.py": "from pkg import *\nclass Thing:\n    def go(self): pass\n",
    }), "package")
    assert index.canonical("pkg.tool") == "pkg.tool.tool"
    assert index.canonical("pkg.Thing.go") == "pkg.star.Thing.go"
    for missing in ("pkg.gone", "pkg.tool.other", "pkg.absent", "pkg.star.absent"):
        assert index.canonical(missing) is None


def test_module_level_aliases_and_shared_instances(tmp_path):
    index = ProgramIndex()
    index.add_tree(write(tmp_path, {
        "jot/__init__.py": "from .api import decode, encode\nfrom .db import Conn\n"
                           "connect = Link = Conn\nloop = other\nother = loop\n",
        "jot/api.py": "class Base:\n    def encode(self): pass\n"
                      "class Coder(Base):\n    def decode(self, token): pass\n"
                      "_shared = Coder()\ndecode = _shared.decode\nencode = _shared.encode\n"
                      "def f():\n    local = _shared.decode\n",
        "jot/db.py": "class Conn:\n    def __init__(self): pass\n",
    }), "package")

    def entered(name):
        found = index.callable(name)
        return found and (found[0].name, found[1])

    # The instance is bound, so call arguments do not shift onto ``self``.
    assert entered("jot.decode") == ("jot.api.Coder.decode", "jot.api.Coder")
    assert entered("jot.encode") == ("jot.api.Base.encode", "jot.api.Coder")
    assert entered("jot.connect") == entered("jot.Link") == (
        "jot.db.Conn.__init__", "jot.db.Conn")
    for missing in ("jot.loop", "jot.api.local", "jot.api._shared", "jot.api._shared.gone"):
        assert entered(missing) is None


def test_package_entry_point_starts_a_path(link):
    target = "kit.core.Base.login"
    assert target not in link("shop.safe").parents
    result = link("shop.safe", package_roots=["kit.Server.login"])
    assert result.path("kit.core.sink") == [
        {"caller": target, "callee": "kit.core.sink", "origin": "package_pyflow_edge"}]


def test_missing_entry_points_are_reported_not_fatal(link):
    result = link("shop.red shop.gone", package_roots=["kit.absent"])
    assert reached(result, "Red.run") == {"Red.run"}
    assert result.open_frontiers["entry_point_not_found"] == 2


def test_without_bound_values_callbacks_are_lost(link):
    assert not reached(link("shop.red", bind_values=False), "Red.run", "safe")
