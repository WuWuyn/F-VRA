import ast
from hashlib import sha256
from pathlib import Path
import sys

import pytest


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

from contextual_stitch_50000 import Sources  # noqa: E402
from declarative_di_binding import APP, declarative_overlays  # noqa: E402
from evaluate_declarative_di_50000_873 import walk, witness  # noqa: E402


SOURCE = """
from fastapi import Depends as dependency
from dependency_injector.containers import DeclarativeContainer as Containers, WiringConfiguration
from dependency_injector.providers import Factory as Maker
from dependency_injector.wiring import Provide as Value, inject as wired
from another_lib import sink

class Worker:
    def run(self):
        sink()

class Decoy:
    def run(self):
        sink()

class Services(Containers):
    wiring_config = WiringConfiguration(packages=["feature"])
    logic = Maker(Worker)

services = Services()

@wired
async def handler(task=dependency(Value[Services.logic])):
    task.run()

async def other(task):
    task.run()
"""


def candidate(tmp_path, source, initial=None):
    tmp_path.joinpath("feature.py").write_bytes(source.encode())
    sha = sha256(source.encode()).hexdigest()
    sources = Sources({APP: tmp_path}, {APP: {"feature.py": sha}})
    tree = ast.parse(source)
    handler = next(item for item in tree.body if isinstance(item, ast.AsyncFunctionDef) and item.name == "handler")
    call = next(item for item in ast.walk(handler) if isinstance(item, ast.Call)
                and isinstance(item.func, ast.Attribute) and item.func.attr == "run")
    root = "application|feature.handler"
    frontier = {"owner": APP, "caller": "feature.handler", "callsite_id": f"feature.py:{call.lineno}:{call.col_offset}:source"}
    graph = {"roots": initial or [root], "edges": [], "unresolved": [frontier],
             "definitions": {"package:another-lib@1": ["another_lib.sink"]}}
    return graph, declarative_overlays(sources, graph, [{"test_api_fixture": True}], {"feature.handler"})


def test_aliases_bind_concrete_provider_and_never_bind_the_same_named_decoy(tmp_path):
    target = {"package:another-lib@1|another_lib.sink"}
    graph, overlay = candidate(tmp_path, SOURCE)
    assert len(overlay) == 1
    assert witness(walk(graph, {})[0], target) is None
    found = witness(walk(graph, overlay)[0], target)
    assert [edge["callee"] for edge in found["edges"]] == ["feature.Worker.run", "another_lib.sink"]
    other_root = "application|feature.other"
    graph["roots"] = [other_root]
    graph["edges"] = [{"edge_id": "direct", "caller_node": other_root, "callee_node": "application|feature.handler"}]
    assert witness(walk(graph, overlay)[0], target) is None


@pytest.mark.parametrize("source", [
    SOURCE.replace("services = Services()", "def unused_bootstrap():\n    services = Services()"),
    SOURCE.replace('packages=["feature"]', 'packages=["different_project"]'),
    SOURCE.replace("services = Services()", "services = Services()\nservices.logic.override(Maker(Decoy))"),
    SOURCE.replace("services = Services()", "services = Services()\nServices.logic = Maker(Decoy)"),
    SOURCE.replace("    task.run()", "    task = Decoy()\n    task.run()", 1),
])
def test_rule_abstains_if_wiring_or_binding_is_unsupported(tmp_path, source):
    _, overlay = candidate(tmp_path, source)
    assert overlay == {}
