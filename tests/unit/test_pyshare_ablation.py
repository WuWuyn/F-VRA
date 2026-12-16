"""Each switch of tools/pyshare_ablation.py removes its own part and leaves the others."""
import gzip
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from pyshare_ablation import PARTS, analyse  # noqa: E402
from pyshare_facts import FACTS_FORMAT, facts_below  # noqa: E402
from pyshare_link import Program  # noqa: E402

LIBRARY = """
class Client:
    def send(self): goal()
def goal(): pass
def use(client): client.send()
def apply(function): function()
def outer(): use(Client())
"""
CASES = {  # program -> parts without which the path is lost
    "import lib\ndef entry(): lib.goal()\n": set(),
    "import lib\ndef entry():\n    c = lib.Client()\n    c.send()\n": {"A-names"},
    "import lib\ndef entry(): lib.use(lib.Client())\n": {"A-names", "A-params", "A-cross"},
    "import lib\ndef entry(): lib.outer()\n": {"A-names", "A-params"},
    "import lib\ndef entry(): lib.apply(lib.goal)\n": {"A-names", "A-params", "A-cross", "A-callback"},
    "import lib\ndef entry(c: lib.Client): c.send()\n": {"A-names", "A-declared"},
}


@pytest.mark.parametrize("part", sorted(PARTS))
@pytest.mark.parametrize("application", CASES)
def test_a_switch_removes_only_its_part(tmp_path, application, part):
    for name, file, source in (("app", "main.py", application), ("lib", "lib.py", LIBRARY)):
        folder = tmp_path / name
        folder.mkdir()
        (folder / file).write_text(source)
        output = tmp_path / FACTS_FORMAT / f"{name}.json.gz"
        output.parent.mkdir(exist_ok=True)
        output.write_bytes(gzip.compress(json.dumps(facts_below(folder, folder)).encode()))
    result = analyse(Program(tmp_path / "engine", "app", {"lib": "lib"}), ["main.entry"], {"lib.goal"}, part)
    assert ("lib.goal" in result["paths"]) is (part not in CASES[application])
