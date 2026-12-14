"""Small programs whose answer is known, for tools/pyshare_facts.py and tools/pyshare_link.py."""
import gzip
import json
from pathlib import Path
import sys
from textwrap import dedent

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from pyshare_facts import FACTS_FORMAT, facts_below  # noqa: E402
from pyshare_link import Program, analyse  # noqa: E402

LIBRARY = """
    from functools import wraps

    class Base:
        def send(self, data):
            return self.encode(data)
        def encode(self, data):
            return data

    class Client(Base):
        def __init__(self, hook=None):
            self.hook = hook
            self.parsers = {}
            self.parsers["x"] = Parser()
        def encode(self, data):
            danger(data)
        def fire(self):
            self.hook()
        def parse(self, name):
            for key, parser in self.parsers.items():
                parser.feed(name)
        @property
        def body(self):
            return read_body()

    class Other:
        def encode(self, data):
            other()

    class Parser:
        def feed(self, name):
            fed()

    class Session:
        def __init__(self):
            self.adapters = dict()
            self.mount("x", Client())
            self.mount("y", Client())
        def mount(self, prefix, adapter):
            self.adapters[prefix] = adapter
            for key in [k for k in self.adapters]:
                self.adapters[key] = self.adapters.pop(key)
        def get_adapter(self, url):
            for prefix, adapter in self.adapters.items():
                return adapter
        def request(self, url):
            adapter = self.get_adapter(url)
            return adapter.send(url)

    def danger(data): pass
    def other(): pass
    def fed(): pass
    def read_body(): pass
    def wrapped(): pass

    def make():
        return Client()

    def guard(function):
        @wraps(function)
        def inner(*args):
            wrapped()
            return function(*args)
        return inner

    def apply(function):
        function()
"""


@pytest.fixture
def reach(tmp_path):
    def run(application: str, target: str, config: str, cap: int = 5) -> bool:
        keys = {}
        for name, source in (("app", application), ("lib", LIBRARY), ("far", "class Far:\n    def rare(self): lost()\ndef lost(): pass\n")):
            folder = tmp_path / name
            folder.mkdir(exist_ok=True)
            (folder / ("main.py" if name == "app" else f"{name}.py")).write_text(dedent(source))
            facts = facts_below(folder, folder)
            assert not facts["skipped"]
            output = tmp_path / FACTS_FORMAT / f"{name}.json.gz"
            output.parent.mkdir(exist_ok=True)
            output.write_bytes(gzip.compress(json.dumps(facts).encode()))
            keys[name] = name
        program = Program(tmp_path / "engine", keys.pop("app"), keys)
        result = analyse(program, ["main.entry"], {target}, config, cap=cap)
        assert result["status"] == "DONE"
        return target in result["paths"]
    return run


@pytest.mark.parametrize("body, target", [
    ("lib.danger(1)", "lib.danger"),
    ("from lib import danger as d; d(1)", "lib.danger"),
])
def test_every_configuration_follows_a_resolved_name(reach, body, target):
    assert reach(f"import lib\ndef entry():\n    {body}\n", target, "S0")


@pytest.mark.parametrize("application, target", [
    ("import lib\ndef entry():\n    c = lib.Client()\n    c.send(1)\n", "lib.danger"),  # inherited, then overridden
    ("import lib\ndef entry():\n    lib.make().send(1)\n", "lib.danger"),
    ("import lib\ndef entry(c: lib.Client):\n    c.send(1)\n", "lib.danger"),
    ("import lib\ndef entry():\n    lib.Client().parse('x')\n", "lib.fed"),  # value stored in a container
    ("import lib\ndef entry():\n    return lib.Client().body\n", "lib.read_body"),
    ("import lib\ndef entry():\n    lib.apply(lib.other)\n", "lib.other"),
    ("import lib\ndef cb():\n    lib.other()\ndef entry():\n    lib.Client(cb).fire()\n", "lib.other"),
    ("import lib\n@lib.guard\ndef entry():\n    pass\n", "lib.wrapped"),
    ("import lib, threading\ndef entry():\n    threading.Thread(target=lib.other).start()\n", "lib.other"),
    ("import lib\nclass Mine(lib.Client):\n    pass\ndef entry():\n    Mine().send(1)\n", "lib.danger"),
    ("import lib\nclient = lib.Client()\ndef entry():\n    client.send(1)\n", "lib.danger"),
    ("import lib\nclass Port:\n    def go(self): ...\nclass Real(Port):\n    def go(self): lib.danger(1)\n"
     "def entry(port: Port):\n    port.go()\n", "lib.danger"),  # a declared type admits its subclasses
    ("import lib\ndef entry(items: list[lib.Client]):\n    for item in items:\n        item.send(1)\n", "lib.danger"),
    ("import lib\nif lib.FLAG:\n    def go(): ...\nelse:\n    def go(): lib.Client().send(1)\ndef entry(): go()\n", "lib.danger"),
    ("import lib\ndef entry():\n    with lib.Session() as s:\n        s.request(1)\n", "lib.danger"),
    ("import lib, copy\ndef entry():\n    copy.copy(lib.Client()).send(1)\n", "lib.danger"),
    ("from tools import import_string\nNAME = 'lib.Client'\ndef entry():\n    import_string(NAME)().send(1)\n", "lib.danger"),
    ("import lib\ndef entry():\n    with lib.Client() as c:\n        c.send(1)\n", "lib.danger"),
])
def test_known_values_cross_packages(reach, application, target):
    assert reach(application, target, "S1")
    assert reach(application, target, "S3")


@pytest.mark.parametrize("config", ["S1", "S3"])
def test_a_known_receiver_excludes_other_classes(reach, config):
    assert not reach("import lib\ndef entry():\n    lib.Client().send(1)\n", "lib.other", config)


@pytest.mark.parametrize("config, expected", [("S0", False), ("S1", False), ("S2", True), ("S3", True), ("S4", True)])
def test_an_unknown_receiver_uses_names_only_in_the_fallback(reach, config, expected):
    assert reach("import lib\ndef entry(c):\n    c.feed(1)\n", "lib.fed", config) is expected


@pytest.mark.parametrize("config, expected", [("S2", False), ("S3", False), ("S4", True)])
def test_the_fallback_respects_imports(reach, config, expected):
    assert reach("import lib\ndef entry(c):\n    c.rare()\n", "far.lost", config) is expected


def test_the_fallback_stops_at_its_cap(reach):
    application = "import lib\ndef entry(c):\n    c.encode(1)\n"  # three classes define encode
    assert not reach(application, "lib.danger", "S3", cap=2)
