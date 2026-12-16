"""The application context of tools/pyshare_context.py: what it must still find, and what it must keep apart."""
import gzip
import json
from pathlib import Path
import sys
from textwrap import dedent

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import pyshare_context  # noqa: E402
from pyshare_facts import FACTS_FORMAT, facts_below  # noqa: E402
import pyshare_link  # noqa: E402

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
    def run(application: str, target: str, **options) -> tuple[bool, bool]:
        """(found by T1, found with the application context)"""
        for name, source in (("app", application), ("lib", LIBRARY)):
            folder = tmp_path / name
            folder.mkdir(exist_ok=True)
            (folder / ("main.py" if name == "app" else "lib.py")).write_text(dedent(source))
            output = tmp_path / FACTS_FORMAT / f"{name}.json.gz"
            output.parent.mkdir(exist_ok=True)
            output.write_bytes(gzip.compress(json.dumps(facts_below(folder, folder)).encode()))

        def program():
            return pyshare_link.Program(tmp_path / "engine", "app", {"lib": "lib"})
        joined = pyshare_link.analyse(program(), ["main.entry"], {target}, "T1")
        apart = pyshare_context.analyse(program(), ["main.entry"], {target}, **options)
        assert joined["status"] == apart["status"] == "DONE"
        return target in joined["paths"], target in apart["paths"]
    return run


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
def test_the_context_loses_no_known_path(reach, application, target):
    assert reach(application, target) == (True, True)


TWO_HOOKS = """
import lib
def first(): return lib.Client(lib.other)
def second(): lib.Client(lib.fed).fire()
def entry():
    first()
    second()
"""


def test_objects_made_in_two_places_keep_their_own_hooks(reach):
    """The hook that calls other() is stored but its client never fires."""
    assert reach(TWO_HOOKS, "lib.other") == (True, False)
    assert reach(TWO_HOOKS, "lib.fed") == (True, True)


def test_contexts_above_the_limit_are_joined_not_dropped(reach):
    assert reach(TWO_HOOKS, "lib.fed", contexts=0) == (True, True)
    assert reach(TWO_HOOKS, "lib.other", contexts=0)[1]


def test_an_object_used_far_from_where_it_was_made(reach):
    application = """
import lib
def make(): return lib.Client(lib.other)
def use(client): client.fire()
def entry(): use(make())
"""
    assert reach(application, "lib.other") == (True, True)


def test_a_hook_set_after_the_object_was_made(reach):
    application = """
import lib
def entry():
    session = lib.Session()
    more(session)
    session.request(1)
def more(session): session.mount("z", lib.Client())
"""
    assert reach(application, "lib.danger") == (True, True)
