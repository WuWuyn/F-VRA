from hashlib import sha256
from pathlib import Path
import sys


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

from contextual_stitch_50000 import (  # noqa: E402
    SignalRegistry, Sources, formal_call, frontier_slice, frontier_support, traversal, witness,
)
from run_contextual_stitch_50000_873 import raw_array, variant_edges  # noqa: E402


def source_files(tmp_path, files):
    hashes = {}
    for relative, source in files.items():
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(source.encode())
        hashes[relative] = sha256(path.read_bytes()).hexdigest()
    return Sources({"package": tmp_path}, {"package": hashes})


def edge(identity, caller, callee, site):
    return {"edge_id": identity, "owner": "package", "target_owner": "package",
            "caller": caller, "callee": callee, "caller_node": f"package|{caller}",
            "callee_node": f"package|{callee}", "callsite_id": site,
            "source_path": site.rsplit(":", 3)[0]}


def test_receiver_and_callback_bound_to_their_arrival(tmp_path):
    sources = source_files(tmp_path, {"lib.py": "def run(worker, done):\n    worker.run()\n    done()\n"})
    links = [edge("A", "app.entry_a", "lib.run", "app.py:1:0:0"),
             edge("B", "app.entry_b", "lib.run", "app.py:2:0:0")]
    dynamic = {}
    for line in (2, 3):
        row = {"owner": "package", "caller": "lib.run", "callsite_id": f"lib.py:{line}:4:0"}
        formal, member = formal_call(sources, "package", row)
        dynamic[line] = {**row, "formal": formal, "member": member}
    bindings = {
        "A": {"one": {"values": {"worker": ["instance:lib.Red"], "done": ["func:app.after_a"]}}},
        "B": {"one": {"values": {"worker": ["instance:lib.Blue"], "done": ["func:app.after_b"]}}},
    }
    variants = variant_edges(sources, links, {"package|lib.run": dynamic}, bindings,
                            lambda symbol: "package|" + symbol)
    parents, _, _, _ = traversal(["package|app.entry_a"], links, variants, SignalRegistry(sources))
    assert witness(parents, {"package|lib.Red.run"})["edges"][-1]["matching_rule"] == "BOUND_RECEIVER"
    assert witness(parents, {"package|app.after_a"})["edges"][-1]["matching_rule"] == "BOUND_CALLBACK"
    assert witness(parents, {"package|lib.Blue.run", "package|app.after_b"}) is None


def test_relative_signal_import_distinguishes_instances(tmp_path):
    sources = source_files(tmp_path, {
        "django/contrib/auth/__init__.py": "from .signals import failed\ndef auth():\n    failed.send()\n"
        "from django.core.signals import changed\ndef positive():\n    changed.send()\n",
        "django/contrib/auth/signals.py": "from django.dispatch import Signal\nfailed = Signal()\n",
        "django/core/signals.py": "from django.dispatch import Signal\nchanged = Signal()\n",
        "django/dispatch/dispatcher.py": "class Signal:\n    def send(self):\n"
        "        sync_receivers, async_receivers = self._live_receivers(None)\n"
        "        for receiver in sync_receivers:\n            receiver()\n",
        "django/target.py": "from django.dispatch import receiver\nfrom django.core.signals import changed\n"
        "@receiver(changed)\ndef callback():\n    pass\n",
    })
    entry = edge("entry", "django.contrib.auth.auth", "django.dispatch.dispatcher.Signal.send",
                 "django/contrib/auth/__init__.py:3:4:0")
    callback = edge("callback", "django.dispatch.dispatcher.Signal.send", "django.target.callback",
                    "django/dispatch/dispatcher.py:5:12:0")
    parents, _, rejected, _ = traversal([entry["caller_node"]], [entry, callback], {}, SignalRegistry(sources))
    assert witness(parents, {callback["callee_node"]}) is None
    assert [value["rule"] for value in rejected.values()] == ["RECEIVER_REGISTRATION_MISMATCH"]
    positive = edge("positive", "django.contrib.auth.positive", entry["callee"],
                    "django/contrib/auth/__init__.py:6:4:0")
    parents, _, _, _ = traversal([positive["caller_node"]], [positive, callback], {}, SignalRegistry(sources))
    assert witness(parents, {callback["callee_node"]}) is not None
    parents, _, rejected, _ = traversal([entry["callee_node"]], [callback], {}, SignalRegistry(sources))
    assert witness(parents, {callback["callee_node"]}) is None
    assert [value["rule"] for value in rejected.values()] == ["RECEIVER_IDENTITY_UNVERIFIED"]


def test_frontier_keeps_open_calls_and_excludes_only_disjoint_finite_continuation():
    link = edge("e", "dispatcher", "leaf", "dispatcher.py:4:4:0")
    reached = {link["caller_node"], link["callee_node"]}
    native = {"owner": "package", "callsite_id": link["callsite_id"], "callee": "leaf", "reason": "body_missing"}
    rows, counts = frontier_slice([native], reached, {"e": link}, {},
                                  {("package", link["callsite_id"]): {"dispatcher"}})
    assert not rows and counts["caller_recovered"] == counts["exact_target_body_linked"] == 1
    finite = {**native, "caller": "dispatcher", "candidate_node": link["callee_node"],
              "reason": "REGISTRY_CANDIDATE_UNVERIFIED"}
    assert frontier_support([finite], {"e": link}, {"package|unrelated"}, reached)[1] == 1
    assert frontier_support([finite], {"e": link}, {link["callee_node"]}, reached)[1] == 0
    open_call = {**native, "caller": "leaf", "reason": "DYNAMIC_TARGET"}
    assert frontier_support([finite, open_call], {"e": link}, {"package|unrelated"}, reached)[1] == 0


def test_frozen_json_can_contain_isolated_unicode_escape(tmp_path):
    path = tmp_path / "raw.json"
    path.write_bytes(br'{"facts": {"rows": [{"value": "\ud800"}]}}')
    assert list(raw_array(path, "facts", "rows")) == [{"value": "\ud800"}]
