from pathlib import Path
import sys


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

from replay_receiver_repairs_50000_873 import walk  # noqa: E402


def test_reviewed_receiver_chain_requires_its_entry_and_all_reviewed_links():
    baseline = {"reviewed_root": {"entry"}, "other_root": {"dispatch"}}
    reviewed = {
        0: {"caller_node": "entry", "callee_node": "dispatch"},
        1: {"caller_node": "dispatch", "callee_node": "target"},
    }
    assert walk(baseline, ("reviewed_root",), "target", "entry", reviewed)[0]
    assert not walk(baseline, ("reviewed_root", "other_root"), "target")[0]
    assert not walk(baseline, ("other_root",), "target", "entry", reviewed)[0]
    assert not walk(baseline, ("reviewed_root",), "target", "entry", {1: reviewed[1]})[0]
