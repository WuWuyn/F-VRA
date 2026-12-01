from hashlib import sha256
from pathlib import Path
import sys


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

from audit_vf_negative_closure_50000_873 import (  # noqa: E402
    LexicalAudit, attach_open, node, target_closure,
)
from contextual_stitch_50000 import Sources  # noqa: E402


def test_lexically_bound_finite_side_can_certify_a_disjoint_target(tmp_path):
    fixture = b"def helper():\n    return None\n\ndef entry():\n    helper()\n\ndef vf():\n    pass\n"
    (tmp_path / "core.py").write_bytes(fixture)
    sources = Sources({"application": tmp_path}, {"application": {"core.py": sha256(fixture).hexdigest()}})
    lexical = LexicalAudit(sources)
    root, helper, target = (node("application", f"core.{name}") for name in ("entry", "helper", "vf"))
    fact = {"caller": "core.entry", "callsite_id": "core.py:5:4:source"}
    finite = lexical.envelope("application", fact)
    assert finite["targets"] == [helper]
    assert not attach_open([], {root, helper}, lexical, {(root, "core.py", 5, 4): {helper}})
    flags = {name: True for name in ("environment_verified", "root_set_complete", "vf_anchor_verified",
                                     "source_scope_complete", "edge_coverage_complete")}
    resolved = [{"caller": root, **finite}]
    confirmed = target_closure("fixture", target, [root], set(), resolved, [], flags, "fixture-sha")
    assert confirmed["decision"] == "UNREACHABLE_UNDER_MODEL" and confirmed["closure_certificate"]
    blocker = {"caller": helper, "owner": "application", "reason": "OPEN_CALLBACK"}
    open_result = target_closure("fixture", target, [root], set(), resolved, [blocker], flags, "fixture-sha")
    assert open_result["decision"] == "UNKNOWN"
    assert open_result["finite_sites_disjoint_from_vf_and_open_effects"] == 0
    reached = target_closure("fixture", helper, [root], set(), resolved, [], flags, "fixture-sha")
    assert reached["decision"] == "UNKNOWN" and "MAY_PATH_TO_TARGET" in reached["reason_codes"]


def test_unmodeled_module_effect_cannot_attest_body_closure(tmp_path):
    fixture = b"from opaque import plugin\n\ndef entry():\n    return None\n"
    (tmp_path / "core.py").write_bytes(fixture)
    sources = Sources({"application": tmp_path}, {"application": {"core.py": sha256(fixture).hexdigest()}})
    lexical = LexicalAudit(sources)
    assert lexical.body_closed(node("application", "core.entry"), {}) == "MODULE_EFFECTS_UNMODELED"
