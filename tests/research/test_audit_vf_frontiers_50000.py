from pathlib import Path
import sys


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

from audit_vf_frontiers_50000_873 import (  # noqa: E402
    NATIVE_LIST_APPEND, group_frontiers, key, reverse_toward, route_from,
)


def test_finite_list_append_does_not_discharge_open_dispatch():
    exact = {"owner": "application", "caller": "app.root", "callsite_id": "app.py:7:4:0",
             "callee": NATIVE_LIST_APPEND, "reason": "TARGET_OUTSIDE_VERIFIED_FACTS"}
    incomplete = {**exact, "reason": "INCOMPLETE_TARGET_SET"}
    unknown = {**exact, "callee": "<dynamic>.app.root", "reason": "DYNAMIC_TARGET"}
    graph = {"relevant_frontiers_before_vf_filter": [exact, incomplete, unknown]}
    groups, discharged, opaque = group_frontiers(graph, {}, {key(exact)})
    assert not groups
    assert discharged == [exact]
    assert opaque == [incomplete, unknown]
    assert not group_frontiers(graph, {}, set())[1]


def test_named_graph_search_does_not_promote_rejected_source_edge():
    route = {"vf": {"caller": {"callee_node": "vf", "site": "dynamic dispatch"}},
             "caller": {"root": {"callee_node": "caller", "site": "explicit call"}}}
    named = reverse_toward("vf", route)
    assert len(route_from("root", named)) == 2
    replayed = reverse_toward("vf", route, lambda edge: edge["site"] == "explicit call")
    assert "root" not in replayed
