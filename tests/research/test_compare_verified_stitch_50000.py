from pathlib import Path
import sys


sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

from compare_verified_stitch_50000_873 import score  # noqa: E402


def test_selective_metrics_report_coverage_and_recall_over_all_positives():
    rows = [{"label": label, "baseline": {"selective_graph": prediction}}
            for label, prediction in (("Reachable", "Reachable"), ("Reachable", "UNKNOWN"),
                                      ("Unreachable", "Unreachable"), ("Unreachable", "UNKNOWN"))]
    metric = score(rows, "baseline", "selective_graph")
    assert metric["precision"] == metric["recall"] == metric["f1"] == 1
    assert metric["unknown_positive"] == metric["unknown_negative"] == 1
    assert metric["recall_all_reference_positives"] == metric["decision_coverage"] == 0.5


def test_missed_positives_give_zero_graph_f1_even_with_no_positive_predictions():
    metric = score([{"label": "Reachable", "baseline": {"bounded_graph": "Unreachable"}}],
                   "baseline", "bounded_graph")
    assert metric["precision"] is None
    assert metric["recall"] == metric["f1"] == 0
