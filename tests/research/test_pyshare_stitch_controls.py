import json
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
import pyshare_stitch_controls as controls  # noqa: E402


def test_shared_preparation_and_per_arm_checkpoints(tmp_path, capsys):
    with (
        patch.object(controls.ProjectIndex, "build", autospec=True,
                     side_effect=controls.ProjectIndex.build) as index_build,
        patch.object(controls.WorklistProjectAnalyzer, "run", autospec=True,
                     side_effect=controls.WorklistProjectAnalyzer.run) as graph_build,
        patch.object(controls, "publish", wraps=controls.publish) as publish,
    ):
        path = controls.run(tmp_path)
    assert graph_build.call_count == index_build.call_count == len(controls.CONTROLS)
    assert publish.call_count >= len(controls.CONTROLS) * len(controls.ARMS) + 2
    state = json.loads(path.read_bytes())
    assert state["status"] == "COMPLETE"
    assert state["prepared_scopes"] == 2
    expected_fp = {"member_expansion": 4, "context_filtered": 2,
                   "priority_import": 1, "all_members_combined": 0}
    for arm, fp in expected_fp.items():
        assert state["configurations"][arm] == {"scopes": 2, "TP": 4, "FP": fp, "FN": 0, "TN": 4 - fp}
    capsys.readouterr()
    controls.watch(tmp_path)
    assert "all_members_combined" in capsys.readouterr().out


def test_labels_match_execution_of_control_programs(tmp_path):
    applications = {"paint": "app.entry(app.Brush())", "dispatch": "app.entry()"}
    for name, (programs, labels) in controls.CONTROLS.items():
        folder = tmp_path / name
        folder.mkdir()
        for module, source in programs.items():
            (folder / (module + ".py")).write_text(source, encoding="utf-8")
        driver = (
            "import sys, json, app\n"
            "calls = set()\n"
            "def record(frame, event, arg):\n"
            "    if event == 'call':\n"
            "        calls.add(frame.f_globals['__name__'] + '.' + frame.f_code.co_qualname)\n"
            "sys.setprofile(record)\n"
            + applications[name] + "\n"
            "sys.setprofile(None)\n"
            "print(json.dumps(sorted(calls)))\n"
        )
        output = subprocess.check_output([sys.executable, "-c", driver], cwd=folder)
        observed = set(json.loads(output))
        assert {symbol: symbol in observed for symbol in labels} == labels
