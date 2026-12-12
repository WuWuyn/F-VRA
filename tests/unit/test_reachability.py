import json
from pathlib import Path
from textwrap import dedent

import pytest
from typer.testing import CliRunner

from pyshare.analysis.callgraph.project_builder import build_project_graph
from pyshare.analysis.package.callgraph import LibraryAnalyzer
from pyshare.analysis.package.summary import build_library_summary
from pyshare.cli.main import app
from pyshare.core.models import ExternalNode, LibrarySummary, Verdict
from pyshare.reachability.engine import ReachabilityQueryEngine
from pyshare.reachability.service import check_transitive_reachability


def test_reachability_matches_direct_vulnerable_usage():
    ui = [
        ExternalNode(
            file_path="<external:requests>",
            function_name="requests.get",
            qualified_name="requests.get",
            target_module="requests",
            target_name="get",
        )
    ]

    report = ReachabilityQueryEngine(ui, {}, {"requests.get"}).check_reachability()

    assert report.is_vulnerable is True
    assert report.paths[0].tpl_chain == ["requests.get"]


def test_reachability_expands_library_summary_outer_reach():
    ui = [
        ExternalNode(
            file_path="<external:sample>",
            function_name="sample.public_api",
            qualified_name="sample.public_api",
            target_module="sample",
            target_name="public_api",
        )
    ]
    summary = LibrarySummary(
        inner_summary={"sample.public_api": {"sample.Client.fetch"}},
        outer_summary={"sample.public_api": {"requests.get"}},
    )

    report = ReachabilityQueryEngine(ui, {"sample": summary}, {"requests.get"}).check_reachability()

    assert report.is_vulnerable is True
    assert report.paths[0].tpl_chain == ["sample.public_api", "requests.get"]


def test_reachability_follows_transitive_outer_summaries():
    ui = [
        ExternalNode(
            file_path="<external:mocklib_a>",
            function_name="mocklib_a.safe_entry",
            qualified_name="mocklib_a.safe_entry",
            target_module="mocklib_a",
            target_name="safe_entry",
        )
    ]
    summaries = {
        "mocklib_a": LibrarySummary(
            outer_summary={"mocklib_a.safe_entry": {"mocklib_b.bridge"}},
        ),
        "mocklib_b": LibrarySummary(
            outer_summary={"mocklib_b.bridge": {"mockvuln.dangerous_sink"}},
        ),
    }

    report = ReachabilityQueryEngine(
        ui,
        summaries,
        {"mockvuln.dangerous_sink"},
    ).check_reachability()

    assert report.is_vulnerable is True
    assert report.paths[0].tpl_chain == [
        "mocklib_a.safe_entry",
        "mocklib_b.bridge",
        "mockvuln.dangerous_sink",
    ]


@pytest.fixture
def mixed_receiver_project(tmp_path: Path) -> tuple[Path, Path]:
    project = tmp_path / "project"
    project.mkdir()
    (project / "app.py").write_text(
        dedent("""\
            from reader_ext import RemoteReader

            class BaseReader:
                def read(self):
                    return "local"

            class FastReader(BaseReader):
                pass

            def run(use_remote):
                obj = FastReader()
                if use_remote:
                    obj = RemoteReader()
                return obj.read()

            if __name__ == "__main__":
                run(True)
        """),
        encoding="utf-8",
    )
    package_root = tmp_path / "packages"
    package = package_root / "reader_ext"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text(
        dedent("""\
            class RemoteReader:
                def __init__(self):
                    self.value = "remote"

                def read(self):
                    return self._parse()

                def _parse(self):
                    return self.value
        """),
        encoding="utf-8",
    )
    return project, package_root


def test_reachability_keeps_internal_and_external_method_targets(mixed_receiver_project):
    project, package_root = mixed_receiver_project

    analyzer = LibraryAnalyzer()
    package_graph = analyzer.build_library_graph(package_root)
    summary = build_library_summary(package_graph, analyzer.index.public_api)
    graph, usage_index = build_project_graph(project)
    target = "reader_ext.RemoteReader._parse"
    report = check_transitive_reachability(
        project,
        {target},
        summaries={"reader_ext": summary},
        project_graph=graph,
        usage_index=usage_index,
    )

    assert report.verdict is Verdict.REACHABLE
    assert {
        (edge.callee.qualified_name, edge.callee.is_external)
        for edge in graph.edges
        if edge.caller.qualified_name == "app.run" and edge.call_expr == "obj.read()"
    } == {
        ("app.BaseReader.read", False),
        ("reader_ext.RemoteReader.read", True),
    }
    assert "reader_ext.RemoteReader.read" in report.usage_index
    assert [path.tpl_chain for path in report.paths] == [
        ["app.run", "reader_ext.RemoteReader.read", target],
    ]


def test_scan_cli_reaches_target_from_package_source(mixed_receiver_project):
    project, package_root = mixed_receiver_project
    target = "reader_ext.RemoteReader._parse"
    result = CliRunner().invoke(app, [
        "scan", "--cve", "CVE-FIXTURE", "--project", str(project),
        "--vf", target, "--package-source", f"reader_ext={package_root / 'reader_ext'}",
        "--explain", "--format", "json",
    ])

    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert report["verdict"] == "reachable"
    assert report["hit_set"] == [target]
    assert report["call_chain"] == ["app.run", "reader_ext.RemoteReader.read", target]


def test_scan_cli_uses_file_targets_and_package_reports(tmp_path, mixed_receiver_project):
    project, _ = mixed_receiver_project
    other_project = tmp_path / "unrelated"
    other_project.mkdir()
    (other_project / "app.py").write_text("def run():\n    return 0\n", encoding="utf-8")
    portfolio = tmp_path / "portfolio.yml"
    portfolio.write_text(json.dumps({"projects": [
        {"path": str(project)}, {"path": str(other_project)},
    ]}), encoding="utf-8")
    target = "reader_ext.RemoteReader._parse"
    vf_file = tmp_path / "targets.json"
    vf_file.write_text(json.dumps([target]), encoding="utf-8")
    package_report = tmp_path / "package-report.json"
    package_report.write_text(json.dumps({"edges_detail": [{
        "caller": "reader_ext.RemoteReader.read", "callee": target, "callee_type": "internal",
    }]}), encoding="utf-8")
    output = tmp_path / "scan.json"

    result = CliRunner().invoke(app, [
        "scan", "--cve", "CVE-FIXTURE", "--portfolio", str(portfolio),
        "--vf-file", str(vf_file), "--package-report", f"reader_ext={package_report}",
        "--explain", "--format", "json", "--output", str(output), "--fail-on-affected",
    ])

    assert result.exit_code == 1, result.output
    reports = json.loads(output.read_text(encoding="utf-8"))
    assert [report["verdict"] for report in reports] == ["reachable", "not_reachable"]
    assert reports[0]["call_chain"] == ["app.run", "reader_ext.RemoteReader.read", target]


def test_scan_cli_reports_unknown_without_target_names(tmp_path):
    result = CliRunner().invoke(app, [
        "scan", "--cve", "CVE-FIXTURE", "--project", str(tmp_path), "--format", "json",
    ])

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["verdict"] == "unknown"
    assert "--vf or --vf-file" in result.stderr


def test_pyshare_worker_reaches_package_internal_and_nested_targets(tmp_path):
    from pyshare.evaluation.reachability_worker import _pyshare

    _write_tree(tmp_path, {
        "app/main.py": (
            "from lib import core\n"
            "def view_flat():\n"
            "    core.flat()\n"
            "def view_nested():\n"
            "    core.outer()\n"
            "def create_app():\n"
            "    def handler():\n"
            "        core.vf()\n"
            "    return handler\n"
        ),
        "deps/lib/__init__.py": "",
        "deps/lib/core.py": (
            "def vf():\n    return 1\n"
            "def flat():\n    vf()\n"
            "def outer():\n"
            "    def inner():\n"
            "        vf()\n"
            "    inner()\n"
        ),
    })
    options = {"max_depth": 25}

    def hits(root):
        return _pyshare(tmp_path, ["main.py"], {root}, {"lib.core.vf"}, options)

    for root in ("main.view_flat", "main.view_nested", "main.create_app.handler"):
        result = hits(root)
        assert result["matched_entry_points"] == [root]
        assert result["vf_hits"] == ["lib.core.vf"]
        assert result["vf_nodes"] == ["lib.core.vf"]


def _write_tree(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def test_package_summary_handles_long_method_chains_in_linear_time(tmp_path):
    # Each call resolver re-evaluates the receiver, so a chain of 40 links took 3**40 steps
    # before sub-expressions were memoized; pygments has such chains and never finished.
    import time

    from pyshare.reachability.service import load_package_source_summaries

    package = tmp_path / "chain"
    package.mkdir()
    chain = "text" + "".join(f".replace('{index}', '')" for index in range(40))
    (package / "__init__.py").write_text(
        f"def clean(text):\n    return {chain}\n", encoding="utf-8"
    )
    started = time.perf_counter()
    summaries = load_package_source_summaries([f"chain={package}"])
    assert "chain" in summaries
    assert time.perf_counter() - started < 30
