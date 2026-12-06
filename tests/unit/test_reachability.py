from pathlib import Path
from textwrap import dedent

from pyshare.analysis.callgraph.project_builder import build_project_graph
from pyshare.analysis.package.callgraph import LibraryAnalyzer
from pyshare.analysis.package.summary import build_library_summary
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


def test_reachability_keeps_internal_and_external_method_targets(tmp_path: Path):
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
