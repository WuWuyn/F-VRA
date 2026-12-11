from pyshare.analysis.package.callgraph import LibraryAnalyzer
from pyshare.analysis.package.summary import build_library_summary
from pyshare.analysis.project.entrypoints import scan_project
from pyshare.analysis.project.project_graph import build_project_graph


def test_package_analysis_builds_callgraph_and_summary():
    analyzer = LibraryAnalyzer()
    graph = analyzer.build_library_graph("tests/fixtures/sample_app")
    summary = build_library_summary(graph, analyzer.index.public_api)

    edges = {(edge.caller.qualified_name, edge.callee.qualified_name) for edge in graph.edges}

    assert ("pkg.lib.public_api", "pkg.lib.Client.fetch") in edges
    assert ("pkg.lib.Client.fetch", "requests.get") in edges
    assert "requests.get" in summary.outer_summary["pkg.lib.public_api"]
    assert "pkg.lib.Client.fetch" in summary.inner_summary["pkg.lib.public_api"]


def test_project_analysis_discovers_entrypoint_and_reachable_usage_only():
    entrypoints = scan_project("tests/fixtures/sample_app")
    graph, usage_index = build_project_graph("tests/fixtures/sample_app")

    assert [entry.entry_type.value for entry in entrypoints] == ["main"]
    assert {node.identity_string for node in usage_index} == {"requests.get"}

    edges = {(edge.caller.qualified_name, edge.callee.qualified_name) for edge in graph.edges}
    assert ("pkg.app.main", "pkg.lib.public_api") in edges
    assert ("pkg.lib.unused_api", "requests.post") not in edges


def _write(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def test_scanner_finds_django_url_views_across_modules(tmp_path):
    _write(tmp_path, {
        "site/polls/__init__.py": "",
        "site/polls/views.py": (
            "from django.views import View\n"
            "def index(request):\n    return helper()\n"
            "def helper():\n    pass\n"
            "def old(request):\n    pass\n"
            "class Detail(View):\n    def get(self, request):\n        pass\n    def __init__(self):\n        pass\n"
            "class Things:\n    def list(self, request):\n        pass\n"
        ),
        "site/polls/urls.py": (
            "from django.urls import include, path, re_path\n"
            "from . import views\n"
            "from .views import Detail\n"
            "from rest_framework.routers import DefaultRouter\n"
            "router = DefaultRouter()\n"
            "router.register(r'things', views.Things)\n"
            "urlpatterns = [\n"
            "    path('', views.index),\n"
            "    re_path(r'^d/$', Detail.as_view()),\n"
            "    path('api/', include(router.urls)),\n"
            "    path('x', views.missing),\n"
            "]\n"
            "urlpatterns += [path('old', 'polls.views.old')]\n"
        ),
        "site/tools.py": "def path(a, b):\n    pass\npath('not urls', print)\n",
    })
    from pyshare.analysis.project.entrypoints import EntryPointScanner

    scanner = EntryPointScanner(tmp_path)
    found = {node.qualified_name: node.entry_type.value for node in scanner.scan()}

    assert found == {
        "site.polls.views.index": "web",
        "site.polls.views.old": "web",
        "site.polls.views.Detail.get": "web",
        "site.polls.views.Things.list": "web",
    }
    assert scanner.unresolved == ["site.polls.urls: site.polls.views.missing"]


def test_scanner_finds_mcp_handlers(tmp_path):
    _write(tmp_path, {
        "server.py": (
            "from mcp.server.fastmcp import FastMCP\n"
            "from mcp.server import Server\n"
            "from tools import search\n"
            "mcp = FastMCP('x')\n"
            "server = Server('y')\n"
            "@mcp.tool()\nasync def add(a: int, b: int) -> int:\n    return a + b\n"
            "@mcp.resource('res://{id}')\ndef res(id):\n    pass\n"
            "@server.call_tool()\nasync def call(name, arguments):\n    pass\n"
            "@tool\ndef bare():\n    pass\n"
            "mcp.add_tool(search)\n"
        ),
        "tools.py": "def search(q):\n    pass\n",
    })
    from pyshare.analysis.project.entrypoints import scan_project

    found = {node.qualified_name: node.entry_type.value for node in scan_project(tmp_path)}

    assert found == {"server.add": "mcp", "server.res": "mcp", "server.call": "mcp", "tools.search": "mcp"}


def test_scanner_names_nested_entry_points_with_their_enclosing_functions(tmp_path):
    _write(tmp_path, {
        "server.py": (
            "def create_app():\n"
            "    app = Flask(__name__)\n"
            "    @app.route('/')\n"
            "    def index():\n"
            "        pass\n"
            "    return app\n"
            "class Factory:\n"
            "    def build(self, mcp):\n"
            "        @mcp.tool()\n"
            "        def lookup(q):\n"
            "            pass\n"
        ),
    })

    found = {node.qualified_name: node.entry_type.value for node in scan_project(tmp_path)}

    assert found == {"server.create_app.index": "web", "server.Factory.build.lookup": "mcp"}
