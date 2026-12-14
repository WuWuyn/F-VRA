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


def test_scanner_finds_hooks_route_registrations_and_activations(tmp_path):
    _write(tmp_path, {
        "app.py": (
            "from flask import Flask\n"
            "from flask_cors import CORS\n"
            "from starlette.routing import Route\n"
            "from handlers import home\n"
            "app = Flask(__name__)\n"
            "CORS(app)\n"
            "@app.before_request\ndef check():\n    pass\n"
            "@app.errorhandler(404)\ndef missing(e):\n    pass\n"
            "def tidy(resp):\n    return resp\n"
            "app.after_request(tidy)\n"
            "routes = [Route('/', endpoint=home)]\n"
            "def legacy():\n    pass\n"
            "app.add_url_rule('/old', 'old', view_func=legacy)\n"
        ),
        "handlers.py": "def home(request):\n    pass\n",
        "settings.py": "MIDDLEWARE = ['mw.Audit', 'django.middleware.common.CommonMiddleware']\n",
        "mw.py": "class Audit:\n    def __init__(self, get_response):\n        pass\n    def __call__(self, request):\n        pass\n",
        "urls.py": "from django.urls import include, path\nurlpatterns = [path('auth/', include('social_django.urls'))]\n",
    })
    from pyshare.analysis.project.entrypoints import EntryPointScanner

    scanner = EntryPointScanner(tmp_path)
    found = {node.qualified_name: node.entry_type.value for node in scanner.scan()}

    assert found == {
        "app.check": "hook", "app.missing": "hook", "app.tidy": "hook", "handlers.home": "web",
        "app.legacy": "web", "mw.Audit.__call__": "hook",
    }
    assert scanner.activations["includes"] == ["social_django.urls"]
    assert {"flask_cors.CORS", "flask.Flask", "starlette.routing.Route"} <= set(scanner.activations["called"])


def test_scanner_finds_resource_classes_dependencies_and_admin_mounts(tmp_path):
    _write(tmp_path, {
        "routes.py": (
            "from flask_restx import Namespace\n"
            "from fastapi import APIRouter, Depends\n"
            "from auth import current_user\n"
            "ns = Namespace('x')\n"
            "router = APIRouter()\n"
            "@ns.route('/items')\n"
            "class Items:\n"
            "    def get(self):\n        pass\n"
            "    def helper(self):\n        pass\n"
            "class Plain:\n    def get(self):\n        pass\n"
            "@router.get('/me')\n"
            "def me(user=Depends(current_user)):\n    pass\n"
        ),
        "auth.py": "def current_user():\n    pass\n",
        "views.py": "from flask.views import MethodView\nclass Thing(MethodView):\n    def get(self):\n        pass\n",
        "app.py": (
            "from flask import Flask\nfrom views import Thing\n"
            "app = Flask(__name__)\n"
            "app.add_url_rule('/t', view_func=Thing.as_view('thing'))\n"
            "from starlette.middleware import Middleware\nfrom mw import Gate\nstack = [Middleware(Gate)]\n"
        ),
        "urls.py": (
            "from django.contrib import admin\nfrom django.contrib.auth import views as auth_views\n"
            "from django.urls import path\n"
            "urlpatterns = [path('admin/', admin.site.urls), path('login/', auth_views.LoginView.as_view())]\n"
        ),
        "settings.py": "MIDDLEWARE = ['django.contrib.sessions.middleware.SessionMiddleware']\n",
        "ui_pages.py": "from nicegui import ui\n@ui.page('/')\ndef home():\n    pass\n",
        "mw.py": "class Gate:\n    async def dispatch(self, request, call_next):\n        pass\n",
    })
    from pyshare.analysis.project.entrypoints import EntryPointScanner

    scanner = EntryPointScanner(tmp_path)
    found = {node.qualified_name: node.entry_type.value for node in scanner.scan()}

    assert found == {
        "routes.Items.get": "web", "routes.me": "web", "auth.current_user": "hook", "views.Thing.get": "web",
        "mw.Gate.dispatch": "hook", "ui_pages.home": "web",
    }
    assert scanner.activations["url_classes"] == [
        "django.contrib.admin.options.ModelAdmin", "django.contrib.admin.sites.AdminSite",
    ]
    assert ["django.contrib.sessions.middleware.SessionMiddleware", "hook", True] in scanner.activations["references"]
    assert ["django.contrib.auth.views.LoginView", "web", True] in scanner.activations["references"]


def test_package_entry_points_name_mounted_admin_views():
    from pyshare.analysis.project.package_entrypoints import PackageSource, scan_package_entry_points

    files = {
        "site/django/contrib/admin/sites.py": (
            "from django.urls import path\n"
            "class AdminSite:\n"
            "    def admin_view(self, view):\n        return view\n"
            "    def get_urls(self):\n"
            "        return [path('', self.admin_view(self.index)), path('login/', self.login)]\n"
            "    def index(self, request):\n        pass\n"
            "    def login(self, request):\n        pass\n"
            "    def each_context(self, request):\n        pass\n"
        ),
        "site/django/contrib/admin/options.py": (
            "from django.urls import path\n"
            "class BaseModelAdmin:\n    pass\n"
            "class ModelAdmin(BaseModelAdmin):\n"
            "    def get_urls(self):\n"
            "        def wrap(view):\n            return view\n"
            "        return [path('', wrap(self.changelist_view))]\n"
            "    def changelist_view(self, request):\n        pass\n"
        ),
    }
    source = PackageSource({label: (lambda text=text: text) for label, text in files.items()})
    files["site/django/contrib/sessions/middleware.py"] = (
        "class SessionMiddleware:\n    def process_response(self, request, response):\n        pass\n"
    )
    source = PackageSource({label: (lambda text=text: text) for label, text in files.items()})
    scan = scan_package_entry_points({
        "url_classes": ["django.contrib.admin.sites.AdminSite", "django.contrib.admin.options.ModelAdmin"],
        "references": [["django.contrib.sessions.middleware.SessionMiddleware", "hook", True]],
    }, source)

    assert {node.qualified_name for node in scan.entry_points} == {
        "django.contrib.admin.sites.AdminSite.index", "django.contrib.admin.sites.AdminSite.login",
        "django.contrib.admin.options.ModelAdmin.changelist_view",
        "django.contrib.sessions.middleware.SessionMiddleware.process_response",
    }


def test_package_entry_points_follow_includes_activated_classes_and_factories():
    from pyshare.analysis.project.package_entrypoints import PackageSource, scan_package_entry_points

    files = {
        "site/social_django/urls.py": (
            "from django.urls import path, include\nfrom . import views\n"
            "urlpatterns = [path('login/', views.auth), path('x/', include('social_django.more'))]\n"
        ),
        "site/social_django/more.py": "from django.urls import path\nfrom .views import complete\nurlpatterns = [path('c/', complete)]\n",
        "site/social_django/views.py": "def auth(request):\n    pass\ndef complete(request):\n    pass\ndef unused():\n    pass\n",
        "site/flask_cors/__init__.py": "from .extension import CORS\n",
        "site/flask_cors/extension.py": (
            "class CORS:\n"
            "    def __init__(self, app=None):\n"
            "        if app is not None:\n            self.init_app(app)\n"
            "    def init_app(self, app):\n"
            "        hook = make_after(app)\n"
            "        app.after_request(hook)\n"
            "def make_after(app):\n"
            "    def cors_after_request(resp):\n        return resp\n"
            "    return cors_after_request\n"
        ),
        "site/sqladmin/application.py": (
            "from starlette.routing import Route\n"
            "class BaseAdmin:\n    def __init__(self, app):\n        self.app = app\n"
            "class Admin(BaseAdmin):\n"
            "    def __init__(self, app, engine):\n"
            "        super().__init__(app)\n"
            "        routes = [Route('/', endpoint=self.index), Route('/ajax', endpoint=self.ajax_lookup)]\n"
            "    async def index(self, request):\n        pass\n"
            "    async def ajax_lookup(self, request):\n        pass\n"
            "    def helper(self):\n        pass\n"
        ),
        "site/sqladmin/__init__.py": "from sqladmin.application import Admin\n",
    }
    source = PackageSource({label: (lambda text=text: text) for label, text in files.items()})
    scan = scan_package_entry_points(
        {"includes": ["social_django.urls"], "called": ["flask_cors.CORS", "sqladmin.Admin", "flask.Flask"]}, source
    )
    found = {node.qualified_name: node.entry_type.value for node in scan.entry_points}

    assert found == {
        "social_django.views.auth": "web", "social_django.views.complete": "web",
        "flask_cors.extension.make_after.cors_after_request": "hook",
        "sqladmin.application.Admin.index": "web", "sqladmin.application.Admin.ajax_lookup": "web",
    }
    assert {node.file_path for node in scan.entry_points} >= {"site/flask_cors/extension.py"}


def test_scanner_finds_console_scripts_and_imported_main_calls(tmp_path):
    from pyshare.analysis.project.entrypoints import EntryPointScanner

    files = {
        "pyproject.toml": (
            "[project.scripts]\nserver = 'pkg:main'\nworker = 'pkg.cli:work'\nmissing = 'pkg.cli:app.run'\n"
            "[tool.poetry.scripts]\nextra = {reference = 'pkg.cli:extra', type = 'console'}\n"
        ),
        "sub/setup.py": "from setuptools import setup\nsetup(entry_points={'console_scripts': ['t = tool:run']})\n",
        "sub/tool.py": "def run():\n    pass\n",
        "other/tool.py": "def run():\n    pass\n",
        "src/pkg/__init__.py": "from .server import main\n",
        "src/pkg/server.py": "def main():\n    pass\n",
        "src/pkg/cli.py": "def work():\n    pass\ndef extra():\n    pass\ndef idle():\n    pass\n",
        "src/pkg/jobs.py": "def daily():\n    pass\n",
        "src/pkg/__main__.py": "import pkg.jobs as jobs\njobs.daily()\n",
        "serve.py": "import waitress\nif __name__ == '__main__':\n    waitress.serve(None)\n",
        "views/__init__.py": "from .pages import index\n",
        "views/pages.py": "def index(request):\n    pass\n",
        "urls.py": "from django.urls import path as url_func\nimport views\nurlpatterns = [url_func('', views.index)]\n",
    }
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    scanner = EntryPointScanner(tmp_path)
    found = {node.qualified_name: node.entry_type.value for node in scanner.scan()}

    assert found == {
        "src.pkg.server.main": "cli", "src.pkg.cli.work": "cli", "src.pkg.cli.extra": "cli",
        "sub.tool.run": "cli", "src.pkg.jobs.daily": "main", "views.pages.index": "web",
    }
    assert ["waitress.serve", "main", False] in scanner.activations["references"]


def test_main_calls_run_constructors_and_methods_of_new_objects(tmp_path):
    from pyshare.analysis.project.entrypoints import EntryPointScanner
    from pyshare.analysis.project.package_entrypoints import PackageSource, scan_package_entry_points

    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__init__.py").write_text("")
    (tmp_path / "pkg" / "worker.py").write_text(
        "from web import Server\n"
        "class Base:\n    def start(self): pass\n    def idle(self): pass\n"
        "class Worker(Base):\n    def __init__(self): pass\n"
        "class Late:\n    def __init__(self): pass\n    def go(self): pass\n"
        "app = Server()\n"
        "class Local(Server):\n    pass\n")
    (tmp_path / "run.py").write_text(
        "from pkg.worker import Worker, Late, Local, app\n"
        "late = Late()\n"
        "def unused():\n    Late().other()\n"
        "if __name__ == '__main__':\n"
        "    Worker().start()\n    late.go()\n    app.serve()\n    Local().stop()\n")
    scanner = EntryPointScanner(tmp_path)
    found = {node.qualified_name: node.entry_type.value for node in scanner.scan()}
    assert found == {name: "main" for name in (
        "pkg.worker.Worker.__init__", "pkg.worker.Base.start", "pkg.worker.Late.go")}

    files = {"web/__init__.py": "from .server import Server\n",
             "web/server.py": "class Root:\n    def serve(self): pass\n    def stop(self): pass\n"
                              "class Server(Root):\n    def other(self): pass\n"}
    source = PackageSource({name: (lambda text=text: text) for name, text in files.items()})
    package = scan_package_entry_points(scanner.activations, source)
    assert {node.qualified_name for node in package.entry_points} == {
        "web.server.Root.serve", "web.server.Root.stop"}


def test_package_entry_points_follow_decorators_and_main_calls():
    from pyshare.analysis.project.package_entrypoints import PackageSource, scan_package_entry_points

    files = {
        "site/strawberry/fastapi/__init__.py": "from .router import GraphQLRouter\n",
        "site/strawberry/fastapi/router.py": (
            "class GraphQLRouter:\n"
            "    def __init__(self, schema, path=''):\n"
            "        if path is not None:\n"
            "            @self.get(path)\n"
            "            async def handle_http_get(request):\n                pass\n"
            "        @self.websocket(path)\n"
            "        async def websocket_endpoint(ws):\n            pass\n"
            "        def helper():\n            pass\n"
        ),
        "site/waitress/__init__.py": "def serve(app):\n    pass\nclass Server:\n    def run(self):\n        pass\n",
    }
    source = PackageSource({label: (lambda text=text: text) for label, text in files.items()})
    scan = scan_package_entry_points({
        "called": ["strawberry.fastapi.GraphQLRouter"],
        "references": [["waitress.serve", "main", False], ["waitress.Server", "main", False]],
    }, source)

    assert {node.qualified_name: node.entry_type.value for node in scan.entry_points} == {
        "strawberry.fastapi.router.GraphQLRouter.__init__.handle_http_get": "web",
        "strawberry.fastapi.router.GraphQLRouter.__init__.websocket_endpoint": "web",
        "waitress.serve": "main",
    }
