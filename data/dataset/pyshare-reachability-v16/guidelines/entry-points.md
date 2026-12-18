# Project entrypoint policy

## Included entrypoints

Project graphs start from statically discovered production-facing functions:

- functions invoked from `if __name__ == "__main__"`, and from the module code of
  a `__main__.py`, also when the function is imported from another module
  (`from pkg.server import main`) or from a package (`waitress.serve(app)`). A
  class called there counts through its `__init__`, and so does a method called
  on a new object (`Worker().start()`) or on a module-level name bound to one
  constructor call (`app = Flask(__name__)`, `app.run()`), in the application or
  in a package, also when a base class defines it;
- console scripts: the functions declared in `[project.scripts]`,
  `[project.gui-scripts]`, `[tool.poetry.scripts]`, or `console_scripts` and
  `gui_scripts` of `setup.cfg` and `setup.py` (literal lists only);
- CLI commands and callbacks;
- web and websocket routes declared by decorators (`@app.get`, `@app.route`, ...),
  and NiceGUI pages (`@ui.page("/")`);
- Django views named in a module that assigns `urlpatterns` (`path`, `re_path`,
  `url`, including pre-2.0 string views and these functions imported under
  another name); for `View.as_view()` and for Django
  REST framework `router.register(prefix, ViewSet)`, every method defined in
  the class (dunder methods excluded);
- MCP server handlers: `@<server>.tool`, `resource`, `prompt`, `list_tools`,
  `call_tool`, `list_resources`, `read_resource`, `list_resource_templates`,
  `list_prompts`, `get_prompt`, and functions passed to `<server>.add_tool`;
- request hooks the application registers (type `hook`): `@app.before_request`,
  `@app.after_request`, `@app.teardown_request`, `@app.errorhandler(...)`,
  `@app.exception_handler(...)`, `@app.middleware("http")`, `@app.on_event(...)`
  and the other hook decorators of Flask, Quart and Starlette-based frameworks; the
  call forms `app.after_request(func)`, `app.add_middleware(Cls)`,
  `app.add_exception_handler(exc, func)`, Starlette `Middleware(Cls)`; and the classes listed in a Django
  `MIDDLEWARE` setting (their `__call__` and other non-dunder methods);
- route registrations without a decorator: `Route(path, func)`,
  `WebSocketRoute(...)`, `app.add_url_rule(..., view_func=func)` (for
  `view_func=Cls.as_view(...)`, every method of the class), `app.add_api_route(path, func)`,
  `app.add_route(path, func)`, and `api.add_resource(Cls, path)` (every method of the class);
- resource classes decorated with a route (`@ns.route("/items")` in flask-restx and
  Flask-RESTful): their HTTP-verb methods (`get`, `post`, `put`, `delete`, `patch`,
  `head`, `options`);
- request-time dependencies (type `hook`): the callable passed to FastAPI
  `Depends(...)` or `Security(...)` anywhere in the application;
- maintenance commands under `scripts/` when they satisfy one of the rules above.

## Entry points in package code

The application often hands control to a package that registers handlers with
the framework. Those handlers are entry points too (revision 2026-12-12), found
statically in the verified package wheels of the scope:

- **Included URLconfs:** the views of a package module the application's
  URLconf includes (`include("social_django.urls")`), and of the modules that
  module includes in turn, by the URLconf rules above.
- **Activated packages:** when the application calls a package class
  (`CORS(app)`, `Admin(app, engine)`), the handlers registered by the class's
  `__init__` or `init_app`, by the methods they call on `self`, or by the same
  methods of its package base classes; when it calls a package function, the
  handlers that function registers. Registrations are the call forms listed
  above, and route or hook decorators on functions defined inside that code
  (`@self.get(path)` in strawberry's `GraphQLRouter.__init__`). A handler made by a factory (`f = make_hook(...)`;
  `app.after_request(f)`) is the nested function the factory returns.
- **Package handlers the application names:** a reference made by any rule above
  that names a package object rather than an application one (a package middleware
  in `MIDDLEWARE`, `django.contrib.auth.views.LoginView.as_view()` in a URLconf, a
  package callable in `Depends(...)`) is resolved in the package code.
- **Mounted URL handlers:** when the application references `admin.site.urls`
  (Django admin), the methods that `AdminSite.get_urls` and `ModelAdmin.get_urls`
  pass to the URL resolver (`self.index`, `self.changelist_view`, ...).

A package entry point counts when its qualified name is defined in exactly one
package file and not in the application. They are recorded as `package_roots`
with their distribution and file, beside the application's `root_files`.

Not covered: handlers registered by code the application does not call
directly (a plugin loaded from settings, signal receivers, a custom `AdminSite`
subclass's URLs), dispatch performed by packages outside the scope's dependency
slice (an ASGI server, a framework that is not a reverse dependent of the
vulnerable package), the wrappers a decorator adds around a route, module-level
code itself (an object created while a module is imported), a method called in
`__main__` on an object a factory function returns (`app = create_app()`,
`app.run()`), routes a package registers while it is imported (NiceGUI's resource
routes), and middleware classes defined inside a function (an app factory), which
the analyzers do not index either.

Django views and `add_tool` registrations usually name a function or class in
another module. The scanner resolves the reference through the module's imports
and matches it against the qualified names found in the project, exactly or as
a suffix when the import root lies below the scanned folder. A reference that
matches nothing is recorded as unresolved, never guessed. A name that an
application module only re-exports (`pkg/__init__.py` with `from .server import
main`) resolves to its definition. Functions defined at module level below `if`,
`try` or `with` count like other module-level functions.

## Excluded entrypoints

Pytest functions are excluded. Files below directories named `tests`, `test`,
`docs`, `examples`, `example`, `tutorials`, `benchmarks`, or `benchmark` are
excluded from entrypoint discovery and AST project-boundary inventory.

The exclusion avoids treating test-only and documentation-only dependency use
as production application reachability. Maintenance scripts remain included
because they are executable project behavior and can process production data.

## Empty entrypoint set

If no eligible entrypoint is discovered, the project graph must not fall back
to every Python file. The environment is recorded with an empty entrypoint set,
and affected queries become `UNKNOWN_UNRESOLVED_FRONTIER` rather than
`UNREACHABLE`.

## Changes

Changing this policy requires a new protocol and dataset version. Existing run
artifacts must not be mixed with runs from the revised policy.

Revision 2026-12-10 (reachability-v9, before any Step 4 result): added Django
URLconf views, Django REST framework router viewsets and MCP server handlers.
Without them a Django application whose views are plain functions in
`views.py`, or an MCP server, has no entry point and every query would become
`UNKNOWN_UNRESOLVED_FRONTIER`.

Revision 2026-12-12 (reachability-v16, before any analyzer result): added
request hooks, route registrations without a decorator, and entry points in
package code that the application activates (included URLconfs, package classes
and functions it calls). An agent pilot of the reference review on 97
provisional queries found that 21 answers were unreachable only because the
path starts in such a handler. The full agent review (1,240 provisional
queries) then found three more gaps, added in the same revision: flask-restx
resource classes, FastAPI `Depends(...)` callables and the Django admin views.
The last batches of the same review added four more, again before any analyzer
result: declared console scripts, `__main__` calls to imported functions, routes
defined below a module-level `if`, and routes a package class declares with
decorators. Re-reading the negatives with these rules showed one more: `__main__`
code that creates an object and calls its methods (added 2026-12-14).

