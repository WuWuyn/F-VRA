# Project entrypoint policy

## Included entrypoints

Project graphs start from statically discovered production-facing functions:

- functions invoked from `if __name__ == "__main__"`;
- CLI commands and callbacks;
- web and websocket routes declared by decorators (`@app.get`, `@app.route`, ...);
- Django views named in a module that assigns `urlpatterns` (`path`, `re_path`,
  `url`, including pre-2.0 string views); for `View.as_view()` and for Django
  REST framework `router.register(prefix, ViewSet)`, every method defined in
  the class (dunder methods excluded);
- MCP server handlers: `@<server>.tool`, `resource`, `prompt`, `list_tools`,
  `call_tool`, `list_resources`, `read_resource`, `list_resource_templates`,
  `list_prompts`, `get_prompt`, and functions passed to `<server>.add_tool`;
- maintenance commands under `scripts/` when they satisfy one of the rules above.

Django views and `add_tool` registrations usually name a function or class in
another module. The scanner resolves the reference through the module's imports
and matches it against the qualified names found in the project, exactly or as
a suffix when the import root lies below the scanned folder. A reference that
matches nothing is recorded as unresolved, never guessed.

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
