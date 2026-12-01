"""Read only package facts needed by the B1 graph composer."""

from __future__ import annotations

import json
from pathlib import Path

import ijson


def _stream(path: Path, prefix: str):
    with path.open("rb") as handle:
        yield from ijson.items(handle, prefix, use_float=True)


def reduced_raw(path: Path) -> dict:
    if path.stat().st_size < 128 * 1024 * 1024:
        return json.loads(path.read_text(encoding="utf-8"))
    source_files = list(_stream(path, "source_files.item"))
    transitions = [{key: row.get(key) for key in (
        "caller", "callee", "callsite_id", "source_fact_id", "source_path",
        "source_sha256", "line", "column", "possible_targets_complete")}
        for row in _stream(path, "transitions.item")]
    unknown_callers = {row["caller"] for row in transitions
                       if "[unknown_callable]" in (row.get("callee") or "")}
    scopes = [{"scope": row["scope"]} for row in
              _stream(path, "pre_projection.analyzed_scope_contexts.item")]
    inputs = [row for row in _stream(path, "pre_projection.scope_inputs.item")
              if row.get("scope") in unknown_callers]
    bindings = list(_stream(path, "solver_package_state.module_bindings.item"))
    relations = list(_stream(path, "package_boundary_relations.item"))
    frontiers = [{key: row.get(key) for key in
                 ("reason", "kind", "callsite_id", "callee", "caller")}
                for row in _stream(path, "unresolved_frontier.item")]
    return {"source_files": source_files, "transitions": transitions,
            "unresolved_frontier": frontiers,
            "pre_projection": {"analyzed_scope_contexts": scopes,
                               "scope_inputs": inputs},
            "solver_package_state": {"module_bindings": bindings},
            "package_boundary_relations": relations}
