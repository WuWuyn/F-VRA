"""Publish selected PyFlow facts at precise source call positions.

The active PyShare fact adapter uses this module to retain callsite identity
when normalizing PyFlow publisher output. Target sets remain conservative
candidates; they do not certify target completeness.
"""

from __future__ import annotations

from collections import defaultdict
import ast as python_ast
import os
from pathlib import Path
import tokenize
from typing import Iterable, Mapping

from pyflow.analysis.astcollector import getOps
from pyflow.analysis.callgraph.publication import (
    extract_constraint_callgraph_edges, _scope_matches, _source_filename,
    _target_codes,
)
from pyflow.ir.core import CallTarget, Capabilities, ContextualKey, FactResult
from pyflow.language.python import ast


def resolve_precise_source_site(path: Path, line: int, engine_column: int) -> tuple[int, str]:
    """Resolve a missing PyFlow column only when source has one call on that line."""
    if engine_column >= 0:
        return engine_column, "engine"
    with tokenize.open(path) as handle:
        tree = python_ast.parse(handle.read(), filename=str(path))
    matches = [node for node in python_ast.walk(tree)
               if isinstance(node, python_ast.Call) and node.lineno == line]
    if len(matches) == 1:
        return matches[0].col_offset, "unique_source_ast_call"
    return engine_column, "ambiguous_source_span"


def publish_precise_constraint_facts(
    program,
    paths: Iterable[str | Path],
    *,
    entry_path: str | Path | None = None,
    analyze_reachable_only: bool = False,
    edge_index: Mapping[object, Iterable[str]] | None = None,
) -> int:
    """Avoid merging nested calls sharing one module line.

    The pinned PyFlow builder records line and column, but its publisher groups
    module calls by line only. The builder encodes column zero as -1, so this
    adapter normalizes -1 to zero. Fact precision is conservative because the
    builder's may-target set is not a complete-target certificate.
    """
    catalog = program.ir
    source_paths = tuple(Path(path).resolve() for path in paths)
    if not source_paths:
        return 0
    analysis_entry = Path(entry_path).resolve() if entry_path else source_paths[0]
    computed = edge_index if edge_index is not None else extract_constraint_callgraph_edges(
        source_paths, entry_path=analysis_entry,
        analyze_reachable_only=analyze_reachable_only,
    )
    edges: dict[tuple, set[str]] = defaultdict(set)
    module_edges: dict[tuple, set[str]] = defaultdict(set)
    for site, targets in computed.items():
        site_source = os.path.realpath(site.source_path or analysis_entry)
        edges[(site_source, site.caller_scope, site.ordinal)].update(targets)
        if site.is_module_scope:
            column = 0 if site.column == -1 else site.column
            module_edges[(site_source, site.line, column)].update(targets)

    contexts_by_code = {
        procedure.code_id: tuple(sorted(
            catalog.facts.query(Capabilities.CONTEXTS, procedure.code_id).values
        )) for procedure in catalog.procedures()
    }
    published = {}
    published_codes = {}
    call_types = (ast.Call, ast.DirectCall, ast.MethodCall)
    for procedure in catalog.procedures():
        code = catalog.code(procedure.code_id)
        calls = tuple(op for op in getOps(code)[0] if isinstance(op, call_types))
        source_filename = _source_filename(catalog, code)
        is_module = procedure.construct_kind == "synthetic_module"
        caller_scopes = {
            scope for edge_source, scope, _ordinal in edges
            if edge_source == source_filename
            and (_scope_matches(code, scope) or (is_module and scope == "main"))
        }
        for ordinal, operation in enumerate(calls):
            if is_module:
                origin = catalog.source_of(operation, code=code)
                span = getattr(origin, "span", None)
                key = (source_filename,
                       getattr(span, "start_line", None),
                       getattr(span, "start_column", None))
                target_names = set(module_edges.get(key, ()))
            else:
                target_names = set()
                for scope in caller_scopes:
                    target_names.update(edges.get((source_filename, scope, ordinal), ()))
            target_codes = {
                target for target_name in target_names
                for target in _target_codes(catalog, target_name)
            }
            targets = {
                CallTarget(catalog.procedure(target).code_id, target_context)
                for target in target_codes
                for target_context in contexts_by_code.get(
                    catalog.procedure(target).code_id, ())
            }
            node_id = catalog.node_id(operation, code)
            published_codes[node_id] = FactResult.conservative(
                (catalog.procedure(target).code_id for target in target_codes),
                "pyshare-source-site-constraint-variant",
            )
            for context_id in contexts_by_code.get(procedure.code_id, ()):
                published[ContextualKey(node_id, context_id)] = FactResult.conservative(
                    targets, "pyshare-source-site-constraint-variant"
                )
    return catalog.facts.publish_many(
        "pyshare-source-site-constraint-variant",
        {Capabilities.CALL_TARGETS: published,
         Capabilities.CALL_TARGET_CODES: published_codes},
    )
