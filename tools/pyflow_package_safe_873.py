"""Run the selected package producer while preserving source-span provenance.

PyFlow models lambda bodies with synthetic Return nodes that lack a source
position. The package boundary adapter requires a real line and column for
every accepted relation, so this launcher excludes those synthetic wrappers
from boundary candidate extraction and records them as frontiers. The solver
itself and the selected engine source remain unchanged.
"""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
import sys

from pyshare.engine.facts import pyflow_symbolic_package as producer
from pyshare.engine.facts.package_boundary import BoundaryFrontier
from pyflow.analysis.callgraph.constraint_based import _symbols


_original = producer.package_boundaries
_original_symbolic_unresolved = producer.symbolic_unresolved


def safe_symbolic_unresolved(root: Path, files: list[Path]) -> list[dict]:
    """Keep unparsable source as a frontier, never as a resolved relation."""
    rows = []
    for file in files:
        try:
            rows.extend(_original_symbolic_unresolved(root, [file]))
        except (SyntaxError, UnicodeError, RecursionError) as exc:
            line = getattr(exc, "lineno", None)
            offset = getattr(exc, "offset", None)
            rows.append({"reason": "unsupported_relation",
                         "relation": f"source_parse_unavailable:{type(exc).__name__}",
                         "source_path": file.relative_to(root).as_posix(),
                         "source_sha256": hashlib.sha256(file.read_bytes()).hexdigest(),
                         "line": line, "column": max(0, offset - 1) if offset else None,
                         "scope": None,
                         "detail": "Source cannot supply a symbolic boundary; no target inferred."})
    return sorted(rows, key=lambda row: (row["source_path"], row["line"] or 0,
                                         row["column"] or 0, row["relation"]))


producer.symbolic_unresolved = safe_symbolic_unresolved


def iterative_contains_yield(node: ast.AST) -> bool:
    """Match PyFlow's nested-scope guards without Python call-stack depth."""
    if isinstance(node, ast.Lambda):
        pending = [node.body]
    elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        pending = list(node.body)
    else:
        pending = [node]
    while pending:
        current = pending.pop()
        if isinstance(current, (ast.Yield, ast.YieldFrom)):
            return True
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        pending.extend(ast.iter_child_nodes(current))
    return False


_symbols.contains_yield = iterative_contains_yield


def _source_for(root: Path, module: str) -> Path | None:
    part = Path(*module.split("."))
    return next((path for path in (root / part.with_suffix(".py"),
                                   root / part / "__init__.py") if path.is_file()), None)


def safe_package_boundaries(builder, root: Path):
    original_bodies = []
    extra_frontiers = []
    for scope in builder.scopes.values():
        synthetic = [node for node in scope.body
                     if isinstance(node, ast.Return)
                     and (not hasattr(node, "lineno") or not hasattr(node, "col_offset"))]
        if not synthetic:
            continue
        original_bodies.append((scope, scope.body))
        scope.body = [node for node in scope.body if node not in synthetic]
        source = _source_for(root, scope.module)
        relative = source.relative_to(root).as_posix() if source else scope.module
        source_hash = hashlib.sha256(source.read_bytes()).hexdigest() if source else None
        for _ in synthetic:
            extra_frontiers.append(BoundaryFrontier(
                "pyflow", producer.NATIVE_BOUNDARY_ID, "unsupported_relation",
                relative, source_hash, None, None,
                f"{scope.name}:synthetic_lambda_return_without_source_span").record())
    try:
        relations, frontiers = _original(builder, root)
    finally:
        for scope, body in original_bodies:
            scope.body = body
    return relations, frontiers + extra_frontiers


producer.package_boundaries = safe_package_boundaries

if __name__ == "__main__":
    # Generated expressions in pinned packages reach AST depth 568; recursive
    # PyFlow NodeVisitors exceed Python's default limit before solver work.
    sys.setrecursionlimit(5000)
    producer.main()
