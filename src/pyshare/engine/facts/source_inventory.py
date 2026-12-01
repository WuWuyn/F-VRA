"""Independent source and anchor inventory for a frozen reachability query.

This index does not infer solver coverage or read benchmark labels.
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, replace
import hashlib
import json
from pathlib import Path
from typing import Literal


SCHEMA = "pyshare.reachability.source_inventory.1"
ARCHITECTURE = "pyshare-pyflow-context-proof-v1"


def digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=False).encode("utf-8")).hexdigest()


def file_sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@dataclass(frozen=True)
class SourceRoot:
    name: str
    path: str
    import_prefix: str = ""

    def record(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class QueryInput:
    query_id: str
    source_roots: tuple[SourceRoot, ...]
    root_symbols: tuple[str, ...]
    vf_symbol: str
    model_id: str
    architecture_id: str = ARCHITECTURE
    schema: str = "pyshare.reachability.query_input.1"

    def record(self) -> dict:
        return asdict(self)

    @property
    def identity(self) -> str:
        return digest(self.record())


@dataclass(frozen=True)
class SourceFileFact:
    root: str
    path: str
    sha256: str
    requested: bool = True
    parsed: bool = False
    indexed: bool = False
    loaded: bool = False
    seeded: bool = False
    visited: bool = False
    covered: bool = False
    reason: str = ""

    @property
    def identity(self) -> str:
        return f"{self.root}/{self.path}"

    def record(self) -> dict:
        return asdict(self)

    def with_solver_states(self, *, loaded: bool = False, seeded: bool = False,
                           visited: bool = False, covered: bool = False) -> SourceFileFact:
        """Attach reported solver states without deriving them from file presence."""
        if (not self.parsed or not self.indexed) and any((loaded, seeded, visited, covered)):
            raise ValueError("Solver states require an indexed source file")
        if (seeded or visited) and not loaded or covered and not visited:
            raise ValueError("Inconsistent solver state transition")
        return replace(self, loaded=loaded, seeded=seeded, visited=visited, covered=covered)


@dataclass(frozen=True)
class FunctionAnchor:
    symbol: str
    source_file: str
    line: int
    source_sha256: str

    def record(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class SourceInventory:
    query_identity: str
    source_files: tuple[SourceFileFact, ...]
    functions: tuple[FunctionAnchor, ...]
    root_anchors: tuple[FunctionAnchor, ...]
    vf_anchor: FunctionAnchor | None
    disposition: Literal["ELIGIBLE", "INELIGIBLE"]
    reasons: tuple[str, ...]
    source_identity: str
    anchor_identity: str
    schema: str = SCHEMA

    def record(self) -> dict:
        return asdict(self)


class _FunctionIndex(ast.NodeVisitor):
    def __init__(self, module: str, source_file: str, source_sha256: str) -> None:
        self.module = module
        self.source_file = source_file
        self.source_sha256 = source_sha256
        self.scope: list[str] = []
        self.functions: list[FunctionAnchor] = []

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._function(node)

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        symbol = ".".join(part for part in (self.module, *self.scope, node.name) if part)
        self.functions.append(FunctionAnchor(symbol, self.source_file,
                                             node.lineno, self.source_sha256))
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()


def _module(root: SourceRoot, relative: Path) -> str:
    parts = list(relative.with_suffix("").parts)
    if parts[-1] == "__init__":
        parts.pop()
    return ".".join(part for part in (root.import_prefix, *parts) if part)


def build_inventory(query: QueryInput) -> SourceInventory:
    if (query.schema != "pyshare.reachability.query_input.1"
            or query.architecture_id != ARCHITECTURE or not query.query_id
            or not query.model_id or not query.vf_symbol or not query.source_roots
            or not query.root_symbols or len(set(query.root_symbols)) != len(query.root_symbols)):
        raise ValueError("Invalid query input identity or anchor declaration")
    names = [root.name for root in query.source_roots]
    if len(set(names)) != len(names) or any(not name for name in names):
        raise ValueError("Duplicate or empty source-root name")
    paths = [Path(root.path).resolve() for root in query.source_roots]
    if len(set(paths)) != len(paths) or any(a.is_relative_to(b) or b.is_relative_to(a)
                                            for i, a in enumerate(paths)
                                            for b in paths[i + 1:]):
        raise ValueError("Overlapping source roots")
    files: list[SourceFileFact] = []
    functions: list[FunctionAnchor] = []
    reasons: list[str] = []
    for root, base in zip(query.source_roots, paths):
        if not base.is_dir() or Path(root.path).is_symlink():
            reasons.append(f"SOURCE_ROOT_MISSING:{root.name}")
            continue
        entries = sorted(base.rglob("*.py"))
        if not entries:
            reasons.append(f"SOURCE_ROOT_EMPTY:{root.name}")
        for path in entries:
            if path.is_symlink() or not path.resolve().is_relative_to(base):
                raise ValueError(f"Unsupported source symlink: {path}")
            relative = path.relative_to(base)
            source_file = f"{root.name}/{relative.as_posix()}"
            source_hash = file_sha(path)
            try:
                tree = ast.parse(path.read_bytes(), filename=source_file)
            except (SyntaxError, UnicodeError) as exc:
                files.append(SourceFileFact(root.name, relative.as_posix(), source_hash,
                                            reason=f"PARSE_ERROR:{type(exc).__name__}"))
                continue
            files.append(SourceFileFact(root.name, relative.as_posix(), source_hash,
                                        parsed=True, indexed=True))
            index = _FunctionIndex(_module(root, relative), source_file, source_hash)
            index.visit(tree)
            functions.extend(index.functions)
    by_symbol: dict[str, list[FunctionAnchor]] = {}
    for anchor in functions:
        by_symbol.setdefault(anchor.symbol, []).append(anchor)
    root_anchors: list[FunctionAnchor] = []
    for symbol in query.root_symbols:
        matches = by_symbol.get(symbol, [])
        if len(matches) != 1:
            reasons.append(f"ROOT_{'MISSING' if not matches else 'AMBIGUOUS'}:{symbol}")
        else:
            root_anchors.append(matches[0])
    vf_matches = by_symbol.get(query.vf_symbol, [])
    if len(vf_matches) != 1:
        reasons.append(f"VF_{'MISSING' if not vf_matches else 'AMBIGUOUS'}:{query.vf_symbol}")
    vf_anchor = vf_matches[0] if len(vf_matches) == 1 else None
    files = sorted(files, key=lambda item: item.identity)
    functions = sorted(functions, key=lambda item: (item.symbol, item.source_file, item.line))
    root_anchors = sorted(root_anchors, key=lambda item: item.symbol)
    source_identity = digest([{"file": row.identity, "sha256": row.sha256} for row in files])
    anchor_identity = digest({"roots": [row.record() for row in root_anchors],
                              "target": vf_anchor.record() if vf_anchor else None})
    return SourceInventory(query.identity, tuple(files), tuple(functions),
                           tuple(root_anchors), vf_anchor,
                           "ELIGIBLE" if not reasons else "INELIGIBLE",
                           tuple(reasons), source_identity, anchor_identity)
