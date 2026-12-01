"""Label-free, content-bound input contract for the selected reachability method.

The review and environment attestation is supplied by the independent input
workstream. This module verifies its bytes and bindings; it does not create it.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re

from pyshare.engine.facts.source_inventory import SourceRoot, digest, file_sha


SCHEMA = "pyshare.reachability.method_query.2"
ATTESTATION_SCHEMA = "pyshare.reachability.input_attestation.2"
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
ROLES = frozenset({"application", "dependency"})


def selected_method_identity(repo: Path) -> str:
    """Bind the full selected engine implementation, including transfer rules."""
    files = sorted((repo / "src/pyshare/engine").rglob("*.py"))
    files += sorted((repo / "tools").glob("reachability_method*.py"))
    return digest({path.relative_to(repo).as_posix(): file_sha(path)
                   for path in files})


def source_identity(path: Path) -> str:
    """Hash relative Python paths and bytes, rejecting symlinks and empty trees."""
    path = path.resolve()
    if not path.is_dir():
        raise ValueError(f"SOURCE_ROOT_MISSING:{path}")
    files = sorted(path.rglob("*.py"))
    if not files:
        raise ValueError(f"SOURCE_ROOT_EMPTY:{path}")
    rows = []
    for item in files:
        if item.is_symlink() or not item.resolve().is_relative_to(path):
            raise ValueError(f"SOURCE_SYMLINK_UNSUPPORTED:{item}")
        rows.append({"path": item.relative_to(path).as_posix(),
                     "sha256": file_sha(item)})
    return digest(rows)


@dataclass(frozen=True)
class MethodSource:
    name: str
    role: str
    path: str
    import_prefix: str
    source_identity: str

    def validate(self) -> None:
        if (not self.name or self.role not in ROLES or not self.path
                or not Path(self.path).is_absolute()
                or not SHA256.fullmatch(self.source_identity)):
            raise ValueError("METHOD_SOURCE_INVALID")
        if source_identity(Path(self.path)) != self.source_identity:
            raise ValueError(f"METHOD_SOURCE_DRIFT:{self.name}")

    def as_v1_root(self) -> SourceRoot:
        return SourceRoot(self.name, self.path, self.import_prefix)


@dataclass(frozen=True)
class MethodQuery:
    query_id: str
    project_id: str
    sources: tuple[MethodSource, ...]
    root_symbols: tuple[str, ...]
    vf_symbols: tuple[str, ...]
    model_id: str
    pyflow_identity: str
    pyshare_identity: str
    context_policy: str
    import_policy: str
    limits: dict
    attestation_path: str
    attestation_sha256: str
    schema: str = SCHEMA

    def record(self) -> dict:
        return asdict(self)

    @property
    def identity(self) -> str:
        return digest(self.record())

    def validate(self) -> dict:
        if (self.schema != SCHEMA or not self.query_id or not self.project_id
                or not self.sources or not self.root_symbols or not self.vf_symbols
                or not self.model_id or not self.context_policy or not self.import_policy
                or not SHA256.fullmatch(self.pyflow_identity)
                or not SHA256.fullmatch(self.pyshare_identity)
                or not SHA256.fullmatch(self.attestation_sha256)):
            raise ValueError("METHOD_QUERY_INVALID")
        if (len({row.name for row in self.sources}) != len(self.sources)
                or len({row.import_prefix for row in self.sources if row.import_prefix})
                != len([row for row in self.sources if row.import_prefix])
                or not any(row.role == "application" for row in self.sources)
                or not any(row.role == "dependency" for row in self.sources)
                or len(set(self.root_symbols)) != len(self.root_symbols)
                or len(set(self.vf_symbols)) != len(self.vf_symbols)
                or any(not item for item in (*self.root_symbols, *self.vf_symbols))):
            raise ValueError("METHOD_ANCHORS_OR_NAMESPACES_INVALID")
        paths = [Path(row.path).resolve() for row in self.sources]
        if any(a == b or a.is_relative_to(b) or b.is_relative_to(a)
               for i, a in enumerate(paths) for b in paths[i + 1:]):
            raise ValueError("METHOD_SOURCE_OVERLAP")
        for row in self.sources:
            row.validate()
        if (set(self.limits) != {"wall_seconds", "max_rss_bytes", "max_iterations",
                                 "max_values_per_binding", "max_contexts_per_scope"}
                or any(isinstance(value, bool) or not isinstance(value, (float, int))
                       or value <= 0 for value in self.limits.values())):
            raise ValueError("METHOD_LIMITS_INVALID")
        attestation = Path(self.attestation_path)
        if (not attestation.is_absolute() or not attestation.is_file()
                or file_sha(attestation) != self.attestation_sha256):
            raise ValueError("METHOD_ATTESTATION_DRIFT")
        data = json.loads(attestation.read_text(encoding="utf-8"))
        expected_sources = {row.name: row.source_identity for row in self.sources}
        if (data.get("schema") != ATTESTATION_SCHEMA
                or data.get("query_id") != self.query_id
                or data.get("project_id") != self.project_id
                or data.get("sources") != expected_sources
                or data.get("reviewed_roots") != list(self.root_symbols)
                or data.get("vf_symbols") != list(self.vf_symbols)
                or data.get("model_id") != self.model_id
                or data.get("context_policy") != self.context_policy
                or data.get("import_policy") != self.import_policy
                or data.get("limits") != self.limits
                or data.get("source_review_verified") is not True
                or data.get("environment_verified") is not True
                or not data.get("reviewer") or not data.get("environment_reviewer")
                or not SHA256.fullmatch(str(data.get("image_digest", "")))
                or not SHA256.fullmatch(str(data.get("python_sha256", "")))):
            raise ValueError("METHOD_ATTESTATION_UNVERIFIED")
        return data


def parse_method_query(data: dict, *, validate: bool = True) -> MethodQuery:
    if set(data) != set(MethodQuery.__dataclass_fields__):
        raise ValueError("METHOD_QUERY_FIELDS_INVALID:labels_are_forbidden")
    rows = tuple(MethodSource(**row) for row in data["sources"])
    query = MethodQuery(**{**data, "sources": rows,
                             "root_symbols": tuple(data["root_symbols"]),
                             "vf_symbols": tuple(data["vf_symbols"])})
    if validate:
        query.validate()
    return query
