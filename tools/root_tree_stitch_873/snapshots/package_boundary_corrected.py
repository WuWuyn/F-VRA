"""Evidence contract for package-local symbolic boundaries.

This contract does not infer relations. An adapter must supply a named native
engine fact and a source-backed callsite; source-only AST observations remain
frontiers until corroborated by an engine fact.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import re


RELATION_KINDS = {"callback_parameter", "receiver_method", "return_callable", "global_binding",
                  "import_alias", "container_closure", "recursion"}
FRONTIER_REASONS = {"unsupported_relation", "body_missing", "dynamic_target", "cap_reached",
                    "source_missing", "engine_fact_missing", "run_failed"}


@dataclass(frozen=True)
class BoundaryRelation:
    engine: str
    variation_id: str
    kind: str
    owner: str
    formal: str
    source_path: str
    source_sha256: str
    line: int
    column: int
    native_fact_kind: str
    native_fact_id: str
    context_policy: str
    member: str = ""

    def __post_init__(self) -> None:
        if self.kind not in RELATION_KINDS:
            raise ValueError("Unknown relation kind")
        if self.engine != "pyflow":
            raise ValueError("The selected reachability engine is pyflow")
        if not self.native_fact_kind or not self.native_fact_id or self.native_fact_kind == "source_ast_only":
            raise ValueError("A native engine fact is required")
        # Native fact IDs include source paths such as pydantic/main.py.
        # Check symbolic operands and target suffixes, not arbitrary text in
        # the ID, when excluding concrete application targets.
        if (any(re.match(r"^main\.", value) for value in
                (self.owner, self.formal, self.member))
                or re.search(r"->(?:func:)?main\.", self.native_fact_id)):
            raise ValueError("Concrete application target in package relation")
        if not self.source_path or not self.source_sha256 or self.line < 1 or self.column < 0:
            raise ValueError("Invalid source-backed callsite")

    def record(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class BoundaryFrontier:
    engine: str
    variation_id: str
    reason: str
    source_path: str
    source_sha256: str | None
    line: int | None
    column: int | None
    detail: str

    def __post_init__(self) -> None:
        if self.engine != "pyflow":
            raise ValueError("The selected reachability engine is pyflow")
        if self.reason not in FRONTIER_REASONS:
            raise ValueError("Unknown frontier reason")

    def record(self) -> dict:
        return asdict(self)
