"""Replayable structural negative closure over a query-scoped may-call graph.

This kernel checks graph and envelope logic. Source/model coverage attestations
must be independently audited before setting their flags for a real query.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import asdict, dataclass
import hashlib
import json


def digest(value: object) -> str:
    payload = json.dumps(value, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Frontier:
    site_id: str
    caller: str
    kind: str
    possible_targets: tuple[str, ...] | None
    envelope_complete: bool


@dataclass(frozen=True)
class MayQuery:
    identity: str
    model_identity: str
    source_identity: str
    roots: tuple[str, ...]
    target: str
    known_edges: tuple[tuple[str, str], ...]
    frontiers: tuple[Frontier, ...]
    environment_verified: bool
    root_set_complete: bool
    vf_anchor_verified: bool
    source_scope_complete: bool
    edge_coverage_complete: bool

    def record(self) -> dict:
        return asdict(self)


@dataclass(frozen=True)
class ClosureResult:
    verdict: str
    reasons: tuple[str, ...]
    evidence_sha256: str
    reachable_nodes: tuple[str, ...]
    excluded_top_frontiers: tuple[str, ...]
    certificate_sha256: str | None

    def record(self) -> dict:
        return asdict(self)


def _reachable(roots: tuple[str, ...], edges: set[tuple[str, str]]) -> set[str]:
    adjacency: dict[str, set[str]] = defaultdict(set)
    for caller, callee in edges:
        adjacency[caller].add(callee)
    seen = set(roots)
    queue = deque(sorted(roots))
    while queue:
        for callee in sorted(adjacency[queue.popleft()]):
            if callee not in seen:
                seen.add(callee)
                queue.append(callee)
    return seen


def evaluate(query: MayQuery) -> ClosureResult:
    if (not query.identity or not query.model_identity or not query.source_identity
            or not query.roots or not query.target
            or any(not root for root in query.roots)
            or any(not caller or not callee for caller, callee in query.known_edges)
            or any(not row.site_id or not row.caller or not row.kind
                   for row in query.frontiers)
            or len({row.site_id for row in query.frontiers}) != len(query.frontiers)):
        raise ValueError("Invalid query identity, graph node or frontier site")
    edges = set(query.known_edges)
    top = []
    for row in query.frontiers:
        if row.envelope_complete and row.possible_targets is not None:
            if any(not target for target in row.possible_targets):
                raise ValueError("Empty target identity in finite envelope")
            edges.update((row.caller, target) for target in row.possible_targets)
        else:
            top.append(row)
    reachable = _reachable(query.roots, edges)
    reasons = []
    checks = (
        (query.environment_verified, "ENVIRONMENT_UNVERIFIED"),
        (query.root_set_complete, "ROOT_SET_INCOMPLETE"),
        (query.vf_anchor_verified, "VF_ANCHOR_UNVERIFIED"),
        (query.source_scope_complete, "SOURCE_SCOPE_INCOMPLETE"),
        (query.edge_coverage_complete, "EDGE_COVERAGE_INCOMPLETE"),
    )
    reasons.extend(reason for passed, reason in checks if not passed)
    if query.target in reachable:
        reasons.append("MAY_PATH_TO_TARGET")
    blocking = sorted(row.site_id for row in top if row.caller in reachable)
    if blocking:
        reasons.append("REACHABLE_TOP_FRONTIER")
    excluded = tuple(sorted(row.site_id for row in top if row.caller not in reachable))
    evidence_hash = digest(query.record())
    certificate = None
    if not reasons:
        certificate = digest({
            "schema": "pyshare.query_may_closure.certificate.1",
            "evidence_sha256": evidence_hash,
            "reachable_nodes": sorted(reachable),
            "excluded_top_frontiers": excluded,
            "target": query.target,
        })
    return ClosureResult(
        verdict="UNREACHABLE_UNDER_MODEL" if not reasons else "UNKNOWN",
        reasons=tuple(reasons), evidence_sha256=evidence_hash,
        reachable_nodes=tuple(sorted(reachable)),
        excluded_top_frontiers=excluded,
        certificate_sha256=certificate,
    )


def verify(query: MayQuery, claimed: ClosureResult) -> bool:
    """Replay all graph, frontier and hash checks from original frozen inputs."""
    return evaluate(query) == claimed
