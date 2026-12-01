"""Fail-closed query evidence contract for candidate reachability backends.

This module checks provenance and proof shape. It does not infer source-level
feasibility from an analyzer graph or turn a candidate path into a verdict.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from enum import Enum
from typing import Literal


class EvidenceVerdict(str, Enum):
    REACHABLE = "REACHABLE"
    UNREACHABLE = "UNREACHABLE"
    UNKNOWN = "UNKNOWN"


class FrontierReason(str, Enum):
    BODY_MISSING = "body_missing"
    DYNAMIC_TARGET = "dynamic_target"
    IMPORT_UNRESOLVED = "import_unresolved"
    BUDGET_EXHAUSTED = "budget_exhausted"
    UNSUPPORTED_RELATION = "unsupported_relation"
    SOURCE_GAP = "source_gap"
    ROOT_GAP = "root_gap"
    ROOT_UNPROCESSED = "root_unprocessed"


@dataclass(frozen=True)
class InputIdentity:
    record_id: str
    project_snapshot_id: str
    project_source_hash: str
    package_source_hash: str
    package_version: str
    engine_id: str
    engine_sha: str
    adapter_sha: str
    context_key: str
    exact_environment_verified: bool = False
    context_policy: str = "legacy-ci"


@dataclass(frozen=True)
class SourceFile:
    path: str
    sha256: str


@dataclass(frozen=True)
class SourceCoverageFact:
    path: str
    status: Literal["loaded", "missing", "skipped", "error"]
    reason: str = ""


@dataclass(frozen=True)
class RootFact:
    function: str
    source_path: str
    line: int
    source_sha256: str
    verified: bool = False
    engine_function: str = ""
    engine_context: str = ""


@dataclass(frozen=True)
class UnresolvedFrontier:
    reason: FrontierReason
    source_path: str
    line: int
    caller_context: str
    callsite_id: str = ""
    detail: str = ""


@dataclass(frozen=True)
class CallsiteFact:
    caller: str
    callee: str
    source_path: str
    line: int
    column: int
    context_key: str
    resolution: Literal["verified", "candidate", "unresolved"] = "candidate"
    binding_ids: tuple[str, ...] = ()
    callsite_id: str = ""
    caller_context: str = ""
    callee_context: str = ""
    source_sha256: str = ""
    requires_binding: bool = False


@dataclass(frozen=True)
class BoundaryFact:
    fact_id: str
    relation: str
    source_path: str
    line: int
    context_key: str
    source_symbol: str
    target_symbol: str
    verified: bool = False
    source_sha256: str = ""
    symbolic: bool = False


@dataclass(frozen=True)
class WitnessReview:
    reviewer: str
    evidence_sha256: str
    source_feasibility_checked: bool
    accepted: bool


@dataclass(frozen=True)
class ClosureCertificate:
    all_roots_resolved: bool
    all_source_loaded: bool
    all_calls_resolved: bool
    all_bindings_resolved: bool
    no_solver_caps: bool
    no_open_imports: bool
    no_dynamic_calls: bool
    source_scope_closed: bool
    reviewer: str
    evidence_sha256: str


@dataclass(frozen=True)
class EvidenceDecision:
    verdict: EvidenceVerdict
    reasons: tuple[str, ...]
    candidate_path: tuple[str, ...] = ()


@dataclass(frozen=True)
class QueryEvidence:
    identity: InputIdentity
    roots: tuple[str, ...]
    target: str
    source_files: tuple[SourceFile, ...]
    loaded_source_paths: tuple[str, ...]
    callsites: tuple[CallsiteFact, ...] = ()
    boundary_facts: tuple[BoundaryFact, ...] = ()
    candidate_path: tuple[str, ...] = ()
    root_anchors_verified: bool = False
    vf_anchor_verified: bool = False
    analysis_status: Literal["complete", "partial", "crash", "timeout", "invalid"] = "invalid"
    solver_binding_caps: int = 0
    open_frontier: tuple[str, ...] = ()
    unresolved_frontier: tuple[UnresolvedFrontier, ...] = ()
    source_coverage: tuple[SourceCoverageFact, ...] = ()
    root_facts: tuple[RootFact, ...] = ()
    witness_review: WitnessReview | None = None
    closure_certificate: ClosureCertificate | None = None

    def evidence_hash(self) -> str:
        """Hash the candidate and facts, excluding review and closure approvals."""
        payload = {
            "identity": self.identity.__dict__, "roots": self.roots, "target": self.target,
            "source_files": [item.__dict__ for item in self.source_files],
            "loaded_source_paths": self.loaded_source_paths,
            "callsites": [item.__dict__ for item in self.callsites],
            "boundary_facts": [item.__dict__ for item in self.boundary_facts],
            "candidate_path": self.candidate_path,
            "root_anchors_verified": self.root_anchors_verified,
            "vf_anchor_verified": self.vf_anchor_verified,
            "analysis_status": self.analysis_status,
            "solver_binding_caps": self.solver_binding_caps,
            "open_frontier": self.open_frontier,
            "unresolved_frontier": [item.__dict__ for item in self.unresolved_frontier],
            "source_coverage": [item.__dict__ for item in self.source_coverage],
            "root_facts": [item.__dict__ for item in self.root_facts],
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()

    def assess(self) -> EvidenceDecision:
        reasons: list[str] = []
        source_by_path = {item.path: item.sha256 for item in self.source_files}
        if len(source_by_path) != len(self.source_files) or any(len(value) != 64 for value in source_by_path.values()):
            reasons.append("SOURCE_MANIFEST_INVALID")
        if set(self.loaded_source_paths) != set(source_by_path):
            reasons.append("SOURCE_COVERAGE_INCOMPLETE")
        if self.source_coverage:
            coverage_by_path = {item.path: item for item in self.source_coverage}
            if (len(coverage_by_path) != len(self.source_coverage)
                    or set(coverage_by_path) != set(source_by_path)
                    or any(item.status != "loaded" for item in self.source_coverage)):
                reasons.append("SOURCE_COVERAGE_INCOMPLETE")
        if not self.identity.exact_environment_verified:
            reasons.append("EXACT_ENVIRONMENT_UNVERIFIED")
        if self.analysis_status != "complete":
            reasons.append("ANALYSIS_NOT_COMPLETE")
        if not self.root_anchors_verified or not self.vf_anchor_verified:
            reasons.append("ANCHOR_UNVERIFIED")
        context_aware = self.identity.context_policy != "legacy-ci"
        root_by_name = {item.function: item for item in self.root_facts}
        if context_aware:
            if not self.source_coverage:
                reasons.append("SOURCE_COVERAGE_FACTS_MISSING")
            engine_root_names = [item.engine_function or item.function for item in self.root_facts]
            if (len(root_by_name) != len(self.root_facts) or set(root_by_name) != set(self.roots)
                    or len(set(engine_root_names)) != len(engine_root_names)
                    or any(not item.verified or item.line < 1
                           or (item.engine_function and item.engine_function != item.function
                               and not item.engine_context)
                           or source_by_path.get(item.source_path) != item.source_sha256
                           for item in self.root_facts)):
                reasons.append("ROOT_FACTS_INCOMPLETE")

        if self.candidate_path:
            start_root = None
            if context_aware:
                matched_roots = [item for item in self.root_facts
                                 if (item.engine_function or item.function) == self.candidate_path[0]
                                 and item.function in self.roots]
                if len(matched_roots) == 1:
                    start_root = matched_roots[0]
            if ((context_aware and start_root is None)
                    or (not context_aware and self.candidate_path[0] not in self.roots)
                    or self.candidate_path[-1] != self.target):
                reasons.append("PATH_ENDPOINT_MISMATCH")
            if len(self.candidate_path) < 2:
                reasons.append("PATH_TOO_SHORT")
            fact_ids = {fact.fact_id for fact in self.boundary_facts
                        if fact.verified and fact.context_key == self.identity.context_key
                        and fact.source_path in source_by_path and fact.line > 0
                        and (not context_aware or fact.source_sha256 == source_by_path[fact.source_path])}
            contexts = {start_root.engine_context or self.identity.context_key} if start_root else {self.identity.context_key}
            for caller, callee in zip(self.candidate_path, self.candidate_path[1:]):
                matching = [site for site in self.callsites if site.caller == caller and site.callee == callee
                            and site.context_key == self.identity.context_key
                            and site.source_path in source_by_path and site.line > 0 and site.column >= 0
                            and site.resolution == "verified" and set(site.binding_ids) <= fact_ids
                            and (not site.requires_binding or bool(site.binding_ids))
                            and (not context_aware or (
                                bool(site.callsite_id) and bool(site.callee_context)
                                and site.caller_context in contexts
                                and site.source_sha256 == source_by_path[site.source_path]))]
                if not matching:
                    reasons.append(f"EDGE_UNVERIFIED:{caller}->{callee}")
                if context_aware:
                    contexts = {site.callee_context for site in matching}
            review = self.witness_review
            if not review or not review.accepted or not review.source_feasibility_checked or not review.reviewer:
                reasons.append("WITNESS_REVIEW_MISSING")
            elif review.evidence_sha256 != self.evidence_hash():
                reasons.append("WITNESS_REVIEW_HASH_MISMATCH")
            if not reasons:
                return EvidenceDecision(EvidenceVerdict.REACHABLE, (), self.candidate_path)
            return EvidenceDecision(EvidenceVerdict.UNKNOWN, tuple(dict.fromkeys(reasons)), self.candidate_path)

        if self.solver_binding_caps:
            reasons.append("SOLVER_BINDING_CAPPED")
        if self.open_frontier or self.unresolved_frontier:
            reasons.append("OPEN_FRONTIER")
        certificate = self.closure_certificate
        if certificate is None:
            reasons.append("CLOSURE_CERTIFICATE_MISSING")
        else:
            checks = (certificate.all_roots_resolved, certificate.all_source_loaded,
                      certificate.all_calls_resolved, certificate.all_bindings_resolved,
                      certificate.no_solver_caps, certificate.no_open_imports,
                      certificate.no_dynamic_calls, certificate.source_scope_closed)
            if not all(checks) or not certificate.reviewer:
                reasons.append("CLOSURE_INCOMPLETE")
            if certificate.evidence_sha256 != self.evidence_hash():
                reasons.append("CLOSURE_HASH_MISMATCH")
        if not reasons:
            return EvidenceDecision(EvidenceVerdict.UNREACHABLE, ())
        return EvidenceDecision(EvidenceVerdict.UNKNOWN, tuple(dict.fromkeys(reasons)))
