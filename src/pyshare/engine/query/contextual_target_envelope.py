"""Versioned, opt-in call-target evidence for the bounded P3k probe.

An evidence record is an observation. It does not by itself certify a target
upper bound or any vulnerability verdict.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import re


SCHEMA = "pyshare.contextual_call_target_evidence.1"
ROLES = frozenset({"invoked_target", "returned_decorator", "registered_callback"})
REASONS = frozenset({"missing_target", "unknown_callable", "unsupported_relation"})
MODELS = frozenset({"P3K_RUNTIME_CONSERVATIVE_V1", "P3K_TYPED_CODE_V1"})
HASH = re.compile(r"^[0-9a-f]{64}$")
ENVELOPE_SCHEMA = "pyshare.contextual_call_target_envelope.1"
RULE_ID = "P3K_ROUTE_FINITE_V1"


@dataclass(frozen=True)
class ReceiverAtom:
    value: str
    origin: str


@dataclass(frozen=True)
class Candidate:
    target: str
    role: str
    origin: str


@dataclass(frozen=True)
class CapEvent:
    kind: str
    owner: str
    callsite_id: str | None


@dataclass(frozen=True)
class TargetEvidence:
    source_path: str
    source_sha256: str
    callsite_id: str
    caller_context: tuple[str, ...]
    engine_id: str
    model_id: str
    receiver_atoms: tuple[ReceiverAtom, ...]
    candidates: tuple[Candidate, ...]
    unresolved_reasons: tuple[str, ...]
    cap_events: tuple[CapEvent, ...]
    source_complete: bool
    import_complete: bool
    receiver_set_complete: bool
    lookup_supported: bool
    dynamic_mutation_excluded: bool
    type_pruning: tuple[str, ...]
    runtime_type_contract_verified: bool
    evidence_origin: str
    schema: str = SCHEMA

    def record(self) -> dict:
        return asdict(self)

    def identity(self) -> tuple[str, str, str, tuple[str, ...], str, str]:
        return (self.source_path, self.source_sha256, self.callsite_id,
                self.caller_context, self.engine_id, self.model_id)

    def targets(self, role: str) -> tuple[str, ...]:
        if role not in ROLES:
            raise ValueError(f"Unknown candidate role: {role}")
        return tuple(sorted({row.target for row in self.candidates if row.role == role}))


@dataclass(frozen=True)
class TargetEnvelope:
    callsite_id: str
    caller_context: tuple[str, ...]
    model_id: str
    possible_targets: tuple[str, ...] | None
    envelope_complete: bool
    blocking_reasons: tuple[str, ...]
    evidence_sha256: str
    proof_sha256: str | None
    schema: str = ENVELOPE_SCHEMA

    def record(self) -> dict:
        return asdict(self)


def validate_evidence(value: TargetEvidence) -> None:
    if value.schema != SCHEMA or not value.source_path or value.source_path.startswith(("/", "\\")):
        raise ValueError("Invalid evidence schema or source path")
    if ".." in value.source_path.replace("\\", "/").split("/"):
        raise ValueError("Source path escapes snapshot")
    if not HASH.fullmatch(value.source_sha256):
        raise ValueError("Invalid source SHA-256")
    if not value.callsite_id.startswith(value.source_path + ":"):
        raise ValueError("Callsite/source mismatch")
    if not value.caller_context or any(not part for part in value.caller_context):
        raise ValueError("Missing caller context")
    if not value.engine_id or value.model_id not in MODELS or not value.evidence_origin:
        raise ValueError("Missing engine, model, or evidence origin")
    for receiver in value.receiver_atoms:
        if not receiver.value or not receiver.origin:
            raise ValueError("Receiver lacks provenance")
    for candidate in value.candidates:
        if not candidate.target or candidate.role not in ROLES or not candidate.origin:
            raise ValueError("Candidate target, role, or provenance invalid")
    if len(set(value.candidates)) != len(value.candidates):
        raise ValueError("Duplicate candidate observation")
    if any(reason not in REASONS for reason in value.unresolved_reasons):
        raise ValueError("Unknown dynamic reason")
    for cap in value.cap_events:
        if cap.kind not in {"binding", "context"} or not cap.owner:
            raise ValueError("Invalid cap event")
    if any(not reason for reason in value.type_pruning):
        raise ValueError("Empty type-pruning dependency")


def digest(value: dict) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _blockers(value: TargetEvidence) -> tuple[str, ...]:
    reasons: set[str] = set()
    if not value.source_complete:
        reasons.add("SOURCE_INCOMPLETE")
    if not value.import_complete:
        reasons.add("IMPORT_INCOMPLETE")
    if not value.receiver_atoms or not value.receiver_set_complete:
        reasons.add("RECEIVER_SET_INCOMPLETE")
    if any(atom.value.startswith("unknown:") for atom in value.receiver_atoms):
        reasons.add("UNKNOWN_RECEIVER")
    if not value.lookup_supported:
        reasons.add("UNSUPPORTED_LOOKUP")
    if not value.dynamic_mutation_excluded:
        reasons.add("DYNAMIC_MUTATION_UNBOUNDED")
    if value.unresolved_reasons:
        reasons.update("UNRESOLVED_" + reason.upper() for reason in value.unresolved_reasons)
    if value.cap_events:
        reasons.add("RELEVANT_CAP")
    if (value.model_id == "P3K_RUNTIME_CONSERVATIVE_V1" and value.type_pruning
            and not value.runtime_type_contract_verified):
        reasons.add("UNVERIFIED_TYPE_PRUNING")
    if not value.targets("invoked_target"):
        reasons.add("NO_INVOKED_TARGET")
    return tuple(sorted(reasons))


def make_envelope(value: TargetEvidence) -> TargetEnvelope:
    """Propose a bounded target set; an independent source audit must accept it."""
    validate_evidence(value)
    blockers = _blockers(value)
    evidence_hash = digest(value.record())
    targets = value.targets("invoked_target") if not blockers else None
    proof = digest({"rule_id": RULE_ID, "evidence_sha256": evidence_hash,
                    "model_id": value.model_id, "possible_targets": targets}) if targets else None
    return TargetEnvelope(
        callsite_id=value.callsite_id, caller_context=value.caller_context,
        model_id=value.model_id, possible_targets=targets,
        envelope_complete=bool(targets), blocking_reasons=blockers,
        evidence_sha256=evidence_hash, proof_sha256=proof,
    )


def verify_envelope(value: TargetEvidence, envelope: TargetEnvelope) -> bool:
    return make_envelope(value) == envelope


def from_record(raw: dict) -> TargetEvidence:
    record = dict(raw)
    record["caller_context"] = tuple(record["caller_context"])
    record["receiver_atoms"] = tuple(ReceiverAtom(**item) for item in record["receiver_atoms"])
    record["candidates"] = tuple(Candidate(**item) for item in record["candidates"])
    record["unresolved_reasons"] = tuple(record["unresolved_reasons"])
    record["cap_events"] = tuple(CapEvent(**item) for item in record["cap_events"])
    record["type_pruning"] = tuple(record["type_pruning"])
    result = TargetEvidence(**record)
    validate_evidence(result)
    return result
