"""Narrow, versioned conversion of audited P3k envelopes to may frontiers."""

from __future__ import annotations

from dataclasses import dataclass

from pyshare.engine.query.contextual_target_envelope import (
    TargetEnvelope, TargetEvidence, digest, verify_envelope,
)
from pyshare.engine.query.query_may_closure import Frontier


SCHEMA = "pyshare.p3k_audited_envelope.1"


@dataclass(frozen=True)
class AuditedEnvelope:
    evidence_sha256: str
    envelope_sha256: str
    audit_id: str
    accepted: bool
    schema: str = SCHEMA


def to_frontier(evidence: TargetEvidence, envelope: TargetEnvelope,
                audit: AuditedEnvelope, caller: str) -> Frontier:
    """Convert one accepted local envelope, without creating a query certificate.

    The caller remains responsible for independently attesting roots, source,
    edge coverage, environment, and VF anchor. This function cannot set them.
    """
    if (audit.schema != SCHEMA or not audit.accepted or not audit.audit_id
            or not caller or audit.evidence_sha256 != envelope.evidence_sha256
            or audit.envelope_sha256 != digest(envelope.record())
            or not verify_envelope(evidence, envelope)):
        raise ValueError("P3k envelope lacks matching independent acceptance")
    return Frontier(site_id=envelope.callsite_id, caller=caller,
                    kind="dynamic_target",
                    possible_targets=envelope.possible_targets,
                    envelope_complete=envelope.envelope_complete)
