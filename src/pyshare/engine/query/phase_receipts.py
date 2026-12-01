"""Immutable, chained A--F phase ledger for the selected method."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


SCHEMA = "pyshare.reachability.phase_receipt.2"
PHASES = "ABCDEF"
STATUSES = frozenset({"COMPLETE", "PARTIAL", "FAILED", "SKIPPED"})


def _encoded(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False) + "\n").encode("utf-8")


def _hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as handle:
        handle.write(data)


def read_phase(run: Path, phase: str, *, query_identity: str,
               predecessor_sha256: str | None = None) -> tuple[dict, dict]:
    if phase not in PHASES:
        raise ValueError("PHASE_INVALID")
    folder = run / "phases"
    receipt_path = folder / f"{phase}.receipt.json"
    payload_path = folder / f"{phase}.payload.json"
    if not receipt_path.is_file() or not payload_path.is_file():
        raise ValueError(f"PHASE_MISSING_OR_INTERRUPTED:{phase}")
    receipt_bytes = receipt_path.read_bytes()
    payload_bytes = payload_path.read_bytes()
    receipt = json.loads(receipt_bytes)
    if (receipt.get("schema") != SCHEMA or receipt.get("phase") != phase
            or receipt.get("query_identity") != query_identity
            or receipt.get("predecessor_sha256") != predecessor_sha256
            or receipt.get("output_sha256") != _hash(payload_bytes)
            or receipt.get("status") not in STATUSES
            or not receipt.get("source_identity")
            or not receipt.get("model_identity")
            or not receipt.get("engine_identity")
            or not isinstance(receipt.get("reason_codes"), list)
            or any(not code for code in receipt["reason_codes"])):
        raise ValueError(f"PHASE_RECEIPT_INVALID:{phase}")
    if receipt["status"] != "COMPLETE" and not receipt["reason_codes"]:
        raise ValueError(f"PHASE_REASON_MISSING:{phase}")
    return receipt, json.loads(payload_bytes)


def write_phase(run: Path, phase: str, payload: dict, *,
                query_identity: str, source_identity: str,
                model_identity: str, engine_identity: str,
                status: str, reason_codes: tuple[str, ...] = (),
                termination: str = "EXITED") -> dict:
    if phase not in PHASES or status not in STATUSES:
        raise ValueError("PHASE_OR_STATUS_INVALID")
    if status != "COMPLETE" and not reason_codes:
        raise ValueError("PHASE_REASON_MISSING")
    if not all((query_identity, source_identity, model_identity, engine_identity)):
        raise ValueError("PHASE_IDENTITY_MISSING")
    predecessor = None
    if phase != "A":
        previous = PHASES[PHASES.index(phase) - 1]
        previous_path = run / "phases" / f"{previous}.receipt.json"
        if not previous_path.is_file():
            raise ValueError(f"PHASE_PREDECESSOR_MISSING:{previous}")
        predecessor = _hash(previous_path.read_bytes())
        previous_previous = None
        if previous != "A":
            prior = PHASES[PHASES.index(previous) - 1]
            prior_path = run / "phases" / f"{prior}.receipt.json"
            if not prior_path.is_file():
                raise ValueError(f"PHASE_PREDECESSOR_MISSING:{prior}")
            previous_previous = _hash(prior_path.read_bytes())
        checked, _ = read_phase(run, previous, query_identity=query_identity,
                                predecessor_sha256=previous_previous)
        if checked["status"] != "COMPLETE" and status == "COMPLETE":
            raise ValueError(f"PHASE_PREDECESSOR_INCOMPLETE:{previous}")
    payload_bytes = _encoded(payload)
    receipt = {
        "schema": SCHEMA, "phase": phase, "query_identity": query_identity,
        "source_identity": source_identity, "model_identity": model_identity,
        "engine_identity": engine_identity,
        "predecessor_sha256": predecessor, "output_sha256": _hash(payload_bytes),
        "status": status, "reason_codes": list(reason_codes),
        "termination": termination,
    }
    folder = run / "phases"
    _new(folder / f"{phase}.payload.json", payload_bytes)
    _new(folder / f"{phase}.receipt.json", _encoded(receipt))
    return receipt


def verify_chain(run: Path, query_identity: str) -> list[dict]:
    predecessor = None
    result = []
    for phase in PHASES:
        receipt, _ = read_phase(run, phase, query_identity=query_identity,
                                predecessor_sha256=predecessor)
        result.append(receipt)
        predecessor = _hash((run / "phases" / f"{phase}.receipt.json").read_bytes())
    return result


def verify_through(run: Path, query_identity: str,
                   last_phase: str) -> list[dict]:
    if last_phase not in PHASES:
        raise ValueError("PHASE_INVALID")
    predecessor = None
    result = []
    for phase in PHASES[:PHASES.index(last_phase) + 1]:
        receipt, _ = read_phase(run, phase, query_identity=query_identity,
                                predecessor_sha256=predecessor)
        result.append(receipt)
        predecessor = _hash((run / "phases" / f"{phase}.receipt.json").read_bytes())
    return result
