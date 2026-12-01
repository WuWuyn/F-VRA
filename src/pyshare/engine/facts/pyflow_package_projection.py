"""Conservative projection of sealed PyFlow package solver relations."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Callable

from pyshare.engine.composition.pyflow_incremental_bind import digest, package_files


def project(raw: dict, source: Path, identities: dict[str, str],
            verifier: Callable[[dict, dict, dict, Path], tuple[bool, str]]) -> dict:
    files = package_files(source)
    if (raw.get("source_files") != files or not raw.get("converged")
            or any(value for name, value in raw.get("solver_stats", {}).items()
                   if name.endswith("_capped"))
            or identities.get("model") != "PF-P1-SYMBOLIC-3"
            or not identities.get("engine_commit") or not callable(verifier)):
        raise ValueError("Package source, model, convergence or verifier drift")
    hashes = {row["path"]: row["sha256"] for row in files}
    relations = raw.get("package_boundary_relations", [])
    # A scope-return solver fact may support more than one source return site.
    row_ids = [digest(row) for row in relations]
    if len(row_ids) != len(set(row_ids)):
        raise ValueError("Duplicate native relation row")
    accepted = []
    rejected = []
    frontiers = list(raw.get("package_boundary_frontiers", []))
    for row in relations:
        valid, reason = verifier(row, raw, hashes, source)
        if valid:
            accepted.append(row)
        else:
            rejected.append({"row_identity": digest(row),
                             "native_fact_id": row["native_fact_id"],
                             "kind": row.get("kind"), "reason": reason})
            frontiers.append({"reason": "unverified_relation",
                              "verification_reason": reason,
                              "native_fact_id": row["native_fact_id"],
                              "row_identity": digest(row),
                              "kind": row.get("kind"),
                              "source_path": row.get("source_path"),
                              "source_sha256": row.get("source_sha256"),
                              "line": row.get("line"), "column": row.get("column")})
    summary = {"schema_version": "pyshare.pyflow.verified_package_projection.1",
               "source_files": files, "identities": dict(sorted(identities.items())),
               "accepted_relations": sorted(accepted, key=lambda row: digest(row)),
               "rejected_relations": sorted(rejected, key=lambda row: row["row_identity"]),
               "frontiers": sorted(frontiers, key=lambda row: json.dumps(row, sort_keys=True)),
               "status": "PARTIAL_SUMMARY" if frontiers else "VERIFIED_SUMMARY",
               "app_binding_status": "NOT_EVALUATED_PACKAGE_ONLY"}
    if "main." in json.dumps(summary, sort_keys=True):
        raise ValueError("Concrete application target leaked into package projection")
    summary["identity"] = digest(summary)
    return summary
