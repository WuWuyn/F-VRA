"""Versioned bridge from selected package facts to application-bound edges."""

from __future__ import annotations

import copy
from pathlib import Path

from pyshare.engine.composition.pyflow_general_context_bind import GeneralContextCache
from pyshare.engine.composition.pyflow_incremental_bind import digest
from pyshare.engine.facts.pyflow_native_validation import validate_relation
from pyshare.engine.facts.pyflow_package_projection import project
from pyshare.engine.facts.pyflow_raw_adapter import SELECTED_SOURCE_IDENTITY
from pyshare.engine.facts.source_inventory import file_sha


SCHEMA = "pyshare.reachability.composition.1"


def merge_bound_facts(raw: dict, composition: dict, *, app_path: str) -> dict:
    """Retain raw facts and add only source-backed bound transitions."""
    if composition["schema"] != SCHEMA:
        raise ValueError("Composition schema mismatch")
    combined = copy.deepcopy(raw)
    for edge in composition["edges"]:
        source_fact_id = digest(edge)
        context = edge["caller_context"]
        if edge["source_path"] == app_path and edge["caller"] == composition["app_context"]:
            context = ["<global>"]
        combined["transitions"].append({
            "caller": edge["caller"], "caller_context": context,
            "callee": edge["callee"], "callee_context": edge["callee_context"],
            "callsite_id": edge["callsite_id"],
            "source_path": edge["source_path"],
            "source_sha256": edge["source_sha256"],
            "line": edge["line"], "column": edge["column"],
            "source_span_status": "verified_bound_relation",
            "source_fact_id": source_fact_id,
            "binding_event": edge["binding_provenance"],
            "possible_targets_complete": False,
            "origin": "bound_package",
            "template_identity": edge["template_identity"],
            "app_context": edge["app_context"],
        })
    combined["unresolved_frontier"].extend(
        {"kind": "package_projection_frontier", "caller": composition["app_context"],
         "detail": row} for row in composition["frontiers"])
    combined["composition_identity"] = digest(composition)
    return combined


class ReachabilityComposition:
    def __init__(self, *, dependency_identity: str, model_identity: str,
                 source_identity: str = SELECTED_SOURCE_IDENTITY) -> None:
        if (not dependency_identity or not model_identity
                or source_identity != SELECTED_SOURCE_IDENTITY):
            raise ValueError("Unselected composition source/model/dependency")
        self.identities = {"model": "PF-P1-SYMBOLIC-3",
                           "engine_commit": "b454f8d88e10251107beebcb3414fca129727710",
                           "dependency": dependency_identity}
        self.profile = digest({"schema": SCHEMA, "selected_source": source_identity,
                               "model": model_identity,
                               "dependency": dependency_identity,
                               "context_policy": "CS1",
                               "import_policy": "skip_stdlib_and_external"})
        self.cache = GeneralContextCache(self.identities, validate_relation)

    def bind(self, package_raw: dict, package_source: Path, app_root: Path,
             app_path: str, context: str) -> dict:
        if package_raw.get("adapter_id") != "PF-P1-SYMBOLIC-3":
            raise ValueError("Unsupported package raw fact producer")
        summary = project(package_raw, package_source, self.identities,
                          validate_relation)
        resolved = self.cache.resolve(summary, package_raw, package_source,
                                      app_root, app_path, context, self.profile)
        template = resolved["template"]
        bound = resolved["binding"]
        native = {row["native_fact_id"] for row in template["relations"]}
        edges = []
        for row in bound["transitions"]:
            fact = row["native_fact_id"]
            if fact and fact not in native:
                raise ValueError("Bound relation has no source-backed native fact")
            site = row["site"]
            if file_sha(app_root / site["path"]) != site["sha256"]:
                raise ValueError("Bound edge source drift")
            binding = row["app_binding_site"]
            if file_sha(app_root / binding["path"]) != binding["sha256"]:
                raise ValueError("Application binding source drift")
            edges.append({"caller": row["caller"], "callee": row["callee"],
                          "caller_context": row["caller_context"],
                          "callee_context": row["callee_context"],
                          "source_path": site["path"],
                          "source_sha256": site["sha256"],
                          "line": site["line"], "column": site["column"],
                          "callsite_id": f"{site['path']}:{site['line']}:{site['column']}",
                          "source_fact_id": fact,
                          "binding_provenance": binding,
                          "family": row["family"],
                          "app_context": context,
                          "template_identity": template["identity"]})
        frontiers = [*summary["frontiers"], *bound["frontiers"]]
        return {"schema": SCHEMA,
                "selected_source_identity": SELECTED_SOURCE_IDENTITY,
                "profile_identity": self.profile,
                "package_summary_identity": summary["identity"],
                "template_identity": template["identity"],
                "app_context": context,
                "app_source_sha256": file_sha(app_root / app_path),
                "edges": sorted(edges, key=lambda item: digest(item)),
                "frontiers": frontiers,
                "cache_events": resolved["cache_events"],
                "candidate_disposition": "UNKNOWN"}
