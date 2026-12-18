"""Offline CVE-to-vulnerable-function metrics over frozen run artifacts."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


SCOPES = ("root_cause_only", "all_valid_anchors")
RANK_CUTOFFS = (1, 3, 5, 10)
MODES = ("D_LEX", "D_SEM", "P_DUAL_PRESENT", "P_DUAL_HIDDEN", "ORACLE")


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    with path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, 1):
            if line.strip():
                value = json.loads(line)
                if not isinstance(value, dict):
                    raise ValueError(f"{path}:{line_number}: expected a JSON object")
                rows.append(value)
    return rows


def _path(value: Any) -> str:
    return str(value or "").replace("\\", "/").removeprefix("./")


def normalize_ground_truth(row: dict[str, Any]) -> dict[str, Any]:
    """Return role-preserving, deduplicated VF labels for one frozen case."""
    source = ""
    raw_value: Any = None
    for field in ("vulnerable_functions", "verified_vfs", "root_cause_functions"):
        candidate = row.get(field)
        if candidate:
            source, raw_value = field, candidate
            break
    if isinstance(raw_value, list):
        raw_labels = raw_value
    elif isinstance(raw_value, dict):
        role_map = {
            key: value for key, value in raw_value.items()
            if key in {"root_cause_vf", "root_cause_functions", "vulnerable_usage_site", "usage_sites"}
        }
        if role_map:
            raw_labels = []
            for role, values in role_map.items():
                role = "root_cause_vf" if role in {"root_cause_vf", "root_cause_functions"} else "vulnerable_usage_site"
                values = values if isinstance(values, list) else [values]
                for value in values:
                    if isinstance(value, dict):
                        raw_labels.append({**value, "role": value.get("role") or value.get("label") or role})
                    else:
                        raw_labels.append({"qualified_name": value, "role": role})
        else:
            raw_labels = [raw_value]
    elif isinstance(raw_value, str):
        raw_labels = [raw_value]
    elif raw_value is None:
        raw_labels = []
    else:
        raw_labels = [raw_value]

    normalized: dict[tuple[str, str, str], dict[str, Any]] = {}
    unresolved: list[dict[str, Any]] = []
    for raw in raw_labels:
        if isinstance(raw, str):
            file_path, qualified_name = "", raw.strip()
            role_value = "root_cause_vf" if source == "root_cause_functions" else "unknown"
        elif isinstance(raw, dict):
            file_path = _path(raw.get("file_path") or raw.get("file") or raw.get("path"))
            qualified_name = str(
                raw.get("qualified_name") or raw.get("qualname") or raw.get("function")
                or raw.get("function_name") or raw.get("name") or ""
            ).strip()
            role_value = str(raw.get("role") or raw.get("label") or raw.get("vf_role") or raw.get("ground_truth_role") or "").strip().lower()
            role_value = role_value.replace("-", "_").replace(" ", "_")
            if role_value in {"root_cause", "root_cause_function", "rootcause", "root_cause_vf"}:
                role_value = "root_cause_vf"
            elif role_value in {"usage_site", "vulnerable_usage", "vulnerable_usage_site"}:
                role_value = "vulnerable_usage_site"
            elif not role_value:
                role_value = "root_cause_vf" if source == "root_cause_functions" else "unknown"
        else:
            unresolved.append({"value": repr(raw), "reason": "unsupported_label_shape"})
            continue
        if not qualified_name:
            unresolved.append({"value": raw, "reason": "missing_qualified_name"})
            continue
        function_id = f"{file_path}:{qualified_name}" if file_path else qualified_name
        identity = (file_path, qualified_name, role_value)
        normalized[identity] = {
            "function_id": function_id,
            "file_path": file_path,
            "qualified_name": qualified_name,
            "role": role_value,
            "label_source": source,
        }
    anchors = [normalized[key] for key in sorted(normalized)]
    return {
        "schema_version": "pyshare.vf.ground-truth.v1",
        "case_id": str(row.get("case_id") or row.get("group_id") or row.get("cve_vf_group_id") or ""),
        "cve_vf_group_id": str(row.get("cve_vf_group_id") or row.get("group_id") or ""),
        "vulnerable_functions": anchors,
        "unresolved_labels": unresolved,
    }
















