"""Machine shards of the CVE-to-VF localization run."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

from pyshare.evaluation.io import write_json
from pyshare.evaluation.vf_experiment import (
    PATCH_FIELDS,
    CWE_FIELDS,
    _read_inputs_manifest,
    _read_jsonl,
    _resolve_input_path,
    _sha256,
    _normalized_source_bytes,
    _portable_mode_summary,
    run_vf_mode,
)

SHARD_MODES = ("D_LEX", "D_SEM", "P_DUAL_PRESENT", "P_DUAL_HIDDEN")
SHARD_SCHEMA = "pyshare.vf.machine-shard.v1"
SHARD_RUN_SCHEMA = "pyshare.vf.machine-run.v2"
INDEX_SHARD_SCHEMA = "pyshare.vf.index-shard.v1"


def _hash_file(path: Path) -> str:
    return _sha256(path.read_bytes())


def _case_id(row: dict[str, Any]) -> str:
    return str(row.get("case_id") or "")


def _provider_config_fingerprint() -> str:
    """Fingerprint effective model/endpoints without recording provider secrets."""
    from pyshare.core.config import settings

    def safe_endpoint(value: str) -> str:
        try:
            parsed = urlsplit(value)
            if not parsed.scheme or not parsed.hostname:
                return _sha256(value.encode("utf-8")) if value else ""
            host = parsed.hostname.lower()
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            if parsed.port is not None:
                host = f"{host}:{parsed.port}"
            return f"{parsed.scheme.lower()}://{host}{parsed.path.rstrip('/')}"
        except (TypeError, ValueError):
            return _sha256(str(value).encode("utf-8")) if value else ""

    payload = {
        "llm_provider": settings.llm_provider,
        "llm_model": settings.llm_model,
        "llm_endpoint": safe_endpoint(settings.llm_base_url),
        # Merge needs to compare public provider configuration without API
        # credentials. Read the configured embedding model/endpoint directly;
        # the runtime properties intentionally hide them when no key is set.
        "embedding_model": os.getenv("EMBEDDING_MODEL_OVERRIDE") or settings.local_embedding_model,
        "embedding_endpoint": safe_endpoint(settings.local_embedding_base_url),
        "bm25_top_k": settings.bm25_top_k,
        "llm_top_k": settings.llm_top_k,
        "llm_batch_size": settings.llm_batch_size,
        "embedding_batch_size": settings.embedding_batch_size,
        "embedding_max_workers": settings.embedding_max_workers,
    }
    return _sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))


def _runner_environment_identity() -> dict[str, str]:
    """Capture shard orchestration and locked runtime identity without secrets."""
    from pathlib import Path

    repository_root = Path(__file__).resolve().parents[3]
    lock_path = repository_root / "conda-lock.yml"
    if not lock_path.is_file():
        raise FileNotFoundError(f"VF environment lock is missing: {lock_path}")
    return {
        "shard_runner_fingerprint": _sha256(_normalized_source_bytes(Path(__file__).resolve())),
        "environment_lock_sha256": _sha256(_normalized_source_bytes(lock_path)),
        "python_runtime": f"{sys.version_info.major}.{sys.version_info.minor}",
    }


def _shard_index(row: dict[str, Any], shard_count: int) -> int:
    grouping_id = str(row.get("snapshot_id") or _case_id(row)).strip()
    if not grouping_id:
        raise ValueError("every prepared case needs snapshot_id or case_id for stable sharding")
    value = int.from_bytes(hashlib.sha256(grouping_id.encode("utf-8")).digest()[:8], "big")
    return value % shard_count


def _read_index_shard_inputs(inputs_dir: Path) -> tuple[dict[str, Any], dict[str, list[dict[str, Any]]]]:
    """Read and validate only small frozen input files; never scan source/catalog trees."""
    manifest = _read_inputs_manifest(inputs_dir)
    if not manifest.get("input_id"):
        raise ValueError("prepared input manifest lacks input_id")
    rows = {mode: _input_rows(inputs_dir, manifest, mode) for mode in SHARD_MODES}
    lex_ids = [_case_id(row) for row in rows["D_LEX"]]
    if [_case_id(row) for row in rows["D_SEM"]] != lex_ids:
        raise ValueError("D_SEM cohort differs from D_LEX")
    present_ids = [_case_id(row) for row in rows["P_DUAL_PRESENT"]]
    hidden_ids = [_case_id(row) for row in rows["P_DUAL_HIDDEN"]]
    if present_ids != hidden_ids:
        raise ValueError("P_DUAL_PRESENT and P_DUAL_HIDDEN must have identical ordered case IDs")
    for row in rows["P_DUAL_PRESENT"]:
        if not row.get("patch_available") or not str(row.get("patch_text") or "").strip():
            raise ValueError(f"P_DUAL_PRESENT lacks a valid patch for {_case_id(row)}")
    for row in rows["P_DUAL_HIDDEN"]:
        leaked = (PATCH_FIELDS | CWE_FIELDS).intersection(row)
        if leaked:
            raise ValueError(f"P_DUAL_HIDDEN leaks forbidden fields for {_case_id(row)}: {sorted(leaked)}")
    grouping_ids = {
        _case_id(row): str(row.get("snapshot_id") or _case_id(row)).strip()
        for row in rows["D_LEX"]
    }
    for mode, mode_rows in rows.items():
        for row in mode_rows:
            if grouping_ids.get(_case_id(row)) != str(row.get("snapshot_id") or _case_id(row)).strip():
                raise ValueError(f"snapshot grouping is inconsistent in {mode}: {_case_id(row)}")
    return manifest, rows


def create_vf_index_shards(
    inputs_dir: Path,
    output_root: Path,
    *,
    shard_count: int,
) -> dict[str, Any]:
    """Write tiny deterministic case-ID plans; source and catalog artifacts stay local."""
    if shard_count < 1:
        raise ValueError("shard_count must be at least one")
    inputs_dir = inputs_dir.resolve()
    manifest, rows = _read_index_shard_inputs(inputs_dir)
    parent_manifest_sha = _hash_file(inputs_dir / "manifest.json")
    output_root.mkdir(parents=True, exist_ok=True)
    plans = []
    for shard_index in range(shard_count):
        shard_id = f"machine-{shard_index + 1:03d}-of-{shard_count:03d}"
        case_ids_by_mode = {
            mode: [_case_id(row) for row in mode_rows if _shard_index(row, shard_count) == shard_index]
            for mode, mode_rows in rows.items()
        }
        case_ids = sorted({_case_id(row) for row in rows["D_LEX"] if _shard_index(row, shard_count) == shard_index})
        eligible_case_ids = sorted(
            _case_id(row) for row in rows["D_LEX"]
            if _shard_index(row, shard_count) == shard_index and bool(row.get("eligible", True))
        )
        payload = {
            "schema_version": INDEX_SHARD_SCHEMA,
            "parent_input_id": manifest["input_id"],
            "parent_manifest_sha256": parent_manifest_sha,
            "parent_mode_input_sha256": {
                mode: (manifest.get("mode_input_sha256") or {}).get(mode) for mode in SHARD_MODES
            },
            "assignment": "first_64_bits(SHA256(snapshot_id_or_case_id)) modulo shard_count",
            "shard_id": shard_id,
            "shard_index": shard_index,
            "shard_count": shard_count,
            "case_ids": case_ids,
            "eligible_case_ids": eligible_case_ids,
            "case_ids_by_mode": case_ids_by_mode,
        }
        plan_sha = _sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        shard_manifest = {**payload, "plan_sha256": plan_sha}
        plan_dir = output_root / shard_id
        plan_dir.mkdir(parents=True, exist_ok=True)
        plan_path = plan_dir / "shard_manifest.json"
        if plan_path.exists():
            existing = json.loads(plan_path.read_text(encoding="utf-8"))
            if existing.get("plan_sha256") != plan_sha:
                raise FileExistsError(f"a different shard plan already exists: {plan_path}")
        else:
            write_json(plan_path, shard_manifest)
        plans.append({
            "shard_id": shard_id,
            "path": str(plan_path.resolve()),
            "case_count": len(case_ids),
            "eligible_case_count": len(eligible_case_ids),
            "p_dual_case_count": len(case_ids_by_mode["P_DUAL_PRESENT"]),
            "plan_bytes": plan_path.stat().st_size,
            "plan_sha256": plan_sha,
        })
    return {
        "parent_input_id": manifest["input_id"],
        "parent_manifest_sha256": parent_manifest_sha,
        "shard_count": shard_count,
        "assignment": "first_64_bits(SHA256(snapshot_id_or_case_id)) modulo shard_count",
        "eligible_case_counts": [plan["eligible_case_count"] for plan in plans],
        "p_dual_case_counts": [plan["p_dual_case_count"] for plan in plans],
        "total_plan_bytes": sum(plan["plan_bytes"] for plan in plans),
        "shards": plans,
    }


def _input_rows(inputs_dir: Path, manifest: dict[str, Any], mode: str) -> list[dict[str, Any]]:
    filename = (manifest.get("mode_inputs") or {}).get(mode)
    if not filename:
        raise ValueError(f"prepared inputs do not contain {mode}")
    path = _resolve_input_path(inputs_dir, filename)
    expected = (manifest.get("mode_input_sha256") or {}).get(mode)
    if not path.is_file():
        raise FileNotFoundError(f"mode input is missing: {path}")
    if expected and _hash_file(path) != expected:
        raise ValueError(f"prepared mode input changed after freezing: {path}")
    rows = _read_jsonl(path)
    if any(row.get("mode") != mode for row in rows):
        raise ValueError(f"mode input contains records for another mode: {path}")
    ids = [_case_id(row) for row in rows]
    if any(not value for value in ids) or len(ids) != len(set(ids)):
        raise ValueError(f"{mode} input requires unique, non-empty case_id values")
    return rows


def run_vf_index_shard(
    inputs_dir: Path,
    shard_plan: Path,
    results_root: Path,
    *,
    run_id: str | None = None,
    workers: int = 2,
    case_limit: int = 0,
    progress: bool = True,
    localizer: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Run one case-ID plan against locally installed shared input artifacts."""
    if workers < 1:
        raise ValueError("workers must be at least one")
    if case_limit < 0:
        raise ValueError("case_limit cannot be negative")
    inputs_dir = inputs_dir.resolve()
    plan_path = shard_plan.resolve()
    if plan_path.is_dir():
        plan_path = plan_path / "shard_manifest.json"
    if not plan_path.is_file():
        raise FileNotFoundError(f"shard plan does not contain shard_manifest.json: {plan_path}")
    shard = json.loads(plan_path.read_text(encoding="utf-8"))
    if shard.get("schema_version") != INDEX_SHARD_SCHEMA:
        raise ValueError("unsupported index-shard schema")
    plan_payload = {key: value for key, value in shard.items() if key != "plan_sha256"}
    expected_plan_sha = _sha256(json.dumps(plan_payload, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    if shard.get("plan_sha256") != expected_plan_sha:
        raise ValueError("shard plan checksum mismatch")
    manifest, rows = _read_index_shard_inputs(inputs_dir)
    parent_manifest_sha = _hash_file(inputs_dir / "manifest.json")
    if shard.get("parent_input_id") != manifest.get("input_id"):
        raise ValueError("shard plan was created for a different prepared input_id")
    if shard.get("parent_manifest_sha256") != parent_manifest_sha:
        raise ValueError("shard plan parent manifest checksum differs from local prepared inputs")
    expected_mode_hashes = {
        mode: (manifest.get("mode_input_sha256") or {}).get(mode) for mode in SHARD_MODES
    }
    if shard.get("parent_mode_input_sha256") != expected_mode_hashes:
        raise ValueError("shard plan mode input checksums differ from local prepared inputs")
    shard_index, shard_count = int(shard.get("shard_index", -1)), int(shard.get("shard_count", 0))
    if shard_count < 1 or not 0 <= shard_index < shard_count:
        raise ValueError("shard plan has an invalid index/count")
    expected_case_ids_by_mode = {
        mode: [_case_id(row) for row in mode_rows if _shard_index(row, shard_count) == shard_index]
        for mode, mode_rows in rows.items()
    }
    if shard.get("case_ids_by_mode") != expected_case_ids_by_mode:
        raise ValueError("shard plan case assignment differs from local prepared mode inputs")
    expected_case_ids = sorted(expected_case_ids_by_mode["D_LEX"])
    if shard.get("case_ids") != expected_case_ids:
        raise ValueError("shard plan case IDs do not match its mode assignments")

    effective_run_id = run_id or f"vf-{str(manifest['input_id']).removeprefix('vf-input-')}"
    if effective_run_id in {".", ".."} or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", effective_run_id):
        raise ValueError("run_id may contain only letters, digits, dot, underscore, and hyphen")
    machine_result_dir = results_root / effective_run_id / str(shard["shard_id"])
    machine_result_dir.mkdir(parents=True, exist_ok=True)
    local_plan_path = machine_result_dir / "shard_manifest.json"
    if local_plan_path.exists() and _hash_file(local_plan_path) != _hash_file(plan_path):
        raise FileExistsError(f"result directory contains a different shard plan: {local_plan_path}")
    if not local_plan_path.exists():
        shutil.copyfile(plan_path, local_plan_path)

    provider_config_fingerprint = _provider_config_fingerprint()
    runner_environment_identity = _runner_environment_identity()
    run_manifest_path = machine_result_dir / "shard_run_manifest.json"
    previous = {}
    if run_manifest_path.exists():
        previous = json.loads(run_manifest_path.read_text(encoding="utf-8"))
        if previous.get("bundle_id") != shard["plan_sha256"] or previous.get("parent_manifest_sha256") != parent_manifest_sha:
            raise ValueError("existing shard results belong to a different case-ID plan")
        if previous.get("provider_config_fingerprint") != provider_config_fingerprint:
            raise ValueError("provider model/endpoint or retrieval settings changed; use a new run ID")
        if any(previous.get(key) != value for key, value in runner_environment_identity.items()):
            raise ValueError("shard runner code or environment lock changed; use a new run ID")
    mode_summaries = dict(previous.get("modes") or {})
    run_manifest = {
        "schema_version": SHARD_RUN_SCHEMA,
        "status": "running",
        "run_id": effective_run_id,
        "shard_id": shard["shard_id"],
        "shard_index": shard_index,
        "shard_count": shard_count,
        "bundle_id": shard["plan_sha256"],
        "shard_plan_sha256": shard["plan_sha256"],
        "shard_manifest_sha256": _hash_file(local_plan_path),
        "shard_input_kind": "shared-local-artifacts",
        "parent_input_id": manifest["input_id"],
        "parent_manifest_sha256": parent_manifest_sha,
        "parent_mode_input_sha256": expected_mode_hashes,
        "mode_input_sha256": expected_mode_hashes,
        "provider_config_fingerprint": provider_config_fingerprint,
        **runner_environment_identity,
        "workers": workers,
        "case_limit": case_limit,
        "modes": mode_summaries,
    }
    write_json(run_manifest_path, run_manifest)
    for mode in SHARD_MODES:
        summary = run_vf_mode(
            mode, inputs_dir, results_root / effective_run_id,
            run_id=str(shard["shard_id"]), localizer=localizer, progress=progress,
            workers=workers, case_limit=case_limit,
            case_ids=set(expected_case_ids_by_mode[mode]),
        )
        mode_meta = json.loads((machine_result_dir / f"{mode}.meta.json").read_text(encoding="utf-8"))
        mode_summaries[mode] = {
            **_portable_mode_summary(summary),
            "code_fingerprint": mode_meta["code_fingerprint"],
            "run_fingerprint": mode_meta["run_fingerprint"],
            "input_sha256": mode_meta["input_sha256"],
            "results_sha256": _hash_file(machine_result_dir / f"{mode}.jsonl"),
            "checkpoint_sha256": _hash_file(machine_result_dir / f"{mode}.checkpoint.jsonl"),
            "meta_sha256": _hash_file(machine_result_dir / f"{mode}.meta.json"),
        }
        run_manifest["modes"] = mode_summaries
        write_json(run_manifest_path, run_manifest)
    run_manifest["status"] = (
        "canary" if any(summary.get("partial") for summary in mode_summaries.values()) else "complete"
    )
    write_json(run_manifest_path, run_manifest)
    return {
        "status": run_manifest["status"],
        "run_id": effective_run_id,
        "shard_id": shard["shard_id"],
        "results_dir": str(machine_result_dir.resolve()),
        "modes": mode_summaries,
    }
