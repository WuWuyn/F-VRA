"""CVE-to-vulnerable-function localization runs (RQ2). Each command reads a frozen input snapshot.

  python -m pyshare.cli.main eval vf-freeze --materialize-sources --materialize-patches
  python -m pyshare.cli.main eval vf-prepare --workers 2
  python -m pyshare.cli.main eval vf-shard-plan data/localization/inputs/vf-input-aa79242b904b7c68 --shard-count 6
  python -m pyshare.cli.main eval vf-run-index-shard <inputs> <plan>/machine-00K-of-006/shard_manifest.json --run-id <id>
  python -m pyshare.cli.main eval vf-merge <inputs> --shard-run-dir <machine run> ... --run-id <id>

README.md gives the full order and the scoring the report uses.
"""
from __future__ import annotations

import json
from pathlib import Path

import typer

from pyshare.core.config import settings
from pyshare.evaluation.vf_experiment import dispatch_vf_mode, prepare_vf_inputs
from pyshare.evaluation.vf_metrics import compute_vf_report
from pyshare.evaluation.vf_sharding import (
    create_vf_index_shards,
    create_vf_machine_shards,
    merge_vf_machine_shards,
    run_vf_index_shard,
    run_vf_machine_shard,
)
from pyshare.evaluation.vf_localize import audit_vf_benchmark, freeze_vf_benchmark
from pyshare.paths import CVE_VF_DATASET, LOCALIZATION

app = typer.Typer(help="Prepare, run and merge the localization runs", no_args_is_help=True)
DEFAULT_VF_BENCHMARK = CVE_VF_DATASET / "cve_vf_benchmark.jsonl"
DEFAULT_VF_ADJUDICATION = LOCALIZATION / "adjudication.json"
DEFAULT_VF_MANIFEST = LOCALIZATION / "prepared_manifest_v6.jsonl"
DEFAULT_VF_INPUTS = LOCALIZATION / "inputs"
DEFAULT_VF_RESULTS = LOCALIZATION / "results"
DEFAULT_VF_SHARDS = LOCALIZATION / "shards"
DEFAULT_VF_SHARD_PLANS = LOCALIZATION / "shard-plans"


@app.command("vf-freeze")
def vf_freeze(
    benchmark: Path = typer.Option(DEFAULT_VF_BENCHMARK, exists=True, help="The CVE-to-VF benchmark (one case per CVE and package)"),
    output: Path = typer.Option(DEFAULT_VF_MANIFEST, help="The frozen manifest; its .summary, .audit, caches sit beside it"),
    adjudication: Path | None = typer.Option(DEFAULT_VF_ADJUDICATION, help="Approved case-specific evidence decisions (JSON)"),
    downstream: Path | None = typer.Option(None, help="Optional reachability benchmark whose CVE groups are counted as overlap"),
    snapshot_root: Path | None = typer.Option(None, help="Folder of the exported source snapshots (default ~/rq3-snapshots)"),
    snapshot_cache: Path = typer.Option(LOCALIZATION / "source_cache"),
    patch_cache: Path = typer.Option(LOCALIZATION / "patches"),
    materialize_sources: bool = typer.Option(False, help="Fetch and archive each exact vulnerable commit"),
    materialize_patches: bool = typer.Option(False, help="Fetch the exact canonical fixing-commit diffs"),
    resolve_cwe: bool = typer.Option(True, "--resolve-cwe/--no-resolve-cwe"),
    reuse_manifest_from: Path | None = typer.Option(None, help="Reuse artifacts of an earlier manifest when their source and patch identities match"),
) -> None:
    """Audit the CVE-to-VF benchmark and freeze its accepted cases, fix parents, sources, patches and CWE text."""
    audit = audit_vf_benchmark(benchmark, downstream)
    frozen = freeze_vf_benchmark(
        benchmark, output, downstream=downstream, snapshot_cache=snapshot_cache, patch_cache=patch_cache,
        materialize_sources=materialize_sources, materialize_patches=materialize_patches, resolve_cwe=resolve_cwe,
        adjudication=adjudication, reuse_manifest_from=reuse_manifest_from,
        snapshot_root=snapshot_root or Path(settings.pyshare_snapshot_root).expanduser(),
    )
    typer.echo(json.dumps({"audit": audit, "freeze": frozen}, indent=2))
    if not frozen.get("full_batch_ready"):
        raise typer.Exit(2)


@app.command("vf-prepare")
def vf_prepare(
    cases: Path = typer.Option(DEFAULT_VF_MANIFEST, exists=True, help="Frozen VF manifest, normally prepared_manifest_v6.jsonl"),
    output_root: Path = typer.Option(DEFAULT_VF_INPUTS, help="Root for immutable mode inputs and FunctionCatalog artifacts"),
    limit: int = typer.Option(0, min=0, help="Stable prefix limit for a small preparation/smoke run; zero means all cases"),
    workers: int = typer.Option(2, min=1, help="Parallel source catalogs to prepare on this machine"),
) -> None:
    """Prepare role-preserving GT, FunctionCatalogs, and isolated inputs for each VF mode."""
    try:
        summary = prepare_vf_inputs(cases, output_root, limit=limit, workers=workers)
    except (ValueError, OSError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(summary, indent=2))


@app.command("vf-run")
def vf_run(
    mode: str = typer.Argument(..., help="D_LEX, D_SEM, P_DUAL_PRESENT, P_DUAL_HIDDEN, or ORACLE"),
    inputs_dir: Path = typer.Argument(..., exists=True, file_okay=False, dir_okay=True),
    output_root: Path = typer.Option(DEFAULT_VF_RESULTS, help="Root for results/<run-id>/<MODE>.jsonl"),
    run_id: str | None = typer.Option(None, help="Shared run folder name; defaults to the immutable input ID"),
    workers: int = typer.Option(1, min=1, help="Concurrent cases within this machine"),
    case_limit: int = typer.Option(0, min=0, help="Run a stable prefix per mode; zero means all cases"),
    progress: bool = typer.Option(True, "--progress/--no-progress"),
) -> None:
    """Run one frozen VF mode and checkpoint every attempted record."""
    try:
        summary = dispatch_vf_mode(
            mode, inputs_dir, output_root, run_id=run_id, progress=progress,
            workers=workers, case_limit=case_limit,
        )
    except (ValueError, FileNotFoundError, OSError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(summary, indent=2))
    if summary.get("failed", 0):
        raise typer.Exit(2)


@app.command("vf-shard")
def vf_shard(
    inputs_dir: Path = typer.Argument(..., exists=True, file_okay=False, dir_okay=True),
    shard_count: int = typer.Option(..., "--shard-count", min=1, max=64),
    output_root: Path = typer.Option(DEFAULT_VF_SHARDS),
) -> None:
    """Create verified portable input bundles, one per machine."""
    try:
        summary = create_vf_machine_shards(inputs_dir, output_root, shard_count=shard_count)
    except (ValueError, FileNotFoundError, FileExistsError, OSError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(summary, indent=2))


@app.command("vf-shard-plan")
def vf_shard_plan(
    inputs_dir: Path = typer.Argument(..., exists=True, file_okay=False, dir_okay=True),
    shard_count: int = typer.Option(..., "--shard-count", min=1, max=64),
    output_root: Path = typer.Option(DEFAULT_VF_SHARD_PLANS),
) -> None:
    """Create tiny per-machine case-ID plans; reuse locally installed source/catalog artifacts."""
    try:
        summary = create_vf_index_shards(inputs_dir, output_root, shard_count=shard_count)
    except (ValueError, FileNotFoundError, FileExistsError, OSError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(summary, indent=2))


@app.command("vf-run-index-shard")
def vf_run_index_shard(
    inputs_dir: Path = typer.Argument(..., exists=True, file_okay=False, dir_okay=True),
    shard_plan: Path = typer.Argument(..., exists=True),
    output_root: Path = typer.Option(DEFAULT_VF_RESULTS, help="Root for results/<run-id>/<machine-id>/"),
    run_id: str | None = typer.Option(None, help="Use the same run ID on every machine"),
    workers: int = typer.Option(2, min=1, help="Concurrent cases on this machine"),
    case_limit: int = typer.Option(0, min=0, help="Canary prefix per mode; resume with zero for the full shard"),
    progress: bool = typer.Option(True, "--progress/--no-progress"),
) -> None:
    """Run a lightweight case-ID shard against source/catalog artifacts already on this machine."""
    try:
        summary = run_vf_index_shard(
            inputs_dir, shard_plan, output_root, run_id=run_id, workers=workers,
            case_limit=case_limit, progress=progress,
        )
    except (ValueError, FileNotFoundError, FileExistsError, OSError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(summary, indent=2))
    if any(mode.get("failed", 0) for mode in summary.get("modes", {}).values()):
        raise typer.Exit(2)


@app.command("vf-run-shard")
def vf_run_shard(
    inputs_dir: Path = typer.Argument(..., exists=True, file_okay=False, dir_okay=True),
    output_root: Path = typer.Option(DEFAULT_VF_RESULTS, help="Root for results/<run-id>/<machine-id>/"),
    run_id: str | None = typer.Option(None, help="Use the same run ID on every machine; default is derived from parent input ID"),
    workers: int = typer.Option(2, min=1, help="Concurrent cases on this machine"),
    case_limit: int = typer.Option(0, min=0, help="Canary prefix per mode; resume with zero for the full shard"),
    progress: bool = typer.Option(True, "--progress/--no-progress"),
) -> None:
    """Run D_LEX, D_SEM, P_DUAL_PRESENT, and P_DUAL_HIDDEN on one shard."""
    try:
        summary = run_vf_machine_shard(
            inputs_dir, output_root, run_id=run_id, workers=workers,
            case_limit=case_limit, progress=progress,
        )
    except (ValueError, FileNotFoundError, FileExistsError, OSError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(summary, indent=2))
    if any(mode.get("failed", 0) for mode in summary.get("modes", {}).values()):
        raise typer.Exit(2)


@app.command("vf-merge")
def vf_merge(
    inputs_dir: Path = typer.Argument(..., exists=True, file_okay=False, dir_okay=True),
    shard_run_dir: list[Path] = typer.Option(..., "--shard-run-dir", exists=True, file_okay=False, dir_okay=True),
    output_root: Path = typer.Option(DEFAULT_VF_RESULTS),
    run_id: str = typer.Option(..., help="Must match the --run-id used on every machine"),
) -> None:
    """Validate and merge machine results, then generate central ORACLE control."""
    if run_id in {".", ".."} or any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-" for ch in run_id) or len(run_id) > 100:
        raise typer.BadParameter("run_id may contain only letters, digits, dot, underscore, and hyphen")
    try:
        summary = merge_vf_machine_shards(inputs_dir, shard_run_dir, output_root / run_id)
    except (ValueError, FileNotFoundError, FileExistsError, OSError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(summary, indent=2))


@app.command("vf-metrics")
def vf_metrics(
    inputs_dir: Path = typer.Argument(..., exists=True, file_okay=False, dir_okay=True),
    results_dir: Path = typer.Argument(..., exists=True, file_okay=False, dir_okay=True),
    output_dir: Path | None = typer.Option(None, help="Defaults to <results-dir>/report; consumes artifacts only"),
) -> None:
    """Calculate VF metrics and reports offline from prepared inputs and persisted results."""
    try:
        summary = compute_vf_report(inputs_dir, results_dir, output_dir or results_dir / "report")
    except (ValueError, FileNotFoundError, OSError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(summary, indent=2))
