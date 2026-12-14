"""Step 5: measure separate app, package and environment limits on development scopes."""

from __future__ import annotations

import math
import sys
import time
from itertools import groupby
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory

from pyshare.evaluation.reachability_run import _archive_sources, _stage

from .common import Workspace, checksum, jsonl, parser, print_result, read_json
from .execution import call_worker, runtime
from .step08_evaluate import entry_files

DIMENSIONS = ("app", "package", "environment")


def scope_descriptor(scope: dict) -> dict:
    return {
        "scope_id": scope["scope_id"],
        "env_id": scope["env_id"],
        "project_archive": scope["project_archive"],
        "application_prefix": scope["application_prefix"],
        "entry_points": scope["entry_points"],
        "wheels": [pkg["wheel"] for pkg in scope["packages"] if pkg.get("wheel")],
        "missing_release_sources": [
            pkg["distribution"] for pkg in scope["packages"] if not pkg.get("wheel")
        ],
    }


def units(scope: dict) -> list[dict]:
    if scope["scope_status"] != "SCOPE_VERIFIED" or any(
        pkg["status"] != "VERIFIED" for pkg in scope["packages"]
    ):
        return []
    # Files that do not parse are skipped, by the scanner and the analyzers alike: Python cannot
    # import them either, so they lie on no call path. Their AST nodes are not counted.
    app = scope["app_size"]
    packages = scope["packages"]
    base = {"repo_id": scope["repo_id"], "scope_id": scope["scope_id"]}
    return [
        base | {"dimension": "app", "unit": "app", "ast_nodes": app["ast_nodes"]},
        *[
            base
            | {
                "dimension": "package",
                "unit": pkg["distribution"],
                "ast_nodes": pkg["size"]["ast_nodes"],
            }
            for pkg in packages
        ],
        base
        | {
            "dimension": "environment",
            "unit": "environment",
            "ast_nodes": app["ast_nodes"]
            + sum(pkg["size"]["ast_nodes"] for pkg in packages),
        },
    ]


def _unit_key(row: dict) -> tuple:
    return row["scope_id"], row["dimension"], row["unit"]


def prefix_caps(trials: list[dict], timeout: float, memory: int) -> dict:
    thresholds = {}
    for dimension in DIMENSIONS:
        rows = sorted(
            (row for row in trials if row["dimension"] == dimension),
            key=lambda row: row["ast_nodes"],
        )
        threshold = None
        for count, tied in groupby(rows, key=lambda row: row["ast_nodes"]):
            if not all(
                row["status"] == "COMPLETED"
                and row["wall_seconds"] <= timeout
                and row["peak_rss_bytes"] <= memory
                for row in tied
            ):
                break
            threshold = count
        thresholds[dimension] = threshold
    return thresholds


def _measure(work: Workspace, dev: list[dict], timeout: int, memory: int) -> list[dict]:
    results = []
    total = sum(len(units(scope)) for scope in dev)
    for scope in dev:
        measures = units(scope)
        if not measures:
            continue
        with TemporaryDirectory(prefix="psc-") as temporary:
            root = Path(temporary)
            started = time.perf_counter()
            _stage(scope_descriptor(scope), work.root, root / "scope")
            staging_seconds = time.perf_counter() - started
            packages = {row["distribution"]: row for row in scope["packages"]}
            for index, job in enumerate(measures):
                folder = root / str(index)
                folder.mkdir()
                source = root / "scope"
                if job["dimension"] == "package":
                    source = folder / "package"
                    source.mkdir()
                    wheel = work.checked(packages[job["unit"]]["wheel"])
                    files, _ = _archive_sources(wheel.read_bytes(), wheel=True)
                    for name, data in files.items():
                        target = source.joinpath(*PurePosixPath(name).parts)
                        target.parent.mkdir(parents=True, exist_ok=True)
                        target.write_bytes(data)
                request = {
                    "source": str(source),
                    "mode": job["dimension"],
                    "backend": work.config["analysis"]["backend"],
                    "roots": scope["entry_points"],
                    "package_roots": sorted(scope.get("package_roots") or {}),
                    "options": work.config["analysis"],
                    "entry_files": entry_files(scope),
                }
                outcome = call_worker(
                    folder, request, timeout=timeout, memory_bytes=memory
                )
                if (
                    outcome["status"] == "COMPLETED"
                    and job["dimension"] != "package"
                    and set(outcome["matched_entry_points"])
                    != (
                        set(scope["root_files"])
                        if job["dimension"] == "app"
                        else set(scope["entry_points"])
                    )
                ):
                    outcome["status"] = "UNRESOLVED_ROOT"
                results.append(
                    job | outcome | {"scope_staging_seconds": round(staging_seconds, 6)}
                )
                print(
                    f"Step 5  {len(results)}/{total}  {scope['repo']}  {job['dimension']}:{job['unit']}"
                    f"  {job['ast_nodes']} nodes  {outcome['status']}"
                    f"  {outcome['wall_seconds']:.1f} s  {outcome['peak_rss_bytes'] / 2**20:.0f} MiB",
                    file=sys.stderr,
                    flush=True,
                )
    return results


def calibrate(
    work: Workspace,
    *,
    worker_hours: float,
    scheduled_slots: int,
    memory_mib: int,
    trials_file: Path | None = None,
) -> dict:
    if (
        not math.isfinite(worker_hours)
        or worker_hours <= 0
        or scheduled_slots < 1
        or memory_mib < 1
    ):
        raise ValueError("worker hours, slots and memory must be positive")
    timeout = math.floor(worker_hours * 3600 / scheduled_slots)
    if timeout < 1:
        raise ValueError("the requested workload has less than one second per job")
    memory = memory_mib * 1024 * 1024
    if work.path("calibration/manifest.json").exists():
        frozen = work.manifest("calibration")
        limits = read_json(work.checked(frozen["outputs"]["limits.json"]))
        if (
            limits["worker_hours"],
            limits["scheduled_slots"],
            limits["memory_bytes"],
        ) != (worker_hours, scheduled_slots, memory):
            raise ValueError("calibration budget already frozen; use a new workspace")
        trials = work.checked(frozen["outputs"]["trials.jsonl"])
        if trials_file and checksum(trials_file) != checksum(trials):
            raise ValueError("trial archive differs from the frozen calibration")
        return frozen
    profiles = work.rows("profiles", "runtime_profiles.jsonl")
    dev = [scope for scope in profiles if scope["cohorts"] == ["dev"]]
    planned = {_unit_key(unit): unit for scope in dev for unit in units(scope)}
    inputs = {"profiles": work.stage_ref("profiles")}
    if trials_file is None:
        trials = _measure(work, dev, timeout, memory)
        fingerprint = runtime()
    else:
        saved = work.import_file(trials_file, "raw/seed/calibration-trials.jsonl")
        inputs["trial_capture"] = saved
        record = trials_file.with_name("manifest.json")
        measurement = read_json(record)
        if (
            measurement["stage"] != "calibration"
            or measurement["outputs"]["trials.jsonl"]["sha256"] != saved["sha256"]
        ):
            raise ValueError(
                "supply the trial file alongside its original calibration manifest"
            )
        inputs["trial_manifest"] = work.import_file(
            record, "raw/seed/calibration-provenance.json"
        )
        fingerprint = measurement["runtime"]
        trials = list(jsonl(work.checked(saved)))
    seen = set()
    for row in trials:
        key = _unit_key(row)
        if (
            key in seen
            or key not in planned
            or any(row.get(field) != value for field, value in planned[key].items())
        ):
            raise ValueError(
                "calibration trials must match disjoint development scopes and their AST counts"
            )
        if (
            not math.isfinite(row["wall_seconds"])
            or row["wall_seconds"] < 0
            or row["peak_rss_bytes"] < 0
        ):
            raise ValueError("invalid calibration resource measurements")
        seen.add(key)
    if seen != planned.keys():
        raise ValueError("calibration trials are incomplete")
    return work.seal(
        "calibration",
        {
            "trials.jsonl": sorted(trials, key=_unit_key),
            "limits.json": {
                "ast": prefix_caps(trials, timeout, memory),
                "timeout_seconds": timeout,
                "memory_bytes": memory,
                "worker_hours": worker_hours,
                "scheduled_slots": scheduled_slots,
            },
        },
        inputs=inputs,
        runtime=fingerprint,
        development_profiles=len(dev),
    )


def main() -> None:
    arg = parser(__doc__)
    arg.add_argument("--worker-hours", type=float, required=True)
    arg.add_argument("--scheduled-slots", type=int, required=True)
    arg.add_argument("--memory-mib", type=int, required=True)
    arg.add_argument(
        "--trials",
        type=Path,
        help="Replay frozen measurements for the same development scopes",
    )
    args = arg.parse_args()
    print_result(
        calibrate(
            Workspace(args.work, args.protocol),
            worker_hours=args.worker_hours,
            scheduled_slots=args.scheduled_slots,
            memory_mib=args.memory_mib,
            trials_file=args.trials,
        )
    )


if __name__ == "__main__":
    main()
