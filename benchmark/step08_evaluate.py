"""Step 8: evaluate a frozen workload from source, with optional PyShare summary reuse."""

from __future__ import annotations

import re
import time
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory

from pyshare.evaluation.reachability_run import BACKENDS, _archive_sources, _stage

from .common import Workspace, digest, parser, print_result, read_json
from .execution import call_worker, runtime

POLICIES = ("fresh", "project-local", "eager-shared", "progressive-shared")


def _import_keys(work: Workspace, scope: dict) -> dict:
    providers = defaultdict(set)
    for name, artifact in scope["package_wheels"].items():
        files, _ = _archive_sources(work.checked(artifact).read_bytes(), wheel=True)
        for path in files:
            root = PurePosixPath(path).parts[0]
            providers[root.removesuffix(".py")].add(scope["share_keys"][name])
    return {root: digest((root, sorted(keys))) for root, keys in providers.items()}


def entry_files(scope: dict) -> list[str]:
    """Files of the entry points: application files first (the first one is the file a
    whole-program backend starts from), then the package files of package roots, staged
    at their wheel paths in the merged source tree."""
    app = sorted({file for files in scope["root_files"].values() for file in files})
    package = sorted(
        {root["file"] for root in (scope.get("package_roots") or {}).values()} - set(app)
    )
    return app + package


def _request(
    work: Workspace,
    scope: dict,
    stage: Path,
    backend: str,
    mode: str,
    targets: list,
    cache: dict,
) -> dict:
    return {
        "source": str(stage),
        "mode": mode,
        "backend": backend,
        "roots": scope["entry_points"],
        "package_roots": sorted(scope.get("package_roots") or {}),
        "targets": targets,
        "entry_files": entry_files(scope),
        "options": work.config["analysis"],
        "cache": cache,
    }


def _result(outcome: dict, query: dict) -> dict:
    if outcome["status"] != "COMPLETED":
        return outcome | {"decision": "UNKNOWN", "reason": outcome["status"]}
    hits = bool(outcome["vf_hits"])
    if hits:
        reason = "PATH_FOUND"
    elif set(query["entry_points"]) - set(outcome["matched_entry_points"]):
        reason = "UNRESOLVED_ENTRY_POINT"
    elif outcome.get("solver_converged") is False:
        reason = "SOLVER_LIMIT"
    elif not outcome["vf_nodes"]:
        reason = "VF_NOT_IN_GRAPH"
    elif outcome.get("unjoined_package_paths"):
        reason = "APP_PREFIX_UNRESOLVED"
    elif outcome.get("unresolved_frontier"):
        reason = "UNRESOLVED_FRONTIER"
    else:
        reason = "NO_PATH_OBSERVED"
    return outcome | {"decision": "REACHABLE" if hits else "UNKNOWN", "reason": reason}


def _summary(rows: list, prebuild: list, labels: dict) -> dict:
    comparisons = Counter(
        (labels[row["query_id"]]["decision"], row["decision"])
        for row in rows
        if labels.get(row["query_id"], {}).get("reviewed")
        and labels[row["query_id"]]["decision"] != "UNKNOWN"
    )
    events = [
        event for row in (*prebuild, *rows) for event in row.get("summary_events", [])
    ]
    return {
        "trial_statuses": dict(Counter(row["status"] for row in rows)),
        "trial_decisions": dict(Counter(row["decision"] for row in rows)),
        "summary_events": dict(Counter(row["status"] for row in events)),
        "prebuild_seconds": round(
            sum(row["end_to_end_seconds"] for row in prebuild), 6
        ),
        "end_to_end_seconds": round(
            sum(row["end_to_end_seconds"] for row in (*prebuild, *rows)), 6
        ),
        "reference_outcomes": [
            {"reference": gold, "prediction": actual, "trials": count}
            for (gold, actual), count in sorted(comparisons.items())
        ],
    }


def evaluate(
    work: Workspace,
    *,
    name: str,
    backends: tuple,
    policy: str = "fresh",
    workload: str = "sample",
    reviews: str | None = None,
    repeats: int = 1,
) -> dict:
    if (
        not re.fullmatch(r"[a-z0-9-]+", name)
        or not (name == "run" or name.startswith("run-"))
        or set(backends) - set(BACKENDS)
        or not backends
        or policy not in POLICIES
        or workload not in {"sample", "reuse"}
        or repeats < 1
    ):
        raise ValueError("invalid evaluation name, workload, tool or repeat count")
    if policy != "fresh" and set(backends) != {"pyshare"}:
        raise ValueError("summary reuse policies apply to the PyShare backend")
    if work.path(f"{name}/manifest.json").exists():
        raise FileExistsError("use a new run name for a full timing replay")
    inputs = {
        "queries": work.stage_ref("queries"),
        "calibration": work.stage_ref("calibration"),
    }
    if work.manifest("queries")["inputs"]["calibration"] != inputs["calibration"]:
        raise ValueError("query workload belongs to a different calibration")
    calibration = work.manifest("calibration")
    limits = read_json(work.checked(calibration["outputs"]["limits.json"]))
    queries = {row["query_id"]: row for row in work.rows("queries", "queries.jsonl")}
    scopes = {
        row["scope_id"]: row for row in work.rows("queries", "source_scopes.jsonl")
    }
    if workload == "sample":
        order = [row["query_id"] for row in work.rows("queries", "sample.jsonl")]
    else:
        order = list(
            dict.fromkeys(
                query
                for row in work.rows("queries", "reuse_workload.jsonl")
                for query in row["query_ids"]
            )
        )
    labels = {}
    if reviews:
        if work.manifest(reviews)["inputs"]["queries"] != inputs["queries"]:
            raise ValueError("reviews are attached to a different frozen query cohort")
        inputs["reviews"] = work.stage_ref(reviews)
        labels = {row["query_id"]: row for row in work.rows(reviews, "labels.jsonl")}
    fingerprint = runtime()
    if policy != "fresh" and (fingerprint["pyshare_sha256"], fingerprint["python"]) != (
        calibration["runtime"]["pyshare_sha256"],
        calibration["runtime"]["python"],
    ):
        raise ValueError(
            "reuse requires the same PyShare and AST runtime used for calibration"
        )
    used_scopes = list(
        dict.fromkeys(queries[identifier]["scope_id"] for identifier in order)
    )
    keys = {
        identifier: _import_keys(work, scopes[identifier]) for identifier in used_scopes
    }
    results, prebuild, storage, inventories = [], [], [], []
    with TemporaryDirectory(prefix="psr-") as temporary:
        root = Path(temporary)
        for trial in range(1, repeats + 1):
            for backend in sorted(set(backends)):
                cache_root = root / f"{trial}-{backend}"
                if policy == "eager-shared":
                    for scope_id in used_scopes:
                        scope = scopes[scope_id]
                        with TemporaryDirectory(
                            prefix="prebuild-", dir=root
                        ) as scratch:
                            directory = Path(scratch)
                            start = time.perf_counter()
                            _stage(scope, work.root, directory / "source")
                            staged_at = time.perf_counter()
                            request = _request(
                                work,
                                scope,
                                directory / "source",
                                backend,
                                "prebuild",
                                [],
                                {
                                    "policy": policy,
                                    "folder": str(cache_root),
                                    "keys": keys[scope_id],
                                },
                            )
                            outcome = call_worker(
                                directory,
                                request,
                                timeout=limits["timeout_seconds"],
                                memory_bytes=limits["memory_bytes"],
                            )
                        prebuild.append(
                            {
                                "scope_id": scope_id,
                                "backend": backend,
                                "trial": trial,
                                **outcome,
                                "end_to_end_seconds": round(
                                    staged_at - start + outcome["wall_seconds"], 6
                                ),
                            }
                        )
                for query_id in order:
                    query = queries[query_id]
                    scope_id = query["scope_id"]
                    scope = scopes[scope_id]
                    scope_cache = (
                        cache_root / scope["env_id"]
                        if policy == "project-local"
                        else cache_root
                    )
                    cache = {
                        "policy": policy,
                        "folder": None if policy == "fresh" else str(scope_cache),
                        "keys": keys[scope_id],
                    }
                    key = {
                        "query_id": query_id,
                        "scope_id": scope_id,
                        "backend": backend,
                        "trial": trial,
                    }
                    with TemporaryDirectory(prefix="query-", dir=root) as scratch:
                        directory = Path(scratch)
                        start = time.perf_counter()
                        inventory, _ = _stage(scope, work.root, directory / "source")
                        staging = time.perf_counter() - start
                        targets = [
                            anchor["qualified_name"] for anchor in query["vf_anchors"]
                        ]
                        request = _request(
                            work,
                            scope,
                            directory / "source",
                            backend,
                            "query",
                            targets,
                            cache,
                        )
                        outcome = call_worker(
                            directory,
                            request,
                            timeout=limits["timeout_seconds"],
                            memory_bytes=limits["memory_bytes"],
                        )
                    inventories.append(key | inventory)
                    results.append(
                        key
                        | _result(outcome, query)
                        | {
                            "source_staging_seconds": round(staging, 6),
                            "end_to_end_seconds": round(
                                staging + outcome["wall_seconds"], 6
                            ),
                        }
                    )
                if cache_root.exists():
                    storage.append(
                        {
                            "trial": trial,
                            "backend": backend,
                            "cache_bytes": sum(
                                file.stat().st_size
                                for file in cache_root.rglob("*.json")
                            ),
                        }
                    )
    summaries = {
        backend: _summary(
            [row for row in results if row["backend"] == backend],
            [row for row in prebuild if row["backend"] == backend],
            labels,
        )
        for backend in sorted(set(backends))
    }
    return work.seal(
        name,
        {
            "results.jsonl": results,
            "prebuild.jsonl": prebuild,
            "source_inventory.jsonl": inventories,
            "cache_storage.jsonl": storage,
            "summary.json": summaries,
        },
        inputs=inputs,
        order=order,
        policy=policy,
        workload=workload,
        repeats=repeats,
        limits=limits,
        runtime=fingerprint,
        backends=sorted(set(backends)),
        status="MEASURED"
        if results
        else ("NOT_ESTIMABLE" if workload == "reuse" else "NO_ELIGIBLE_QUERIES"),
    )


def main() -> None:
    arg = parser(__doc__)
    arg.add_argument("--name", default="run")
    arg.add_argument("--backend", action="append", choices=BACKENDS)
    arg.add_argument("--policy", choices=POLICIES, default="fresh")
    arg.add_argument("--workload", choices=("sample", "reuse"), default="sample")
    arg.add_argument("--repeats", type=int, default=1)
    arg.add_argument("--reviews", help="Name of the frozen review stage")
    args = arg.parse_args()
    print_result(
        evaluate(
            Workspace(args.work, args.protocol),
            name=args.name,
            backends=tuple(args.backend or ["pyshare"]),
            policy=args.policy,
            workload=args.workload,
            reviews=args.reviews,
            repeats=args.repeats,
        )
    )


if __name__ == "__main__":
    main()
