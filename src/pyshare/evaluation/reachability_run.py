"""Replay a frozen reachability cohort with source-only backends."""

from __future__ import annotations

import hashlib
import io
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
from collections import Counter, defaultdict
from importlib.metadata import PackageNotFoundError, distribution, version
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from time import perf_counter
from zipfile import ZipFile, is_zipfile

from pyshare.evaluation.contracts import digest
from pyshare.evaluation.reachability_dataset import (
    Artifact, READY, SCHEMA, _artifact_bytes, _checked_bytes, _file_hashes, _json_bytes, _relative_path,
)

BACKENDS = ("pyshare", "pyflow", "pycg")
OPTIONS = {"max_depth": 25, "pyflow_iterations": 50_000, "pycg_iterations": 256}
REPO = Path(__file__).resolve().parents[3]


def _records(dataset: Path, hashes: dict, name: str) -> list[dict]:
    return [json.loads(row) for row in _checked_bytes(dataset / name, hashes[name]).splitlines()]


def _archive_sources(data: bytes, prefix: str = "", *, wheel: bool = False) -> tuple[dict[str, bytes], int]:
    sources = {}
    seen = set()
    native = 0

    def add(filename, read):
        nonlocal native
        if prefix and not filename.startswith(prefix + "/"):
            return
        filename = filename[len(prefix) + 1:] if prefix else filename
        if PurePosixPath(filename).suffix not in {".py", ".so", ".pyd", ".dll", ".dylib"}:
            return  # only sources and native members count; other names need not be portable
        relative = _relative_path(filename)
        if wheel and relative.parts[0].endswith((".data", ".dist-info")):
            if len(relative.parts) < 3 or relative.parts[1] not in {"purelib", "platlib"}:
                return
            relative = PurePosixPath(*relative.parts[2:])
        if relative.suffix in {".so", ".pyd", ".dll", ".dylib"}:
            native += 1
        if relative.suffix != ".py":
            return
        name = relative.as_posix()
        if name.casefold() in seen:
            raise ValueError(f"source archive has duplicate portable path {name}")
        seen.add(name.casefold())
        sources[name] = read()

    if is_zipfile(io.BytesIO(data)):
        with ZipFile(io.BytesIO(data)) as archive:
            for member in archive.infolist():
                if not member.is_dir() and not stat.S_ISLNK(member.external_attr >> 16):
                    add(member.filename, lambda: archive.read(member))
    elif not wheel:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as archive:
            for member in archive:
                if member.isfile():
                    add(member.name, lambda: archive.extractfile(member).read())
    else:
        raise ValueError("wheel is not a ZIP archive")
    return sources, native


def _stage(scope: dict, capture_root: Path, destination: Path, *, first_wins: bool = False) -> tuple[dict, dict[str, str]]:
    """first_wins: of two wheels that ship different content under one path, the first listed keeps it."""
    application, native = _archive_sources(
        _artifact_bytes(capture_root, Artifact.model_validate(scope["project_archive"])), scope["application_prefix"],
    )
    dependencies = {}
    occupied = {name.casefold() for name in application}
    contents = {}
    for reference in scope["wheels"]:
        sources, binaries = _archive_sources(_artifact_bytes(capture_root, Artifact.model_validate(reference)), wheel=True)
        for name, data in sources.items():
            key = name.casefold()
            if key in occupied:
                continue  # the application shadows a package file, as on sys.path
            if key in contents:
                if contents[key] != data and not first_wins:
                    raise ValueError(f"overlapping source paths in scope {scope['scope_id']}")
                continue  # the same file from two packages, such as a namespace __init__.py
            contents[key] = data
            dependencies[name] = data
        native += binaries

    for group, sources in (("app", application), ("deps", dependencies)):
        folder = destination / group
        folder.mkdir(parents=True)
        for name, data in sorted(sources.items()):
            target = folder.joinpath(*PurePosixPath(name).parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        shutil.copytree(folder, destination / "tree", dirs_exist_ok=True)

    modules = {}
    for name in sorted(application):
        parts = PurePosixPath(name).with_suffix("").parts
        module = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
        if module in modules:
            raise ValueError(f"more than one application source for module {module}")
        modules[module] = name
    return {
        "scope_id": scope["scope_id"], "source_sha256": digest(_file_hashes(application | dependencies)),
        "app_files": len(application), "dependency_files": len(dependencies), "native_members": native,
        "missing_release_sources": scope["missing_release_sources"],
    }, modules


def _version(name: str) -> str | None:
    try:
        return version(name)
    except PackageNotFoundError:
        return None


def _code_hash(source: Path) -> str:
    if not source.is_dir():
        return ""
    return digest([(path.relative_to(source).as_posix(), hashlib.sha256(path.read_bytes()).hexdigest())
                   for path in sorted(source.rglob("*")) if path.suffix in {".py", ".pyi"} and path.is_file()])


def _pycg_hash() -> str | None:
    try:
        package = distribution("pycg")
    except PackageNotFoundError:
        return None
    return digest([(path.as_posix(), hashlib.sha256(path.locate().read_bytes()).hexdigest())
                   for path in sorted(package.files or ()) if path.suffix == ".py"])


def _sample(backend: str, source: Path, request: Path, timeout: float, environment: dict) -> tuple[dict, float]:
    command = [sys.executable, "-m", "pyshare.evaluation.reachability_worker", backend, str(source), str(request)]
    started = perf_counter()
    try:
        finished = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                  timeout=timeout, env=environment, cwd=source.parent)
    except subprocess.TimeoutExpired:
        return {"status": "TIMEOUT", "decision": "UNKNOWN", "reason": "WALL_LIMIT"}, perf_counter() - started
    elapsed = perf_counter() - started
    results = [line.removeprefix("RESULT ") for line in finished.stdout.splitlines() if line.startswith("RESULT ")]
    if finished.returncode or len(results) != 1:
        last_error = finished.stderr.strip().splitlines()
        return {"status": "ERROR", "decision": "UNKNOWN",
                "reason": last_error[-1].partition(":")[0] if last_error else "NO_RESULT"}, elapsed
    observed = json.loads(results[0])
    found = bool(observed["vf_hits"])
    expected_roots = set(json.loads(request.read_bytes())["entry_points"])
    if found:
        reason = "PATH_FOUND"
    elif expected_roots - set(observed["matched_entry_points"]):
        reason = "UNRESOLVED_ENTRY_POINT"
    elif observed.get("solver_converged") is False:
        reason = "SOLVER_LIMIT"
    elif not observed["vf_nodes"]:
        reason = "VF_NOT_IN_GRAPH"
    else:
        reason = "NO_PATH_OBSERVED"
    return observed | {
        "status": "COMPLETED", "decision": "REACHABLE" if found else "UNKNOWN",
        "graph_outcome": "PATH_FOUND" if found else "NO_PATH_OBSERVED", "reason": reason,
    }, elapsed


def _summarize(rows: list[dict], labels: dict) -> dict:
    by_query = defaultdict(set)
    for row in rows:
        by_query[row["query_id"]].add(row["decision"])
    decisions = {query_id: next(iter(values)) if len(values) == 1 else "UNKNOWN" for query_id, values in by_query.items()}
    reviewed = Counter((labels[query_id]["decision"], decision) for query_id, decision in decisions.items()
                       if labels[query_id]["reviewed"] and labels[query_id]["decision"] != "UNKNOWN")
    return {
        "trial_status_counts": dict(Counter(row["status"] for row in rows)),
        "query_decision_counts": dict(Counter(decisions.values())),
        "unstable_query_ids": sorted(query_id for query_id, values in by_query.items() if len(values) > 1),
        "reviewed_outcomes": [{"reference": reference, "prediction": predicted, "queries": count}
                              for (reference, predicted), count in sorted(reviewed.items())],
    }


def run_reachability_dataset(
    dataset: Path, manifest_sha256: str, inputs: Path, output: Path, *,
    backends: tuple[str, ...] = BACKENDS, query_ids: tuple[str, ...] = (), timeout_s: float = 45, repeats: int = 1,
    options: dict | None = None,
) -> dict:
    """Run identical frozen source scopes and retain coverage and wall time per trial.

    `options` holds the analyzer bounds. They are recorded in the run protocol and
    its ID; the defaults in OPTIONS are provisional until calibrated.
    """
    if not (0 < timeout_s < float("inf")) or repeats < 1 or not backends or set(backends) - set(BACKENDS):
        raise ValueError("invalid backend, repeat count, or timeout")
    options = dict(OPTIONS if options is None else options)
    if set(options) != set(OPTIONS) or not all(isinstance(value, int) and value > 0 for value in options.values()):
        raise ValueError(f"analyzer options must be positive integers for {sorted(OPTIONS)}")
    if output.exists():
        raise FileExistsError(output)
    manifest = json.loads(_checked_bytes(dataset / "manifest.json", manifest_sha256))
    if manifest["schema_version"] != SCHEMA:
        raise ValueError("unsupported reachability dataset")
    _checked_bytes(inputs, manifest["inputs_sha256"])
    capture_root = inputs.resolve().parent
    hashes = manifest["file_sha256"]
    if "source_scopes.jsonl" not in hashes:
        raise ValueError("freeze the capture again to publish source scopes for this runner")
    queries = _records(dataset, hashes, "queries.jsonl")
    scopes = {row["scope_id"]: row for row in _records(dataset, hashes, "source_scopes.jsonl")}
    labels = {row["query_id"]: row for row in _records(dataset, hashes, "labels.jsonl")}
    requested = set(query_ids) or {row["query_id"] for row in queries}
    if requested - labels.keys():
        raise ValueError("unknown query ID in selected cohort")
    selected = [row for row in queries if row["query_id"] in requested]
    backends = tuple(sorted(set(backends)))
    pyflow_source = REPO / "vendor/pyflow/engine/src"
    analyzer_root = Path(__file__).resolve().parents[2]
    python_paths = [str(analyzer_root), str(pyflow_source)]
    python_paths.extend(str(Path(path).resolve()) for path in os.environ.get("PYTHONPATH", "").split(os.pathsep) if path)
    # PyCG reads sources with the locale encoding; UTF-8 mode keeps Windows runs equal to Linux ones.
    environment = os.environ | {"PYTHONPATH": os.pathsep.join(python_paths), "PYTHONHASHSEED": "0",
                                "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}
    runtime = {"python": platform.python_version(), "platform": platform.platform(),
               "pyshare_source_sha256": _code_hash(analyzer_root / "pyshare"),
               "pyflow_source_sha256": _code_hash(pyflow_source / "pyflow") if set(backends) & {"pyflow", "pycg"} else None,
               "pycg_source_sha256": _pycg_hash() if "pycg" in backends else None,
               "distributions": {name: _version(name) for name in ("pycg", "numpy", "scipy", "fissix", "packaging", "pydantic", "networkx", "rstr", "typing_inspect")}}
    protocol = {"backends": backends, "query_ids": [row["query_id"] for row in selected], "timeout_s": timeout_s,
                "repeats": repeats, "options": options, "python_hash_seed": 0}
    protocol_id = digest((manifest_sha256, protocol, runtime))
    observations, timings, source_inventory = [], [], []
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="psr") as scratch, TemporaryDirectory(dir=output.parent, prefix=".run-") as work:
        staged = {}
        for query in selected:
            query_id, scope_id = query["query_id"], query["scope_id"]
            if query["status"] == READY and scope_id not in staged:
                source = Path(scratch) / str(len(staged))
                inventory, modules = _stage(scopes[scope_id], capture_root, source)
                staged[scope_id] = source, modules
                source_inventory.append(inventory)
            for backend in backends:
                for trial in range(1, repeats + 1):
                    key = {"query_id": query_id, "backend": backend, "trial": trial}
                    if query["status"] != READY:
                        observations.append(key | {"status": "INELIGIBLE", "decision": "UNKNOWN", "reason": query["status"]})
                        continue
                    source, modules = staged[scope_id]
                    roots = query["entry_points"]
                    entry_files = {root: next((modules[name] for name in sorted(modules, key=len, reverse=True)
                                              if root.startswith(name + ".")), None) for root in roots}
                    if not all(entry_files.values()):
                        observations.append(key | {"status": "INELIGIBLE", "decision": "UNKNOWN", "reason": "ENTRYPOINT_SOURCE_MISSING"})
                        continue
                    request = source / "request.json"
                    request.write_bytes(_json_bytes({"entry_files": sorted(set(entry_files.values())), "entry_points": roots,
                                                     "vf_targets": [vf["qualified_name"] for vf in query["vf_anchors"]],
                                                     "options": options}))
                    outcome, seconds = _sample(backend, source, request, timeout_s, environment)
                    observations.append(key | outcome)
                    timings.append(key | {"wall_ms": round(seconds * 1000, 3)})

        counts = {backend: _summarize([row for row in observations if row["backend"] == backend], labels)
                  for backend in backends}
        files = {name: b"".join(map(_json_bytes, rows)) for name, rows in (
            ("source_inventory.jsonl", source_inventory), ("results.jsonl", observations), ("timings.jsonl", timings),
        )}
        report = {"schema_version": "pyshare.source-reachability-run.v1", "dataset_id": manifest["dataset_id"],
                  "manifest_sha256": manifest_sha256, "protocol_id": protocol_id, "protocol": protocol,
                  "runtime": runtime, "backends": counts, "file_sha256": _file_hashes(files)}
        release = Path(work) / "release"
        release.mkdir()
        for name, data in files.items():
            (release / name).write_bytes(data)
        (release / "manifest.json").write_bytes(_json_bytes(report))
        release.rename(output)
    return report
