"""Replay a frozen reachability cohort with source-only backends."""

from __future__ import annotations

import hashlib
import io
import shutil
import stat
import tarfile
from importlib.metadata import PackageNotFoundError, distribution, version
from pathlib import Path, PurePosixPath
from zipfile import ZipFile, is_zipfile

from fvra.evaluation.contracts import digest
from fvra.evaluation.reachability_dataset import (
    Artifact, _artifact_bytes, _file_hashes, _relative_path,
)

# "pyshare" names the F-VRA engine: it is the backend value of the sealed protocol (benchmark/protocol-v16.json).
BACKENDS = ("pyshare", "pyflow", "pycg")
OPTIONS = {"max_depth": 25, "pyflow_iterations": 50_000, "pycg_iterations": 256}
REPO = Path(__file__).resolve().parents[3]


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






