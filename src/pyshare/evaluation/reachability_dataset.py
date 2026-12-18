"""Shared pieces of the reachability benchmark: query status, label sheets, installed releases and VF anchors."""

from __future__ import annotations

import ast
import hashlib
import io
import tokenize
from email.parser import BytesParser
from pathlib import Path, PurePosixPath
from typing import Annotated, Literal
from zipfile import ZipFile

from packaging.utils import canonicalize_name
from packaging.version import Version
from pydantic import BaseModel, StringConstraints

from pyshare.evaluation.contracts import FrozenModel, VFAnchor, digest


SHA256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
GitRevision = Annotated[str, StringConstraints(pattern=r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")]
NonEmpty = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
ImageDigest = Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")]
CveID = Annotated[str, StringConstraints(pattern=r"^CVE-\d{4}-\d{4,}$")]
READY = "READY"  # a query whose start and target are bound


def is_ready(status: str) -> bool:
    """READY, also under the longer name the sealed v16 workspace records for it."""
    return status == READY or status.startswith(READY + "_FOR_")


# The label sheets of v16 (outside git) keep each label twice: the draft (columns with this prefix) and the
# final value, plus two columns for whoever changed it, which are always empty.
_DRAFT, _CHANGED_BY = "agent_", {"reviewer", "review_note"}


def read_label_sheet(path: Path) -> list[dict]:
    """The rows of a label sheet with one value per field: the final one, or the draft where none was set."""
    import csv
    csv.field_size_limit(2**31 - 1)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    out = []
    for row in rows:
        final, draft = {}, {}
        for key, value in row.items():
            if key not in _CHANGED_BY:
                name = key.removeprefix(_DRAFT)
                (final if name == key else draft)[name] = value
        names = dict.fromkeys(key.removeprefix(_DRAFT) for key in row if key not in _CHANGED_BY)
        out.append({name: final.get(name) or draft.get(name, "") for name in names})
    return out


class Artifact(FrozenModel):
    path: NonEmpty
    sha256: SHA256


class InstalledRelease(FrozenModel):
    distribution: NonEmpty
    version: NonEmpty
    artifact_sha256: SHA256 | None = None
    wheel_path: NonEmpty | None = None
    dependency_type: Literal["direct", "transitive", "unknown"]

    @property
    def key(self) -> tuple[str, str, str | None]:
        return canonicalize_name(self.distribution, validate=True), str(Version(self.version)), self.artifact_sha256


class Target(FrozenModel):
    file: NonEmpty
    qualified_name: NonEmpty
    provenance: NonEmpty


class DistributionMetadata(BaseModel):
    name: NonEmpty
    version: NonEmpty

    @property
    def key(self) -> tuple[str, Version]:
        return canonicalize_name(self.name, validate=True), Version(self.version)


class PipDistribution(BaseModel):
    metadata: DistributionMetadata


class DownloadArchive(BaseModel):
    hashes: dict[str, str] = {}


class DownloadInfo(BaseModel):
    archive_info: DownloadArchive | None = None


class PipInstallation(PipDistribution):
    download_info: DownloadInfo


class PipReport(BaseModel):
    version: Literal["1"]
    pip_version: NonEmpty
    environment: dict[str, str]


class PipInspectReport(PipReport):
    installed: list[PipDistribution]


class PipInstallReport(PipReport):
    install: list[PipInstallation]


def _checked_bytes(path: Path, expected: str) -> bytes:
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"SHA-256 mismatch for {path.name}")
    return data


def _relative_path(path: str) -> PurePosixPath:
    relative = PurePosixPath(path)
    if relative.as_posix() != path or relative.is_absolute() or ".." in relative.parts or ":" in path or "\\" in path:
        raise ValueError(f"expected a portable relative path, got {path!r}")
    if not relative.parts:
        raise ValueError("expected a nonempty relative path")
    return relative


def _artifact_path(root: Path, ref: Artifact) -> Path:
    path = root.joinpath(*_relative_path(ref.path).parts).resolve()
    if not path.is_relative_to(root):
        raise ValueError(f"artifact leaves the input directory: {ref.path}")
    return path


def _artifact_bytes(root: Path, ref: Artifact) -> bytes:
    return _checked_bytes(_artifact_path(root, ref), ref.sha256)


def _is_overload(node: ast.AST) -> bool:
    return any(
        (isinstance(item, ast.Name) and item.id == "overload")
        or (isinstance(item, ast.Attribute) and item.attr == "overload")
        for item in getattr(node, "decorator_list", ())
    )


def _anchor(wheel: ZipFile, target: Target, package_id: str) -> VFAnchor:
    file = _relative_path(target.file)
    module_parts = file.parts
    if len(module_parts) > 2 and module_parts[0].endswith(".data") and module_parts[1] in {"purelib", "platlib"}:
        module_parts = module_parts[2:]
    module_file = PurePosixPath(*module_parts)
    if module_file.suffix != ".py":
        raise ValueError("VF source is not a Python file")
    python_parts = module_file.with_suffix("").parts
    module = ".".join(python_parts[:-1] if python_parts[-1] == "__init__" else python_parts)
    prefix = module + "."
    if not module or not target.qualified_name.startswith(prefix) or wheel.namelist().count(target.file) != 1:
        raise ValueError("VF module does not match a unique wheel member")
    source = wheel.read(target.file)
    encoding, _ = tokenize.detect_encoding(io.BytesIO(source).readline)
    source_text = source.decode(encoding)
    tree = ast.parse(source_text, filename=target.file)
    scope = tree.body
    # Follow the exact lexical name. A same-named function in another class
    # cannot substitute for a missing or ambiguous target.
    for part in target.qualified_name.removeprefix(prefix).split("."):
        # typing.overload stubs carry no body that runs; the implementation is the target.
        matches = [node for node in scope if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
                   and node.name == part and not _is_overload(node)]
        if len(matches) != 1:
            raise ValueError("VF symbol is absent or ambiguous")
        node = matches[0]
        scope = node.body
    if isinstance(node, ast.ClassDef):
        raise ValueError("VF symbol is a class")
    segment = ast.get_source_segment(source_text, node)
    if segment is None:
        raise ValueError("VF source segment is missing")
    return VFAnchor(
        package_id=package_id, module=module, qualified_name=target.qualified_name,
        file=target.file, start_line=node.lineno, end_line=node.end_lineno or node.lineno,
        function_hash=hashlib.sha256(segment.encode("utf-8")).hexdigest(), provenance=target.provenance,
    )


def _release_anchors(wheel_bytes: bytes, package: InstalledRelease, targets: tuple[Target, ...]) -> list[dict]:
    name, version, _ = package.key
    package_id = digest(package.key)
    with ZipFile(io.BytesIO(wheel_bytes)) as wheel:
        metadata = [path for path in wheel.namelist() if path.count("/") == 1 and path.endswith(".dist-info/METADATA")]
        if len(metadata) != 1:
            raise ValueError("wheel must contain a unique distribution METADATA file")
        installed = BytesParser().parsebytes(wheel.read(metadata[0]), headersonly=True)
        if canonicalize_name(installed["Name"] or "", validate=True) != name or Version(installed["Version"] or "") != Version(version):
            raise ValueError(f"wheel metadata does not match captured release {name}=={version}")
        anchors = [_anchor(wheel, target, package_id) for target in targets]
    return sorted((anchor.model_dump() | {"vf_id": anchor.vf_id} for anchor in anchors), key=lambda row: row["vf_id"])


def _file_hashes(files: dict[str, bytes]) -> dict[str, str]:
    return {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}


