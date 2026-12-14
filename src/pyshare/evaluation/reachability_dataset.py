"""Build a project-first reachability dataset from archived captures and reviews."""

from __future__ import annotations

import ast
import hashlib
import io
import json
import tokenize
from collections import Counter, defaultdict
from email.parser import BytesParser
from importlib.metadata import version as dependency_version
from pathlib import Path, PurePosixPath
from platform import python_version
from tempfile import TemporaryDirectory
from typing import Annotated, Literal
from zipfile import BadZipFile, ZipFile

from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version
from pydantic import BaseModel, StringConstraints

from pyshare.evaluation.contracts import Decision, FrozenModel, ProjectSnapshot, VFAnchor, digest
from pyshare.evaluation.reachability_advisories import reviewed_osv


SHA256 = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
GitRevision = Annotated[str, StringConstraints(pattern=r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")]
NonEmpty = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1)]
ImageDigest = Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")]
CveID = Annotated[str, StringConstraints(pattern=r"^CVE-\d{4}-\d{4,}$")]
SCHEMA = "pyshare.reachability-dataset.v1"
READY = "READY_FOR_REVIEW"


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


class CapturedEnvironment(FrozenModel):
    lockfile: Artifact
    pip_inspect: Artifact
    pip_install_report: Artifact
    image_digest: ImageDigest
    python_version: NonEmpty
    platform: NonEmpty
    resolver_version: NonEmpty
    install_profile: NonEmpty
    entry_points: tuple[NonEmpty, ...]
    application_prefix: str = ""
    direct_dependencies: tuple[NonEmpty, ...] | None = None
    wheels: tuple[Artifact, ...] = ()


class ArchivedProjectSnapshot(ProjectSnapshot):
    project_id: NonEmpty
    git_url: NonEmpty
    commit_sha: GitRevision
    source_hash: SHA256


class CapturedProject(FrozenModel):
    snapshot: ArchivedProjectSnapshot
    source_archive: Artifact | None = None
    environments: tuple[CapturedEnvironment, ...] = ()
    capture_failures: tuple[NonEmpty, ...] = ()


class Target(FrozenModel):
    file: NonEmpty
    qualified_name: NonEmpty
    provenance: NonEmpty


class ReleaseTargets(FrozenModel):
    version: NonEmpty
    artifact_sha256: SHA256
    targets: tuple[Target, ...]


class Advisory(FrozenModel):
    cve_id: CveID
    distribution: NonEmpty
    source_record: NonEmpty
    affected: tuple[NonEmpty, ...]
    releases: tuple[ReleaseTargets, ...] = ()


class VfBindings(FrozenModel):
    cve_id: CveID
    distribution: NonEmpty
    releases: tuple[ReleaseTargets, ...]


class Captures(FrozenModel):
    schema_version: Literal["pyshare.reachability-dataset.v1"]
    cohort_policy: Artifact
    advisory_revision: GitRevision
    advisory_snapshot: Artifact
    projects: tuple[CapturedProject, ...]
    advisories: tuple[Advisory, ...] = ()
    cve_ids: tuple[CveID, ...] = ()
    vf_bindings: tuple[VfBindings, ...] = ()


class Review(FrozenModel):
    query_id: SHA256
    decision: Decision
    reviewer: NonEmpty
    reason: NonEmpty
    evidence: Artifact
    path: tuple[NonEmpty, ...] = ()
    target_vf_id: SHA256 | None = None
    frontier_complete: bool = False
    covered_vf_ids: tuple[SHA256, ...] = ()


class ReviewLog(FrozenModel):
    dataset_id: SHA256
    reviews: tuple[Review, ...]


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


def _verify_artifact(root: Path, ref: Artifact) -> None:
    path = _artifact_path(root, ref)
    with path.open("rb") as handle:
        if hashlib.file_digest(handle, "sha256").hexdigest() != ref.sha256:
            raise ValueError(f"SHA-256 mismatch for {path.name}")


def _installed_packages(root: Path, env: CapturedEnvironment) -> dict[str, InstalledRelease]:
    inspected = PipInspectReport.model_validate_json(_artifact_bytes(root, env.pip_inspect))
    installed = PipInstallReport.model_validate_json(_artifact_bytes(root, env.pip_install_report))
    if (inspected.environment != installed.environment or inspected.pip_version != installed.pip_version
            or inspected.environment.get("python_full_version") != env.python_version):
        raise ValueError("pip captures disagree on the target environment")
    distributions = dict(item.metadata.key for item in inspected.installed)
    if len(distributions) != len(inspected.installed):
        raise ValueError("duplicate distribution in pip inspect")
    hashes = {}
    for item in installed.install:
        name, version = item.metadata.key
        if name in hashes or distributions.get(name) != version:
            raise ValueError(f"pip installation record does not match the installed release of {name}")
        archive_info = item.download_info.archive_info
        hashes[name] = archive_info.hashes.get("sha256") if archive_info else None
    wheels = {wheel.sha256: wheel.path for wheel in env.wheels}
    if len(wheels) != len(env.wheels) or wheels.keys() - set(hashes.values()):
        raise ValueError("archived wheels must have unique SHA-256 values recorded by the pip installation")
    direct = None if env.direct_dependencies is None else {
        canonicalize_name(name, validate=True) for name in env.direct_dependencies
    }
    if direct is not None and direct - distributions.keys():
        raise ValueError("direct dependency is absent from the installed environment")
    return {
        name: InstalledRelease(
            distribution=name, version=str(version), artifact_sha256=hashes.get(name),
            wheel_path=wheels.get(hashes.get(name)),
            dependency_type="unknown" if direct is None or name not in hashes else ("direct" if name in direct else "transitive"),
        )
        for name, version in distributions.items()
    }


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


def _advisory_index(captures: Captures, root: Path) -> tuple[dict, list[dict]]:
    by_distribution = defaultdict(list)
    evidence = {}
    audit = []
    if captures.cve_ids:
        if captures.advisories:
            raise ValueError("use vf_bindings with a raw CVE snapshot")
        claims, audit = reviewed_osv(_artifact_bytes(root, captures.advisory_snapshot),
                                     captures.advisory_revision, captures.cve_ids)
        evidence = {key: [(claim.record, claim.contains) for claim in rows] for key, rows in claims.items()}
        binding_rows = captures.vf_bindings
    else:
        if captures.vf_bindings or not captures.advisories:
            raise ValueError("supply CVE IDs and reviewed OSV data or normalized advisories")
        for row in captures.advisories:
            key = (row.cve_id, canonicalize_name(row.distribution, validate=True))
            if key in evidence or not row.affected:
                raise ValueError(f"expected one advisory with affected ranges for {key}")
            specs = tuple(SpecifierSet(spec) for spec in row.affected)
            evidence[key] = [(row.source_record, lambda version, specs=specs: any(
                spec.contains(version, prereleases=True) for spec in specs))]
        binding_rows = captures.advisories

    release_bindings = {}
    for row in binding_rows:
        key = (row.cve_id, canonicalize_name(row.distribution, validate=True))
        if key in release_bindings:
            raise ValueError(f"duplicate CVE/package binding: {key}")
        bindings = release_bindings[key] = {}
        if key not in evidence:
            audit.append({"cve_id": row.cve_id, "distribution": key[1], "status": "VF_BINDING_WITHOUT_ADVISORY"})
            continue
        seen_releases = set()
        for release in row.releases:
            version = Version(release.version)
            release_key = (version, release.artifact_sha256)
            names = {target.qualified_name for target in release.targets}
            if release_key in seen_releases or not names or len(names) != len(release.targets):
                raise ValueError(f"invalid VF binding for {key}/{release_key}")
            seen_releases.add(release_key)
            if not any(contains(version) for _, contains in evidence[key]):
                if not captures.cve_ids:
                    raise ValueError(f"invalid VF binding for {key}/{release_key}")
                audit.append({"cve_id": row.cve_id, "distribution": key[1], "version": str(version),
                              "artifact_sha256": release.artifact_sha256, "status": "VF_BINDING_OUTSIDE_AFFECTED_RANGES"})
                continue
            bindings[release_key] = release.targets
    for key, claims in sorted(evidence.items()):
        cve_id, name = key
        by_distribution[name].append((cve_id, claims, release_bindings.get(key, {})))
    return by_distribution, audit


def _vf_status(
    root: Path, package: InstalledRelease, targets: tuple[Target, ...] | None,
    verified: dict[tuple[InstalledRelease, tuple[Target, ...]], tuple[list[dict], str]],
) -> tuple[list[dict], str]:
    if not package.artifact_sha256:
        return [], "RELEASE_ARTIFACT_UNVERIFIED"
    if not targets:
        return [], "VF_BINDING_MISSING"
    if not package.wheel_path:
        return [], "RELEASE_SOURCE_MISSING"
    key = (package, targets)
    if key not in verified:
        wheel = _artifact_bytes(root, Artifact(path=package.wheel_path, sha256=package.artifact_sha256))
        try:
            verified[key] = (_release_anchors(wheel, package, targets), READY)
        except (BadZipFile, SyntaxError, LookupError, ValueError):
            verified[key] = ([], "VF_VERIFICATION_FAILED")
    return verified[key]


def _collect(captures: Captures, root: Path) -> dict:
    advisories, advisory_audit = _advisory_index(captures, root)
    queries = []
    project_audit = []
    scopes = {}
    project_ids = set()
    verified = {}
    archived_wheels = set()
    for project in captures.projects:
        snapshot = project.snapshot
        if snapshot.snapshot_id in project_ids or not (project.environments or project.capture_failures):
            raise ValueError("expected one capture or recorded failure per selected project snapshot")
        if project.environments and not project.source_archive:
            raise ValueError(f"project source archive is missing for {snapshot.project_id}")
        if project.source_archive:
            _verify_artifact(root, project.source_archive)
        project_ids.add(snapshot.snapshot_id)
        env_ids = set()
        for env in project.environments:
            _verify_artifact(root, env.lockfile)
            packages = _installed_packages(root, env)
            archived_wheels.update(env.wheels)
            inventory = sorted((*item.key, item.dependency_type) for item in packages.values())
            entry_points = sorted(set(env.entry_points))
            env_id = digest((snapshot.snapshot_id, env.lockfile.sha256, env.image_digest, env.python_version,
                             env.platform, env.resolver_version, env.install_profile, inventory))
            prefix = _relative_path(env.application_prefix).as_posix() if env.application_prefix else ""
            scope_id = digest((env_id, prefix, entry_points))
            if scope_id in scopes:
                raise ValueError(f"duplicate captured source scope for {snapshot.project_id}")
            env_ids.add(env_id)
            scopes[scope_id] = {
                "scope_id": scope_id, "env_id": env_id, "entry_points": entry_points, "application_prefix": prefix,
                "project_archive": project.source_archive.model_dump(), "python_version": env.python_version,
                "platform": env.platform, "image_digest": env.image_digest, "lockfile": env.lockfile.model_dump(),
                "wheels": [wheel.model_dump() for wheel in sorted(env.wheels, key=lambda item: item.sha256)],
                "missing_release_sources": sorted(name for name, pkg in packages.items() if not pkg.wheel_path),
            }
            for name, package in packages.items():
                _, version, artifact_sha256 = package.key
                for cve_id, claims, bindings in advisories.get(name, ()):
                    sources = sorted({source for source, contains in claims if contains(Version(version))})
                    if not sources:
                        continue
                    package_id = digest(package.key)
                    targets = bindings.get((Version(version), artifact_sha256))
                    anchors, status = _vf_status(root, package, targets, verified)
                    queries.append({
                        "query_id": digest((snapshot.snapshot_id, env_id, scope_id, cve_id, package_id)),
                        "project_id": snapshot.project_id, "project_snapshot_id": snapshot.snapshot_id,
                        "env_id": env_id, "scope_id": scope_id, "cve_id": cve_id, "affected_package_id": package_id,
                        "distribution": name, "version": version, "artifact_sha256": artifact_sha256,
                        "dependency_type": package.dependency_type, "advisory_source": sources[0],
                        "advisory_sources": sources,
                        "entry_points": entry_points, "vf_anchors": anchors,
                        "status": "ENTRY_POINTS_MISSING" if status == READY and not entry_points else status,
                    })
        project_audit.append({
            "project_id": snapshot.project_id, "project_snapshot_id": snapshot.snapshot_id, "commit_sha": snapshot.commit_sha,
            "env_ids": sorted(env_ids), "capture_failures": sorted(project.capture_failures),
        })
    checked_wheels = {Artifact(path=package.wheel_path, sha256=package.artifact_sha256) for package, _ in verified}
    for ref in sorted(archived_wheels - checked_wheels, key=lambda ref: (ref.path, ref.sha256)):
        _verify_artifact(root, ref)
    return {
        "queries.jsonl": sorted(queries, key=lambda row: row["query_id"]),
        "project_audit.jsonl": sorted(project_audit, key=lambda row: row["project_snapshot_id"]),
        "source_scopes.jsonl": [scopes[key] for key in sorted(scopes)],
        "advisory_audit.jsonl": advisory_audit,
    }


def _labels(queries: list[dict], review_log: ReviewLog | None, root: Path) -> list[dict]:
    reviews = {review.query_id: review for review in review_log.reviews} if review_log else {}
    if review_log and (len(reviews) != len(review_log.reviews) or reviews.keys() - {row["query_id"] for row in queries}):
        raise ValueError("reviews contain duplicate or unknown query IDs")
    labels = []
    for row in queries:
        query_id = row["query_id"]
        review = reviews.get(query_id)
        if review is None:
            reason = "PENDING_REVIEW" if row["status"] == READY else row["status"]
            labels.append({"query_id": query_id, "reviewed": False, "decision": Decision.UNKNOWN.value, "reason": reason})
            continue
        if row["status"] != READY and review.decision != Decision.UNKNOWN:
            raise ValueError(f"query with incomplete capture cannot receive a definitive label: {query_id}")
        _verify_artifact(root, review.evidence)
        anchors = {anchor["vf_id"]: anchor["qualified_name"] for anchor in row["vf_anchors"]}
        if review.decision == Decision.REACHABLE:
            target = anchors.get(review.target_vf_id)
            if not review.path or review.path[0] not in row["entry_points"] or review.path[-1] != target:
                raise ValueError(f"reachable review requires a path from a frozen entry point to an exact VF: {query_id}")
        elif review.decision == Decision.UNREACHABLE:
            if not review.frontier_complete or set(review.covered_vf_ids) != anchors.keys():
                raise ValueError(f"unreachable review requires complete frontier coverage for every VF: {query_id}")
        labels.append(review.model_dump(mode="json") | {"reviewed": True})
    return labels


def _json_bytes(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def _file_hashes(files: dict[str, bytes]) -> dict[str, str]:
    return {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}


def freeze_reachability_dataset(
    inputs: Path, inputs_sha256: str, output: Path, *, reviews: Path | None = None, reviews_sha256: str | None = None,
) -> dict:
    """Replay a frozen capture and optional independent review log into a new directory."""
    if (reviews is None) != (reviews_sha256 is None):
        raise ValueError("provide both the review file and its SHA-256")
    if output.exists():
        raise FileExistsError(f"output must be a new directory: {output}")
    captures = Captures.model_validate_json(_checked_bytes(inputs, inputs_sha256))
    root = inputs.resolve().parent
    _verify_artifact(root, captures.cohort_policy)
    _verify_artifact(root, captures.advisory_snapshot)
    collected = _collect(captures, root)
    queries, audit = collected["queries.jsonl"], collected["project_audit.jsonl"]
    cohort = {name: b"".join(map(_json_bytes, rows)) for name, rows in collected.items()}
    dataset_id = digest((SCHEMA, inputs_sha256, _file_hashes(cohort)))
    review_log = None
    if reviews is not None and reviews_sha256 is not None:
        review_log = ReviewLog.model_validate_json(_checked_bytes(reviews, reviews_sha256))
        if review_log.dataset_id != dataset_id:
            raise ValueError("review log belongs to a different dataset")
    labels = _labels(queries, review_log, reviews.resolve().parent if reviews else root)
    pending = {label["query_id"] for label in labels if not label["reviewed"]}
    queue = [row for row in queries if row["status"] == READY and row["query_id"] in pending]
    files = {
        **cohort,
        "labels.jsonl": b"".join(map(_json_bytes, labels)),
        "review_queue.jsonl": b"".join(map(_json_bytes, queue)),
    }
    file_hashes = _file_hashes(files)
    runtime = {"python": python_version(), "packaging": dependency_version("packaging"), "pydantic": dependency_version("pydantic")}
    manifest = {
        "schema_version": SCHEMA, "dataset_id": dataset_id, "release_id": digest((dataset_id, reviews_sha256, file_hashes, runtime)),
        "inputs_sha256": inputs_sha256, "reviews_sha256": reviews_sha256,
        "replay_runtime": runtime,
        "advisory_revision": captures.advisory_revision, "project_snapshots": len(audit),
        "snapshots_without_environment": sum(not row["env_ids"] for row in audit),
        "captured_environments": sum(len(row["env_ids"]) for row in audit),
        "source_scopes": len(collected["source_scopes.jsonl"]), "selected_cves": sorted(set(captures.cve_ids)),
        "advisory_status_counts": dict(Counter(row["status"] for row in collected["advisory_audit.jsonl"])),
        "advisory_package_pairs": len(captures.advisories) if not captures.cve_ids else len({
            (row["cve_id"], row["distribution"]) for row in collected["advisory_audit.jsonl"] if row["status"] == "IMPORTED"
        }), "exposures": len(queries),
        "query_status_counts": dict(Counter(row["status"] for row in queries)),
        "pending_review": len(queue),
        "reviewed_label_counts": dict(Counter(row["decision"] for row in labels if row["reviewed"])),
        "file_sha256": file_hashes,
    }
    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent, prefix=".reachability-") as staging:
        release = Path(staging) / "release"
        release.mkdir()
        for name, data in files.items():
            (release / name).write_bytes(data)
        (release / "manifest.json").write_bytes(_json_bytes(manifest))
        release.rename(output)
    return manifest
