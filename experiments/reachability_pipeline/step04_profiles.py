"""Step 4: verify a selected runtime profile against frozen source and installation evidence."""

from __future__ import annotations

import ast
import hashlib
import io
import re
import tarfile
import tokenize
from collections import defaultdict
from email.parser import BytesParser
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit
from zipfile import BadZipFile, ZipFile

from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

from pyshare.evaluation.reachability_dataset import PipInspectReport, PipInstallReport
from pyshare.evaluation.reachability_run import _archive_sources

from .common import (
    EvidenceError,
    RawCapture,
    Workspace,
    checked,
    digest,
    jsonl,
    parser,
    print_result,
    read_json,
    relative,
)
from .step01_cves import SHA256, capture_index, index_artifact

PROFILE_ERRORS = (
    KeyError,
    TypeError,
    ValueError,
    BadZipFile,
    tarfile.TarError,
    SyntaxError,
)


def source_metrics(
    sources: dict[str, bytes], native: int
) -> tuple[dict, dict[str, set[str]]]:
    roots = {}
    failures = []
    nodes = 0
    for name, content in sorted(sources.items()):
        try:
            encoding, _ = tokenize.detect_encoding(io.BytesIO(content).readline)
            tree = ast.parse(content.decode(encoding), filename=name)
        except (SyntaxError, ValueError, UnicodeError, LookupError, RecursionError):
            failures.append(name)
            continue
        nodes += sum(1 for _ in ast.walk(tree))
        parts = PurePosixPath(name).with_suffix("").parts
        module = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
        definitions = {
            f"{module}.{node.name}"
            for node in tree.body
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        }
        for node in tree.body:
            if isinstance(node, ast.ClassDef):
                definitions.update(
                    f"{module}.{node.name}.{method.name}"
                    for method in node.body
                    if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef))
                )
        roots[name] = definitions
    return {
        "ast_nodes": nodes,
        "python_files": len(sources),
        "python_bytes": sum(map(len, sources.values())),
        "native_members": native,
        "parse_failures": failures,
    }, roots


def archive_member(path: Path, member: str) -> bytes:
    relative(member)
    if path.suffix == ".zip":
        with ZipFile(path) as archive:
            matching = [
                item
                for item in archive.infolist()
                if item.filename == member and not item.is_dir()
            ]
            if len(matching) == 1:
                return archive.read(matching[0])
    else:
        with tarfile.open(path, "r:*") as archive:
            matching = [
                item for item in archive if item.name == member and item.isfile()
            ]
            if len(matching) == 1:
                return archive.extractfile(matching[0]).read()
    raise ValueError(f"lockfile is absent or ambiguous in the pinned source: {member}")


def freeze_ref(work: Workspace, folder: Path, artifact: dict) -> dict:
    if not SHA256.fullmatch(artifact["sha256"]):
        raise EvidenceError("invalid runtime evidence SHA-256")
    name = f"raw/runtime/{artifact['sha256']}"
    stored = {"path": name, "sha256": artifact["sha256"]}
    if work.path(name).exists():
        work.checked(stored)
        return stored
    path = checked(folder, artifact)
    return work.import_file(path, name, artifact["sha256"])


def _normalize(rows: list) -> dict:
    names = {}
    for item in rows:
        name = canonicalize_name(item["distribution"], validate=True)
        artifact_hash = item["artifact_sha256"]
        if name in names or not SHA256.fullmatch(artifact_hash):
            raise ValueError(
                f"duplicate or unpinned distribution in runtime evidence: {name}"
            )
        if item.get("built_wheel_sha256") and not SHA256.fullmatch(
            item["built_wheel_sha256"]
        ):
            raise ValueError(f"invalid built wheel SHA-256: {name}")
        names[name] = {
            "distribution": name,
            "version": str(Version(item["version"])),
            "artifact_sha256": artifact_hash,
            "dependency_type": item.get("dependency_type", "unknown"),
        }
        if item.get("built_wheel_sha256"):
            names[name]["built_wheel_sha256"] = item["built_wheel_sha256"]
    return names


def _installed(
    work: Workspace, folder: Path, row: dict, environment: dict
) -> tuple[dict, dict]:
    if row.get("installed"):
        inspected = freeze_ref(work, folder, row["installed"])
        doc = read_json(work.checked(inspected))
        if doc["environment"] != environment or not doc.get("capture_method"):
            raise ValueError(
                "installed inventory does not identify the selected runtime environment and capture method"
            )
        return _normalize(doc["packages"]), {"installed": inspected}
    inspected = freeze_ref(work, folder, row["pip_inspect"])
    installed = freeze_ref(work, folder, row["pip_install_report"])
    a = PipInspectReport.model_validate_json(work.checked(inspected).read_bytes())
    b = PipInstallReport.model_validate_json(work.checked(installed).read_bytes())
    if (
        a.environment != b.environment
        or a.pip_version != b.pip_version
        or (
            a.environment.get("python_full_version") != environment["python_version"]
            or a.environment.get("sys_platform") != environment["sys_platform"]
            or a.environment.get("platform_machine") != environment["platform_machine"]
        )
    ):
        raise ValueError("pip captures disagree on Python, platform or tool version")
    ignored = {
        canonicalize_name(name, validate=True)
        for name in row.get("bootstrap_packages", [])
    }
    install_versions = [entry.metadata.key for entry in b.install]
    inventory = [entry.metadata.key for entry in a.installed]
    if (
        len(set(inventory)) != len(inventory)
        or len(set(install_versions)) != len(install_versions)
        or {key for key in inventory if key[0] not in ignored} != set(install_versions)
        or ignored & {key[0] for key in install_versions}
    ):
        raise ValueError("pip inspect must confirm the complete recorded installation")
    records = []
    for entry in b.install:
        name, version = entry.metadata.key
        download = entry.download_info.archive_info
        records.append(
            {
                "distribution": name,
                "version": str(version),
                "artifact_sha256": download.hashes.get("sha256", "")
                if download
                else "",
            }
        )
    return _normalize(records), {
        "pip_inspect": inspected,
        "pip_install_report": installed,
    }


def _project_id(row: dict) -> str:
    return digest((row["repo_id"], row["commit_sha"], row["tree_sha"]))


def _active_lock(work: Workspace, base: Path, project: dict, row: dict) -> tuple:
    archive = work.checked(project["source_archive"])
    lockfile = relative(row["lockfile"]).as_posix()
    locked_bytes = archive_member(archive, lockfile)
    lock_hash = hashlib.sha256(locked_bytes).hexdigest()
    if lock_hash != row["lockfile_sha256"]:
        raise ValueError("runtime lockfile does not match pinned source commit")
    active_ref = freeze_ref(work, base, row["active_lock"])
    active = read_json(work.checked(active_ref))
    if (
        active["lockfile_sha256"] != lock_hash
        or active["environment"] != row["environment"]
    ):
        raise ValueError(
            "active lock does not belong to the frozen lockfile and environment"
        )
    environment = row["environment"]
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", environment["image_digest"]) or not all(
        environment[key]
        for key in (
            "resolver",
            "python_version",
            "python_abi",
            "sys_platform",
            "platform_machine",
            "wheel_tags",
        )
    ):
        raise ValueError("expected image digest, resolver and pinned platform tags")
    profile = row["profile"]
    if not profile["name"] or not profile["command"] or not profile["entry_points"]:
        raise ValueError(
            "expected a documented profile and qualified Python entry points"
        )
    profile_evidence = freeze_ref(work, base, row["profile_evidence"])
    pinned = _normalize(active["packages"])
    return archive, lockfile, lock_hash, active_ref, profile_evidence, pinned


def _verify_profile(
    work: Workspace,
    raw: RawCapture,
    base: Path,
    project: dict,
    row: dict,
    active: tuple,
) -> dict:
    archive, lockfile, lock_hash, active_ref, profile_evidence, pinned = active
    environment = row["environment"]
    python = str(Version(environment["python_version"]))
    profile = row["profile"]
    installed, evidence = _installed(work, base, row, environment)

    def ids(packages):
        return {
            (name, Version(item["version"]), item["artifact_sha256"])
            for name, item in packages.items()
        }

    if ids(pinned) != ids(installed):
        raise ValueError("actual installation does not match the active hashed lock")
    wheel_refs = row.get("wheels", {})
    app_prefix = (
        relative(profile["application_prefix"]).as_posix()
        if profile.get("application_prefix")
        else ""
    )
    app_sources, native = _archive_sources(archive.read_bytes(), app_prefix)
    app_size, definitions = source_metrics(app_sources, native)
    root_files = {
        root: sorted(path for path, names in definitions.items() if root in names)
        for root in sorted(set(profile["entry_points"]))
    }
    scope_status = "SCOPE_VERIFIED"
    if not all(len(paths) == 1 for paths in root_files.values()):
        scope_status = "ENTRY_SCOPE_UNVERIFIED"
    package_rows = []
    occupied = {name.casefold() for name in app_sources}
    for name, item in sorted(pinned.items()):
        origin = item["artifact_sha256"]
        path, receipt = capture_index(raw, name)
        index_ref = raw.evidence(path)
        matching = []
        if receipt["status"] == 200:
            for file in read_json(path)["files"]:
                if file.get("hashes", {}).get("sha256") != origin:
                    continue
                try:
                    indexed = index_artifact(name, file, work.cutoff)
                except (KeyError, TypeError, ValueError):
                    continue
                if Version(indexed["version"]) == Version(item["version"]):
                    matching.append(indexed)
        dependency_type = item.get("dependency_type", "unknown")
        if dependency_type not in {"direct", "transitive", "unknown"}:
            raise ValueError(f"invalid dependency type for {name}")
        package = {
            "distribution": name,
            "version": item["version"],
            "artifact_sha256": origin,
            "dependency_type": dependency_type,
            "index_receipt": index_ref,
        }
        if len(matching) != 1:
            package_rows.append(package | {"status": "PYPI_ORIGIN_UNVERIFIED"})
            continue
        artifact = matching[0]
        # An incompatible file cannot be the installed artifact, so it is kept as
        # audit evidence and never under "artifact", which marks a confirmed origin.
        if artifact["requires_python"] and not SpecifierSet(
            artifact["requires_python"]
        ).contains(python, prereleases=True):
            package_rows.append(
                package
                | {"status": "ARTIFACT_PYTHON_MISMATCH", "indexed_artifact": artifact}
            )
            continue
        if artifact["kind"] == "wheel" and not set(artifact["tags"]).intersection(
            environment["wheel_tags"]
        ):
            package_rows.append(
                package
                | {"status": "ARTIFACT_PLATFORM_MISMATCH", "indexed_artifact": artifact}
            )
            continue
        package["artifact"] = artifact
        source_hash = (
            origin
            if artifact["kind"] == "wheel"
            else installed[name].get("built_wheel_sha256")
        )
        source = None
        if source_hash in wheel_refs:
            given = wheel_refs[source_hash]
            if given["sha256"] != source_hash:
                raise ValueError(
                    f"wheel evidence does not match installed hash for {name}"
                )
            source = freeze_ref(work, base, given)
        elif source_hash == origin:
            url = urlsplit(artifact["url"])
            if url.hostname != "files.pythonhosted.org":
                raise ValueError("expected an official PyPI file host")
            try:
                wheel, wheel_receipt = raw.get(
                    f"wheels/{source_hash}.whl", artifact["url"]
                )
            except FileNotFoundError:
                pass
            else:
                if wheel_receipt["status"] == 200:
                    if wheel_receipt["artifact"]["sha256"] != source_hash:
                        raise ValueError(
                            f"PyPI wheel bytes disagree with locked hash for {name}"
                        )
                    source = work.ref(wheel)
        if source is None:
            package_rows.append(package | {"status": "RELEASE_SOURCE_MISSING"})
            continue
        wheel_path = work.checked(source)
        with ZipFile(wheel_path) as wheel:
            candidates = [
                member
                for member in wheel.namelist()
                if member.count("/") == 1 and member.endswith(".dist-info/METADATA")
            ]
            if len(candidates) != 1:
                raise ValueError(f"wheel metadata is missing or ambiguous for {name}")
            metadata = BytesParser().parsebytes(
                wheel.read(candidates[0]), headersonly=True
            )
            if canonicalize_name(metadata["Name"], validate=True) != name or Version(
                metadata["Version"]
            ) != Version(item["version"]):
                raise ValueError(
                    f"wheel metadata does not match installed distribution {name}"
                )
        files, binaries = _archive_sources(wheel_path.read_bytes(), wheel=True)
        portable = {path.casefold() for path in files}
        if occupied & portable:
            scope_status = "SOURCE_PATH_COLLISION"
        occupied.update(portable)
        size, _ = source_metrics(files, binaries)
        package_rows.append(
            package | {"status": "VERIFIED", "wheel": source, "size": size}
        )
    # Only verified runtime inputs contribute to the scope identity.
    snapshot = _project_id(project)
    env_id = digest(
        (
            snapshot,
            lock_hash,
            environment,
            [
                (
                    x["distribution"],
                    x["version"],
                    x["artifact_sha256"],
                    x.get("wheel", {}).get("sha256"),
                    x["dependency_type"],
                )
                for x in package_rows
            ],
        )
    )
    scope_id = digest((env_id, app_prefix, sorted(root_files), profile))
    return {
        "repo_id": project["repo_id"],
        "repo": project["repo"],
        "commit_sha": project["commit_sha"],
        "project_snapshot_id": snapshot,
        "env_id": env_id,
        "scope_id": scope_id,
        "project_archive": project["source_archive"],
        "application_prefix": app_prefix,
        "root_files": root_files,
        "entry_points": sorted(root_files),
        "app_size": app_size,
        "packages": package_rows,
        "environment": environment,
        "profile": profile,
        "scope_status": scope_status,
        "lockfile": lockfile,
        "lockfile_sha256": lock_hash,
        "evidence": evidence | {"active_lock": active_ref, "profile": profile_evidence},
    }


def collect(work: Workspace, profiles: Path, *, fetch: bool) -> dict:
    raw = RawCapture(work, fetch)
    selected = work.rows("downstream", "projects.jsonl")
    stage_inputs = {"downstream": work.stage_ref("downstream")}
    if work.path("comparison/manifest.json").exists():
        selected.extend(work.rows("comparison", "projects.jsonl"))
        stage_inputs["comparison"] = work.stage_ref("comparison")
    by_project = defaultdict(list)
    for row in selected:
        by_project[row["repo_id"], row["commit_sha"]].append(row)
    frozen = work.import_file(profiles, "raw/seed/profiles.jsonl")
    requested = {}
    for row in jsonl(work.checked(frozen)):
        key = str(row["repo_id"]), row["commit_sha"]
        if key in requested or key not in by_project:
            raise ValueError(f"duplicate or unselected runtime profile: {key}")
        requested[key] = row
    records, audit, locks = [], [], []
    for key, rows in sorted(by_project.items()):
        project = rows[0]
        cohorts = sorted({row["cohort"] for row in rows})
        base = {
            "repo_id": key[0],
            "commit_sha": key[1],
            "repo": project["repo"],
            "cohorts": cohorts,
        }
        if not project["source_archive"]:
            audit.append(base | {"status": "SOURCE_UNAVAILABLE"})
            continue
        if key not in requested:
            audit.append(
                base | {"status": "ENV_UNVERIFIED", "reason": "RUNTIME_CAPTURE_MISSING"}
            )
            continue
        try:
            base_dir = profiles.resolve().parent
            row = requested[key]
            active = _active_lock(work, base_dir, project, row)
            _, _, _, active_ref, _, packages = active
            locks.append(
                base | {"active_lock": active_ref, "packages": list(packages.values())}
            )
            scoped = _verify_profile(work, raw, base_dir, project, row, active)
        except EvidenceError:
            raise
        except PROFILE_ERRORS as error:
            audit.append(base | {"status": "ENV_UNVERIFIED", "reason": str(error)})
            continue
        records.append(scoped | {"cohorts": cohorts})
        audit.append(
            base
            | {
                "status": "ENV_CAPTURED",
                "scope_status": scoped["scope_status"],
                "env_id": scoped["env_id"],
            }
        )
    return work.seal(
        "profiles",
        {
            "runtime_profiles.jsonl": records,
            "profile_audit.jsonl": audit,
            "active_locks.jsonl": locks,
        },
        inputs=stage_inputs | {"submitted_profiles": frozen},
        environments=len(records),
    )


def main() -> None:
    arg = parser(__doc__, network=True)
    arg.add_argument(
        "--profiles",
        type=Path,
        required=True,
        help="JSONL of reviewed profiles and actual install evidence",
    )
    args = arg.parse_args()
    print_result(
        collect(Workspace(args.work, args.protocol), args.profiles, fetch=args.fetch)
    )


if __name__ == "__main__":
    main()
