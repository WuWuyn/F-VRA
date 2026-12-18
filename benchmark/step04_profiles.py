"""Step 4.4: the analysis scope of each installed repository.

Without `--profiles`, each repository of the `downstream` stage that Step 4.3
installed gets one scope:

1. Entry points. The Python files of the pinned source archive are scanned with
   `pyshare.analysis.project.entrypoints.EntryPointScanner`; the types kept are
   `entrypoints.types` (tests are not entry points). An entry point counts when
   its qualified name is defined in exactly one application file (top-level
   functions, classes and their methods, and functions nested in functions or
   methods, named `module.outer.inner` as PyCG and PyFlow name them); the others are kept as
   `entry_points_unresolved`. A repository without any is `NO_ENTRY_POINT`.
   With `entrypoints.packages`, the handlers that the application activates in
   its verified packages are entry points too (`package_roots`, from
   `pyshare.analysis.project.package_entrypoints`): views of the URLconfs it
   includes, and routes and hooks registered by the package classes and
   functions it calls. A package root counts when its qualified name is defined
   in exactly one package file and not in the application.
2. Packages. Every package of the repository's `installed.json` is checked
   against its PyPI origin: the indexed file with its hash, uploaded before the
   cutoff, compatible with the Python version and with a wheel tag of the
   target (`install.glibc`). A wheel built from an sdist in Step 4.3 keeps the
   sdist hash as origin and the built wheel as source. Each verified package
   carries the wheel the analyzer reads.
3. The scope keeps the Step 4.3 pair checks, missing packages and scope
   (`SLICE`, `FULL`, `FULL_NO_EDGES`), so `ENV_INCOMPLETE` pairs stay labelled.

Outputs: `profiles/runtime_profiles.jsonl`, `profile_audit.jsonl`,
`active_locks.jsonl` (the installed packages) and `report.json`.

With `--profiles` (legacy), a reviewed JSONL of profiles and install evidence is
verified against the frozen source instead.
"""

from __future__ import annotations

import ast
import hashlib
import io
import logging
import re
import sys
import tarfile
import tokenize
import warnings
from collections import Counter, defaultdict
from email.parser import BytesParser
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit
from zipfile import BadZipFile, ZipFile

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

from pyshare.analysis.project.entrypoints import EntryPointScanner
from pyshare.analysis.project.package_entrypoints import PackageSource, scan_package_entry_points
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
from .step01_cves import SHA256, capture_index
from .wheels import index_file, target_tags

PROFILE_ERRORS = (
    KeyError,
    TypeError,
    ValueError,
    BadZipFile,
    tarfile.TarError,
    SyntaxError,
)


def _nested_functions(prefix: str, node: ast.AST):
    """Qualified names of the functions nested in a function or method, recursively.

    Classes and lambdas inside a function are not followed, as the analyzers do not index them.
    """
    stack = list(reversed(node.body))
    while stack:
        item = stack.pop()
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield f"{prefix}.{item.name}"
            yield from _nested_functions(f"{prefix}.{item.name}", item)
        elif not isinstance(item, (ast.ClassDef, ast.Lambda)):
            stack.extend(reversed(list(ast.iter_child_nodes(item))))


def _module_definitions(tree: ast.Module):
    """Functions and classes defined at module level, also below ``if``, ``try`` or ``with``."""
    stack = list(reversed(tree.body))
    while stack:
        item = stack.pop()
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            yield item
        elif isinstance(item, (ast.stmt, ast.excepthandler)):
            stack.extend(reversed([child for child in ast.iter_child_nodes(item)
                                   if isinstance(child, (ast.stmt, ast.excepthandler))]))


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
        body = list(_module_definitions(tree))
        definitions = {f"{module}.{node.name}" for node in body}
        for node in body:
            if isinstance(node, ast.ClassDef):
                for method in node.body:
                    if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        qualified = f"{module}.{node.name}.{method.name}"
                        definitions.add(qualified)
                        definitions.update(_nested_functions(qualified, method))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                definitions.update(_nested_functions(f"{module}.{node.name}", node))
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


def _verify_packages(
    work: Workspace,
    raw: RawCapture,
    pinned: dict,
    installed: dict,
    python: str,
    fits,
    release_source,
    occupied: dict,
) -> tuple[list, bool]:
    """Check every pinned package against its PyPI origin and measure the wheel it installs.

    `fits(artifact)` says whether an indexed wheel suits the environment; `release_source(hash, name)` gives
    the stored wheel for a hash that is not a PyPI download (a wheel built from an sdist), or None.
    `occupied` maps each portable source path already in the scope to "app" or the SHA-256 of its bytes.
    A package file under an application path is shadowed by the application, as on sys.path; the same
    bytes from two packages (namespace `__init__.py`) are one file; different bytes are a collision.
    """
    package_rows = []
    collision = False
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
                    indexed = index_file(name, file, work.cutoff)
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
        try:
            requires = SpecifierSet(artifact["requires_python"] or "")
        except InvalidSpecifier:
            requires = SpecifierSet()  # an invalid Requires-Python (">=3.5.*") is ignored, as pip does
            package["requires_python_invalid"] = artifact["requires_python"]
        if not requires.contains(python, prereleases=True):
            package_rows.append(
                package
                | {"status": "ARTIFACT_PYTHON_MISMATCH", "indexed_artifact": artifact}
            )
            continue
        if artifact["kind"] == "wheel" and not fits(artifact):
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
        source = release_source(source_hash, name) if source_hash else None
        if source is None and source_hash == origin:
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
        try:
            files, binaries = _archive_sources(wheel_path.read_bytes(), wheel=True)
        except ValueError as error:
            # Two sources differing only in case (autobahn Kdf.py and KDF.py) have no portable staging.
            package_rows.append(package | {"status": "SOURCE_NOT_PORTABLE", "reason": str(error)})
            continue
        shadowed, shared = [], []
        for path, content in sorted(files.items()):
            key, content_hash = path.casefold(), hashlib.sha256(content).hexdigest()
            if occupied.get(key) == "app":
                shadowed.append(path)
            elif key in occupied and occupied[key] == content_hash:
                shared.append(path)
            elif key in occupied:
                collision = True
            else:
                occupied[key] = content_hash
        size = _wheel_size(source["sha256"], files, binaries)
        package_rows.append(
            package
            | {"status": "VERIFIED", "wheel": source, "size": size}
            | ({"shadowed_by_app": shadowed} if shadowed else {})
            | ({"shared_files": shared} if shared else {})
        )
    return package_rows, collision


_SIZES: dict[str, dict] = {}


def _wheel_size(sha256: str, files: dict, binaries: int) -> dict:
    """source_metrics of one wheel, computed once per wheel hash (most wheels serve many repositories)."""
    if sha256 not in _SIZES:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            _SIZES[sha256] = source_metrics(files, binaries)[0]
    return _SIZES[sha256]


def _identity(project: dict, anchor: str, environment: dict, package_rows: list) -> tuple[str, str]:
    snapshot = _project_id(project)
    env_id = digest(
        (
            snapshot,
            anchor,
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
    return snapshot, env_id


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

    def release_source(source_hash, name):
        if source_hash not in wheel_refs:
            return None
        given = wheel_refs[source_hash]
        if given["sha256"] != source_hash:
            raise ValueError(f"wheel evidence does not match installed hash for {name}")
        return freeze_ref(work, base, given)

    package_rows, collision = _verify_packages(
        work, raw, pinned, installed, python,
        lambda artifact: bool(set(artifact["tags"]).intersection(environment["wheel_tags"])),
        release_source, dict.fromkeys((name.casefold() for name in app_sources), "app"),
    )
    if collision:
        scope_status = "SOURCE_PATH_COLLISION"
    # Only verified runtime inputs contribute to the scope identity.
    snapshot, env_id = _identity(project, lock_hash, environment, package_rows)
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


def scan_entry_points(
    archive: Path, types: list[str], exclude_dirs: list[str] = (), activations: dict | None = None
) -> tuple[str, list[dict]]:
    """Run the entry-point scanner on the Python files of a GitHub source archive (one top folder).

    Directories named in `exclude_dirs` are pruned at any depth, as entrypoint-policy.md requires.
    """
    with tarfile.open(archive, "r:*") as source:
        members = [item for item in source.getmembers() if item.isfile()]
        tops = {PurePosixPath(item.name).parts[0] for item in members}
        if len(tops) != 1:
            raise ValueError("source archive does not have exactly one top folder")
        prefix = tops.pop()
        with TemporaryDirectory() as scratch:
            root = Path(scratch).resolve()
            python = [item for item in members if item.name.endswith(".py")
                      or PurePosixPath(item.name).name in ("pyproject.toml", "setup.cfg")]
            source.extractall(root, members=python, filter="data")
            scanner_log = logging.getLogger("pyshare.analysis.project.entrypoints")
            level = scanner_log.level
            scanner_log.setLevel(logging.ERROR)  # files that do not parse are skipped, as in source_metrics
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    found = []
                    if (root / prefix).is_dir():
                        scanner = EntryPointScanner(root / prefix, ignore_dirs=set(exclude_dirs))
                        found = scanner.scan()
                        if activations is not None:
                            activations.update(scanner.activations)
            finally:
                scanner_log.setLevel(level)
            rows = [
                {
                    "qualified_name": node.qualified_name,
                    "file": Path(node.file_path).resolve().relative_to(root / prefix).as_posix(),
                    "line": node.line_number,
                    "type": node.entry_type.value,
                }
                for node in found
            ]
    kept = [row for row in rows if row["type"] in types]
    return prefix, sorted(kept, key=lambda row: (row["file"], row["line"], row["qualified_name"]))


def _wheel_text(wheel: Path, member: str) -> str:
    with ZipFile(wheel) as archive:
        return archive.read(member).decode("utf-8", "replace")


def _package_roots(
    work: Workspace, packages: list[dict], activations: dict, types: list[str], app_definitions: dict
) -> tuple[dict, list[dict]]:
    """Entry points in verified package code that the application activates."""
    files, owner = {}, {}
    for package in packages:
        if package.get("status") != "VERIFIED" or not package.get("wheel"):
            continue
        wheel = work.checked(package["wheel"])
        with ZipFile(wheel) as archive:
            members = [name for name in archive.namelist() if name.endswith(".py")]
        for member in members:
            label = f"site/{member}"
            if label not in files:
                files[label] = (lambda wheel=wheel, member=member: _wheel_text(wheel, member))
                owner[label] = package["distribution"]
    if not files or not any(activations.get(key) for key in ("includes", "called", "url_classes", "references")):
        return {}, []
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        scan = scan_package_entry_points(activations, PackageSource(files))
    app_names = {name for names in app_definitions.values() for name in names}
    rows, by_name = [], defaultdict(set)
    for node in scan.entry_points:
        if node.entry_type.value not in types:
            continue
        member = node.file_path.removeprefix("site/")
        rows.append({
            "qualified_name": node.qualified_name, "distribution": owner[node.file_path],
            "file": member, "line": node.line_number, "type": node.entry_type.value,
        })
        by_name[node.qualified_name].add((owner[node.file_path], member))
    roots = {
        name: {"distribution": next(iter(found))[0], "file": next(iter(found))[1]}
        for name, found in by_name.items()
        if len(found) == 1 and name not in app_names
    }
    return roots, sorted(rows, key=lambda row: (row["distribution"], row["file"], row["line"]))


def _install_scope(work: Workspace, raw: RawCapture, project: dict, install: dict) -> dict:
    """The analysis scope of one repository from its Step 4.3 installation and the scanned entry points."""
    archive = work.checked(project["source_archive"])
    entrypoints = work.config["entrypoints"]
    activations = {}
    prefix, scanned = scan_entry_points(
        archive, entrypoints["types"], entrypoints.get("exclude_dirs", []), activations
    )
    app_sources, native = _archive_sources(archive.read_bytes(), prefix)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        app_size, definitions = source_metrics(app_sources, native)
    root_files = {}
    unresolved = []
    for root in sorted({row["qualified_name"] for row in scanned}):
        paths = sorted(path for path, names in definitions.items() if root in names)
        if len(paths) == 1:
            root_files[root] = paths
        else:
            unresolved.append(root)
    doc_ref = install["installed"]
    doc = read_json(work.checked(doc_ref))
    environment = doc["environment"]
    if environment != install["environment"] or not doc.get("capture_method"):
        raise ValueError("installed inventory does not match the Step 4.3 environment")
    python = str(Version(environment["python_version"]))
    built = {}
    rows = []
    for item in doc["packages"]:
        row = {key: item[key] for key in ("distribution", "version", "artifact_sha256")}
        if item.get("built_from_sdist"):
            # The origin is the sdist on PyPI; the installed wheel was built from it in Step 4.3.
            row |= {"artifact_sha256": item["built_from_sdist"], "built_wheel_sha256": item["artifact_sha256"]}
            built[item["artifact_sha256"]] = item["wheel"]
        rows.append(row)
    installed = _normalize(rows)
    accepted = {str(tag) for tag in target_tags(python, work.config["install"]["glibc"])}

    def release_source(source_hash, name):
        if source_hash not in built:
            return None
        if built[source_hash]["sha256"] != source_hash:
            raise ValueError(f"built wheel does not match installed hash for {name}")
        return work.ref(work.checked(built[source_hash]))

    package_rows, collision = _verify_packages(
        work, raw, installed, installed, python,
        lambda artifact: bool(accepted.intersection(artifact["tags"])),
        release_source, dict.fromkeys((name.casefold() for name in app_sources), "app"),
    )
    package_roots, package_scan = {}, []
    if entrypoints.get("packages"):
        package_roots, package_scan = _package_roots(
            work, package_rows, activations, entrypoints["types"], definitions
        )
    scope_status = "SCOPE_VERIFIED"
    if not root_files and not package_roots:
        scope_status = "NO_ENTRY_POINT"
    elif collision:
        scope_status = "SOURCE_PATH_COLLISION"
    profile = {
        "name": f"entrypoints-{work.config['entrypoints']['policy_revision']}",
        "command": "pyshare.analysis.project.entrypoints.EntryPointScanner"
        + (" + package_entrypoints" if entrypoints.get("packages") else ""),
        "entry_points": sorted(set(root_files) | set(package_roots)),
        "application_prefix": prefix,
    }
    snapshot, env_id = _identity(project, doc_ref["sha256"], environment, package_rows)
    scope_id = digest((env_id, prefix, sorted(root_files), profile))
    return {
        "repo_id": project["repo_id"],
        "repo": project["repo"],
        "commit_sha": project["commit_sha"],
        "project_snapshot_id": snapshot,
        "env_id": env_id,
        "scope_id": scope_id,
        "project_archive": project["source_archive"],
        "application_prefix": prefix,
        "root_files": root_files,
        "package_roots": package_roots,
        "entry_points": sorted(set(root_files) | set(package_roots)),
        "entry_point_scan": scanned,
        "package_entry_point_scan": package_scan,
        "activations": activations,
        "entry_points_unresolved": unresolved,
        "app_size": app_size,
        "packages": package_rows,
        "environment": environment,
        "profile": profile,
        "scope_status": scope_status,
        "install_scope": install["scope"],
        "install_status": install["status"],
        "pair_checks": install["pair_checks"],
        "missing": install["missing"],
        "lockfile": None,
        "lockfile_sha256": None,
        "evidence": {"installed": doc_ref},
    }, installed


def collect_installed(work: Workspace, *, fetch: bool = False) -> dict:
    """Step 4.4 from the Step 4.3 installation: one scope per installed repository, entry points scanned."""
    raw = RawCapture(work, fetch)
    projects = work.rows("downstream", "projects.jsonl")
    installs = {row["repo_id"]: row for row in work.rows("install", "projects.jsonl")}
    records, audit, locks = [], [], []
    for position, project in enumerate(projects, start=1):
        base = {
            "repo_id": project["repo_id"],
            "commit_sha": project["commit_sha"],
            "repo": project["repo"],
            "cohorts": [project["cohort"]],
        }
        install = installs.get(project["repo_id"])
        if not project["source_archive"]:
            audit.append(base | {"status": "SOURCE_UNAVAILABLE"})
            continue
        if install is None or not install.get("installed"):
            reason = install["status"] if install else "NOT_INSTALLED"
            audit.append(base | {"status": "ENV_UNVERIFIED", "reason": reason})
            continue
        try:
            scoped, installed = _install_scope(work, raw, project, install)
        except EvidenceError:
            raise
        except PROFILE_ERRORS as error:
            audit.append(base | {"status": "ENV_UNVERIFIED", "reason": str(error)})
            continue
        locks.append(base | {"active_lock": install["installed"], "packages": list(installed.values())})
        records.append(scoped | {"cohorts": base["cohorts"]})
        audit.append(
            base
            | {
                "status": "ENV_CAPTURED",
                "scope_status": scoped["scope_status"],
                "env_id": scoped["env_id"],
                "entry_points": len(scoped["entry_points"]),
                "entry_points_unresolved": len(scoped["entry_points_unresolved"]),
                "packages_verified": sum(row["status"] == "VERIFIED" for row in scoped["packages"]),
                "packages": len(scoped["packages"]),
            }
        )
        print(
            f"Step 4.4 {position:>4}/{len(projects)}  {project['repo']}  {scoped['scope_status']}, "
            f"{len(scoped['entry_points'])} entry points, "
            f"{audit[-1]['packages_verified']}/{len(scoped['packages'])} packages verified",
            file=sys.stderr,
            flush=True,
        )
    statuses = Counter(row["status"] for row in audit)
    return work.seal(
        "profiles",
        {
            "runtime_profiles.jsonl": records,
            "profile_audit.jsonl": audit,
            "active_locks.jsonl": locks,
            "report.json": {
                "repositories": len(projects),
                "status": dict(statuses),
                "scope_status": dict(Counter(row["scope_status"] for row in records)),
                "entry_point_types": dict(Counter(e["type"] for row in records for e in row["entry_point_scan"])),
                "entry_points": sum(len(row["entry_points"]) for row in records),
                "entry_points_unresolved": sum(len(row["entry_points_unresolved"]) for row in records),
                "package_status": dict(Counter(p["status"] for row in records for p in row["packages"])),
                "reasons": dict(Counter(row.get("reason") for row in audit if row["status"] == "ENV_UNVERIFIED")),
            },
        },
        inputs={"downstream": work.stage_ref("downstream"), "install": work.stage_ref("install")},
        environments=len(records),
    )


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
        help="legacy: JSONL of reviewed profiles and install evidence; without it, the Step 4.3 installation is used",
    )
    args = arg.parse_args()
    work = Workspace(args.work, args.protocol)
    if args.profiles:
        print_result(collect(work, args.profiles, fetch=args.fetch))
    else:
        print_result(collect_installed(work, fetch=args.fetch))


if __name__ == "__main__":
    main()
