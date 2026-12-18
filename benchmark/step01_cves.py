"""Step 1: reconcile the CVE-to-VF seed with frozen CVE, OSV and PyPI records."""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from collections import defaultdict
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory
from urllib.parse import quote
from zipfile import ZipFile

from packaging.utils import (
    canonicalize_name,
    parse_sdist_filename,
    parse_wheel_filename,
)
from packaging.version import Version

from pyshare.evaluation.reachability_advisories import OsvClaim, _range

from .common import (
    RawCapture,
    Workspace,
    digest,
    jsonl,
    parser,
    print_result,
    read_json,
    utc,
)

CVE = re.compile(r"CVE-\d{4}-\d{4,}")
GHSA = re.compile(r"GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}")
REVISION = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
SHA256 = re.compile(r"[0-9a-f]{64}")


def _identifiers(row: dict, key: str, pattern: re.Pattern) -> set[str]:
    values = [row.get("advisory_id"), *row.get("aliases", {}).get(key, [])]
    return {
        value.upper()
        for value in values
        if isinstance(value, str) and pattern.fullmatch(value.upper())
    }


def _advisories(
    path: Path, revision: str, cves: set[str], ghsas: set[str]
) -> list[dict]:
    records = []
    with ZipFile(path) as archive:
        if not REVISION.fullmatch(revision) or archive.comment != revision.encode(
            "ascii"
        ):
            raise ValueError(
                "reviewed Git archive must contain the pinned revision in its ZIP comment"
            )
        reviewed_roots = (
            "advisories/github-reviewed/",
            f"advisory-database-{revision}/advisories/github-reviewed/",
        )
        members = sorted(
            name
            for name in archive.namelist()
            if name.startswith(reviewed_roots) and name.endswith(".json")
        )
        if not members or len(set(members)) != len(members):
            raise ValueError("reviewed archive must contain unique advisory JSON files")
        for name in members:
            data = archive.read(name)
            raw = json.loads(data)
            aliases = {value.upper() for value in [raw["id"], *raw.get("aliases", [])]}
            if aliases & (cves | ghsas):
                records.append(
                    {
                        "raw": raw,
                        "aliases": sorted(aliases),
                        "path": name,
                        "sha256": hashlib.sha256(data).hexdigest(),
                    }
                )
    return records


def _cve_records(path: Path, wanted: set[str]) -> dict:
    official = {}
    with ZipFile(path) as archive:
        for member in sorted(archive.namelist()):
            identifier = PurePosixPath(member).stem.upper()
            if not member.endswith(".json") or identifier not in wanted:
                continue
            data = archive.read(member)
            raw = json.loads(data)["cveMetadata"]
            if raw["cveId"] != identifier or identifier in official:
                raise ValueError(
                    f"unexpected or duplicate CVE ID in CVE List: {member}"
                )
            official[identifier] = {
                "metadata": raw,
                "path": member,
                "sha256": hashlib.sha256(data).hexdigest(),
            }
    return official


def _compile(affected: dict, identifier: str) -> OsvClaim:
    versions = frozenset(Version(value) for value in affected.get("versions", []))
    ranges = tuple(_range(value) for value in affected.get("ranges", []))
    if not (versions or ranges):
        raise ValueError("affected record has no usable versions")
    return OsvClaim(identifier, versions, ranges)


def assess_version(claims: list[dict], version: Version) -> tuple[str, list[str]]:
    by_advisory = defaultdict(list)
    for row in claims:
        by_advisory[row["ghsa"]].append(row)
    answers = {}
    ambiguous = False
    for ghsa, records in by_advisory.items():
        known = [row for row in records if row["status"] == "SUPPORTED"]
        hit = any(_compile(row["affected"], ghsa).contains(version) for row in known)
        if hit:
            answers[ghsa] = True
        elif len(known) != len(records):
            ambiguous = True
        else:
            answers[ghsa] = False
    if len(set(answers.values())) > 1:
        return "RANGE_CONFLICT", []
    if ambiguous:
        return "RANGE_UNRESOLVED", []
    matching = sorted(ghsa for ghsa, hit in answers.items() if hit)
    if not answers:
        return "NO_REVIEWED_CLAIM", []
    return ("AFFECTED", matching) if matching else ("OUTSIDE_RANGE", [])


def _seed_scope(
    work: Workspace, seed: Path, advisory: Path, revision: str, cve_list: Path
) -> tuple:
    seed_rows = list(enumerate(jsonl(seed), start=1))
    cves = {cve for _, row in seed_rows for cve in _identifiers(row, "cve", CVE)}
    ghsas = {ghsa for _, row in seed_rows for ghsa in _identifiers(row, "ghsa", GHSA)}
    advisory_records = _advisories(advisory, revision, cves, ghsas)
    by_cve = defaultdict(list)
    by_ghsa = defaultdict(set)
    for record in advisory_records:
        identifiers = {item for item in record["aliases"] if CVE.fullmatch(item)}
        for identifier in identifiers:
            by_cve[identifier].append(record)
        by_ghsa[record["raw"]["id"].upper()].update(identifiers)
    official = _cve_records(cve_list, cves | set(by_cve))
    audit = []
    scope = defaultdict(list)
    vf_candidates = []
    for line, row in seed_rows:
        source = {
            "line": line,
            "group_id": row.get("group_id", ""),
            "row_sha256": digest(row),
        }
        if str(row.get("ecosystem", "")).lower() not in {"pypi", "pip"}:
            audit.append(source | {"status": "SEED_OUTSIDE_PYPI"})
            continue
        try:
            name = canonicalize_name(row["package_name"], validate=True)
        except (ValueError, TypeError, KeyError):
            audit.append(source | {"status": "SEED_INVALID_DISTRIBUTION"})
            continue
        direct = _identifiers(row, "cve", CVE)
        matched = set().union(
            *(by_ghsa[value] for value in _identifiers(row, "ghsa", GHSA))
        )
        identifiers = sorted(direct or matched)
        if not identifiers:
            audit.append(
                source | {"distribution": name, "status": "SEED_CVE_UNRESOLVED"}
            )
            continue
        if not direct and len(identifiers) > 1:
            audit.append(
                source
                | {
                    "distribution": name,
                    "candidate_cves": identifiers,
                    "status": "SEED_CVE_AMBIGUOUS",
                }
            )
            continue
        for cve in identifiers:
            official_row = official.get(cve)
            context = source | {"cve_id": cve, "distribution": name}
            metadata = official_row["metadata"] if official_row else {}
            if metadata.get("state") != "PUBLISHED" or not metadata.get(
                "datePublished"
            ):
                audit.append(context | {"status": "CVE_PUBLICATION_UNVERIFIED"})
                continue
            if utc(metadata["datePublished"]) >= work.cutoff or (
                metadata.get("dateUpdated")
                and utc(metadata["dateUpdated"]) >= work.cutoff
            ):
                audit.append(context | {"status": "CVE_OUTSIDE_SNAPSHOT"})
                continue
            scope[cve, name].append(source)
            for target in row.get("root_cause_functions", []):
                if (
                    isinstance(target, dict)
                    and target.get("qualified_name")
                    and target.get("file_path")
                ):
                    vf_candidates.append(
                        context
                        | {
                            "qualified_name": target["qualified_name"],
                            "file": target["file_path"],
                            "upstream_repo": row.get("repo_url"),
                            "upstream_ref": row.get("vulnerable_ref"),
                            "mapping_type": row.get("mapping_type"),
                            "status": "VF_CANDIDATE",
                        }
                    )
    rows = []
    for (cve, name), seed_refs in sorted(scope.items()):
        claims = []
        for record in by_cve[cve]:
            raw = record["raw"]
            if (
                raw.get("withdrawn")
                or not raw.get("published")
                or utc(raw["published"]) >= work.cutoff
                or (raw.get("modified") and utc(raw["modified"]) >= work.cutoff)
            ):
                continue
            for affected in raw.get("affected", []):
                package = affected.get("package", {})
                if (
                    package.get("ecosystem") != "PyPI"
                    or canonicalize_name(package.get("name", "")) != name
                ):
                    continue
                evidence = {
                    "ghsa": raw["id"],
                    "osv_path": record["path"],
                    "osv_sha256": record["sha256"],
                    "affected": affected,
                    "status": "SUPPORTED",
                }
                try:
                    _compile(affected, raw["id"])
                except (KeyError, TypeError, ValueError) as error:
                    evidence.update(status="RANGE_UNRESOLVED", reason=str(error))
                claims.append(evidence | {"claim_id": digest(evidence)})
        rows.append(
            {
                "cve_id": cve,
                "distribution": name,
                "cve_record": official[cve],
                "claims": claims,
                "seed_rows": seed_refs,
                "status": "MATCHED_CLAIM" if claims else "NO_REVIEWED_CLAIM",
            }
        )
    return rows, vf_candidates, audit


def index_artifact(distribution: str, entry: dict, cutoff) -> dict:
    filename = entry["filename"]
    if PurePosixPath(filename).name != filename or "\\" in filename:
        raise ValueError("invalid PyPI artifact name")
    if filename.endswith(".whl"):
        name, version, _, tags = parse_wheel_filename(filename)
    else:
        name, version = parse_sdist_filename(filename)
        tags = ()
    artifact_hash = entry["hashes"]["sha256"]
    uploaded = entry.get("upload-time")
    if name != distribution or not SHA256.fullmatch(artifact_hash):
        raise ValueError("distribution or SHA-256 disagrees with the index entry")
    if not uploaded or utc(uploaded) >= cutoff:
        raise ValueError("upload time absent or outside the snapshot cutoff")
    return {
        "distribution": name,
        "version": str(version),
        "filename": filename,
        "artifact_sha256": artifact_hash,
        "kind": "wheel" if tags else "sdist",
        "tags": sorted(map(str, tags)),
        "requires_python": entry.get("requires-python"),
        "upload_time": uploaded,
        "yanked": entry.get("yanked", False),
        "url": entry["url"],
    }


def capture_index(raw: RawCapture, name: str) -> tuple[Path, dict]:
    return raw.get(
        f"pypi/{name}.json",
        f"https://pypi.org/simple/{quote(name, safe='')}/",
        accept="application/vnd.pypi.simple.v1+json",
    )


def collect(
    work: Workspace,
    *,
    seed_ref: dict,
    advisory_ref: dict,
    advisory_revision: str,
    cve_ref: dict,
    fetch: bool,
    cve_provenance: dict | None = None,
    index_progress: Callable[[int, int, str], None] | None = None,
) -> dict:
    scope, candidates, audit = _seed_scope(
        work,
        work.checked(seed_ref),
        work.checked(advisory_ref),
        advisory_revision,
        work.checked(cve_ref),
    )
    raw = RawCapture(work, fetch)
    catalog = {}
    indexes = {}
    releases = []
    index_total = len({row["distribution"] for row in scope if row["claims"]})
    for row in scope:
        name, cve, claims = row["distribution"], row["cve_id"], row["claims"]
        if not claims:
            continue
        if name not in catalog:
            if index_progress is not None:
                index_progress(len(indexes) + 1, index_total, name)
            path, receipt = capture_index(raw, name)
            indexes[name] = raw.evidence(path)
            files = []
            catalog[name] = files
            if receipt["status"] != 200:
                audit.append(
                    {
                        "distribution": name,
                        "status": "INDEX_UNAVAILABLE",
                        "http_status": receipt["status"],
                    }
                )
            else:
                for entry in read_json(path)["files"]:
                    try:
                        files.append(index_artifact(name, entry, work.cutoff))
                    except (KeyError, TypeError, ValueError) as error:
                        audit.append(
                            {
                                "distribution": name,
                                "filename": entry.get("filename"),
                                "status": "INDEX_FILE_EXCLUDED",
                                "reason": str(error),
                            }
                        )
        matches = {}
        for artifact in catalog[name]:
            version = artifact["version"]
            if version not in matches:
                matches[version] = assess_version(claims, Version(version))
                status, _ = matches[version]
                if status in {"RANGE_UNRESOLVED", "RANGE_CONFLICT"}:
                    audit.append(
                        {
                            "cve_id": cve,
                            "distribution": name,
                            "version": version,
                            "status": status,
                        }
                    )
            status, matching = matches[version]
            if status == "AFFECTED":
                identifiers = [
                    claim["claim_id"]
                    for claim in claims
                    if claim["ghsa"] in matching
                    and claim["status"] == "SUPPORTED"
                    and _compile(claim["affected"], claim["ghsa"]).contains(
                        Version(version)
                    )
                ]
                releases.append(
                    artifact | {"cve_id": cve, "claim_ids": sorted(set(identifiers))}
                )
    key = lambda row: (
        row["cve_id"],
        row["distribution"],
        row["version"],
        row["filename"],
    )
    artifacts = {key(row): row for row in releases}
    if any(artifacts[key(row)] != row for row in releases):
        raise ValueError("conflicting PyPI index file identities")
    return work.seal(
        "cves",
        {
            "cve_scope.jsonl": scope,
            "vf_candidates.jsonl": candidates,
            "cve_audit.jsonl": audit,
            "affected_releases.jsonl": [artifacts[item] for item in sorted(artifacts)],
        },
        inputs={
            "seed": seed_ref,
            "reviewed_archive": advisory_ref,
            "cve_list": cve_ref,
            "pypi_indexes": indexes,
        },
        advisory_revision=advisory_revision,
        cve_provenance=cve_provenance,
        cve_package_pairs=len(scope),
        affected_files=len(artifacts),
    )


def archive_git(
    work: Workspace, repository: Path, revision: str, directory: str, output: str
) -> dict:
    if not REVISION.fullmatch(revision):
        raise ValueError("supply a full Git commit SHA")
    command = ["git", "-C", str(repository.resolve())]
    identity = subprocess.run(
        [*command, "show", "-s", "--format=%H%n%cI", revision],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.splitlines()
    if identity[0] != revision or utc(identity[1]) >= work.cutoff:
        raise ValueError(
            "Git snapshot must be the pinned commit from before the cutoff"
        )
    with TemporaryDirectory() as temporary:
        target = Path(temporary) / "snapshot.zip"
        subprocess.run(
            [
                *command,
                "archive",
                "--format=zip",
                f"--output={target}",
                revision,
                directory,
            ],
            check=True,
        )
        return work.import_file(target, output)


def main() -> None:
    arg = parser(__doc__, network=True)
    arg.add_argument(
        "--seed-file", type=Path, default=Path("data/seeds/pyshare_cve_vf_benchmark.jsonl")
    )
    advisory = arg.add_mutually_exclusive_group(required=True)
    advisory.add_argument(
        "--advisories",
        type=Path,
        help="Frozen git archive of advisories/github-reviewed",
    )
    advisory.add_argument(
        "--advisory-git", type=Path, help="Local advisory Git repository"
    )
    arg.add_argument("--advisory-revision", required=True)
    cve = arg.add_mutually_exclusive_group(required=True)
    cve.add_argument("--cve-list", type=Path, help="Frozen CVE List V5 baseline ZIP")
    cve.add_argument("--cve-git", type=Path, help="Local CVE List V5 Git repository")
    arg.add_argument("--cve-revision", help="Full CVE List commit used with --cve-git")
    arg.add_argument(
        "--cve-source-url", help="Original release URL for an imported baseline"
    )
    args = arg.parse_args()
    if args.cve_git and not args.cve_revision:
        arg.error("--cve-git requires --cve-revision")
    work = Workspace(args.work, args.protocol)
    advisory_ref = (
        work.import_file(args.advisories, "raw/seed/reviewed.zip")
        if args.advisories
        else archive_git(
            work,
            args.advisory_git,
            args.advisory_revision,
            "advisories/github-reviewed",
            "raw/seed/reviewed.zip",
        )
    )
    cve_ref = (
        work.import_file(args.cve_list, "raw/seed/cve-list.zip")
        if args.cve_list
        else archive_git(
            work, args.cve_git, args.cve_revision, "cves", "raw/seed/cve-list.zip"
        )
    )
    print_result(
        collect(
            work,
            seed_ref=work.import_file(args.seed_file, "raw/seed/cve-to-vf.jsonl"),
            advisory_ref=advisory_ref,
            advisory_revision=args.advisory_revision,
            cve_ref=cve_ref,
            fetch=args.fetch,
            cve_provenance={
                "revision": args.cve_revision,
                "url": args.cve_source_url,
                "baseline_name": args.cve_list.name if args.cve_list else None,
            },
        )
    )


if __name__ == "__main__":
    main()
