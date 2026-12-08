"""Step 9: look up a CVE, repository, package or query in the frozen evidence."""

from __future__ import annotations

from pathlib import Path

from packaging.utils import canonicalize_name
from packaging.version import Version

from .common import Workspace, jsonl, parser, print_result, read_json


def lookup(
    work: Workspace,
    *,
    cve: str | None = None,
    repo: str | None = None,
    package: str | None = None,
    query_id: str | None = None,
    version: str | None = None,
    reviews: str | None = None,
    runs: tuple[str, ...] = (),
) -> dict:
    if sum(value is not None for value in (cve, repo, package, query_id)) != 1 or (
        version is not None and not package
    ):
        raise ValueError("choose one lookup key; a version can refine a package lookup")
    package = canonicalize_name(package, validate=True) if package else None
    version = Version(version) if version else None
    claims = work.rows("cves", "cve_scope.jsonl")
    if cve:
        identifier = cve.upper()
        claims = [
            row
            for row in claims
            if row["cve_id"] == identifier
            or any(claim["ghsa"].upper() == identifier for claim in row["claims"])
        ]
    if package:
        claims = [row for row in claims if row["distribution"] == package]
    pairs = {(row["cve_id"], row["distribution"]) for row in claims}
    queries = work.rows("queries", "queries.jsonl")
    audit = work.rows("queries", "exposure_audit.jsonl")
    if repo:
        queries = [
            row
            for row in queries
            if repo.lower() in {row["repo"].lower(), row["repo_id"]}
        ]
        audit = [
            row
            for row in audit
            if repo.lower() in {row["repo"].lower(), row["repo_id"]}
        ]
    if query_id:
        queries = [row for row in queries if row["query_id"] == query_id]
        if not queries:
            raise ValueError("query ID does not belong to this capture")
    if cve or package:
        queries = [
            row
            for row in queries
            if (row["cve_id"], row["distribution"]) in pairs
            and (version is None or Version(row["version"]) == version)
        ]
    elif repo or query_id:
        pairs = {(row["cve_id"], row["distribution"]) for row in queries}
        if repo:
            pairs.update((row["cve_id"], row["distribution"]) for row in audit)
        claims = [
            row for row in claims if (row["cve_id"], row["distribution"]) in pairs
        ]
    query_ids = {row["query_id"] for row in queries}
    repos = {row["repo_id"] for row in queries}
    scopes = {row["scope_id"] for row in queries}
    profiles = [
        row
        for row in work.rows("profiles", "runtime_profiles.jsonl")
        if row["scope_id"] in scopes
        or (repo and repo.lower() in {row["repo"].lower(), row["repo_id"]})
        or (
            package
            and any(
                item["distribution"] == package
                and (version is None or Version(item["version"]) == version)
                for item in row["packages"]
            )
        )
    ]
    captures = work.rows("profiles", "profile_audit.jsonl")
    profile_audit = [
        row
        for row in captures
        if row["repo_id"] in repos
        or (repo and repo.lower() in {row["repo"].lower(), row["repo_id"]})
    ]
    outcomes = {}
    labels = []
    queried = work.stage_ref("queries")
    if reviews:
        if work.manifest(reviews)["inputs"]["queries"] != queried:
            raise ValueError("labels belong to a different query cohort")
        labels = [
            row
            for row in work.rows(reviews, "labels.jsonl")
            if row["query_id"] in query_ids
        ]
    for run in runs:
        if work.manifest(run)["inputs"]["queries"] != queried:
            raise ValueError("run results belong to a different query cohort")
        outcomes[run] = [
            row
            for row in work.rows(run, "results.jsonl")
            if row["query_id"] in query_ids
        ]
    return {
        "claims": claims,
        "affected_releases": [
            row
            for row in work.rows("cves", "affected_releases.jsonl")
            if (row["cve_id"], row["distribution"]) in pairs
            and (version is None or Version(row["version"]) == version)
        ],
        "profiles": profiles,
        "profile_audit": profile_audit,
        "exposures": [
            row
            for row in work.rows("queries", "exposures.jsonl")
            if row["query_id"] in query_ids
        ],
        "exposure_audit": [
            row
            for row in audit
            if (row["cve_id"], row["distribution"]) in pairs
            and (version is None or Version(row["version"]) == version)
            and (not query_id or row.get("scope_id") in scopes)
        ],
        "queries": queries,
        "labels": labels,
        "results": outcomes,
        "shared_artifacts": [
            row
            for row in work.rows("queries", "share_inventory.jsonl")
            if row["distribution"] == package
            and (version is None or Version(row["version"]) == version)
        ],
    }


def verify(work: Workspace) -> dict:
    visited = {}

    def walk(value):
        if isinstance(value, dict):
            if value.keys() == {"path", "sha256"}:
                name = value["path"]
                if name in visited:
                    if visited[name] != value["sha256"]:
                        raise ValueError(f"conflicting evidence hashes: {name}")
                    return
                path = work.checked(value)
                visited[name] = value["sha256"]
                if name.startswith("raw/") and not name.endswith(".receipt.json"):
                    return
                if name.endswith(".json"):
                    walk(read_json(path))
                elif name.endswith(".jsonl"):
                    for row in jsonl(path):
                        walk(row)
            else:
                for item in value.values():
                    walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    stages = []
    manifests = list(work.root.glob("*/manifest.json"))
    for stage in ("downstream-eda", "downstream-eda-filtered"):
        discovery = work.path(f"{stage}/discovery/manifest.json")
        if discovery.is_file():
            manifests.append(discovery)
    for path in sorted(manifests):
        name = path.parent.relative_to(work.root).as_posix()
        walk(work.manifest(name))
        stages.append(name)
    if not stages:
        raise ValueError("workspace contains no frozen stages")
    return {"verified_stages": stages, "verified_files": len(visited)}


def main() -> None:
    arg = parser(__doc__)
    key = arg.add_mutually_exclusive_group(required=True)
    key.add_argument("--cve", help="CVE ID or GHSA alias")
    key.add_argument("--repo", help="GitHub owner/name or repository ID")
    key.add_argument("--package", help="PyPI distribution")
    key.add_argument("--query-id")
    key.add_argument(
        "--verify", action="store_true", help="Verify hashes in the evidence bundle"
    )
    arg.add_argument("--version")
    arg.add_argument("--reviews")
    arg.add_argument("--run", action="append", default=[])
    args = arg.parse_args()
    if not Path(args.work, "protocol.json").is_file():
        arg.error("workspace has no locked protocol")
    work = Workspace(args.work, args.protocol)
    print_result(
        verify(work)
        if args.verify
        else lookup(
            work,
            cve=args.cve,
            repo=args.repo,
            package=args.package,
            query_id=args.query_id,
            version=args.version,
            reviews=args.reviews,
            runs=tuple(args.run),
        )
    )


if __name__ == "__main__":
    main()
