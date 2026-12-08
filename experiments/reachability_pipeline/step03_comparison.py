"""Step 3: compare candidate discovery from package indexes and repository search."""

from __future__ import annotations

import csv
from collections import defaultdict, deque
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import quote, urlsplit

from packaging.utils import canonicalize_name
from packaging.version import Version

from .common import (
    RawCapture,
    Workspace,
    digest,
    jsonl,
    parser,
    print_result,
    rank,
    read_json,
    utc,
)
from .step02_downstream import REPO_NAME, capture_source, repository, screen


def reverse_index(
    work: Workspace, raw: RawCapture, packages: set[str], budget: int
) -> tuple[list, list, list]:
    candidates, receipts = [], []
    pending = (
        deque(
            (name, 1)
            for name in sorted(
                packages, key=lambda item: rank(work.seed, "reverse-package", item)
            )
        )
        if budget
        else deque()
    )
    previous = defaultdict(set)
    for _ in range(budget):
        if not pending:
            break
        name, page = pending.popleft()
        path, receipt = raw.get(
            f"ecosystems/{name}/{page}.json",
            f"https://repos.ecosyste.ms/api/v1/usage/pypi/{quote(name, safe='')}/dependent_repositories",
            params={"page": page},
        )
        evidence = raw.evidence(path)
        status = "CAPTURED" if receipt["status"] == 200 else "INDEX_UNAVAILABLE"
        sha256 = receipt["artifact"]["sha256"]
        if receipt["status"] == 200:
            entries = read_json(path)
            if not isinstance(entries, list):
                raise ValueError(
                    "expected a list of ecosyste.ms dependent repositories"
                )
            if sha256 in previous[name]:
                status = "REPEATED_PAGE"
            elif entries:
                pending.append((name, page + 1))
                for item in entries:
                    repo = item.get("full_name", "")
                    host = item.get("host") or {}
                    url = item.get("html_url") or item.get("url") or ""
                    github_host = (
                        host.get("name", "").lower() == "github"
                        if isinstance(host, dict)
                        else host.lower() == "github"
                    )
                    if REPO_NAME.fullmatch(repo) and (
                        github_host or urlsplit(url).hostname == "github.com"
                    ):
                        candidates.append(
                            {
                                "source": "reverse_index",
                                "repo": repo,
                                "distribution": name,
                                "receipt": evidence,
                            }
                        )
            else:
                status = "EMPTY_PAGE"
        previous[name].add(sha256)
        receipts.append(
            {
                "source": "reverse_index",
                "distribution": name,
                "page": page,
                "status": status,
                "receipt": evidence,
            }
        )
    return (
        candidates,
        receipts,
        [{"distribution": name, "next_page": page} for name, page in pending],
    )


def github_search(
    work: Workspace, raw: RawCapture, budget: int
) -> tuple[list, list, list]:
    candidates, receipts = [], []
    pending = (
        deque([(datetime(1970, 1, 1, tzinfo=UTC), work.cutoff, 1)])
        if budget
        else deque()
    )
    base = f"language:Python is:public pushed:>={work.start.date().isoformat()}"
    for _ in range(budget):
        if not pending:
            break
        start, end, page = pending.popleft()
        query = f"{base} created:{start:%Y-%m-%dT%H:%M:%SZ}..{(end - timedelta(seconds=1)):%Y-%m-%dT%H:%M:%SZ}"
        path, receipt = raw.get(
            f"github/search/{digest(query)}/{page}.json",
            "https://api.github.com/search/repositories",
            params={
                "q": query,
                "per_page": 100,
                "page": page,
                "sort": "updated",
                "order": "asc",
            },
        )
        evidence = raw.evidence(path)
        status = "INDEX_UNAVAILABLE"
        if receipt["status"] == 200:
            data = read_json(path)
            count = data["total_count"]
            if count >= 1000 or data["incomplete_results"]:
                half = int((end - start).total_seconds()) // 2
                if half:
                    middle = start + timedelta(seconds=half)
                    pending.extend([(start, middle, 1), (middle, end, 1)])
                    status = "SHARD_SPLIT"
                else:
                    status = "SHARD_INCOMPLETE"
            else:
                status = "CAPTURED"
                candidates.extend(
                    {
                        "source": "github_search",
                        "repo": item["full_name"],
                        "receipt": evidence,
                    }
                    for item in data["items"]
                    if REPO_NAME.fullmatch(item["full_name"]) and not item["fork"]
                )
                if count > page * 100 and data["items"]:
                    pending.append((start, end, page + 1))
                elif count > page * 100:
                    status = "SHARD_INCOMPLETE"
        receipts.append(
            {
                "source": "github_search",
                "query": query,
                "page": page,
                "status": status,
                "receipt": evidence,
            }
        )
    return (
        candidates,
        receipts,
        [
            {"created_from": a.isoformat(), "created_to": b.isoformat(), "next_page": p}
            for a, b, p in pending
        ],
    )


def deps_dev_export(
    work: Workspace, file: Path, snapshot: str, affected: set[tuple]
) -> tuple[list, dict]:
    if utc(snapshot) >= work.cutoff:
        raise ValueError("deps.dev SnapshotAt must be before the protocol cutoff")
    artifact = work.import_file(file, "raw/seed/deps-dev-export.jsonl")
    rows = []
    for record in jsonl(work.checked(artifact)):
        dep = record["Dependency"]
        if (
            record["System"] != "PYPI"
            or dep["System"] != "PYPI"
            or utc(record["SnapshotAt"]) != utc(snapshot)
        ):
            raise ValueError("deps.dev export must use one pinned PyPI snapshot")
        name, version = (
            canonicalize_name(dep["Name"], validate=True),
            Version(dep["Version"]),
        )
        if (name, version) not in affected:
            continue
        for source in record.get("relatedProjects", []):
            repo = source["projectKey"]["id"].removeprefix("github.com/")
            if (
                source["relationType"] == "SOURCE_REPO"
                and source["projectKey"]["id"].startswith("github.com/")
                and REPO_NAME.fullmatch(repo)
            ):
                rows.append(
                    {
                        "source": "deps_dev",
                        "repo": repo,
                        "distribution": name,
                        "indexed_dependency_version": str(version),
                        "minimum_depth": record["MinimumDepth"],
                        "downstream_distribution": record["Name"],
                        "downstream_release": record["Version"],
                        "relation_provenance": source.get("relationProvenance"),
                    }
                )
    return rows, artifact


def alfadel_catalog(work: Workspace, source: Path) -> tuple[list, dict]:
    artifact = work.import_file(source, "raw/seed/alfadel-python-projects.csv")
    rows = []
    with work.checked(artifact).open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.reader(stream)
        next(reader, None)
        for line, values in enumerate(reader, start=2):
            value = values[0].strip() if values else ""
            if not value:
                continue
            url = urlsplit(value)
            repo = (
                (url.path if url.hostname == "github.com" else value)
                .strip("/")
                .removesuffix(".git")
            )
            if not REPO_NAME.fullmatch(repo):
                raise ValueError(
                    f"unexpected repo in the Alfadel catalog at line {line}"
                )
            rows.append({"source": "alfadel", "repo": repo, "catalog_line": line})
    return rows, artifact


def _ordered(work: Workspace, candidates: list[dict], method: str):
    grouped = defaultdict(set)
    for item in candidates:
        if item["source"] == method:
            grouped[item.get("distribution", "")].add(item["repo"].lower())
    order = lambda identifier: rank(work.seed, method, identifier)
    buckets = deque(
        deque(sorted(grouped[key], key=order)) for key in sorted(grouped, key=order)
    )
    emitted = set()
    while buckets:
        bucket = buckets.popleft()
        repo = bucket.popleft()
        if bucket:
            buckets.append(bucket)
        if repo not in emitted:
            emitted.add(repo)
            yield repo


def collect(
    work: Workspace,
    *,
    fetch: bool,
    reverse_pages: int,
    github_pages: int,
    screen_limit: int,
    deps_dev: Path | None = None,
    deps_snapshot: str | None = None,
    alfadel: Path | None = None,
) -> dict:
    if (
        min(reverse_pages, github_pages) < 0
        or screen_limit < 1
        or (deps_dev is None) != (deps_snapshot is None)
    ):
        raise ValueError(
            "invalid comparison capture budgets or missing deps.dev export timestamp"
        )
    if "branch_heads.jsonl" not in work.manifest("downstream")["outputs"]:
        raise ValueError("comparison capture requires a workspace with frozen activity heads")
    scope = work.rows("cves", "cve_scope.jsonl")
    affected = {
        (row["distribution"], Version(row["version"]))
        for row in work.rows("cves", "affected_releases.jsonl")
    }
    packages = {row["distribution"] for row in scope if row["claims"]}
    raw = RawCapture(work, fetch)
    candidates, receipts, reverse_pending = reverse_index(
        work, raw, packages, reverse_pages
    )
    search, search_receipts, github_pending = github_search(work, raw, github_pages)
    candidates.extend(search)
    receipts.extend(search_receipts)
    export = None
    if deps_dev:
        extra, export = deps_dev_export(work, deps_dev, deps_snapshot, affected)
        candidates.extend(extra)
    historical = None
    if alfadel:
        extra, historical = alfadel_catalog(work, alfadel)
        candidates.extend(extra)
    downstream = work.rows("downstream", "projects.jsonl")
    development = {row["repo_id"] for row in downstream if row["cohort"] == "dev"}
    pending = []
    for method in sorted({row["source"] for row in candidates}):
        for index, name in enumerate(_ordered(work, candidates, method), start=1):
            if index > screen_limit:
                break
            metadata, evidence = repository(raw, name)
            pending.append((method, index, name, metadata, evidence))
    ids = {str(metadata["id"]) for _, _, _, metadata, _ in pending if metadata}
    heads = {
        (row["repo_id"], row["branch"]): row
        for row in work.iter_rows("downstream", "branch_heads.jsonl")
        if row["repo_id"] in ids
    }
    audit, projects = [], []
    used = defaultdict(set)
    count = defaultdict(int)
    for method, position, name, metadata, evidence in pending:
        if count[method] >= work.config["repo_limit"]:
            continue
        base = {
            "cohort": method,
            "screen_rank": position,
            "discovered_as": name,
            "metadata_capture": evidence,
        }
        if not metadata:
            audit.append(base | {"status": "REPO_UNAVAILABLE"})
            continue
        repo_id = str(metadata["id"])
        if repo_id in used[method]:
            continue
        used[method].add(repo_id)
        if repo_id in development:
            audit.append(base | {"repo_id": repo_id, "status": "DEVELOPMENT_PROJECT"})
            continue
        head = heads.get((repo_id, f"refs/heads/{metadata.get('default_branch')}"))
        row = screen(raw, repo_id, metadata, evidence, head) | base
        if row["status"] == "NO_OBSERVED_DEFAULT_BRANCH_HEAD":
            row["status"] = "OUTSIDE_ACTIVITY_FRAME"
        if row["status"] == "ELIGIBLE_PROJECT":
            count[method] += 1
            row = capture_source(raw, row) | {"sample_rank": count[method]}
            projects.append(row)
        audit.append(row)
    return work.seal(
        "comparison",
        {
            "candidates.jsonl": candidates,
            "capture_audit.jsonl": receipts,
            "repo_screening.jsonl": audit,
            "projects.jsonl": projects,
            "pending_pages.json": {
                "reverse_index": reverse_pending,
                "github_search": github_pending,
            },
        },
        inputs={
            "cves": work.stage_ref("cves"),
            "downstream": work.stage_ref("downstream"),
            "deps_dev_export": export,
            "alfadel_catalog": historical,
        },
        reverse_page_budget=reverse_pages,
        github_page_budget=github_pages,
        screen_limit=screen_limit,
        deps_dev_snapshot=deps_snapshot,
        selected=dict(count),
    )


def main() -> None:
    arg = parser(__doc__, network=True)
    arg.add_argument("--reverse-pages", type=int, default=0)
    arg.add_argument("--github-pages", type=int, default=0)
    arg.add_argument("--screen-limit", required=True, type=int)
    arg.add_argument("--deps-dev", type=Path)
    arg.add_argument("--deps-dev-snapshot")
    arg.add_argument(
        "--alfadel",
        type=Path,
        help="Pinned python-projects-dataset.csv for a historical comparison",
    )
    args = arg.parse_args()
    print_result(
        collect(
            Workspace(args.work, args.protocol),
            fetch=args.fetch,
            reverse_pages=args.reverse_pages,
            github_pages=args.github_pages,
            screen_limit=args.screen_limit,
            deps_dev=args.deps_dev,
            deps_snapshot=args.deps_dev_snapshot,
            alfadel=args.alfadel,
        )
    )


if __name__ == "__main__":
    main()
