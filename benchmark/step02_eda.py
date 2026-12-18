"""Explore GitHub repositories discovered from the frozen CVE package list."""

from __future__ import annotations

import argparse
import json
import math
import os
from collections import Counter
from datetime import datetime, timedelta
from itertools import chain
from pathlib import Path, PurePosixPath
from statistics import median
from urllib.parse import quote

from packaging.utils import canonicalize_name
from requests import HTTPError

from . import step02_downstream
from .collection import DEFAULT_WORK
from .common import (
    EvidenceError,
    RawCapture,
    Workspace,
    digest,
    json_bytes,
    rank,
    read_json,
    utc,
    write_once,
)
from .step01_cves import REVISION

LEGACY_STAGE = "downstream-eda"
STAGE = "downstream-eda-filtered"
DISCOVERY = f"{STAGE}/discovery"
CACHE = f"github/{STAGE}"
SEARCH_URL = "https://api.github.com/search/repositories"
SEARCH_LIMIT = 1000
SEARCH_TERM_LIMIT = 256
DISCOVERY_KEYS = (
    "source",
    "readme_evidence_terms",
    "repository_scope",
    "activity_window_days",
    "search_created_from",
    "search_page",
    "screen_limit",
    "screen_limit_cap",
    "repo_target",
)


def eda_plan(work: Workspace) -> dict:
    """Build a new Discovery plan from the workspace protocol's `discovery` block.

    Every value that shapes the frame lives in the locked protocol, so its hash
    identifies the plan. Replays read the plan saved beside the capture instead.
    """
    config = work.config.get("discovery")
    missing = [key for key in DISCOVERY_KEYS if key not in (config or {})]
    if missing:
        raise EvidenceError(
            "protocol.json lacks discovery settings: " + ", ".join(missing)
        )
    window = config["activity_window_days"]
    if not isinstance(window, int) or window < 1:
        raise ValueError("activity_window_days must be a positive integer")
    since = work.cutoff - timedelta(days=window)
    return {
        "discovery": config["source"],
        "commit_since": since.date().isoformat(),
        "cutoff": work.config["cutoff"],
        "seed": work.seed,
        "query_template": "{evidence} " + config["repository_scope"],
        "readme_evidence_terms": list(config["readme_evidence_terms"]),
        "search_created_from": config["search_created_from"],
        "search_page": dict(config["search_page"]),
        "screen_limit": config["screen_limit"],
        "repo_target": config["repo_target"],
        "screen_limit_cap": config["screen_limit_cap"],
    }


def cve_inputs(work: Workspace) -> dict:
    snapshot = work.manifest("cves")
    manifest = work.ref(work.path("cves/manifest.json"))
    inputs = {"cves": manifest}
    detached = work.path("cves/manifest.sha256")
    if detached.is_file():
        if detached.read_text(encoding="ascii").split() != [
            manifest["sha256"],
            "manifest.json",
        ]:
            raise EvidenceError(
                "Step 1 manifest SHA-256 does not match cves/manifest.sha256"
            )
        inputs["cves_sha256"] = work.ref(detached)
    for artifact in snapshot["outputs"].values():
        work.checked(artifact)
    return inputs


def repository_queries(package: str, plan: dict) -> list[str]:
    template = plan["query_template"]
    since = plan["commit_since"]
    if "readme_evidence_terms" not in plan:
        return [template.format(package=package, since=since)]
    terms = [
        f'"{term.format(package=package)}"' for term in plan["readme_evidence_terms"]
    ]
    combined = f"({' OR '.join(terms)})"
    expressions = [combined] if len(combined) <= SEARCH_TERM_LIMIT else terms
    return [
        template.format(evidence=expression, since=since) for expression in expressions
    ]


def search_pages(
    raw: RawCapture,
    package: str,
    start: datetime,
    end: datetime,
    interval: float,
    *,
    base_query: str,
    cache: str,
    page_spec: dict,
):
    query = f"{base_query} created:{start:%Y-%m-%dT%H:%M:%SZ}..{end - timedelta(seconds=1):%Y-%m-%dT%H:%M:%SZ}"
    page_size = page_spec["per_page"]
    expected = 0
    first_count = None
    for page in range(1, math.ceil(SEARCH_LIMIT / page_size) + 1):
        params = page_spec | {"q": query, "page": page}
        path, receipt = raw.get(
            f"{cache}/search/{digest(params)}.json",
            SEARCH_URL,
            params=params,
            min_interval=interval,
        )
        audit = {
            "package": package,
            "query": query,
            "page": page,
            "http_status": receipt["status"],
            "receipt": raw.evidence(path),
        }
        if receipt["status"] != 200:
            yield audit | {"status": "INDEX_UNAVAILABLE"}, []
            return
        data = read_json(path)
        items = data["items"]
        count = data["total_count"]
        incomplete = data["incomplete_results"]
        audit.update(
            total_count=count, returned_repos=len(items), incomplete_results=incomplete
        )
        half = int((end - start).total_seconds()) // 2
        if count >= SEARCH_LIMIT and half:
            yield audit | {"status": "SHARD_SPLIT"}, []
            middle = start + timedelta(seconds=half)
            for low, high in ((start, middle), (middle, end)):
                yield from search_pages(
                    raw,
                    package,
                    low,
                    high,
                    interval,
                    base_query=base_query,
                    cache=cache,
                    page_spec=page_spec,
                )
            return

        if first_count is None:
            first_count = count
        expected = max(expected, min(count, SEARCH_LIMIT))
        offset = (page - 1) * page_size
        if incomplete:
            status = "INDEX_INCOMPLETE"
        elif count >= SEARCH_LIMIT:
            status = "SEARCH_CAP"
        elif len(items) < min(page_size, expected - offset):
            status = "SHORT_PAGE"
        elif count != first_count:
            status = "INDEX_CHANGED"
        else:
            status = "CAPTURED"
        yield audit | {"status": status}, items
        if page * page_size >= expected:
            return


def discover(
    raw: RawCapture,
    packages: list[str],
    start: datetime,
    end: datetime,
    *,
    plan: dict,
    cache: str,
) -> tuple[list[dict], list[dict]]:
    by_repo = {}
    queries = []
    valid_rows = 0
    interval = 2.1 if os.environ.get("GITHUB_TOKEN") else 6.1
    for number, package in enumerate(packages, start=1):
        if number == 1:
            print(
                f"Step 2 EDA   Search {number}/{len(packages)}   {package}", flush=True
            )
        pages = chain.from_iterable(
            search_pages(
                raw,
                package,
                start,
                end,
                interval,
                base_query=query,
                cache=cache,
                page_spec=plan["search_page"],
            )
            for query in repository_queries(package, plan)
        )
        for package_pages, (audit, items) in enumerate(pages, start=1):
            queries.append(audit)
            for item in items:
                repo_id, name = str(item["id"]), item["full_name"]
                if not repo_id.isdecimal() or not step02_downstream.REPO_NAME.fullmatch(
                    name
                ):
                    continue
                if item.get("fork"):
                    continue
                valid_rows += 1
                row = by_repo.setdefault(
                    repo_id,
                    {"repo_id": repo_id, "repo": name, "package_keywords": set()},
                )
                row["package_keywords"].add(package)
            duplicate_rows = valid_rows - len(by_repo)
            duplicate_rate = duplicate_rows / valid_rows if valid_rows else 0.0
            query_status = audit["status"]
            if "total_count" in audit:
                query_status += f" ({audit['total_count']:,} matches in this range)"
            print(
                f"[{datetime.now():%H:%M:%S}] Step 2 EDA   Search "
                f"{number}/{len(packages)}   {package} | "
                f"{query_status} | "
                f"pages {len(queries):,} ({package_pages:,} for keyword) | "
                f"valid rows {valid_rows:,} | unique repos {len(by_repo):,} | "
                f"duplicates {duplicate_rows:,} ({duplicate_rate:.1%})",
                flush=True,
            )
    candidates = []
    for repo_id, row in by_repo.items():
        candidates.append(
            row
            | {
                "package_keywords": sorted(row["package_keywords"]),
                "rank_hash": rank(raw.workspace.seed, "repo", repo_id)[0],
            }
        )
    candidates.sort(key=lambda row: (row["rank_hash"], row["repo_id"]))
    return candidates, queries


def _commit_identity(commit: dict, name: str) -> tuple[str, str, datetime]:
    sha, tree = commit["sha"], commit["commit"]["tree"]["sha"]
    if not REVISION.fullmatch(sha) or not REVISION.fullmatch(tree):
        raise EvidenceError(f"GitHub commit identity mismatch: {name}")
    return sha, tree, utc(commit["commit"]["committer"]["date"])


def screen_snapshot(
    raw: RawCapture, row: dict, since: datetime, cutoff: datetime, *, cache: str
) -> dict:
    """Pin the default branch at the last commit observed before the cutoff.

    A head committed at or after the cutoff is replaced by the newest commit the
    commits API lists with `until=cutoff`. The API orders by history, not by
    first parent, so the row records which route produced the revision.
    """
    if "status" in row:
        return row
    created = row.get("repository_created_at")
    if created and utc(created) >= cutoff:
        return row | {"status": "CREATED_AFTER_CUTOFF"}
    if row["archived"]:
        return row | {"status": "REPO_ARCHIVED"}
    branch = row["default_branch"]
    if not branch:
        return row | {"status": "NO_DEFAULT_BRANCH"}
    name, repo_id = row["repo"], row["repo_id"]
    path, status, receipt = step02_downstream.repository_api(
        raw,
        name,
        f"heads/{repo_id}.json",
        f"branches/{quote(branch, safe='')}",
        cache=cache,
    )
    row.update(branch_capture=receipt)
    if status != 200:
        return row | {"status": "DEFAULT_BRANCH_UNAVAILABLE"}
    head = read_json(path)
    if head["name"] != branch:
        raise EvidenceError(f"GitHub branch snapshot identity mismatch: {name}")
    sha, tree, commit_date = _commit_identity(head["commit"], name)
    row.update(head_sha=sha, head_commit_date=commit_date.isoformat())
    revision_source = "head_before_cutoff"
    if commit_date >= cutoff:
        path, status, receipt = step02_downstream.repository_api(
            raw,
            name,
            f"history/{repo_id}.json",
            "commits",
            {
                "sha": branch,
                "until": f"{cutoff:%Y-%m-%dT%H:%M:%SZ}",
                "per_page": 1,
            },
            cache=cache,
        )
        row.update(history_capture=receipt)
        commits = read_json(path) if status == 200 else []
        if not commits:
            return row | {"status": "NO_COMMIT_BEFORE_CUTOFF"}
        sha, tree, commit_date = _commit_identity(commits[0], name)
        if commit_date >= cutoff:
            return row | {"status": "REVISION_BEFORE_CUTOFF_UNVERIFIED"}
        revision_source = "history_walk"
    row.update(
        commit_sha=sha,
        tree_sha=tree,
        commit_date=commit_date.isoformat(),
        revision_source=revision_source,
    )
    if commit_date < since:
        return row | {"status": "STALE_DEFAULT_BRANCH"}
    return step02_downstream.screen_tree(raw, row, tree, cache=cache)


def screen_repositories(
    raw: RawCapture, candidates: list[dict], plan: dict, *, cache: str
) -> list[dict]:
    limit = plan["screen_limit"]
    since = utc(f"{plan['commit_since']}T00:00:00Z")
    cutoff = utc(plan["cutoff"])
    screening = []
    total = min(len(candidates), limit)
    for number, candidate in enumerate(candidates[:limit], start=1):
        if number == 1 or number % 25 == 0:
            print(
                f"Step 2 EDA   Screen {number}/{total}   {candidate['repo']}",
                flush=True,
            )
        metadata, receipt = step02_downstream.repository(
            raw, candidate["repo"], cache=cache
        )
        row = step02_downstream.screen_metadata(candidate["repo_id"], metadata, receipt)
        row.update(
            candidate_name=candidate["repo"],
            package_keywords=candidate["package_keywords"],
            screen_rank=number,
            rank_hash=candidate["rank_hash"],
            repository_size_kib=metadata.get("size") if metadata else None,
            repository_created_at=metadata.get("created_at") if metadata else None,
        )
        row = screen_snapshot(raw, row, since, cutoff, cache=cache)
        if source := row.get("source_capture"):
            receipt = read_json(raw.workspace.checked(source))
            if receipt["status"] == 200:
                row["source_archive_bytes"] = (
                    raw.workspace.path(receipt["artifact"]["path"]).stat().st_size
                )
        screening.append(row)
    return screening


def distribution(values) -> dict:
    ordered = sorted(values)
    if not ordered:
        return {"count": 0}
    return {
        "count": len(ordered),
        "min": ordered[0],
        "median": median(ordered),
        "p90": ordered[math.ceil(0.9 * len(ordered)) - 1],
        "max": ordered[-1],
    }


def manifest_type(path: str) -> str:
    name = PurePosixPath(path).name.lower()
    if name.startswith("requirements"):
        return "requirements"
    if name.startswith("pylock"):
        return "pylock.toml"
    return name


def screening_summary(rows: list[dict], frame_size: int, plan: dict) -> dict:
    statuses = Counter(row["status"] for row in rows)
    eligible = [row for row in rows if row["status"] == "ELIGIBLE_PROJECT"]
    screened = len(rows)
    rate = len(eligible) / screened if screened else None
    lower = 0.0
    if rate:
        z = 1.6448536269514722  # One-sided 95% Wilson lower bound.
        z_squared = z**2
        error = z * math.sqrt(
            (rate * (1 - rate) + z_squared / (4 * screened)) / screened
        )
        lower = (rate + z_squared / (2 * screened) - error) / (1 + z_squared / screened)
    target = plan["repo_target"]
    cap = plan["screen_limit_cap"]
    estimate = max(screened, math.ceil(target / lower)) if lower else None
    return {
        "screened_repos": screened,
        "eligible_repos": len(eligible),
        "eligibility_rate": rate,
        "status_counts": dict(statuses),
        "manifest_type_repo_counts": dict(
            Counter(
                kind
                for row in eligible
                for kind in {manifest_type(path) for path in row["manifests"]}
            )
        ),
        "python_files_in_eligible_repos": distribution(
            row["python_files_detected"] for row in eligible
        ),
        "github_repository_size_kib": distribution(
            row["repository_size_kib"]
            for row in rows
            if row["repository_size_kib"] is not None
        ),
        "tree_fallback_archive_bytes": distribution(
            row["source_archive_bytes"] for row in rows if "source_archive_bytes" in row
        ),
        "screening_budget": {
            "repo_target": target,
            "screen_limit_cap": cap,
            "wilson_95_one_sided_lower": lower if screened else None,
            "estimated_screen_limit": estimate,
            "recommended_screen_limit": min(estimate, cap, frame_size)
            if estimate
            else None,
        },
    }


def stage_digest(work: Workspace, stage: str) -> dict:
    reference = work.stage_ref(stage)
    write_once(
        work.path(f"{stage}/manifest.sha256"),
        f"{reference['sha256']}  manifest.json\n".encode("ascii"),
    )
    return reference


def collect(
    work: Workspace,
    *,
    fetch: bool,
    discovery_only: bool = False,
    legacy_search: bool = False,
) -> dict:
    inputs = cve_inputs(work)
    previous_protocol = work.path(f"{LEGACY_STAGE}/protocol.json")
    filtered_protocol = work.path(f"{STAGE}/protocol.json")
    use_legacy = legacy_search or (
        not fetch and previous_protocol.is_file() and not filtered_protocol.is_file()
    )
    if use_legacy:
        stage = LEGACY_STAGE
        discovery_stage = f"{stage}/discovery"
        cache = f"github/{stage}"
    else:
        stage, discovery_stage, cache = STAGE, DISCOVERY, CACHE
    protocol = work.path(f"{stage}/protocol.json")
    if protocol.is_file():
        # Replay: the saved plan is the frozen record of the capture.
        plan = read_json(protocol)
        created_before = plan.pop("search_created_before")
    elif use_legacy:
        raise EvidenceError(
            "the README keyword search is kept for replay only; "
            "start a new capture with the filtered discovery"
        )
    else:
        plan = eda_plan(work)
        # Reuse an earlier capture's creation bound for comparability, but
        # never let the frame include repositories created after the cutoff.
        created_before = plan["cutoff"]
        if previous_protocol.is_file():
            inherited = read_json(previous_protocol)["search_created_before"]
            created_before = min(inherited, created_before, key=utc)
    if utc(plan["cutoff"]) != work.cutoff or plan["seed"] != work.seed:
        raise EvidenceError(
            "Step 1 cutoff or seed does not match the downstream EDA protocol"
        )
    start, end = utc(plan["search_created_from"]), utc(created_before)
    if start >= end:
        raise EvidenceError(
            "GitHub repository creation window must have ordered UTC bounds"
        )
    write_once(protocol, json_bytes(plan | {"search_created_before": created_before}))
    inputs["eda_protocol"] = work.ref(protocol)
    raw = RawCapture(work, fetch)
    packages = sorted(
        {
            canonicalize_name(row["distribution"], validate=True)
            for row in work.iter_rows("cves", "cve_scope.jsonl")
            if row["claims"]
        }
    )
    candidates, queries = discover(raw, packages, start, end, plan=plan, cache=cache)
    keyword_counts = dict.fromkeys(packages, 0)
    for row in candidates:
        for package in row["package_keywords"]:
            keyword_counts[package] += 1
    coverage_exceptions = {
        "INDEX_UNAVAILABLE",
        "INDEX_INCOMPLETE",
        "SEARCH_CAP",
        "SHORT_PAGE",
        "INDEX_CHANGED",
    }
    report = {
        "cve_manifest_sha256": inputs["cves"]["sha256"],
        "package_keywords": len(packages),
        "search_created_before": created_before,
        "search_window_exceeds_cutoff": end > work.cutoff,
        "search_pages": len(queries),
        "search_status_counts": dict(Counter(row["status"] for row in queries)),
        "keywords_with_coverage_exceptions": sorted(
            {row["package"] for row in queries if row["status"] in coverage_exceptions}
        ),
        "returned_rows_in_frame": sum(
            row.get("returned_repos", 0)
            for row in queries
            if row["status"] != "SHARD_SPLIT"
        ),
        "unique_repos_by_keyword": keyword_counts,
        "repo_keyword_matches": sum(keyword_counts.values()),
        "repos_matching_multiple_keywords": sum(
            len(row["package_keywords"]) > 1 for row in candidates
        ),
        "commit_since": plan["commit_since"],
        "candidate_repos": len(candidates),
    }
    discovery = work.seal(
        discovery_stage,
        {
            "report.json": report,
            "search_queries.jsonl": queries,
            "repo_candidates.jsonl": candidates,
        },
        inputs=inputs,
    )
    discovery_ref = stage_digest(work, discovery_stage)
    if discovery_only:
        return discovery
    rows = screen_repositories(raw, candidates, plan, cache=cache)
    manifest = work.seal(
        stage,
        {
            "report.json": report | screening_summary(rows, len(candidates), plan),
            "repo_screening.jsonl": rows,
        },
        inputs=inputs | {"discovery": discovery_ref},
    )
    stage_digest(work, stage)
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, default=DEFAULT_WORK)
    parser.add_argument(
        "--offline", action="store_true", help="Replay existing capture receipts"
    )
    parser.add_argument(
        "--discovery-only",
        action="store_true",
        help="Collect search results and stop before screening",
    )
    parser.add_argument(
        "--legacy-search",
        action="store_true",
        help="Use the original README keyword search",
    )
    args = parser.parse_args()
    if not all(
        (args.work / name).is_file() for name in ("protocol.json", "cves/manifest.json")
    ):
        parser.error(
            f"complete Step 1 in {args.work} before running the downstream EDA"
        )
    work = Workspace(args.work)
    try:
        manifest = collect(
            work,
            fetch=not args.offline,
            discovery_only=args.discovery_only,
            legacy_search=args.legacy_search,
        )
    except HTTPError as error:
        if error.response is None or error.response.status_code not in {403, 429}:
            raise
        parser.exit(
            1,
            f"GitHub returned HTTP {error.response.status_code}. "
            "Check GITHUB_TOKEN or wait for the API limit to reset, then rerun. "
            "Completed receipts are retained.\n",
        )
    manifest_hash = work.stage_ref(manifest["stage"])["sha256"]
    output = work.path(manifest["stage"])
    report = read_json(work.checked(manifest["outputs"]["report.json"]))
    print(
        json.dumps(
            report | {"output": str(output), "manifest_sha256": manifest_hash}, indent=2
        )
    )


if __name__ == "__main__":
    main()
