"""Step 4: screen discovered repositories, pin them before the cutoff, freeze the cohort.

Input is the frozen Step 3 discovery: every (CVE, repository) candidate at a
match level listed in `screen.levels`. Each repository is
screened once, in `rank(seed, "repo", repo_id)` order:

1. Public, not a fork, ID unchanged, not archived, below `max_repo_size_mib`.
2. Revision pinned on the default branch before the cutoff, with at least one
   commit in `[cutoff - activity_window_days, cutoff)`, and a Python manifest
   next to runtime source (the Step 2 screening rules).
3. Every matched manifest is re-read at that revision and compared again with
   the CVE's affected versions. Only matches that still hold continue.
4. The source archive at the revision is captured and scanned for a web
   framework entry point (`screen.web_patterns`). Repositories without one are
   `OUT_OF_SCOPE_APP_TYPE`.

Repositories that pass form the cohort. The first `dev_repos` in
`rank(seed, "dev", repo_id)` order become the development cohort; the rest are
the primary cohort `cve_discovery`. The `downstream` stage has the same project
fields as the earlier cohort builders, so Step 5 onward reads it unchanged.
"""

from __future__ import annotations

import json
import re
import tarfile
from collections import Counter, defaultdict
from datetime import timedelta
from pathlib import PurePosixPath
from urllib.parse import quote

from packaging.specifiers import InvalidSpecifier
from packaging.version import InvalidVersion, Version

from . import step02_downstream, step02_eda, step03_discovery
from .common import (
    EvidenceError,
    RawCapture,
    Workspace,
    digest,
    json_bytes,
    parser,
    print_result,
    rank,
    read_json,
    write_once,
)

STAGE = "screen"
COHORT = "cve_discovery"
CACHE = "github/screen"
SETTING_KEYS = (
    "levels",
    "activity_window_days",
    "max_repo_size_mib",
    "dev_repos",
    "web_patterns",
)
PASSING = "PINNED_IN_SCOPE"


def settings(work: Workspace) -> dict:
    config = work.config.get("screen")
    missing = [key for key in SETTING_KEYS if key not in (config or {})]
    if missing:
        raise EvidenceError("protocol.json lacks screen settings: " + ", ".join(missing))
    if not set(config["levels"]) <= {"LOCK_MATCH", "CONSTRAINT_MATCH"} or not config["levels"]:
        raise ValueError("screen.levels must name LOCK_MATCH and/or CONSTRAINT_MATCH")
    for framework, patterns in config["web_patterns"].items():
        for pattern in patterns:
            re.compile(pattern)
    return config


def recheck(raw: RawCapture, row: dict, match: dict, affected: set) -> dict:
    """Re-read one matched manifest at the pinned revision."""
    path, receipt = raw.get(
        f"{CACHE}/contents/{row['repo_id']}/{row['commit_sha']}/{digest(match['path'])}",
        f"https://api.github.com/repos/{row['repo']}/contents/{quote(match['path'])}",
        params={"ref": row["commit_sha"]},
        accept="application/vnd.github.raw+json",
    )
    status, evidence = receipt["status"], raw.evidence(path)
    result = {
        "cve_id": match["cve_id"],
        "distribution": match["distribution"],
        "path": match["path"],
        "filename": match["filename"],
        "discovery_level": match["level"],
        "content_capture": evidence,
    }
    if status != 200:
        return result | {"level": "MANIFEST_ABSENT_AT_REVISION"}
    try:
        text = path.read_bytes().decode("utf-8-sig")
        parsed = step03_discovery.PARSERS[match["filename"]](text)
    except (UnicodeDecodeError, ValueError, InvalidVersion, InvalidSpecifier) as error:
        return result | {"level": "PARSE_ERROR", "error": type(error).__name__}
    entries = parsed.get(match["distribution"])
    if not entries:
        return result | {"level": "NOT_DECLARED_AT_REVISION"}
    level, entry = step03_discovery.match_level(entries, affected)
    return result | {"level": level, "version": entry["version"], "specifier": entry["specifier"], "section": entry["section"]}


def web_scope(archive_path, patterns: dict) -> dict:
    """First web-framework entry point per framework in runtime Python files."""
    compiled = {name: [re.compile(item, re.MULTILINE) for item in items] for name, items in patterns.items()}
    evidence, scanned = {}, 0
    with tarfile.open(archive_path, "r:*") as bundle:
        for member in bundle:
            if not member.isfile() or not member.name.endswith(".py"):
                continue
            parts = PurePosixPath(member.name).parts[1:]
            if step02_downstream.NON_RUNTIME.intersection(part.lower() for part in parts[:-1]):
                continue
            handle = bundle.extractfile(member)
            if handle is None:
                continue
            text = handle.read(2_000_000).decode("utf-8", "replace")
            scanned += 1
            for name, items in compiled.items():
                if name in evidence:
                    continue
                for pattern in items:
                    if found := pattern.search(text):
                        evidence[name] = {
                            "file": "/".join(parts),
                            "line": text.count("\n", 0, found.start()) + 1,
                            "pattern": pattern.pattern,
                        }
                        break
    return {"python_files_scanned": scanned, "web_frameworks": evidence}


def collect(work: Workspace, *, fetch: bool) -> dict:
    config = settings(work)
    discovery = work.manifest(step03_discovery.STAGE)
    if discovery["inputs"]["cve_sample"] != work.stage_ref("cve_sample"):
        raise EvidenceError("discovery belongs to a different CVE sample")
    if work.path(f"{STAGE}/manifest.json").is_file():
        if work.manifest(STAGE)["inputs"]["discovery"] != work.stage_ref(step03_discovery.STAGE):
            raise EvidenceError("screening belongs to a different discovery")
    candidates = [
        row
        for row in work.rows(step03_discovery.STAGE, "candidates.jsonl")
        if row["level"] in config["levels"]
    ]
    matches = defaultdict(list)
    keep = {(row["cve_id"], row["repo_id"]) for row in candidates}
    for row in work.iter_rows(step03_discovery.STAGE, "matches.jsonl"):
        if (row["cve_id"], row["repo_id"]) in keep and row["level"] in config["levels"]:
            matches[str(row["repo_id"])].append(row)
    affected = defaultdict(set)
    wanted = {(row["cve_id"], row["distribution"]) for row in candidates}
    for row in work.iter_rows("cves", "affected_releases.jsonl"):
        if (row["cve_id"], row["distribution"]) in wanted:
            try:
                affected[row["cve_id"], row["distribution"]].add(Version(row["version"]))
            except InvalidVersion:
                pass

    cutoff = work.cutoff
    since = cutoff - timedelta(days=config["activity_window_days"])
    limit_kib = config["max_repo_size_mib"] * 1024
    raw = RawCapture(work, fetch)
    repos = sorted(matches, key=lambda repo_id: rank(work.seed, "repo", repo_id))
    screening = []
    for number, repo_id in enumerate(repos, start=1):
        first = matches[repo_id][0]
        if number == 1 or number % 10 == 0:
            print(f"Step 4   {number}/{len(repos)}   {first['full_name']}", flush=True)
        metadata, receipt = step02_downstream.repository(raw, first["full_name"], cache=CACHE)
        row = step02_downstream.screen_metadata(repo_id, metadata, receipt)
        row.update(
            candidate_name=first["full_name"],
            rank_hash=rank(work.seed, "repo", repo_id)[0],
            cves=sorted({item["cve_id"] for item in matches[repo_id]}),
            repository_size_kib=metadata.get("size") if metadata else None,
            repository_created_at=metadata.get("created_at") if metadata else None,
        )
        if "status" not in row and (row["repository_size_kib"] or 0) > limit_kib:
            row["status"] = "REPO_TOO_LARGE"
        row = step02_eda.screen_snapshot(raw, row, since, cutoff, cache=CACHE)
        if row["status"] != "ELIGIBLE_PROJECT":
            screening.append(row)
            continue
        checks = [
            recheck(raw, row, item, affected[item["cve_id"], item["distribution"]])
            for item in sorted(matches[repo_id], key=lambda item: (item["cve_id"], item["path"]))
        ]
        held = sorted({item["cve_id"] for item in checks if item["level"] in config["levels"]})
        row.update(manifest_checks=checks, cves_at_revision=held)
        if not held:
            screening.append(row | {"status": "NO_MATCH_AT_REVISION"})
            continue
        row = step02_downstream.capture_source(raw, row, cache=CACHE)
        if row["source_archive"] is None:
            screening.append(row | {"status": "SOURCE_UNAVAILABLE"})
            continue
        scope = web_scope(work.checked(row["source_archive"]), config["web_patterns"])
        row.update(scope)
        row["status"] = PASSING if scope["web_frameworks"] else "OUT_OF_SCOPE_APP_TYPE"
        screening.append(row)

    passing = [row for row in screening if row["status"] == PASSING]
    development = sorted(passing, key=lambda row: rank(work.seed, "dev", row["repo_id"]))[: config["dev_repos"]]
    dev_ids = {row["repo_id"] for row in development}
    primary = [row for row in passing if row["repo_id"] not in dev_ids]
    projects = [
        {
            "repo_id": row["repo_id"],
            "repo": row["repo"],
            "commit_sha": row["commit_sha"],
            "tree_sha": row["tree_sha"],
            "cohort": cohort,
            "sample_rank": position,
            "rank_hash": rank(work.seed, namespace, row["repo_id"])[0],
            "cves": row["cves_at_revision"],
            "source_capture": row["source_capture"],
            "source_archive": row["source_archive"],
            "status": "SELECTED",
        }
        for cohort, namespace, group in ((COHORT, "repo", primary), ("dev", "dev", development))
        for position, row in enumerate(group, start=1)
    ]
    per_cve = Counter(cve for row in primary for cve in row["cves_at_revision"])
    labels = {row["cve_id"]: row for row in work.rows("cve_sample", "sample.jsonl")}
    report = {
        "settings": config,
        "candidate_pairs": len(candidates),
        "repositories": len(repos),
        "status": dict(Counter(row["status"] for row in screening)),
        "recheck_levels": dict(Counter(item["level"] for row in screening for item in row.get("manifest_checks", []))),
        "frameworks": dict(Counter(name for row in passing for name in row["web_frameworks"])),
        "primary_repos": len(primary),
        "development_repos": len(development),
        "primary_cve_repo_pairs": sum(per_cve.values()),
        "cves_with_primary_repo": len(per_cve),
        "repos_per_cve": dict(sorted(per_cve.items())),
        "cves_with_primary_repo_by": {
            key: dict(sorted(Counter(labels[cve][key] for cve in per_cve).items()))
            for key in ("group", "severity", "package_type")
        },
    }
    inputs = {"discovery": work.stage_ref(step03_discovery.STAGE), "cve_sample": work.stage_ref("cve_sample")}
    screen = work.seal(STAGE, {"repo_screening.jsonl": screening, "report.json": report}, inputs=inputs, repositories=len(repos))
    plan_path = work.path("downstream/selection_plan.json")
    write_once(
        plan_path,
        json_bytes({"seed": work.seed, "primary_cohort": COHORT, "dev_repos": config["dev_repos"], "inputs": {"screen": work.stage_ref(STAGE)}, "projects": [{key: row[key] for key in ("repo_id", "repo", "commit_sha", "tree_sha", "cohort", "sample_rank", "rank_hash")} for row in projects]}),
    )
    manifest = work.seal(
        "downstream",
        {"projects.jsonl": projects},
        inputs={"screen": work.stage_ref(STAGE), "selection_plan": work.ref(plan_path)},
        primary_cohort=COHORT,
        seed=work.seed,
        main_selected=len(primary),
        development_selected=len(development),
        source_archives=len(projects),
    )
    step02_eda.stage_digest(work, "downstream")
    return {"screen": screen, "downstream": manifest}


def main() -> None:
    arg = parser(__doc__, network=True)
    args = arg.parse_args()
    if not (args.work / f"{step03_discovery.STAGE}/manifest.json").is_file():
        arg.error(f"complete Step 3 discovery in {args.work} first")
    work = Workspace(args.work, args.protocol)
    try:
        result = collect(work, fetch=args.fetch)
    except (ValueError, FileNotFoundError) as error:
        arg.error(str(error))
    report = read_json(work.checked(result["screen"]["outputs"]["report.json"]))
    print(json.dumps({key: value for key, value in report.items() if key != "settings"}, indent=2))
    print_result(result["downstream"])


if __name__ == "__main__":
    main()
