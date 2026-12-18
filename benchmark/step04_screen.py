"""Step 4: capture the Step 3c repositories at their pinned commit and freeze the cohort.

Input is the frozen Step 3c stage `lockfiles`: every repository that passed, in
its greedy order (`selection.jsonl`), at the last default-branch commit before
the cutoff (`head_before_cutoff`), with the (CVE, repository) pairs that passed
there (`pairs.jsonl`). Step 4 does not screen metadata, activity or version
locks again: Step 3b and 3c apply those rules at the same commit.

For each repository, in greedy order:

1. The commit and its tree ID are read through GraphQL (`screen.commit_batch_size`
   commits per request). A commit GitHub no longer serves is `COMMIT_UNAVAILABLE`.
2. The source archive at the commit is captured (`SOURCE_UNAVAILABLE` if it
   cannot be read).
3. Runtime Python files (outside test, doc, example and vendor folders) are
   scanned for a web-framework or MCP entry point (`screen.web_patterns`). A
   repository without one is `OUT_OF_SCOPE_APP_TYPE`; one with an entry point is
   `PINNED_IN_SCOPE` and keeps the file and line as evidence.
4. A passing repository may be a library rather than an application: a
   framework extension, SDK or toolkit uses the framework without being a
   deployed service. It is flagged for manual classification (`library_flag`)
   when the project name its root pyproject.toml declares has a release on PyPI
   uploaded before the cutoff and PyPI links that project to this repository,
   or when the repository name starts with one of `screen.library.name_prefixes`
   followed by `-`, `_` or `.` (django-…, flask-…). An agent labels the flagged
   repositories and a person reviews the labels (step04_library). When the
   cohort is frozen, a LIBRARY repository leaves it as `OUT_OF_SCOPE_LIBRARY`
   and an OTHER one (runnable but not a service) as `OUT_OF_SCOPE_APP_TYPE`.
5. Labels, which select nothing: `mcp_server` when a dependency manifest Step 3c
   read (pyproject.toml, requirements*.txt or Pipfile, not a lockfile) declares
   one of `screen.mcp.distributions`, read from the archive at the same commit;
   for MCP servers, `transport` is `http` when a runtime file matches
   `screen.mcp.http_patterns` and `stdio` otherwise. `large_environment` is
   carried over from Step 3c.

The run seals the `screen` stage. `--freeze`, after the library classification
is sealed, freezes the cohort into the `downstream` stage:

The development cohort takes `screen.dev_repos` passing repositories in
`rank(seed, "dev", repo_id)` order, only from repositories whose removal leaves
every CVE covered by the rest, so it removes no CVE from the results. A first
pass takes at most one repository per entry-point kind in
`screen.dev_frameworks` not yet covered; the remaining places are filled in the
same order. The other passing repositories form the primary cohort
`cve_discovery`, in greedy order. The `downstream` stage keeps the project
fields that the runtime-profile stage reads.

`--probe N` captures the first N repositories in greedy order, prints the
archive size and time per repository with an estimate for all of them, and
seals nothing.
"""

from __future__ import annotations

import json
import re
import tarfile
import threading
import tomllib
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import PurePosixPath
from statistics import mean
from time import monotonic

from packaging.utils import canonicalize_name

from . import step02_downstream, step02_eda
from .common import (
    EvidenceError,
    RawCapture,
    Workspace,
    json_bytes,
    parser,
    print_result,
    rank,
    read_json,
    utc,
    write_once,
)
from .step03c_lockfiles import MANIFESTS, kind_of, parse, run_batches
from .step03c_lockfiles import STAGE as LOCKFILES

STAGE = "screen"
LIBRARY = "library"
COHORT = "cve_discovery"
CACHE = "github/screen"
SETTING_KEYS = (
    "request_interval_seconds",
    "commit_batch_size",
    "dev_repos",
    "dev_frameworks",
    "mcp",
    "web_patterns",
    "library",
)
PASSING = "PINNED_IN_SCOPE"
PARSE_ERRORS = (ValueError, KeyError, TypeError, UnicodeDecodeError)


def settings(work: Workspace) -> dict:
    config = work.config.get("screen")
    missing = [key for key in SETTING_KEYS if key not in (config or {})]
    if missing:
        raise EvidenceError("protocol.json lacks screen settings: " + ", ".join(missing))
    if not {"distributions", "http_patterns"} <= set(config["mcp"]):
        raise EvidenceError("screen.mcp must name distributions and http_patterns")
    if not {"name_prefixes", "pypi_json_url"} <= set(config["library"]):
        raise EvidenceError("screen.library must name name_prefixes and pypi_json_url")
    for patterns in [*config["web_patterns"].values(), config["mcp"]["http_patterns"]]:
        for pattern in patterns:
            re.compile(pattern)
    if config["dev_repos"] < 0 or config["commit_batch_size"] < 1:
        raise ValueError("screen.dev_repos must be nonnegative and commit_batch_size positive")
    return config


def commit_query(batch: list[dict]) -> str:
    """Commit and tree IDs of each repository's pinned commit."""
    parts = [
        f"a{index}: node(id: {json.dumps(repo['node_id'])}) {{ ... on Repository {{ "
        f"object(oid: {json.dumps(repo['head_before_cutoff'])}) {{ ... on Commit {{ oid committedDate tree {{ oid }} }} }} }} }}"
        for index, repo in enumerate(batch)
    ]
    return "query { " + " ".join(parts) + " rateLimit { cost } }"


def scan_archive(archive_path, patterns: dict, http_patterns: list, wanted: set[str]) -> dict:
    """Entry points, MCP HTTP evidence and the wanted manifest files, in one pass over the archive."""
    compiled = {name: [re.compile(item, re.MULTILINE) for item in items] for name, items in patterns.items()}
    http = [re.compile(item, re.MULTILINE) for item in http_patterns]
    evidence, http_evidence, manifests, scanned = {}, None, {}, 0
    with tarfile.open(archive_path, "r:*") as bundle:
        for member in bundle:
            if not member.isfile():
                continue
            parts = PurePosixPath(member.name).parts[1:]
            path = "/".join(parts)
            if path in wanted:
                handle = bundle.extractfile(member)
                manifests[path] = handle.read() if handle else b""
                continue
            if not path.endswith(".py"):
                continue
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
                            "file": path,
                            "line": text.count("\n", 0, found.start()) + 1,
                            "pattern": pattern.pattern,
                        }
                        break
            if http_evidence is None:
                for pattern in http:
                    if found := pattern.search(text):
                        http_evidence = {
                            "file": path,
                            "line": text.count("\n", 0, found.start()) + 1,
                            "pattern": pattern.pattern,
                        }
                        break
    return {
        "python_files_scanned": scanned,
        "web_frameworks": evidence,
        "mcp_http": http_evidence,
        "manifests": manifests,
    }


def mcp_declarations(manifests: dict[str, bytes], distributions: set[str]) -> tuple[list, list]:
    """Direct declarations of an MCP distribution, and manifests that could not be parsed."""
    declared, errors = [], []
    for path, content in sorted(manifests.items()):
        try:
            found = parse(path, content.decode("utf-8-sig"))
        except PARSE_ERRORS as error:
            errors.append({"path": path, "error": type(error).__name__})
            continue
        declared.extend({"path": path, "distribution": name} for name in sorted(distributions & set(found)))
    return declared, errors


def project_name(manifests: dict[str, bytes]) -> str | None:
    """Distribution name the root pyproject.toml declares (PEP 621 or Poetry)."""
    content = manifests.get("pyproject.toml")
    if not content:
        return None
    try:
        data = tomllib.loads(content.decode("utf-8-sig"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError):
        return None
    name = (data.get("project") or {}).get("name") or ((data.get("tool") or {}).get("poetry") or {}).get("name")
    return canonicalize_name(name) if isinstance(name, str) and name.strip() else None


def _location(url: str) -> str:
    url = url.strip().lower().split("#")[0].split("?")[0]
    url = re.sub(r"^[a-z+]+://", "", url).removeprefix("www.")
    return url.rstrip("/").removesuffix(".git")


def pypi_release(document: dict, repo: str, cutoff) -> dict:
    """Whether a PyPI project had a release before the cutoff and links to the repository."""
    info = document.get("info") or {}
    uploads = [
        file["upload_time_iso_8601"]
        for files in (document.get("releases") or {}).values()
        for file in files
        if file.get("upload_time_iso_8601")
    ]
    links = [info.get("home_page"), info.get("project_url"), info.get("download_url"), *(info.get("project_urls") or {}).values()]
    target = f"github.com/{repo.lower()}"
    return {
        "published_before_cutoff": any(utc(at) < cutoff for at in uploads),
        "links_repository": any(
            isinstance(link, str) and (_location(link) == target or _location(link).startswith(target + "/")) for link in links
        ),
        "summary": (info.get("summary") or "")[:200],
    }


def library_flag(raw: RawCapture, repo: dict, manifests: dict[str, bytes], config: dict, cutoff) -> dict:
    """Evidence that a repository passing the application check may be a library."""
    prefixes = "|".join(re.escape(prefix) for prefix in config["library"]["name_prefixes"])
    short = repo["repo"].split("/", 1)[1].lower()
    reasons = ["name_prefix"] if re.match(rf"(?:{prefixes})[-_.]", short) else []
    name = project_name(manifests)
    flag = {"pypi_name": name, "pypi_capture": None, "pypi": None}
    if name:
        path, receipt = raw.get(
            f"pypi/projects/{name}.json",
            config["library"]["pypi_json_url"].format(name=name),
            min_interval=config["request_interval_seconds"],
        )
        flag["pypi_capture"] = raw.evidence(path)
        if receipt["status"] == 200:
            flag["pypi"] = pypi_release(read_json(path), repo["repo"], cutoff)
            if flag["pypi"]["published_before_cutoff"] and flag["pypi"]["links_repository"]:
                reasons.insert(0, "published_on_pypi")
    return flag | {"flagged": bool(reasons), "reasons": reasons}


def screen_repo(raw: RawCapture, repo: dict, commit: tuple, config: dict, cutoff) -> dict:
    node, receipt, alias = commit
    row = repo | {"commit_capture": receipt}
    found = (node or {}).get("object") if alias else None
    if not found or found.get("oid") != repo["commit_sha"]:
        return row | {"status": "COMMIT_UNAVAILABLE", "source_archive": None}
    row |= {"tree_sha": found["tree"]["oid"], "committed_at": found["committedDate"]}
    if utc(found["committedDate"]) >= cutoff:
        return row | {"status": "COMMIT_AFTER_CUTOFF", "source_archive": None}
    started = monotonic()
    path, archive = raw.get(
        f"{CACHE}/archives/{repo['repo_id']}/{repo['commit_sha']}.tar.gz",
        f"https://api.github.com/repos/{repo['repo']}/tarball/{repo['commit_sha']}",
        min_interval=config["request_interval_seconds"],
    )
    row |= {"source_capture": raw.evidence(path), "capture_seconds": round(monotonic() - started, 2)}
    if archive["status"] != 200:
        return row | {"status": "SOURCE_UNAVAILABLE", "source_archive": None}
    row |= {"source_archive": raw.workspace.ref(path), "archive_bytes": path.stat().st_size}
    scan = scan_archive(path, config["web_patterns"], config["mcp"]["http_patterns"], set(repo["manifest_paths"]))
    distributions = {canonicalize_name(name) for name in config["mcp"]["distributions"]}
    declared, errors = mcp_declarations(scan["manifests"], distributions)
    mcp_server = bool(declared)
    passing = bool(scan["web_frameworks"])
    return row | {
        "python_files_scanned": scan["python_files_scanned"],
        "web_frameworks": scan["web_frameworks"],
        "manifests_missing": sorted(set(repo["manifest_paths"]) - set(scan["manifests"])),
        "manifest_parse_errors": errors,
        "mcp_server": mcp_server,
        "mcp_declarations": declared,
        "mcp_http": scan["mcp_http"],
        "transport": ("http" if scan["mcp_http"] else "stdio") if mcp_server else None,
        "library_flag": library_flag(raw, repo, scan["manifests"], config, cutoff) if passing else None,
        "status": PASSING if passing else "OUT_OF_SCOPE_APP_TYPE",
    }


def development(passing: list[dict], seed: str, size: int, kinds: list[str]) -> list[dict]:
    """Seeded development cohort that leaves every CVE covered by the remaining repositories."""
    order = sorted(passing, key=lambda row: rank(seed, "dev", row["repo_id"]))
    coverage = Counter(cve for row in passing for cve in row["cves"])
    chosen, covered = [], set()

    def take(row: dict) -> bool:
        if len(chosen) >= size or row in chosen or any(coverage[cve] < 2 for cve in row["cves"]):
            return False
        chosen.append(row)
        coverage.subtract(row["cves"])
        return True

    for row in order:
        kind = next((kind for kind in kinds if kind in row["web_frameworks"] and kind not in covered), None)
        if kind and take(row):
            covered.add(kind)
    for row in order:
        take(row)
    return sorted(chosen, key=lambda row: rank(seed, "dev", row["repo_id"]))


def inputs_of(work: Workspace) -> tuple[dict, list[dict], dict]:
    """Repositories in greedy order with their pairs and manifest paths, and the stage references."""
    refs = {stage: work.stage_ref(stage) for stage in (LOCKFILES, "repos", "cve_sample")}
    if work.path(f"{STAGE}/manifest.json").is_file() and work.manifest(STAGE)["inputs"] != refs:
        raise EvidenceError("screening belongs to a different Step 3c stage")
    screened = {str(row["repo_id"]): row for row in work.iter_rows(LOCKFILES, "repo_screening.jsonl") if row["status"] == "PASS"}
    nodes = {str(row["repo_id"]): row["node_id"] for row in work.iter_rows("repos", "repositories.jsonl") if row["status"] == "PASS"}
    pairs = defaultdict(list)
    for pair in work.iter_rows(LOCKFILES, "pairs.jsonl"):
        if pair["status"] == "PASS" and str(pair["repo_id"]) in screened:
            pairs[str(pair["repo_id"])].append(pair)
    repos = []
    for row in work.iter_rows(LOCKFILES, "selection.jsonl"):
        repo_id = str(row["repo_id"])
        if repo_id not in screened or repo_id not in nodes or not pairs[repo_id]:
            raise EvidenceError(f"Step 3c selection row without its screening, node ID or pairs: {repo_id}")
        source = screened[repo_id]
        repos.append(
            {
                "repo_id": repo_id,
                "repo": row["full_name"],
                "node_id": nodes[repo_id],
                "greedy_rank": row["rank"],
                "head_before_cutoff": source["head_before_cutoff"],
                "commit_sha": source["head_before_cutoff"],
                "large_environment": row["large_environment"],
                "python_bytes": row["python_bytes"],
                "cves": sorted({pair["cve_id"] for pair in pairs[repo_id]}),
                "manifest_paths": sorted(item["path"] for item in source["files"] if kind_of(item["path"]) in MANIFESTS),
            }
        )
    repos.sort(key=lambda repo: repo["greedy_rank"])
    return refs, repos, pairs


def capture(work: Workspace, repos: list[dict], config: dict, *, fetch: bool, workers: int) -> list[dict]:
    interval = config["request_interval_seconds"]
    batches = -(-len(repos) // config["commit_batch_size"])
    print(f"Step 4   reading {len(repos)} commits in {batches} GraphQL batches, then one source archive per repository", flush=True)
    commits, _ = run_batches(work, fetch, workers, "commit", repos, config["commit_batch_size"], commit_query, interval)
    local = threading.local()
    counter = iter(range(1, len(repos) + 1))
    lock = threading.Lock()

    def run(item):
        if not hasattr(local, "raw"):
            local.raw = RawCapture(work, fetch)
        repo, commit = item
        row = screen_repo(local.raw, repo, commit, config, work.cutoff)
        with lock:
            number = next(counter)
        if number == 1 or number % 10 == 0 or number == len(repos):
            print(f"Step 4   {number}/{len(repos)}   {repo['repo']}", flush=True)
        return row

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(run, zip(repos, commits, strict=True)))


def probe(work: Workspace, count: int, *, fetch: bool, workers: int) -> dict:
    """Capture the first repositories in greedy order and estimate the cost of all of them; seal nothing."""
    config = settings(work)
    _, repos, _ = inputs_of(work)
    started = monotonic()
    rows = capture(work, repos[:count], config, fetch=fetch, workers=workers)
    elapsed = monotonic() - started
    sizes = [row.get("archive_bytes", 0) for row in rows]
    return {
        "repositories": [
            {
                "greedy_rank": row["greedy_rank"],
                "repo": row["repo"],
                "status": row["status"],
                "archive_mib": round(row.get("archive_bytes", 0) / 2**20, 2),
                "capture_seconds": row.get("capture_seconds"),
                "frameworks": sorted(row.get("web_frameworks", {})),
                "mcp_server": row.get("mcp_server"),
                "transport": row.get("transport"),
                "library_flag": (row.get("library_flag") or {}).get("reasons"),
            }
            for row in rows
        ],
        "probed": len(rows),
        "wall_seconds": round(elapsed, 1),
        "archive_mib": round(sum(sizes) / 2**20, 1),
        "estimate_all": {
            "repositories": len(repos),
            "archive_gib": round(mean(sizes) * len(repos) / 2**30, 2) if sizes else None,
            "wall_hours": round(elapsed / max(len(rows), 1) * len(repos) / 3600, 2),
        },
    }


def collect(work: Workspace, *, fetch: bool, workers: int = 4) -> dict:
    """Capture and screen every repository; seal the `screen` stage."""
    config = settings(work)
    refs, repos, _ = inputs_of(work)
    # Capture time varies between runs, so only --probe reports it; sealed rows must replay byte for byte.
    screening = [
        {key: value for key, value in row.items() if key != "capture_seconds"}
        for row in capture(work, repos, config, fetch=fetch, workers=workers)
    ]
    passing = [row for row in screening if row["status"] == PASSING]
    mcp_rows = [row for row in screening if row.get("mcp_server")]
    flagged = [row for row in passing if row["library_flag"]["flagged"]]
    report = {
        "settings": config,
        "repositories": len(repos),
        "status": dict(Counter(row["status"] for row in screening)),
        "frameworks": dict(Counter(name for row in passing for name in row["web_frameworks"])),
        "mcp_servers": {
            "repositories": len(mcp_rows),
            "passing": sum(row["status"] == PASSING for row in mcp_rows),
            "transport": dict(Counter(row["transport"] for row in mcp_rows if row["status"] == PASSING)),
        },
        "library_flags": {
            "flagged": len(flagged),
            "reasons": dict(Counter(" + ".join(row["library_flag"]["reasons"]) for row in flagged)),
            "pairs": sum(len(row["cves"]) for row in flagged),
        },
        "manifest_parse_errors": sum(len(row.get("manifest_parse_errors", [])) for row in screening),
        "archive_gib": round(sum(row.get("archive_bytes", 0) for row in screening) / 2**30, 2),
    }
    return work.seal(
        STAGE,
        {"repo_screening.jsonl": screening, "report.json": report},
        inputs=refs,
        repositories=len(repos),
        passed=len(passing),
        library_flagged=len(flagged),
    )


def library_labels(work: Workspace, screening: list[dict]) -> tuple[dict, dict | None]:
    """Reviewed APPLICATION/LIBRARY/OTHER label of every flagged repository, from the sealed classification."""
    flagged = {row["repo_id"] for row in screening if row["status"] == PASSING and row["library_flag"]["flagged"]}
    if not flagged:
        return {}, None
    if not work.path(f"{LIBRARY}/manifest.json").is_file():
        raise EvidenceError(f"{len(flagged)} repositories are flagged as possible libraries; seal their classification (step04_library) first")
    manifest = work.manifest(LIBRARY)
    if manifest["inputs"]["screen"] != work.stage_ref(STAGE):
        raise EvidenceError("library classification belongs to a different screening")
    labels = {row["repo_id"]: row["label"] for row in work.iter_rows(LIBRARY, "labels.jsonl")}
    if set(labels) != flagged:
        raise EvidenceError("library classification does not cover exactly the flagged repositories")
    return labels, work.stage_ref(LIBRARY)


def freeze(work: Workspace) -> dict:
    """Freeze the primary and development cohorts into the `downstream` stage."""
    config = settings(work)
    _, repos, pairs = inputs_of(work)
    screening = work.rows(STAGE, "repo_screening.jsonl")
    labels, library_ref = library_labels(work, screening)
    excluded = {"LIBRARY": "OUT_OF_SCOPE_LIBRARY", "OTHER": "OUT_OF_SCOPE_APP_TYPE"}
    passing = [row for row in screening if row["status"] == PASSING and labels.get(row["repo_id"], "APPLICATION") == "APPLICATION"]
    dev_rows = development(passing, work.seed, config["dev_repos"], config["dev_frameworks"])
    dev_ids = {row["repo_id"] for row in dev_rows}
    primary = [row for row in passing if row["repo_id"] not in dev_ids]
    tags = ("large_environment", "mcp_server", "transport")
    projects = [
        {
            "repo_id": row["repo_id"],
            "repo": row["repo"],
            "commit_sha": row["commit_sha"],
            "tree_sha": row["tree_sha"],
            "cohort": cohort,
            "sample_rank": position,
            "greedy_rank": row["greedy_rank"],
            "rank_hash": rank(work.seed, namespace, row["repo_id"])[0],
            "cves": row["cves"],
            "web_frameworks": sorted(row["web_frameworks"]),
            **{key: row[key] for key in tags},
            "library_review": labels.get(row["repo_id"]),
            "source_capture": row["source_capture"],
            "source_archive": row["source_archive"],
            "status": "SELECTED",
        }
        for cohort, namespace, group in ((COHORT, "repo", primary), ("dev", "dev", dev_rows))
        for position, row in enumerate(group, start=1)
    ]
    cohort_of = {project["repo_id"]: project["cohort"] for project in projects}
    project_of = {project["repo_id"]: project for project in projects}
    cohort_pairs = [
        pair | {"repo_id": repo_id, "cohort": cohort_of[repo_id], **{key: project_of[repo_id][key] for key in tags}}
        for repo_id in cohort_of
        for pair in sorted(pairs[repo_id], key=lambda pair: pair["cve_id"])
    ]
    primary_pairs = [pair for pair in cohort_pairs if pair["cohort"] == COHORT]
    per_cve = Counter(pair["cve_id"] for pair in primary_pairs)
    step3_cves = {cve for repo in repos for cve in repo["cves"]}
    cve_labels = {row["cve_id"]: row for row in work.rows("cve_sample", "sample.jsonl")}
    status = Counter(
        excluded.get(labels.get(row["repo_id"]), row["status"]) if row["status"] == PASSING else row["status"]
        for row in screening
    )
    report = {
        "repositories": len(screening),
        "status": {key: value for key, value in status.items() if value},
        "library_review": dict(Counter(labels.values())),
        "primary_repos": len(primary),
        "development_repos": len(dev_rows),
        "development": [{"repo": row["repo"], "frameworks": sorted(row["web_frameworks"])} for row in dev_rows],
        "primary_cve_repo_pairs": len(primary_pairs),
        "primary_pairs_counted": sum(1 for pair in primary_pairs if not pair["compiled_twin"] and not pair["large_environment"]),
        "mcp_primary_pairs": sum(pair["mcp_server"] for pair in primary_pairs),
        "cves_only_in_mcp": len(
            {pair["cve_id"] for pair in primary_pairs if pair["mcp_server"]}
            - {pair["cve_id"] for pair in primary_pairs if not pair["mcp_server"]}
        ),
        "cves_with_primary_repo": len(per_cve),
        "cves_lost_from_step3c": sorted(step3_cves - set(per_cve)),
        "repos_per_cve": dict(sorted(per_cve.items())),
        "cves_with_primary_repo_by": {
            key: dict(sorted(Counter(cve_labels[cve][key] for cve in per_cve if cve in cve_labels).items()))
            for key in ("group", "severity", "package_type")
        },
    }
    inputs = {"screen": work.stage_ref(STAGE)} | ({"library": library_ref} if library_ref else {})
    plan_path = work.path("downstream/selection_plan.json")
    plan_rows = [{key: row[key] for key in ("repo_id", "repo", "commit_sha", "tree_sha", "cohort", "sample_rank", "rank_hash")} for row in projects]
    write_once(
        plan_path,
        json_bytes({"seed": work.seed, "primary_cohort": COHORT, "dev_repos": config["dev_repos"], "inputs": inputs, "projects": plan_rows}),
    )
    manifest = work.seal(
        "downstream",
        {"projects.jsonl": projects, "pairs.jsonl": cohort_pairs, "report.json": report},
        inputs=inputs | {"selection_plan": work.ref(plan_path)},
        primary_cohort=COHORT,
        seed=work.seed,
        main_selected=len(primary),
        development_selected=len(dev_rows),
        source_archives=len(projects),
    )
    step02_eda.stage_digest(work, "downstream")
    return manifest


def main() -> None:
    arg = parser(__doc__, network=True)
    arg.add_argument("--workers", type=int, default=4, help="Concurrent GitHub requests")
    arg.add_argument("--probe", type=int, metavar="N", help="Capture the first N repositories, estimate the cost, seal nothing")
    arg.add_argument("--freeze", action="store_true", help="Freeze the cohort after the library classification is sealed")
    args = arg.parse_args()
    if not (args.work / f"{LOCKFILES}/manifest.json").is_file():
        arg.error(f"complete Step 3c in {args.work} first")
    work = Workspace(args.work, args.protocol)
    try:
        if args.probe:
            print(json.dumps(probe(work, args.probe, fetch=args.fetch, workers=args.workers), indent=2))
            return
        result = freeze(work) if args.freeze else collect(work, fetch=args.fetch, workers=args.workers)
    except (ValueError, FileNotFoundError) as error:
        arg.error(str(error))
    report = read_json(work.checked(result["outputs"]["report.json"]))
    print(json.dumps({key: value for key, value in report.items() if key != "settings"}, indent=2))
    print_result(result)


if __name__ == "__main__":
    main()
