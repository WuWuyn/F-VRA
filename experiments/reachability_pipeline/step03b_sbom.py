"""Step 3b (SBOM): screen Step 3b repositories by GitHub's dependency graph.

For every repository that passes Step 3b, the SPDX SBOM of its dependency graph
is captured once from `GET /repos/{owner}/{repo}/dependency-graph/sbom`, kept
with its receipt under `raw/github/sbom/`, at `sbom.request_interval_seconds`
(GitHub allows 100 SBOM requests per minute). PyPI packages are read from the
`pkg:pypi/<name>@<version>` package URLs; a package without a version in its
URL is declared through a range, not locked.

Each repository then gets the first rule it fails, or `PASS`:

- `SBOM_UNAVAILABLE`: the request returned no SBOM (dependency graph off,
  repository gone);
- `NO_WEB_FRAMEWORK`: no PyPI package from `sbom.web_frameworks`;
- `TOO_MANY_PACKAGES`: more than `sbom.max_pypi_packages` PyPI packages, a
  bound on environment cost;
- `NO_LOCK_MATCH`: no CVE of the frozen set whose distribution the repository
  was found for in Step 3a is locked on an affected version.

For each (CVE, repository) pair the stage records `LOCK_MATCH` (a locked
version in the CVE's affected releases), `NO_MATCH` (locked, not affected),
`UNPINNED` (declared without a version) or `NOT_IN_SBOM`. The dependency graph
is GitHub's current view of the default branch, not the state at the cutoff:
Step 3c re-reads the dependency file at the last commit before the cutoff.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from time import sleep
from urllib.parse import unquote

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version
from requests import HTTPError

from .common import EvidenceError, RawCapture, Workspace, parser, print_result, read_json
from .step03_discovery import get

STAGE = "sbom"
SBOM_URL = "https://api.github.com/repos/{repo}/dependency-graph/sbom"
SETTING_KEYS = ("request_interval_seconds", "web_frameworks", "max_pypi_packages")
LEVELS = ("LOCK_MATCH", "NO_MATCH", "UNPINNED", "NOT_IN_SBOM")


def settings(work: Workspace) -> dict:
    config = work.config.get("sbom")
    missing = [key for key in SETTING_KEYS if key not in (config or {})]
    if missing:
        raise EvidenceError("protocol.json lacks sbom settings: " + ", ".join(missing))
    return config


def pypi_packages(document: dict) -> dict[str, set[str | None]]:
    """{canonical name: {version or None}} from the SBOM's pkg:pypi package URLs."""
    found: dict[str, set] = defaultdict(set)
    for package in (document.get("sbom") or {}).get("packages") or []:
        for ref in package.get("externalRefs") or []:
            locator = ref.get("referenceLocator") or ""
            if not locator.startswith("pkg:pypi/"):
                continue
            body = locator.removeprefix("pkg:pypi/").split("?")[0].split("#")[0]
            name, _, version = body.partition("@")
            found[canonicalize_name(unquote(name))].add(unquote(version) or None)
    return dict(found)


def level(versions: set | None, affected: set[Version]) -> tuple[str, str | None]:
    if versions is None:
        return "NOT_IN_SBOM", None
    locked = sorted(version for version in versions if version)
    for text in locked:
        try:
            if Version(text) in affected:
                return "LOCK_MATCH", text
        except InvalidVersion:
            continue
    if locked:
        return "NO_MATCH", locked[0]
    return "UNPINNED", None


def capture(raw: RawCapture, row: dict, interval: float):
    """One SBOM; server errors are retried a few times before giving up."""
    for attempt in range(4):
        try:
            return get(
                raw,
                f"github/sbom/{row['repo_id']}.json",
                SBOM_URL.format(repo=row["full_name"]),
                accept="application/vnd.github+json",
                min_interval=interval,
            )
        except HTTPError as error:
            response = error.response
            if response is None or response.status_code < 500 or attempt == 3:
                raise
            sleep(30 * (attempt + 1))
    raise AssertionError("unreachable")


def collect(work: Workspace, *, fetch: bool) -> dict:
    config = settings(work)
    repos_ref = work.stage_ref("repos")
    if work.path(f"{STAGE}/manifest.json").is_file():
        if work.manifest(STAGE)["inputs"]["repos"] != repos_ref:
            raise EvidenceError("SBOM screening belongs to a different repository screen")
    frameworks = {canonicalize_name(name) for name in config["web_frameworks"]}
    sample = work.rows("cve_sample", "sample.jsonl")
    cves_of = defaultdict(list)
    for row in sample:
        cves_of[row["distribution"]].append(row)
    affected = defaultdict(set)
    for row in work.iter_rows("cves", "affected_releases.jsonl"):
        if row["distribution"] in cves_of:
            try:
                affected[row["cve_id"], row["distribution"]].add(Version(row["version"]))
            except InvalidVersion:
                pass
    found_for = defaultdict(set)
    for row in work.iter_rows("search", "hits.jsonl"):
        if not row["fork"] and not row["upstream"]:
            found_for[row["node_id"]].add(row["distribution"])
    passed = [row for row in work.rows("repos", "repositories.jsonl") if row["status"] == "PASS"]
    raw = RawCapture(work, fetch)
    screening, matches = [], []
    for number, repo in enumerate(passed, start=1):
        if number % 100 == 0 or number == len(passed):
            print(f"Step 3b   sbom   {number}/{len(passed)}", flush=True)
        path, receipt = capture(raw, repo, config["request_interval_seconds"])
        record = {
            "repo_id": repo["repo_id"],
            "node_id": repo["node_id"],
            "full_name": repo["full_name"],
            "http_status": receipt["status"],
            "receipt": raw.evidence(path),
        }
        if receipt["status"] != 200:
            screening.append(record | {"status": "SBOM_UNAVAILABLE"})
            continue
        packages = pypi_packages(read_json(path))
        web = sorted(frameworks & packages.keys())
        pairs = []
        for name in sorted(found_for[repo["node_id"]]):
            for cve in sorted(cves_of[name], key=lambda row: row["cve_id"]):
                match, version = level(packages.get(canonicalize_name(name)), affected[cve["cve_id"], name])
                pairs.append(
                    {
                        "cve_id": cve["cve_id"],
                        "distribution": name,
                        "repo_id": repo["repo_id"],
                        "full_name": repo["full_name"],
                        "level": match,
                        "version": version,
                        "group": cve["group"],
                        "severity": cve["severity"],
                    }
                )
        matches.extend(pairs)
        locked = sum(1 for pair in pairs if pair["level"] == "LOCK_MATCH")
        if not web:
            status = "NO_WEB_FRAMEWORK"
        elif len(packages) > config["max_pypi_packages"]:
            status = "TOO_MANY_PACKAGES"
        elif not locked:
            status = "NO_LOCK_MATCH"
        else:
            status = "PASS"
        screening.append(
            record
            | {
                "status": status,
                "pypi_packages": len(packages),
                "locked_packages": sum(1 for versions in packages.values() if any(versions)),
                "web_frameworks": web,
                "lock_matched_cves": locked,
            }
        )
    order = ("SBOM_UNAVAILABLE", "NO_WEB_FRAMEWORK", "TOO_MANY_PACKAGES", "NO_LOCK_MATCH")
    funnel, remaining = [], len(screening)
    for rule in order:
        remaining -= sum(1 for row in screening if row["status"] == rule)
        funnel.append({"after": rule, "repositories": remaining})
    ok = [row for row in screening if row["status"] != "SBOM_UNAVAILABLE"]
    winners = {row["repo_id"] for row in screening if row["status"] == "PASS"}
    kept = [pair for pair in matches if pair["repo_id"] in winners and pair["level"] == "LOCK_MATCH"]
    covered = {pair["cve_id"] for pair in kept}
    report = {
        "settings": config,
        "repositories": len(screening),
        "passed": len(winners),
        "status": dict(Counter(row["status"] for row in screening)),
        "funnel": funnel,
        "fails_rule_alone": {
            "NO_WEB_FRAMEWORK": sum(1 for row in ok if not row["web_frameworks"]),
            "TOO_MANY_PACKAGES": sum(1 for row in ok if row["pypi_packages"] > config["max_pypi_packages"]),
            "NO_LOCK_MATCH": sum(1 for row in ok if not row["lock_matched_cves"]),
        },
        "pair_levels": dict(Counter(pair["level"] for pair in matches)),
        "lock_matched_pairs_in_passing_repos": len(kept),
        "cves_with_passing_repo": len(covered),
        "cves_with_passing_repo_by_group": dict(Counter(row["group"] for row in sample if row["cve_id"] in covered)),
        "cves_with_passing_repo_by_severity": dict(Counter(row["severity"] for row in sample if row["cve_id"] in covered)),
        "distributions_with_passing_repo": len({pair["distribution"] for pair in kept}),
        "web_frameworks": dict(Counter(name for row in ok for name in row["web_frameworks"]).most_common()),
    }
    return work.seal(
        STAGE,
        {"sbom_screening.jsonl": screening, "matches.jsonl": matches, "report.json": report},
        inputs={"repos": repos_ref, "search": work.stage_ref("search"), "cve_sample": work.stage_ref("cve_sample"), "cves": work.stage_ref("cves")},
        repositories=len(screening),
        passed=len(winners),
    )


def main() -> None:
    arg = parser(__doc__, network=True)
    args = arg.parse_args()
    if not (args.work / "repos/manifest.json").is_file():
        arg.error(f"run Step 3b repository screening in {args.work} first")
    work = Workspace(args.work, args.protocol)
    try:
        manifest = collect(work, fetch=args.fetch)
    except (ValueError, FileNotFoundError) as error:
        arg.error(str(error))
    report = read_json(work.checked(manifest["outputs"]["report.json"]))
    print(json.dumps({key: value for key, value in report.items() if key != "settings"}, indent=2))
    print_result(manifest)


if __name__ == "__main__":
    main()
