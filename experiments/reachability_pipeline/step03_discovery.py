"""Step 3: find repositories that declare a distribution of the CVE set in a manifest.

For every distribution in the frozen CVE set, GitHub Code Search is asked for
files with an exact dependency filename that mention the distribution name.
From each result page a fixed number of files is chosen in
`rank(seed, "discovery", "<distribution>|<repo_id>|<path>")` order, fetched by
blob SHA and parsed. A file counts only when the distribution sits in a parsed
dependency field. Each declaring file is then compared with the affected
versions of every CVE of that distribution in the set:

- `LOCK_MATCH`: an exact pin (lockfile entry or `==`) on an affected version.
- `CONSTRAINT_MATCH`: a range that admits at least one affected version.
- `NO_MATCH`: the pin or range excludes every affected version.

Search results reflect GitHub's index when captured. Step 4 pins each
repository to a revision before the cutoff and re-reads the manifest there.
Searches run per distribution, so every CVE of a searched distribution is
matched against the same files.

Searches run one at a time at the protocol's search interval. Chosen files are
downloaded by `--workers` background threads while the next searches wait, then
parsed in a fixed order, so the number of workers never changes the output.
"""

from __future__ import annotations

import json
import re
import threading
import tomllib
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from time import monotonic, sleep, time

from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version
from requests import ConnectionError as RequestsConnectionError
from requests import HTTPError, Timeout

from .common import (
    EvidenceError,
    RawCapture,
    Workspace,
    digest,
    parser,
    print_result,
    rank,
    read_json,
)

STAGE = "discovery"
SEARCH_URL = "https://api.github.com/search/code"
BLOB_URL = "https://api.github.com/repos/{repo}/git/blobs/{sha}"
SETTING_KEYS = ("files", "per_page", "pages", "fetch_per_query", "search_interval_seconds")
EXACT = re.compile(r"^===?\s*([^\s,;]+)$")


def settings(work: Workspace) -> dict:
    config = work.config.get("code_search")
    missing = [key for key in SETTING_KEYS if key not in (config or {})]
    if missing:
        raise EvidenceError("protocol.json lacks code_search settings: " + ", ".join(missing))
    for spec in config["files"]:
        if spec.get("kind") not in PARSERS or not spec.get("query") or not spec.get("name_pattern"):
            raise ValueError(f"code_search.files entry needs a known kind, query and name_pattern: {spec}")
        re.compile(spec["name_pattern"])
    return config


def search_terms(name: str) -> list[str]:
    """The canonical name, plus its underscore spelling when it differs."""
    terms = [name]
    if "-" in name:
        terms.append(name.replace("-", "_"))
    return terms


def get(raw: RawCapture, name: str, url: str, **kwargs):
    """RawCapture.get with waits for GitHub rate limits and dropped connections."""
    for attempt in range(6):
        try:
            return raw.get(name, url, **kwargs)
        except (RequestsConnectionError, Timeout):
            if attempt == 5:
                raise
            sleep(10 * 2**attempt)
            continue
        except HTTPError as error:
            response = error.response
            if response is None or response.status_code not in {403, 429} or attempt == 5:
                raise
            reset = response.headers.get("Retry-After") or response.headers.get("X-RateLimit-Reset")
            wait = 60.0
            if reset and reset.isdigit():
                value = int(reset)
                wait = value if value < 10**6 else max(0, value - time()) + 1
            sleep(min(wait, 900))
    raise AssertionError("unreachable")


# ---------------------------------------------------------------------------
# Manifest parsing. Each parser returns {canonical name: [entry, ...]} where an
# entry is {"section": str, "version": exact or None, "specifier": str or None}.


def _requirement(text: str, section: str) -> tuple[str, dict] | None:
    try:
        req = Requirement(text)
    except InvalidRequirement:
        return None
    spec = str(req.specifier)
    exact = EXACT.match(spec.strip())
    return canonicalize_name(req.name), {
        "section": section,
        "version": exact.group(1) if exact else None,
        "specifier": spec or None,
    }


def parse_requirements(text: str) -> dict:
    found = defaultdict(list)
    for line in text.splitlines():
        line = line.split(" #", 1)[0].strip()
        if not line or line.startswith(("#", "-", "git+", "http:", "https:", "file:")):
            continue
        line = line.split(" \\", 1)[0].split(" --hash", 1)[0].strip()
        if item := _requirement(line, "main"):
            found[item[0]].append(item[1])
    return dict(found)


def _poetry_spec(value) -> str | None:
    version = value.get("version") if isinstance(value, dict) else value
    if not isinstance(version, str) or version.strip() in {"", "*"}:
        return None
    version = version.strip()
    if version[0].isdigit():
        return f"=={version}"
    if version.startswith("^"):
        base = Version(version[1:])
        parts = list(base.release) + [0, 0]
        head = next((i for i, part in enumerate(parts[:3]) if part), 2)
        upper = parts[: head + 1]
        upper[head] += 1
        return f">={base},<{'.'.join(map(str, upper))}"
    if version.startswith("~") and not version.startswith("~="):
        base = Version(version[1:])
        parts = list(base.release) + [0]
        upper = [parts[0], parts[1] + 1] if len(base.release) > 1 else [parts[0] + 1]
        return f">={base},<{'.'.join(map(str, upper))}"
    return version.replace(" ", "")


def parse_pyproject(text: str) -> dict:
    data = tomllib.loads(text)
    found = defaultdict(list)
    project = data.get("project") or {}
    groups = [("main", project.get("dependencies") or [])]
    groups += [(f"extra:{key}", value) for key, value in (project.get("optional-dependencies") or {}).items()]
    groups += [(f"group:{key}", value) for key, value in (data.get("dependency-groups") or {}).items()]
    for section, items in groups:
        for text_item in items:
            if isinstance(text_item, str) and (item := _requirement(text_item, section)):
                found[item[0]].append(item[1])
    poetry = (data.get("tool") or {}).get("poetry") or {}
    tables = [("main", poetry.get("dependencies") or {}), ("dev", poetry.get("dev-dependencies") or {})]
    tables += [(f"group:{key}", (value or {}).get("dependencies") or {}) for key, value in (poetry.get("group") or {}).items()]
    for section, table in tables:
        for name, value in table.items():
            if canonicalize_name(name) == "python":
                continue
            try:
                spec = _poetry_spec(value)
                SpecifierSet(spec or "")
            except (InvalidVersion, InvalidSpecifier):
                spec = None
            exact = EXACT.match(spec or "")
            found[canonicalize_name(name)].append(
                {"section": section, "version": exact.group(1) if exact else None, "specifier": spec}
            )
    return dict(found)


def _lock_packages(packages, section_of) -> dict:
    found = defaultdict(list)
    for package in packages or []:
        name, version = package.get("name"), package.get("version")
        if name and isinstance(version, str):
            found[canonicalize_name(name)].append(
                {"section": section_of(package), "version": version, "specifier": f"=={version}"}
            )
    return dict(found)


def parse_poetry_lock(text: str) -> dict:
    data = tomllib.loads(text)

    def section(package):
        groups = package.get("groups") or [package.get("category") or "main"]
        return "main" if "main" in groups else f"group:{','.join(sorted(groups))}"

    return _lock_packages(data.get("package"), section)


def parse_uv_lock(text: str) -> dict:
    data = tomllib.loads(text)
    packages = [item for item in data.get("package") or [] if "editable" not in (item.get("source") or {}) and "virtual" not in (item.get("source") or {})]
    return _lock_packages(packages, lambda package: "lock")


def parse_pipfile_lock(text: str) -> dict:
    data = json.loads(text)
    found = defaultdict(list)
    for section in ("default", "develop"):
        for name, value in (data.get(section) or {}).items():
            spec = value.get("version") if isinstance(value, dict) else None
            exact = EXACT.match(spec or "")
            found[canonicalize_name(name)].append(
                {"section": "main" if section == "default" else "dev", "version": exact.group(1) if exact else None, "specifier": spec}
            )
    return dict(found)


PARSERS = {
    "requirements.txt": parse_requirements,
    "pyproject.toml": parse_pyproject,
    "poetry.lock": parse_poetry_lock,
    "uv.lock": parse_uv_lock,
    "Pipfile.lock": parse_pipfile_lock,
}


def match_level(entries: list[dict], affected: set[Version]) -> tuple[str, dict]:
    """Strongest match over the declarations of one distribution in one file."""
    best, chosen = "NO_MATCH", entries[0]
    for entry in entries:
        if entry["version"]:
            try:
                pinned = Version(entry["version"])
            except InvalidVersion:
                continue
            if pinned in affected:
                return "LOCK_MATCH", entry
            continue
        try:
            spec = SpecifierSet(entry["specifier"] or "")
        except InvalidSpecifier:
            continue
        if any(spec.contains(version, prereleases=True) for version in affected) and best == "NO_MATCH":
            best, chosen = "CONSTRAINT_MATCH", entry
    return best, chosen


def selected(rows: list[dict], name: str, upstream: set, limit: int) -> list[tuple[dict, str]]:
    """Status of each search hit in rank order: FORK, UPSTREAM_REPOSITORY, NOT_FETCHED or FETCH."""
    out, taken = [], 0
    for row in rows:
        if row["fork"]:
            out.append((row, "FORK"))
        elif row["full_name"].lower() in upstream:
            out.append((row, "UPSTREAM_REPOSITORY"))
        elif taken >= limit:
            out.append((row, "NOT_FETCHED"))
        else:
            taken += 1
            out.append((row, "FETCH"))
    return out


def blob(raw: RawCapture, row: dict):
    return get(
        raw,
        f"github/blobs/{row['repo_id']}/{row['blob_sha']}",
        BLOB_URL.format(repo=row["full_name"], sha=row["blob_sha"]),
        accept="application/vnd.github.raw+json",
    )


def collect(work: Workspace, *, fetch: bool, workers: int = 4, blob_interval: float = 0.75) -> dict:
    config = settings(work)
    sample_ref = work.stage_ref("cve_sample")
    if work.path(f"{STAGE}/manifest.json").is_file():
        if work.manifest(STAGE)["inputs"]["cve_sample"] != sample_ref:
            raise EvidenceError("discovery belongs to a different CVE set")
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
    upstream = defaultdict(set)
    for row in work.iter_rows("cves", "vf_candidates.jsonl"):
        if row.get("upstream_repo") and row["distribution"] in cves_of:
            upstream[row["distribution"]].add(row["upstream_repo"].rstrip("/").lower().removeprefix("https://github.com/"))

    raw = RawCapture(work, fetch)
    if fetch:
        raw.source()
    local = threading.local()
    guard = threading.Lock()
    repo_locks: dict = defaultdict(threading.Lock)
    submitted = set()
    pace = {"next": 0.0}

    def paced() -> None:
        # Spread live blob requests across all threads under the core API
        # limit (5,000 per hour); recorded blobs are read without waiting.
        with guard:
            wait = pace["next"] - monotonic()
            pace["next"] = max(pace["next"], monotonic()) + blob_interval
        if wait > 0:
            sleep(wait)

    def download(row: dict) -> None:
        # One writer per repository directory: Windows path resolution fails
        # when two threads create files in the same new directory at once.
        if not hasattr(local, "raw"):
            local.raw = RawCapture(work, fetch)
            local.raw._source = raw._source
        with guard:
            lock = repo_locks[row["repo_id"]]
        with lock:
            receipt = work.path(f"raw/github/blobs/{row['repo_id']}/{row['blob_sha']}.receipt.json")
            if fetch and not receipt.exists():
                paced()
            blob(local.raw, row)

    queries, files, matches = [], [], []
    names = sorted(cves_of)
    plans, pending = {}, []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for number, name in enumerate(names, start=1):
            print(f"Step 3   {number}/{len(names)}   {name}", flush=True)
            results = {}
            for spec in config["files"]:
                filename, pattern = spec["kind"], re.compile(spec["name_pattern"])
                for term in search_terms(name):
                    query = f'"{term}" {spec["query"]}'
                    for page in range(1, config["pages"] + 1):
                        params = {"q": query, "per_page": config["per_page"], "page": page}
                        path, receipt = get(
                            raw,
                            f"github/code-search/{digest(params)}.json",
                            SEARCH_URL,
                            params=params,
                            accept="application/vnd.github+json",
                            min_interval=config["search_interval_seconds"],
                        )
                        record = {"distribution": name, "filename": filename, "query": query, "page": page, "http_status": receipt["status"], "receipt": raw.evidence(path)}
                        if receipt["status"] != 200:
                            queries.append(record | {"status": "SEARCH_UNAVAILABLE"})
                            break
                        data = read_json(path)
                        items = data.get("items") or []
                        queries.append(record | {"status": "CAPTURED", "total_count": data["total_count"], "incomplete_results": data["incomplete_results"], "returned": len(items), "truncated": data["total_count"] > config["per_page"] * config["pages"]})
                        for item in items:
                            repo = item["repository"]
                            key = (repo["id"], item["path"])
                            if key not in results and pattern.fullmatch(item["name"]):
                                results[key] = {"filename": filename, "file_name": item["name"], "repo_id": repo["id"], "full_name": repo["full_name"], "fork": bool(repo.get("fork")), "path": item["path"], "blob_sha": item["sha"]}
                        if page * config["per_page"] >= min(data["total_count"], 1000):
                            break
            by_file = defaultdict(list)
            for row in results.values():
                row["rank_hash"] = rank(work.seed, "discovery", f"{name}|{row['repo_id']}|{row['path']}")[0]
                by_file[row["filename"]].append(row)
            plan = []
            for filename, rows in sorted(by_file.items()):
                rows.sort(key=lambda row: (row["rank_hash"], row["repo_id"], row["path"]))
                plan += selected(rows, name, upstream[name], config["fetch_per_query"])
            plans[name] = plan
            for row, status in plan:
                key = row["repo_id"], row["blob_sha"]
                if status == "FETCH" and key not in submitted:
                    submitted.add(key)
                    pending.append(pool.submit(download, row))
            finished = [item for item in pending if item.done()]
            for future in finished:
                future.result()
            pending = [item for item in pending if item not in finished]
            if number % 10 == 0:
                print(f"Step 3   files queued {len(pending)}   submitted {len(submitted)}", flush=True)
        print(f"Step 3   searches done; waiting for {len(pending)} file downloads", flush=True)
        for count, future in enumerate(pending, start=1):
            future.result()
            if count % 1000 == 0:
                print(f"Step 3   files downloaded {count}/{len(pending)}", flush=True)

    for name in names:
        for row, status in plans[name]:
            base = {"distribution": name} | row
            if status != "FETCH":
                files.append(base | {"status": status})
                continue
            filename = row["filename"]
            path, receipt = blob(raw, row)
            if receipt["status"] != 200:
                files.append(base | {"status": "BLOB_UNAVAILABLE", "http_status": receipt["status"]})
                continue
            try:
                parsed = PARSERS[filename](path.read_bytes().decode("utf-8-sig"))
            except (UnicodeDecodeError, ValueError, tomllib.TOMLDecodeError, InvalidVersion, InvalidSpecifier) as error:
                files.append(base | {"status": "PARSE_ERROR", "error": type(error).__name__, "blob": raw.evidence(path)})
                continue
            entries = parsed.get(name)
            closure = sorted(
                f"{dep}=={entry['version']}"
                for dep, items in parsed.items()
                for entry in items
                if entry["version"]
            )
            files.append(base | {"status": "DECLARED" if entries else "NOT_DECLARED", "blob": raw.evidence(path), "pinned": closure})
            if not entries:
                continue
            for sampled in cves_of[name]:
                level, entry = match_level(entries, affected[sampled["cve_id"], name])
                matches.append(
                    {
                        "cve_id": sampled["cve_id"],
                        "distribution": name,
                        "group": sampled["group"],
                        "severity": sampled["severity"],
                        "repo_id": row["repo_id"],
                        "full_name": row["full_name"],
                        "path": row["path"],
                        "filename": filename,
                        "level": level,
                        "section": entry["section"],
                        "version": entry["version"],
                        "specifier": entry["specifier"],
                    }
                )
    order = {"LOCK_MATCH": 0, "CONSTRAINT_MATCH": 1, "NO_MATCH": 2}
    best = {}
    for row in matches:
        key = row["cve_id"], row["repo_id"]
        if key not in best or order[row["level"]] < order[best[key]["level"]]:
            best[key] = row
    candidates = sorted(best.values(), key=lambda row: (row["cve_id"], row["repo_id"]))
    levels = Counter((row["cve_id"], row["level"]) for row in candidates)
    per_cve = {
        row["cve_id"]: {
            "distribution": row["distribution"],
            "group": row["group"],
            "severity": row["severity"],
            **{level: levels[row["cve_id"], level] for level in order},
        }
        for row in sample
    }
    shared = Counter()
    for row in files:
        if row["status"] == "DECLARED" and row["filename"] != "pyproject.toml":
            shared.update(set(row["pinned"]))
    lock_projects = len({row["repo_id"] for row in files if row["status"] == "DECLARED" and row["pinned"]})
    report = {
        "settings": config,
        "distributions": len(names),
        "search_requests": len(queries),
        "truncated_queries": sum(1 for row in queries if row.get("truncated")),
        "file_status": dict(Counter(row["status"] for row in files)),
        "candidate_levels": dict(Counter(row["level"] for row in candidates)),
        "cves_with_lock_match": sum(1 for row in per_cve.values() if row["LOCK_MATCH"]),
        "cves_without_declaring_repo": sum(1 for row in per_cve.values() if not any(row[level] for level in order)),
        "per_cve": per_cve,
        "lock_matched_pairs": sum(1 for row in candidates if row["level"] == "LOCK_MATCH"),
        "lock_matched_repositories": len({row["repo_id"] for row in candidates if row["level"] == "LOCK_MATCH"}),
        "share": {
            "projects_with_pins": lock_projects,
            "pinned_versions": len(shared),
            "in_at_least": {str(n): sum(1 for count in shared.values() if count >= n) for n in (2, 5, 10)},
        },
    }
    return work.seal(
        STAGE,
        {
            "queries.jsonl": queries,
            "files.jsonl": files,
            "matches.jsonl": matches,
            "candidates.jsonl": candidates,
            "report.json": report,
        },
        inputs={"cve_sample": sample_ref, "cves": work.stage_ref("cves")},
        candidates=len(candidates),
    )


def main() -> None:
    arg = parser(__doc__, network=True)
    arg.add_argument("--workers", type=int, default=4, help="Background threads that download chosen files (does not change the output)")
    arg.add_argument("--blob-interval", type=float, default=0.75, help="Seconds between live file requests across all threads (0.75 keeps under 5,000 per hour)")
    args = arg.parse_args()
    if not (args.work / "cve_sample/manifest.json").is_file():
        arg.error(f"freeze the CVE set in {args.work} before discovery")
    work = Workspace(args.work, args.protocol)
    try:
        manifest = collect(work, fetch=args.fetch, workers=args.workers, blob_interval=args.blob_interval)
    except (ValueError, FileNotFoundError) as error:
        arg.error(str(error))
    report = read_json(work.checked(manifest["outputs"]["report.json"]))
    print(json.dumps({key: report[key] for key in ("distributions", "search_requests", "file_status", "candidate_levels", "cves_with_lock_match", "lock_matched_pairs", "lock_matched_repositories", "share")}, indent=2))
    print_result(manifest)


if __name__ == "__main__":
    main()
