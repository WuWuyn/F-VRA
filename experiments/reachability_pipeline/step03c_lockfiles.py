"""Step 3c: confirm each (CVE, repository) pair at the cutoff and choose the repository order.

Input repositories are those that pass Step 3b and either pass the SBOM screen
or have no SBOM (`SBOM_UNAVAILABLE`, GitHub keeps no dependency graph for them,
mostly repositories created in 2025-2026). For each, the git tree at the last
default-branch commit before the cutoff (Step 3b) is listed once
(`raw/github/trees/`), and every dependency file (requirements files,
`pyproject.toml`, `Pipfile`, `poetry.lock`, `uv.lock`, `Pipfile.lock`) in the
root or in a folder where Step 3a found one is read through the contents API at
that commit (`raw/github/contents/`), at most `lockfiles.max_files` per
repository, shallowest first. Code Search misses many lockfiles beside a
manifest it does return. When the tree cannot be listed, the files Step 3a
found and the root `pyproject.toml` are read.

A repository keeps the first rule it fails, or `PASS`:

- `FILES_UNAVAILABLE`: no dependency file could be read at that commit;
- `NO_WEB_FRAMEWORK`: no `sbom.web_frameworks` package in any file;
- `NO_PASSING_PAIR`: no (CVE, repository) pair passes the pair rules.

Each pair of a CVE in the frozen set and a repository found for its
distribution keeps the first rule it fails, or `PASS`:

- `NOT_LOCKED_AT_CUTOFF`: no file at the commit pins an affected version;
- `NOT_PURE_PYTHON`: the locked release ships platform wheels, or has no wheel
  and its sdist holds `lockfiles.compiled_suffixes` files or
  `lockfiles.extension_markers` in `setup.py`;
- `VF_NOT_IN_VERSION`: none of the CVE's vulnerable functions (Step 1 VF
  candidates) is defined in the locked release's file of the same path, by
  qualified name (`vf_match` `exact`) or by final name in another scope
  (`name_in_file`, kept and labelled for review).

Release archives are fetched from the PyPI URLs recorded in Step 1, kept under
`raw/pypi-files/`, and checked against their recorded SHA-256. Pairs also get
labels that select nothing: `direct` (declared in a manifest) or `transitive`,
the dependency depth from the lockfile graph (`poetry.lock`, `uv.lock`), and
the scope (`runtime`, `dev` or `unknown`). A repository whose largest lockfile
or SBOM lists more than `sbom.max_pypi_packages` packages is kept with
`large_environment`: its environment may not install or its call graph may not
converge, and its pairs are then reported in the Discussion, not counted as
reachable or unreachable.

Passing repositories are ordered greedily: each step takes the repository that
covers the most CVEs not yet covered, then the most distinct vulnerable
distributions, then the fewest Python bytes, then the lowest repository ID.
Once no repository adds a CVE, the rest follow by passing pairs, then the same
ties. Later steps take repositories in this order.
"""

from __future__ import annotations

import ast
import io
import json
import tarfile
import tomllib
import zipfile
from collections import Counter, defaultdict, deque
from pathlib import PurePosixPath
from urllib.parse import quote

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from .common import (
    EvidenceError,
    RawCapture,
    Workspace,
    checksum,
    digest,
    parser,
    print_result,
    read_json,
)
from .step03_discovery import EXACT, PARSERS, get, match_level

STAGE = "lockfiles"
CONTENTS_URL = "https://api.github.com/repos/{repo}/contents/{path}"
TREE_URL = "https://api.github.com/repos/{repo}/git/trees/{sha}"
SETTING_KEYS = ("request_interval_seconds", "compiled_suffixes", "extension_markers", "max_files")
LOCKS = ("poetry.lock", "uv.lock", "Pipfile.lock")
MANIFESTS = ("pyproject.toml", "requirements.txt", "Pipfile")
RANK = {"LOCK_MATCH": 2, "CONSTRAINT_MATCH": 1, "NO_MATCH": 0}


def settings(work: Workspace) -> dict:
    config = work.config.get("lockfiles")
    missing = [key for key in SETTING_KEYS if key not in (config or {})]
    if missing:
        raise EvidenceError("protocol.json lacks lockfiles settings: " + ", ".join(missing))
    if not all(key in (work.config.get("sbom") or {}) for key in ("web_frameworks", "max_pypi_packages")):
        raise EvidenceError("protocol.json lacks sbom.web_frameworks or sbom.max_pypi_packages")
    return config


def kind_of(path: str) -> str | None:
    name = PurePosixPath(path).name
    if name in ("pyproject.toml", "poetry.lock", "uv.lock", "Pipfile.lock", "Pipfile"):
        return name
    lower = path.lower()
    if lower.endswith(".txt") and ("requirements" in name.lower() or "/requirements/" in "/" + lower):
        return "requirements.txt"
    return None


def parse_pipfile(text: str) -> dict:
    data = tomllib.loads(text)
    found = defaultdict(list)
    for table, section in (("packages", "main"), ("dev-packages", "dev")):
        for name, value in (data.get(table) or {}).items():
            spec = value.get("version") if isinstance(value, dict) else value
            spec = None if not isinstance(spec, str) or spec.strip() in ("", "*") else spec.strip()
            exact = EXACT.match(spec or "")
            found[canonicalize_name(name)].append({"section": section, "version": exact.group(1) if exact else None, "specifier": spec})
    return dict(found)


def parse(path: str, text: str) -> dict:
    """Entries of one dependency file; requirements files named for dev or test count as dev."""
    kind = kind_of(path)
    found = parse_pipfile(text) if kind == "Pipfile" else PARSERS[kind](text)
    name = PurePosixPath(path).name.lower()
    if kind == "requirements.txt" and any(word in name for word in ("dev", "test", "lint", "doc", "ci")):
        found = {key: [entry | {"section": "dev"} for entry in value] for key, value in found.items()}
    return found


def lock_graph(kind: str, text: str) -> tuple[dict, set, set]:
    """(dependency graph, runtime roots, dev roots) of a poetry or uv lockfile; roots only for uv."""
    data = tomllib.loads(text)
    graph, runtime, dev = defaultdict(set), set(), set()
    for package in data.get("package") or []:
        name = canonicalize_name(package.get("name") or "")
        deps = package.get("dependencies") or {}
        names = deps.keys() if isinstance(deps, dict) else [item.get("name", "") for item in deps]
        source = package.get("source") or {}
        if kind == "uv.lock" and ("editable" in source or "virtual" in source):
            runtime |= {canonicalize_name(item) for item in names}
            for group in (package.get("dev-dependencies") or {}).values():
                dev |= {canonicalize_name(item.get("name", "")) for item in group}
            continue
        graph[name] |= {canonicalize_name(item) for item in names}
    return graph, runtime, dev


def depth(graph: dict, roots: set, target: str) -> int | None:
    seen, queue = {}, deque((root, 1) for root in sorted(roots))
    while queue:
        name, level = queue.popleft()
        if name in seen:
            continue
        seen[name] = level
        queue.extend((child, level + 1) for child in sorted(graph.get(name, ())) if child not in seen)
    return seen.get(target)


def tree_paths(raw: RawCapture, repo: dict, interval: float) -> tuple[list[str] | None, dict]:
    """Blob paths at the commit before the cutoff, or None when the tree cannot be listed."""
    url = TREE_URL.format(repo=repo["full_name"], sha=repo["head_before_cutoff"])
    path, receipt = get(raw, f"github/trees/{repo['repo_id']}.json", url, params={"recursive": "1"}, accept="application/vnd.github+json", min_interval=interval)
    record = {"http_status": receipt["status"], "receipt": raw.evidence(path)}
    if receipt["status"] != 200:
        return None, record
    data = read_json(path)
    record["truncated"] = bool(data.get("truncated"))
    return [item["path"] for item in data.get("tree") or [] if item.get("type") == "blob"], record


def choose_paths(tree: list[str] | None, hit_paths: set[str], limit: int) -> list[str]:
    """Dependency files to read: from the tree in the root and Step 3a folders, else the Step 3a files."""
    if tree is None:
        return sorted(hit_paths | {"pyproject.toml"})
    folders = {"."} | {str(PurePosixPath(path).parent) for path in hit_paths}
    folders |= {str(PurePosixPath(folder).parent) for folder in folders if PurePosixPath(folder).name == "requirements"}
    chosen = {path for path in tree if kind_of(path) and (str(PurePosixPath(path).parent) in folders or str(PurePosixPath(path).parent.parent) in folders and PurePosixPath(path).parent.name == "requirements")}
    chosen |= {path for path in hit_paths if path in set(tree)}
    return sorted(chosen, key=lambda path: (path.count("/"), path))[:limit]


def read_file(raw: RawCapture, repo: dict, path: str, interval: float):
    url = CONTENTS_URL.format(repo=repo["full_name"], path=quote(path))
    return get(
        raw,
        f"github/contents/{repo['repo_id']}/{digest({'path': path, 'ref': repo['head_before_cutoff']})}",
        url,
        params={"ref": repo["head_before_cutoff"]},
        accept="application/vnd.github.raw+json",
        min_interval=interval,
    )


def archive_names(data: bytes, filename: str) -> dict[str, bytes]:
    """Members of a wheel or sdist that later checks need: .py files, setup.py and compiled markers."""
    members = {}
    if filename.endswith((".whl", ".zip", ".egg")):
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for name in archive.namelist():
                members[name] = archive.read(name) if name.endswith((".py", "setup.py")) else b""
    else:
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            for member in archive.getmembers():
                if member.isfile():
                    handle = archive.extractfile(member) if member.name.endswith(".py") else None
                    members[member.name] = handle.read() if handle else b""
    return members


def compiled(members: dict, config: dict) -> list[str]:
    found = sorted(name for name in members if name.endswith(tuple(config["compiled_suffixes"])))
    for name, content in members.items():
        if PurePosixPath(name).name == "setup.py" and any(marker.encode() in content for marker in config["extension_markers"]):
            found.append(name)
    return found


def defined_names(source: bytes) -> set[str]:
    """Dotted names of functions and methods defined in a module, without the module prefix."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return set()
    found = set()

    def walk(node, prefix):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = f"{prefix}{child.name}"
                if not isinstance(child, ast.ClassDef):
                    found.add(name)
                walk(child, name + ".")
            else:
                walk(child, prefix)

    walk(tree, "")
    return found


def vf_present(members: dict, vf: dict) -> str | None:
    """How the release defines the VF: `exact`, `name_in_file` or None.

    The file matches by path suffix (wheel members start at the package, sdist
    members under a `name-version/` folder, upstream paths may start with `src/`).
    `exact`: the release file defines the VF's local name, its qualified name
    without the module prefix taken from the upstream path (with or without the
    leading folders that are not part of the import path). `name_in_file`: the
    file defines a function with the VF's final name in another scope, e.g. a
    module-level function that was a closure in the older release. Dunder names
    never match by name alone.
    """
    target = vf["file"].removeprefix("src/")
    qualified = vf["qualified_name"]
    parts = vf["file"].removesuffix(".py").removesuffix("/__init__").split("/")
    modules = [".".join(parts[index:]) for index in range(len(parts))]
    expected = {qualified[len(module) + 1 :] for module in modules if qualified.startswith(module + ".")}
    last = qualified.rsplit(".", 1)[-1]
    result = None
    for name, content in members.items():
        if not ("/" + name).endswith("/" + target):
            continue
        local = defined_names(content)
        if expected & local:
            return "exact"
        if not (last.startswith("__") and last.endswith("__")) and any(item.rsplit(".", 1)[-1] == last for item in local):
            result = "name_in_file"
    return result


def release_check(raw: RawCapture, rows: list[dict], vfs: list[dict], config: dict) -> dict:
    """Purity and VF presence for one (distribution, version)."""
    wheels = [row for row in rows if row["kind"] == "wheel"]
    pure_wheels = [row for row in wheels if row["tags"] and all(tag.endswith("-none-any") for tag in row["tags"])]
    if wheels and len(pure_wheels) != len(wheels):
        return {"purity": "PLATFORM_WHEELS", "pure": False, "vf_found": {}}
    choice = sorted(pure_wheels or [row for row in rows if row["kind"] == "sdist"], key=lambda row: row["filename"])
    if not choice:
        return {"purity": "NO_ARTIFACT", "pure": False, "vf_found": {}}
    row = choice[0]
    path, receipt = raw.get(f"pypi-files/{row['artifact_sha256']}/{row['filename']}", row["url"])
    if receipt["status"] != 200 or checksum(path) != row["artifact_sha256"]:
        return {"purity": "ARTIFACT_UNAVAILABLE", "pure": False, "vf_found": {}, "artifact": raw.evidence(path)}
    members = archive_names(path.read_bytes(), row["filename"])
    markers = [] if pure_wheels else compiled(members, config)
    found = {f"{vf['qualified_name']}@{vf['file']}": vf_present(members, vf) for vf in vfs}
    return {
        "purity": "PURE_WHEEL" if pure_wheels else ("COMPILED_SDIST" if markers else "PURE_SDIST"),
        "pure": not markers,
        "compiled_markers": markers[:10],
        "artifact": raw.evidence(path),
        "vf_found": found,
    }


def collect(work: Workspace, *, fetch: bool) -> dict:
    config = settings(work)
    frameworks = {canonicalize_name(name) for name in work.config["sbom"]["web_frameworks"]}
    max_packages = work.config["sbom"]["max_pypi_packages"]
    refs = {stage: work.stage_ref(stage) for stage in ("sbom", "repos", "search", "cve_sample", "cves")}
    if work.path(f"{STAGE}/manifest.json").is_file() and work.manifest(STAGE)["inputs"]["sbom"] != refs["sbom"]:
        raise EvidenceError("lockfile screening belongs to a different SBOM screen")
    sample = work.rows("cve_sample", "sample.jsonl")
    cves_of = defaultdict(list)
    for row in sample:
        cves_of[row["distribution"]].append(row)
    affected, releases = defaultdict(set), defaultdict(list)
    for row in work.iter_rows("cves", "affected_releases.jsonl"):
        if row["distribution"] in cves_of:
            releases[row["distribution"], row["version"]].append(row)
            try:
                affected[row["cve_id"], row["distribution"]].add(Version(row["version"]))
            except InvalidVersion:
                pass
    vfs, vfs_of = defaultdict(list), defaultdict(list)
    for row in work.iter_rows("cves", "vf_candidates.jsonl"):
        vfs[row["cve_id"], row["distribution"]].append(row)
        vfs_of[row["distribution"]].append(row)
    sbom = {row["repo_id"]: row for row in work.rows("sbom", "sbom_screening.jsonl")}
    repos = {row["repo_id"]: row for row in work.rows("repos", "repositories.jsonl") if row["status"] == "PASS"}
    hits = defaultdict(list)
    for row in work.iter_rows("search", "hits.jsonl"):
        if row["repo_id"] in repos and not row["fork"] and not row["upstream"]:
            hits[row["repo_id"]].append(row)
    candidates = sorted(key for key, row in sbom.items() if row["status"] in ("PASS", "SBOM_UNAVAILABLE"))

    raw = RawCapture(work, fetch)
    checks: dict = {}
    screening, pairs = [], []
    for number, repo_id in enumerate(candidates, start=1):
        if number % 50 == 0 or number == len(candidates):
            print(f"Step 3c   {number}/{len(candidates)}", flush=True)
        repo = repos[repo_id]
        hit_paths = {row["path"] for row in hits[repo_id] if kind_of(row["path"])}
        tree, tree_record = tree_paths(raw, repo, config["request_interval_seconds"])
        files = []
        for path in choose_paths(tree, hit_paths, config["max_files"]):
            file_path, receipt = read_file(raw, repo, path, config["request_interval_seconds"])
            record = {"path": path, "kind": kind_of(path), "http_status": receipt["status"], "receipt": raw.evidence(file_path)}
            if receipt["status"] == 200:
                text = file_path.read_bytes().decode("utf-8", errors="replace")
                try:
                    record["entries"] = parse(path, text)
                    record["graph"] = lock_graph(record["kind"], text) if record["kind"] in ("poetry.lock", "uv.lock") else None
                except (ValueError, KeyError, TypeError, AttributeError):
                    record["entries"] = None
            files.append(record)
        readable = [item for item in files if item.get("entries") is not None]
        names = set().union(*(item["entries"].keys() for item in readable)) if readable else set()
        lock_sizes = [len(item["entries"]) for item in readable if item["kind"] in LOCKS]
        web = sorted(frameworks & names)
        declared = defaultdict(set)
        for item in readable:
            if item["kind"] in MANIFESTS:
                for name, entries in item["entries"].items():
                    declared[name] |= {entry["section"] for entry in entries}
        runtime_roots = {name for name, sections in declared.items() if "main" in sections}
        repo_pairs = []
        for name in sorted({row["distribution"] for row in hits[repo_id]}):
            for cve in sorted(cves_of[name], key=lambda row: row["cve_id"]):
                best, chosen, where = "NO_MATCH", None, None
                for item in readable:
                    entries = item["entries"].get(canonicalize_name(name))
                    if not entries:
                        continue
                    level, entry = match_level(entries, affected[cve["cve_id"], name])
                    if RANK[level] > RANK[best]:
                        best, chosen, where = level, entry, item["path"]
                pair = {
                    "cve_id": cve["cve_id"],
                    "distribution": name,
                    "repo_id": repo_id,
                    "full_name": repo["full_name"],
                    "group": cve["group"],
                    "severity": cve["severity"],
                    "level_at_cutoff": best,
                    "version": chosen["version"] if chosen and best == "LOCK_MATCH" else None,
                    "file": where,
                }
                canon = canonicalize_name(name)
                pair["dependency"] = "direct" if canon in declared else ("transitive" if canon in names else "absent")
                depths = []
                for item in readable:
                    if item.get("graph"):
                        graph, uv_runtime, _ = item["graph"]
                        if (found := depth(graph, uv_runtime or runtime_roots, canon)) is not None:
                            depths.append(found)
                pair["depth"] = 1 if canon in runtime_roots else (min(depths) if depths else None)
                sections = {entry["section"] for item in readable for entry in item["entries"].get(canon, [])} - {"lock"}
                pair["scope"] = "runtime" if "main" in sections or pair["depth"] else ("dev" if sections else "unknown")
                if best != "LOCK_MATCH":
                    pair["status"] = "NOT_LOCKED_AT_CUTOFF"
                else:
                    key = (name, pair["version"])
                    if key not in checks:
                        rows = releases.get(key) or releases.get((name, str(Version(pair["version"]))), [])
                        unique = {(vf["file"], vf["qualified_name"]): vf for vf in vfs_of[name]}
                        checks[key] = release_check(raw, rows, list(unique.values()), config)
                    check = checks[key]
                    pair["purity"] = check["purity"]
                    matches = [check["vf_found"].get(f"{vf['qualified_name']}@{vf['file']}") for vf in vfs[cve["cve_id"], name]]
                    found = [match is not None for match in matches]
                    pair["vfs"] = len(found)
                    pair["vfs_in_version"] = sum(found)
                    pair["vf_match"] = "exact" if "exact" in matches else ("name_in_file" if any(found) else None)
                    if not check["pure"]:
                        pair["status"] = "NOT_PURE_PYTHON"
                    elif not any(found):
                        pair["status"] = "VF_NOT_IN_VERSION"
                    else:
                        pair["status"] = "PASS"
                repo_pairs.append(pair)
        passing = [pair for pair in repo_pairs if pair["status"] == "PASS"]
        if not readable:
            status = "FILES_UNAVAILABLE"
        elif not web:
            status = "NO_WEB_FRAMEWORK"
        elif not passing:
            status = "NO_PASSING_PAIR"
        else:
            status = "PASS"
        pairs.extend(repo_pairs)
        screening.append(
            {
                "repo_id": repo_id,
                "full_name": repo["full_name"],
                "source": "sbom" if sbom[repo_id]["status"] == "PASS" else "no_sbom",
                "head_before_cutoff": repo["head_before_cutoff"],
                "status": status,
                "files": [{key: value for key, value in item.items() if key not in ("entries", "graph")} | {"parsed": item.get("entries") is not None} for item in files],
                "web_frameworks": web,
                "lock_packages": max(lock_sizes) if lock_sizes else None,
                "large_environment": max(lock_sizes + [sbom[repo_id].get("pypi_packages") or 0]) > max_packages,
                "tree": tree_record,
                "passing_pairs": len(passing),
                "python_bytes": repo["python_bytes"],
            }
        )

    winners = {row["repo_id"]: row for row in screening if row["status"] == "PASS"}
    cover = defaultdict(set)
    dists = defaultdict(set)
    for pair in pairs:
        if pair["repo_id"] in winners and pair["status"] == "PASS":
            cover[pair["repo_id"]].add(pair["cve_id"])
            dists[pair["repo_id"]].add(pair["distribution"])
    order, covered, left = [], set(), set(winners)
    while left:
        best = min(left, key=lambda key: (-len(cover[key] - covered), -len(dists[key]), winners[key]["python_bytes"], key))
        new = cover[best] - covered
        if not new:
            break
        order.append({"repo_id": best, "full_name": winners[best]["full_name"], "new_cves": len(new), "cves": len(cover[best]), "distributions": len(dists[best]), "python_bytes": winners[best]["python_bytes"], "large_environment": winners[best]["large_environment"]})
        covered |= new
        left.remove(best)
    for key in sorted(left, key=lambda key: (-len(cover[key]), -len(dists[key]), winners[key]["python_bytes"], key)):
        order.append({"repo_id": key, "full_name": winners[key]["full_name"], "new_cves": 0, "cves": len(cover[key]), "distributions": len(dists[key]), "python_bytes": winners[key]["python_bytes"], "large_environment": winners[key]["large_environment"]})
    for rank_number, row in enumerate(order, start=1):
        row["rank"] = rank_number

    repo_order = ("FILES_UNAVAILABLE", "NO_WEB_FRAMEWORK", "NO_PASSING_PAIR")
    funnel, remaining = [], len(screening)
    for rule in repo_order:
        remaining -= sum(1 for row in screening if row["status"] == rule)
        funnel.append({"after": rule, "repositories": remaining})
    pair_funnel, remaining = [], len(pairs)
    for rule in ("NOT_LOCKED_AT_CUTOFF", "NOT_PURE_PYTHON", "VF_NOT_IN_VERSION"):
        remaining -= sum(1 for pair in pairs if pair["status"] == rule)
        pair_funnel.append({"after": rule, "pairs": remaining})
    kept = [pair for pair in pairs if pair["repo_id"] in winners and pair["status"] == "PASS"]
    kept_cves = {pair["cve_id"] for pair in kept}
    report = {
        "settings": config,
        "repositories": len(screening),
        "by_source": dict(Counter(row["source"] for row in screening)),
        "status": dict(Counter(row["status"] for row in screening)),
        "status_by_source": {source: dict(Counter(row["status"] for row in screening if row["source"] == source)) for source in ("sbom", "no_sbom")},
        "funnel": funnel,
        "pairs": len(pairs),
        "pair_status": dict(Counter(pair["status"] for pair in pairs)),
        "pair_funnel": pair_funnel,
        "purity_of_locked_releases": dict(Counter(check["purity"] for check in checks.values())),
        "passed_repositories": len(winners),
        "large_environment_repositories": sum(1 for row in winners.values() if row["large_environment"]),
        "large_environment_pairs": sum(1 for pair in kept if winners[pair["repo_id"]]["large_environment"]),
        "trees": dict(Counter(str(row["tree"]["http_status"]) + (" truncated" if row["tree"].get("truncated") else "") for row in screening)),
        "passed_pairs": len(kept),
        "cves_covered": len(kept_cves),
        "cves_covered_by_group": dict(Counter(row["group"] for row in sample if row["cve_id"] in kept_cves)),
        "cves_covered_by_severity": dict(Counter(row["severity"] for row in sample if row["cve_id"] in kept_cves)),
        "distributions_covered": len({pair["distribution"] for pair in kept}),
        "pairs_by_dependency": dict(Counter(pair["dependency"] for pair in kept)),
        "pairs_by_depth": dict(Counter(str(pair["depth"]) for pair in kept)),
        "pairs_by_scope": dict(Counter(pair["scope"] for pair in kept)),
        "pairs_by_vf_match": dict(Counter(pair["vf_match"] for pair in kept)),
        "greedy_repositories": sum(1 for row in order if row["new_cves"]),
        "cves_per_repository": dict(sorted(Counter(row["cves"] for row in order).items())),
    }
    return work.seal(
        STAGE,
        {"repo_screening.jsonl": screening, "pairs.jsonl": pairs, "selection.jsonl": order, "report.json": report},
        inputs=refs,
        repositories=len(screening),
        passed=len(winners),
    )


def main() -> None:
    arg = parser(__doc__, network=True)
    args = arg.parse_args()
    if not (args.work / "sbom/manifest.json").is_file():
        arg.error(f"run the SBOM screen in {args.work} first")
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
