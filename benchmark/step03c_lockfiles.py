"""Step 3c: confirm each (CVE, repository) pair at the cutoff and choose the repository order.

Input repositories are those that pass Step 3b and either pass the SBOM screen
or have no SBOM (`SBOM_UNAVAILABLE`, GitHub keeps no dependency graph for them,
mostly repositories created in 2025-2026). Everything is read through GitHub
GraphQL `object(expression: "<commit>:<path>")` at the last default-branch
commit before the cutoff (Step 3b), many repositories per request, with
receipts under `raw/github/graphql/tree/` and `raw/github/graphql/blob/`; a
failed request is split in half. First, two levels of the tree under the root
and under each folder where Step 3a found a dependency file (at most
`lockfiles.max_folders`, `lockfiles.tree_batch_size` repositories per request).
Then every dependency file (requirements files, `pyproject.toml`, `Pipfile`,
`poetry.lock`, `uv.lock`, `Pipfile.lock`) in those folders or a `requirements/`
folder below them, at most `lockfiles.max_files` per repository, shallowest
first (`lockfiles.blob_batch_size` files per request). Code Search misses many
lockfiles beside a manifest it does return. A file GraphQL truncates (large
lockfiles) or fails on is read through the REST contents API at the same
commit (`raw/github/contents/`). When no tree is returned, the
files Step 3a found and the root `pyproject.toml` are read.

A repository keeps the first rule it fails, or `PASS`:

- `FILES_UNAVAILABLE`: no dependency file could be read at that commit;
- `NO_WEB_FRAMEWORK`: no `sbom.web_frameworks` package in any file;
- `NO_PASSING_PAIR`: no (CVE, repository) pair passes the pair rules.

Each pair of a CVE in the frozen set and a repository found for its
distribution keeps the first rule it fails, or `PASS`:

- `NOT_LOCKED_AT_CUTOFF`: no file at the commit pins an affected version;
- `RELEASE_UNAVAILABLE`: no archive of the locked release could be read;
- `VF_NOT_PYTHON`: no VF of the CVE is Python source in the release: its file
  is not a `.py` file, or the release ships that module only compiled (a
  `lockfiles.compiled_suffixes` file with the same stem and no `.py`);
- `VF_NOT_IN_VERSION`: none of the CVE's vulnerable functions (Step 1 VF
  candidates) is defined in the locked release's file of the same path, by
  qualified name (`vf_match` `exact`) or by final name in another scope
  (`name_in_file`, kept and labelled for review).

Release archives are fetched from the PyPI URLs recorded in Step 1, kept under
`raw/pypi-files/`, and checked against their recorded SHA-256: a pure-Python
wheel when there is one, else the sdist, else the first platform wheel by name.
Two labels select nothing: `compiled_parts` (the release ships platform wheels,
or its archive holds `lockfiles.compiled_suffixes` files or
`lockfiles.extension_markers` in `setup.py`), and `compiled_twin` (a VF's
module has a compiled alternative in the same folder, e.g. `http_parser.py` and
`_http_parser.pyx`, so the running code may not be the VF). Pairs with
`compiled_twin` are analysed with the Python path and reported in the
Discussion, not counted as reachable or unreachable. Pairs also get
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
Once no repository adds a CVE, each step takes the repository that locks the
most (distribution, version) releases already locked by the repositories before
it, then the most passing CVEs, then the same ties, so that repositories added
after full CVE coverage raise release sharing (RQ4, shared builds) as fast as
possible. Later steps take repositories in this order. Changed on 2026-12-10,
before any Step 4 result; the earlier rule ordered the rest by passing CVEs.
"""

from __future__ import annotations

import ast
import io
import json
import tarfile
import threading
import tomllib
import zipfile
from collections import Counter, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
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
from .step03b_repos import post

STAGE = "lockfiles"
CONTENTS_URL = "https://api.github.com/repos/{repo}/contents/{path}"
SETTING_KEYS = ("request_interval_seconds", "compiled_suffixes", "extension_markers", "max_files", "tree_batch_size", "blob_batch_size", "max_folders")
TREE_FRAGMENT = "fragment T on Tree { entries { path type object { ... on Tree { entries { path type } } } } }"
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


def tree_query(batch: list[tuple[dict, list[str]]]) -> str:
    """Two levels of the git tree under each folder, per repository, at the commit before the cutoff."""
    parts = []
    for index, (repo, folders) in enumerate(batch):
        sha = repo["head_before_cutoff"]
        trees = " ".join(
            f"t{number}: object(expression: {json.dumps(sha + ':' + ('' if folder == '.' else folder))}) {{ ...T }}"
            for number, folder in enumerate(folders)
        )
        parts.append(f"a{index}: node(id: {json.dumps(repo['node_id'])}) {{ ... on Repository {{ {trees} }} }}")
    return "query { " + " ".join(parts) + " rateLimit { cost } }\n" + TREE_FRAGMENT


def blob_query(batch: list[tuple[dict, str]]) -> str:
    """The text of each (repository, path) at the commit before the cutoff."""
    parts = [
        f"a{index}: node(id: {json.dumps(repo['node_id'])}) {{ ... on Repository {{ "
        f"object(expression: {json.dumps(repo['head_before_cutoff'] + ':' + path)}) {{ ... on Blob {{ byteSize isTruncated isBinary text }} }} }} }}"
        for index, (repo, path) in enumerate(batch)
    ]
    return "query { " + " ".join(parts) + " rateLimit { cost } }"


def fetch_aliases(raw: RawCapture, kind: str, batch: list, build, interval: float, calls: list) -> list:
    """(data, receipt, alias) per item; a failed or incomplete request is split in half, recursively."""
    body = {"query": build(batch)}
    path, receipt = post(raw, f"github/graphql/{kind}/{digest(body)}.json", body, interval)
    data = {}
    if receipt["status"] == 200:
        try:
            data = read_json(path)
        except ValueError:
            data = {}
    found = data.get("data") or {}
    complete = all(f"a{index}" in found for index in range(len(batch)))
    calls.append({"pass": kind, "items": len(batch), "http_status": receipt["status"], "receipt": raw.evidence(path), "resolved": complete})
    if complete:
        return [(found[f"a{index}"], raw.evidence(path), f"a{index}") for index in range(len(batch))]
    if len(batch) == 1:
        return [(None, raw.evidence(path), None)]
    middle = len(batch) // 2
    return fetch_aliases(raw, kind, batch[:middle], build, interval, calls) + fetch_aliases(raw, kind, batch[middle:], build, interval, calls)


def run_batches(work: Workspace, fetch: bool, workers: int, kind: str, items: list, size: int, build, interval: float) -> tuple[list, list]:
    """fetch_aliases over fixed batches in threads; results keep item order."""
    chunks = [items[start : start + size] for start in range(0, len(items), size)]
    local = threading.local()

    def run(chunk):
        if not hasattr(local, "raw"):
            local.raw = RawCapture(work, fetch)
        calls: list = []
        return fetch_aliases(local.raw, kind, chunk, build, interval, calls), calls

    results, calls = [], []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for number, (found, chunk_calls) in enumerate(pool.map(run, chunks), start=1):
            results.extend(found)
            calls.extend(chunk_calls)
            if number % 20 == 0 or number == len(chunks):
                print(f"Step 3c   {kind}   {number}/{len(chunks)} batches", flush=True)
    return results, calls


def blob_paths(node: dict | None, folders: list[str]) -> list[str] | None:
    """Blob paths in the listed folders and one level below, or None when no tree was returned."""
    trees = [((node or {}).get(f"t{number}"), folder) for number, folder in enumerate(folders)]
    if not any(tree for tree, _ in trees):
        return None
    paths = set()
    for tree, folder in trees:
        prefix = "" if folder == "." else folder + "/"
        for entry in (tree or {}).get("entries") or []:
            name = entry["path"] if entry["path"].startswith(prefix) else prefix + entry["path"]
            if entry["type"] == "blob":
                paths.add(name)
            for child in ((entry.get("object") or {}).get("entries") or []) if entry["type"] == "tree" else []:
                if child["type"] == "blob":
                    paths.add(child["path"] if child["path"].startswith(name + "/") else f"{name}/{child['path']}")
    return sorted(paths)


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
    """REST contents at the commit before the cutoff, for files GraphQL truncates or fails on."""
    return get(
        raw,
        f"github/contents/{repo['repo_id']}/{digest({'path': path, 'ref': repo['head_before_cutoff']})}",
        CONTENTS_URL.format(repo=repo["full_name"], path=quote(path)),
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


def compiled_stem(name: str) -> str:
    """Module stem of a compiled file: `_http_parser.cpython-312-x86_64-linux-gnu.so` -> `_http_parser`."""
    return PurePosixPath(name).name.split(".", 1)[0]


def vf_source(members: dict, vf: dict, suffixes: tuple) -> dict:
    """Whether the VF is Python source in the release, and whether its module has a compiled twin."""
    target = vf["file"].removeprefix("src/")
    if not target.endswith(".py"):
        return {"python": False, "twin": False}
    stem = PurePosixPath(target).stem
    folder = str(PurePosixPath(target).parent)
    python = any(("/" + name).endswith("/" + target) for name in members)
    twin = any(
        name.endswith(suffixes)
        and compiled_stem(name) in (stem, "_" + stem)
        and ("/" + str(PurePosixPath(name).parent)).endswith("/" + folder if folder != "." else "")
        for name in members
    )
    return {"python": python or not twin, "twin": twin}


def release_check(raw: RawCapture, rows: list[dict], vfs: list[dict], config: dict) -> dict:
    """VF presence, Python source and compiled parts for one (distribution, version)."""
    wheels = [row for row in rows if row["kind"] == "wheel"]
    pure_wheels = [row for row in wheels if row["tags"] and all(tag.endswith("-none-any") for tag in row["tags"])]
    platform_wheels = len(pure_wheels) != len(wheels)
    sdists = [row for row in rows if row["kind"] == "sdist"]
    choice = sorted(pure_wheels, key=lambda row: row["filename"]) or sorted(sdists, key=lambda row: row["filename"]) or sorted(wheels, key=lambda row: row["filename"])
    if not choice:
        return {"archive": "NO_ARTIFACT", "available": False, "compiled_parts": platform_wheels, "vf_found": {}, "vf_source": {}}
    row = choice[0]
    path, receipt = raw.get(f"pypi-files/{row['artifact_sha256']}/{row['filename']}", row["url"])
    if receipt["status"] != 200 or checksum(path) != row["artifact_sha256"]:
        return {"archive": "ARTIFACT_UNAVAILABLE", "available": False, "compiled_parts": platform_wheels, "vf_found": {}, "vf_source": {}, "artifact": raw.evidence(path)}
    members = archive_names(path.read_bytes(), row["filename"])
    markers = compiled(members, config)
    suffixes = tuple(config["compiled_suffixes"])
    return {
        "archive": "PURE_WHEEL" if pure_wheels else ("SDIST" if sdists else "PLATFORM_WHEEL"),
        "available": True,
        "compiled_parts": platform_wheels or bool(markers),
        "compiled_markers": markers[:10],
        "artifact": raw.evidence(path),
        "vf_found": {f"{vf['qualified_name']}@{vf['file']}": vf_present(members, vf) for vf in vfs},
        "vf_source": {f"{vf['qualified_name']}@{vf['file']}": vf_source(members, vf, suffixes) for vf in vfs},
    }


def greedy_order(winners: dict, cover: dict, dists: dict, releases: dict) -> list[dict]:
    """Coverage first, then sharing: see the module docstring.

    `shared_releases` is the number of the repository's locked (distribution,
    version) releases that repositories earlier in the order already lock.
    """
    order, covered, seen, left = [], set(), set(), set(winners)
    while left:
        if covered >= set().union(*(cover[key] for key in left)):
            best = min(left, key=lambda key: (-len(releases[key] & seen), -len(cover[key]), -len(dists[key]), winners[key]["python_bytes"], key))
        else:
            best = min(left, key=lambda key: (-len(cover[key] - covered), -len(dists[key]), winners[key]["python_bytes"], key))
        order.append(
            {
                "repo_id": best,
                "full_name": winners[best]["full_name"],
                "new_cves": len(cover[best] - covered),
                "shared_releases": len(releases[best] & seen),
                "cves": len(cover[best]),
                "distributions": len(dists[best]),
                "python_bytes": winners[best]["python_bytes"],
                "large_environment": winners[best]["large_environment"],
            }
        )
        covered |= cover[best]
        seen |= releases[best]
        left.remove(best)
    for rank_number, row in enumerate(order, start=1):
        row["rank"] = rank_number
    return order


def collect(work: Workspace, *, fetch: bool, workers: int = 4) -> dict:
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

    interval = config["request_interval_seconds"]
    hit_paths = {key: {row["path"] for row in hits[key] if kind_of(row["path"])} for key in candidates}
    folders = {
        key: sorted({"."} | {str(PurePosixPath(path).parent) for path in hit_paths[key]}, key=lambda folder: (folder.count("/"), folder))[: config["max_folders"]]
        for key in candidates
    }
    tree_items = [(repos[key], folders[key]) for key in candidates]
    tree_results, tree_calls = run_batches(work, fetch, workers, "tree", tree_items, config["tree_batch_size"], tree_query, interval)
    tree_of, tree_record = {}, {}
    for key, (node, receipt, alias) in zip(candidates, tree_results, strict=True):
        tree_of[key] = blob_paths(node, folders[key]) if alias else None
        tree_record[key] = {"status": "OK" if tree_of[key] is not None else ("FAILED" if alias is None else "MISSING"), "receipt": receipt, "alias": alias}
    paths_of = {key: choose_paths(tree_of[key], hit_paths[key], config["max_files"]) for key in candidates}
    blob_items = [(repos[key], path) for key in candidates for path in paths_of[key]]
    blob_results, blob_calls = run_batches(work, fetch, workers, "blob", blob_items, config["blob_batch_size"], blob_query, interval)
    blob_of = {(repo["repo_id"], path): result for (repo, path), result in zip(blob_items, blob_results, strict=True)}

    raw = RawCapture(work, fetch)
    checks: dict = {}
    screening, pairs = [], []
    for number, repo_id in enumerate(candidates, start=1):
        if number % 200 == 0 or number == len(candidates):
            print(f"Step 3c   pairs   {number}/{len(candidates)}", flush=True)
        repo = repos[repo_id]
        files = []
        for path in paths_of[repo_id]:
            node, receipt, alias = blob_of[repo_id, path]
            blob = (node or {}).get("object")
            status = "FAILED" if alias is None else ("MISSING" if not blob else ("TRUNCATED" if blob["isTruncated"] or blob["text"] is None else "OK"))
            record = {"path": path, "kind": kind_of(path), "status": status, "receipt": receipt, "alias": alias}
            text = blob["text"] if status == "OK" else None
            if status in ("TRUNCATED", "FAILED"):
                file_path, rest = read_file(raw, repo, path, interval)
                record |= {"fallback_status": rest["status"], "fallback_receipt": raw.evidence(file_path)}
                if rest["status"] == 200:
                    text = file_path.read_bytes().decode("utf-8", errors="replace")
            if text is not None:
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
                    keys = [f"{vf['qualified_name']}@{vf['file']}" for vf in vfs[cve["cve_id"], name]]
                    matches = [check["vf_found"].get(key) for key in keys]
                    sources = [check["vf_source"].get(key, {"python": False, "twin": False}) for key in keys]
                    found = [match is not None for match in matches]
                    pair["archive"] = check["archive"]
                    pair["compiled_parts"] = check["compiled_parts"]
                    pair["compiled_twin"] = any(source["twin"] for source, hit in zip(sources, found, strict=True) if hit)
                    pair["vfs"] = len(found)
                    pair["vfs_in_version"] = sum(found)
                    pair["vf_match"] = "exact" if "exact" in matches else ("name_in_file" if any(found) else None)
                    if not check["available"]:
                        pair["status"] = "RELEASE_UNAVAILABLE"
                    elif not any(source["python"] for source in sources):
                        pair["status"] = "VF_NOT_PYTHON"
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
                "tree": tree_record[repo_id],
                "passing_pairs": len(passing),
                "python_bytes": repo["python_bytes"],
            }
        )

    winners = {row["repo_id"]: row for row in screening if row["status"] == "PASS"}
    cover = defaultdict(set)
    dists = defaultdict(set)
    releases = defaultdict(set)
    for pair in pairs:
        if pair["repo_id"] in winners and pair["status"] == "PASS":
            cover[pair["repo_id"]].add(pair["cve_id"])
            dists[pair["repo_id"]].add(pair["distribution"])
            releases[pair["repo_id"]].add((pair["distribution"], pair["version"]))
    order = greedy_order(winners, cover, dists, releases)

    repo_order = ("FILES_UNAVAILABLE", "NO_WEB_FRAMEWORK", "NO_PASSING_PAIR")
    funnel, remaining = [], len(screening)
    for rule in repo_order:
        remaining -= sum(1 for row in screening if row["status"] == rule)
        funnel.append({"after": rule, "repositories": remaining})
    pair_funnel, remaining = [], len(pairs)
    for rule in ("NOT_LOCKED_AT_CUTOFF", "RELEASE_UNAVAILABLE", "VF_NOT_PYTHON", "VF_NOT_IN_VERSION"):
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
        "archives_of_locked_releases": dict(Counter(check["archive"] for check in checks.values())),
        "locked_releases_with_compiled_parts": sum(1 for check in checks.values() if check["compiled_parts"]),
        "passed_repositories": len(winners),
        "large_environment_repositories": sum(1 for row in winners.values() if row["large_environment"]),
        "large_environment_pairs": sum(1 for pair in kept if winners[pair["repo_id"]]["large_environment"]),
        "trees": dict(Counter(row["tree"]["status"] for row in screening)),
        "files_read": dict(Counter(item["status"] for row in screening for item in row["files"])),
        "files_read_by_rest": dict(Counter(str(item["fallback_status"]) for row in screening for item in row["files"] if "fallback_status" in item)),
        "graphql_requests": {"tree": len(tree_calls), "blob": len(blob_calls)},
        "split_requests": sum(1 for call in tree_calls + blob_calls if not call["resolved"]),
        "passed_pairs": len(kept),
        "cves_covered": len(kept_cves),
        "cves_covered_by_group": dict(Counter(row["group"] for row in sample if row["cve_id"] in kept_cves)),
        "cves_covered_by_severity": dict(Counter(row["severity"] for row in sample if row["cve_id"] in kept_cves)),
        "distributions_covered": len({pair["distribution"] for pair in kept}),
        "pairs_by_dependency": dict(Counter(pair["dependency"] for pair in kept)),
        "pairs_by_depth": dict(Counter(str(pair["depth"]) for pair in kept)),
        "pairs_by_scope": dict(Counter(pair["scope"] for pair in kept)),
        "pairs_by_vf_match": dict(Counter(pair["vf_match"] for pair in kept)),
        "pairs_with_compiled_parts": sum(1 for pair in kept if pair["compiled_parts"]),
        "pairs_with_compiled_twin": sum(1 for pair in kept if pair["compiled_twin"]),
        "pairs_counted": sum(1 for pair in kept if not pair["compiled_twin"] and not winners[pair["repo_id"]]["large_environment"]),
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
    arg.add_argument("--workers", type=int, default=4, help="Concurrent GraphQL requests")
    args = arg.parse_args()
    if not (args.work / "sbom/manifest.json").is_file():
        arg.error(f"run the SBOM screen in {args.work} first")
    work = Workspace(args.work, args.protocol)
    try:
        manifest = collect(work, fetch=args.fetch, workers=args.workers)
    except (ValueError, FileNotFoundError) as error:
        arg.error(str(error))
    report = read_json(work.checked(manifest["outputs"]["report.json"]))
    print(json.dumps({key: value for key, value in report.items() if key != "settings"}, indent=2))
    print_result(manifest)


if __name__ == "__main__":
    main()
