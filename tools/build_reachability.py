"""Build PyShare inputs once and reuse them: package call graphs, then application graphs.

  python tools/build_reachability.py plan
  python tools/build_reachability.py wheels
  python tools/build_reachability.py facts      (after a change of tools/pyshare_facts.py)
  python tools/build_reachability.py projects
  python tools/build_reachability.py status

Every step resumes: finished units are skipped, and Ctrl+C loses only the units
that are running. Graphs are stored by the content of an import root, so a later
workspace with the same package sources reuses them.

Every installed package is built. --slice keeps only packages that hold a
vulnerable function and the packages that depend on them; a callback can pass
through a package outside that slice, so it is a comparison, not the default.
--merge keeps that slice and every package with an entry point at their exact
versions, and lets the releases X.Y.* of any other package share one build.
The choice is stored once in merged.json, so later runs use the same wheels.

A graph holds direct calls, not the transitive closure, and every call PyShare
could not resolve. Linking and queries read it; they never rebuild it.

Nothing here decides reachability. A failed unit stays recorded as failed.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, redirect_stdout
from email.parser import BytesHeaderParser
import gzip
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import time
from zipfile import ZipFile

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO), str(REPO / "src")]
RUNS = REPO / "artifacts/pipeline_runs"
# The data set of every evaluation tool; PYSHARE_DATASET=v16 selects the full environments.
DATASETS = {
    "v15": {"workspace": RUNS / "reachability-v15", "inputs": RUNS / "measurement-v15-20261213/aggregate-1240/inputs",
            "entry_points": RUNS / "path-review-v15/entrypoints-2026-12-14b.jsonl",
            "out": RUNS / "evaluation-v15-20261214"},
    "v16": {"workspace": RUNS / "reachability-v16", "inputs": RUNS / "evaluation-v16-20261214/inputs",
            "entry_points": RUNS / "evaluation-v16-20261214/inputs/entrypoints.jsonl",
            "out": RUNS / "evaluation-v16-20261214"},
}
DATASET = os.environ.get("PYSHARE_DATASET", "v15")
DATA = DATASETS[DATASET]
INPUTS = DATA["inputs"]
# Sources whose code decides what a summary or an application graph contains.
ENGINE = ("analysis/callgraph", "core/models.py", "core/config.py")
FORMAT = "direct-graph-1"  # change when graph_of() or install_speedups() changes
BIG_BYTES = 15_000_000  # Python source size from which wheels are built one at a time


# The store every v16 result was read from. engine_id() hashes the engine's source files and their
# paths, so moving or restyling them changes it even when the graphs stay the same. Tools that read
# the store use store_id(); builds keep engine_id() so a changed engine never writes into this store.
ENGINE_PINNED = "63fca8065776"


def store_id() -> str:
    """Store folder that tools read: the pinned one, or the live engine with PYSHARE_ENGINE=live."""
    return engine_id() if os.environ.get("PYSHARE_ENGINE") == "live" else ENGINE_PINNED


def engine_id() -> str:
    digest = hashlib.sha256(f"{FORMAT} py{sys.version_info[0]}.{sys.version_info[1]}".encode())
    for name in ENGINE:
        path = REPO / "src/pyshare" / name
        for file in sorted(path.rglob("*.py")) if path.is_dir() else [path]:
            digest.update(file.relative_to(REPO).as_posix().encode() + b"\0")
            digest.update(file.read_bytes())
    return digest.hexdigest()[:12]


def write_json(path: Path, value) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = json.dumps(value, sort_keys=True).encode()
    partial = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.partial")
    partial.write_bytes(gzip.compress(data, 3, mtime=0) if path.suffix == ".gz" else data)
    partial.replace(path)


def read_json(path: Path):
    data = path.read_bytes()
    return json.loads(gzip.decompress(data) if path.suffix == ".gz" else data)


def lines(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as stream:
        return [json.loads(line) for line in stream]


# ---------------------------------------------------------------- what to build

def canonical(name: str) -> str:
    return "-".join(part for part in name.lower().replace("_", "-").replace(".", "-").split("-") if part)


def wheel_facts(path: Path) -> tuple[set[str], int]:
    """Declared requirements (extras and markers included) and Python source bytes."""
    from packaging.requirements import InvalidRequirement, Requirement

    with ZipFile(path) as archive:
        size = sum(item.file_size for item in archive.infolist() if item.filename.endswith(".py"))
        metadata = [name for name in archive.namelist()
                    if name.endswith(".dist-info/METADATA") and name.count("/") == 1]
        fields = BytesHeaderParser().parsebytes(archive.read(metadata[0])) if metadata else {}
    needs = set()
    for line in (fields.get_all("Requires-Dist") or ()) if metadata else ():
        try:
            needs.add(canonical(Requirement(line).name))
        except InvalidRequirement:
            needs.add(canonical(line.split()[0].split(";")[0]))
    return needs, size


def release_line(name: str, path: Path) -> tuple:
    """Package and X.Y of its version; an unusual version stays alone."""
    from packaging.version import InvalidVersion, Version

    with ZipFile(path) as archive:
        metadata = [item for item in archive.namelist() if item.endswith(".dist-info/METADATA") and item.count("/") == 1]
        text = BytesHeaderParser().parsebytes(archive.read(metadata[0])).get("Version", "") if metadata else ""
    try:
        version = Version(text)
    except InvalidVersion:
        return (name, path.name), None
    return (name, version.epoch, (*version.release, 0)[:2]), version


def merge_releases(args, projects: list[dict], refs: dict[str, str], exact: dict[str, set[str]]) -> None:
    """Replace wheels outside the exact ones by one wheel of the same package and X.Y."""
    stored = DATA["out"] / "merged.json"
    if not stored.is_file():
        names = {ref["sha256"]: canonical(name) for project in projects
                 for name, ref in project["scope"]["package_wheels"].items()}
        with ThreadPoolExecutor(8) as pool:
            line = dict(zip(names, pool.map(lambda sha: release_line(names[sha], args.workspace / refs[sha]), names)))
        kept = set().union(*exact.values())
        ledger = args.store / engine_id() / "wheels"
        built = {sha for sha in names if (ledger / f"{sha}.json").is_file()
                 and read_json(ledger / f"{sha}.json")["status"] == "DONE"}
        groups = defaultdict(list)
        for sha in names:
            groups[line[sha][0]].append(sha)
        # Needed anyway, then built already, then the newest release.
        chosen = {key: max(group, key=lambda sha: (sha in kept, sha in built, line[sha][1] is not None and line[sha][1], sha))
                  for key, group in groups.items()}
        write_json(stored, {"rule": "X.Y", "projects": {project["repo"]: {
            sha: chosen[line[sha][0]] for sha in project["wheels"]
            if sha in line and sha not in exact[project["repo"]] and chosen[line[sha][0]] != sha} for project in projects}})
    moves = read_json(stored)["projects"]
    for project in projects:
        move = moves[project["repo"]]
        project["wheels"] = sorted({move.get(sha, sha) for sha in project["wheels"]})
        project["scope"] = project["scope"] | {"wheels": [
            ref | {"sha256": move[ref["sha256"]], "path": refs[move[ref["sha256"]]]} if ref["sha256"] in move else ref
            for ref in project["scope"]["wheels"]]}


def load(args) -> tuple[list[dict], dict[str, dict]]:
    """Scopes with ready queries and their selected wheels; every selected wheel once."""
    scopes = {row["scope_id"]: row for row in lines(args.inputs / "source_scopes.jsonl")}
    queries = defaultdict(list)
    for row in lines(args.inputs / "queries.jsonl"):
        if row["status"] == "READY_FOR_REVIEW":
            queries[row["scope_id"]].append(row)
    roots = {row["repo_id"]: row for row in lines(args.entry_points)}
    refs = {ref["sha256"]: ref["path"] for key in queries for ref in scopes[key]["wheels"]}
    with ThreadPoolExecutor(8) as pool:
        facts = dict(zip(refs, pool.map(lambda path: wheel_facts(args.workspace / path), refs.values())))
    projects, wheels, exact, vulnerable_wheels = [], {}, {}, set()
    for key, rows in sorted(queries.items()):
        scope = scopes[key]
        installed = {canonical(name): ref["sha256"] for name, ref in scope["package_wheels"].items()}
        vulnerable = {canonical(row["distribution"]) for row in rows}
        selected = set(vulnerable)
        while True:
            more = {name for name, sha in installed.items()
                    if name not in selected and facts[sha][0] & selected}
            if not more:
                break
            selected |= more
        chosen = ({installed[name] for name in selected} if args.slice
                  else {ref["sha256"] for ref in scope["wheels"]})
        vulnerable_wheels |= {installed[name] for name in vulnerable}
        starts = roots[rows[0]["repo_id"]]
        hosts = {canonical(row["distribution"]) for row in scope.get("package_roots", {}).values()}
        exact[rows[0]["repo"]] = {installed[name] for name in selected | hosts if name in installed}
        projects.append({"scope": scope, "repo": rows[0]["repo"], "repo_id": rows[0]["repo_id"],
                         "wheels": sorted(chosen), "queries": len(rows),
                         "entry_points": starts["entry_points"],
                         "package_roots": sorted(starts["package_roots"])})
    if getattr(args, "merge", False):
        merge_releases(args, projects, refs, exact)
    for project in projects:
        for sha in project["wheels"]:
            row = wheels.setdefault(sha, {"sha256": sha, "path": refs[sha], "bytes": facts[sha][1],
                                          "has_vf": sha in vulnerable_wheels, "repos": 0})
            row["repos"] += 1
    for name, sha in ((n, r["sha256"]) for p in projects for n, r in p["scope"]["package_wheels"].items()):
        if sha in wheels:
            wheels[sha]["name"] = canonical(name)
    return projects, wheels


def project_file(store: Path, project: dict) -> Path:
    """One file per application, package selection and entry-point set."""
    identity = json.dumps([project["scope"]["scope_id"], project["wheels"],
                           project["entry_points"], project["package_roots"]], sort_keys=True)
    return store / "projects" / f"{hashlib.sha256(identity.encode()).hexdigest()}.json.gz"


# ------------------------------------------------------------------ worker side

def install_speedups() -> None:
    """Remove two quadratic steps of the call graph builder without changing its output."""
    from pyshare.analysis.callgraph import engine

    def owner(module, name):
        return next(item for item in vars(module).values() if isinstance(item, type) and name in vars(item))

    flow = owner(engine, "_drop_type_graphs")
    drop_all, calls = flow._drop_type_graphs, [0]

    def drop_recent(self):
        calls[0] += 1
        if calls[0] % 500 == 0:
            return drop_all(self)
        for table in (self.function_summaries, self.function_context_summaries):
            for key in reversed(table):
                item = table[key]
                if item.function_type_graph is None and not item.evidence:
                    break
                item.function_type_graph = None
                item.evidence.clear()
        return None

    flow._drop_type_graphs = drop_recent
    index = owner(engine, "module_dotted")
    module_dotted, names = index.module_dotted, {}

    def cached_dotted(self, path):
        key = str(self.root), path
        if key not in names:
            names[key] = module_dotted(self, path)
        return names[key]

    index.module_dotted = cached_dotted


def import_roots(folder: Path) -> dict[str, Path]:
    items = [item for item in sorted(folder.iterdir()) if item.is_dir() or item.suffix == ".py"]
    found = {}
    for item in items:
        # Python imports a package directory before a module of the same name.
        if item.stem not in found or not found[item.stem].is_dir():
            found[item.stem] = item
    return found


def root_key(name: str, path: Path) -> str:
    digest = hashlib.sha256(name.encode() + b"\0")
    for file in sorted(path.rglob("*.py")) if path.is_dir() else [path]:
        digest.update(file.relative_to(path.parent).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(file.read_bytes()).digest())
    return digest.hexdigest()


def graph_of(path: Path, folder: Path) -> dict:
    """Direct call graph of one import root, with every unresolved call site."""
    from pyshare.analysis.callgraph.engine import LibraryAnalyzer
    from pyshare.core.models import ExternalNode

    def relative(name: str) -> str:
        file = Path(name)
        return file.relative_to(folder).as_posix() if file.is_absolute() and file.is_relative_to(folder) else name

    def target(node) -> str:
        return node.identity_string if isinstance(node, ExternalNode) else node.qualified_name

    analyzer = LibraryAnalyzer(retain_analysis_details=False)
    graph = analyzer.build_library_graph(path)
    aliases = analyzer.index.public_api_aliases()
    return {
        "nodes": sorted([node.qualified_name, relative(node.file_path), node.line_number, node.scope]
                        for node in graph.internal_nodes),
        "edges": sorted({(edge.caller.qualified_name, target(edge.callee), edge.callee.is_external,
                          edge.line_number, edge.edge_type, edge.resolver, edge.confidence)
                         for edge in graph.edges}),
        "unresolved": [[row["caller"], row["line_number"], row["call_name"], row["receiver"], row["arity"],
                        row["reason"], row["call_expr"][:200]] for row in graph.metadata["unresolved_calls"]],
        "candidates": [[row["caller"], row["callee"], row["line_number"], row["resolver"], row["status"],
                        row["confidence"]] for row in graph.metadata["candidate_edges"]],
        "public_aliases": json.loads(json.dumps(aliases, default=str)),
        "skipped_files": json.loads(json.dumps(graph.metadata["skipped_files"], default=str)),
    }


def write_facts(store: Path, key: str, path: Path, folder: Path) -> None:
    """Syntax facts of one import root, next to its graph; they need no engine. T1 reads only these."""
    from pyshare_facts import FACTS_FORMAT, facts_below

    target = store.parent / FACTS_FORMAT / f"{key}.json.gz"
    if not target.is_file():
        write_json(target, facts_below(path, folder))


def root_groups(files: dict[str, bytes]) -> dict[str, dict[str, bytes]]:
    """The sources of a wheel by import root, in the order and choice of import_roots()."""
    folders = {name.partition("/")[0] for name in files if "/" in name}
    groups = defaultdict(dict)
    for name in sorted(files, key=lambda name: name.lower().split("/")):
        top = name.partition("/")[0]
        if top in folders or top.removesuffix(".py") not in folders:
            groups[top][name] = files[name]
    return groups


def group_key(top: str, held: dict[str, bytes]) -> str:
    """root_key() of a group that root_groups() made."""
    digest = hashlib.sha256(Path(top).stem.encode() + b"\0")
    for name, data in held.items():
        digest.update(name.encode() + b"\0" + hashlib.sha256(data).digest())
    return digest.hexdigest()


def facts_of_source(task: tuple[str, str]) -> tuple[str, str]:
    """Facts of every import root of one wheel or unpacked folder, unless stored already."""
    import warnings

    from pyshare.evaluation.reachability_run import _archive_sources
    from pyshare_facts import FACTS_FORMAT, facts_of

    source, store = task
    warnings.simplefilter("ignore")
    try:
        path = Path(source)
        if source.endswith(".whl"):
            files = _archive_sources(path.read_bytes(), wheel=True)[0]
        else:
            files = {file.relative_to(path).as_posix(): file.read_bytes() for file in path.rglob("*.py")}
        for top, held in root_groups(files).items():
            target = Path(store).parent / FACTS_FORMAT / f"{group_key(top, held)}.json.gz"
            if not target.is_file():
                write_json(target, facts_of(held))
        return source, ""
    except Exception as error:  # reported with the source; the others go on
        return source, f"{source}: {error!r}"


def backfill(sources: list[str], store: Path, jobs: int) -> None:
    """Bring stored packages to the present facts format. Graphs are not touched."""
    from multiprocessing import Pool
    from pyshare_facts import FACTS_FORMAT

    ledger = store.parent / FACTS_FORMAT / "sources.txt"
    ledger.parent.mkdir(parents=True, exist_ok=True)
    done = set(ledger.read_text(encoding="utf-8").splitlines()) if ledger.is_file() else set()
    waiting, started, broken = [item for item in sources if item not in done], time.perf_counter(), 0
    print(f"{len(sources)} sources, {len(waiting)} without facts", flush=True)
    with Pool(jobs, maxtasksperchild=40) as pool, ledger.open("a", encoding="utf-8") as stream:
        for number, (source, error) in enumerate(pool.imap_unordered(
                facts_of_source, [(item, str(store)) for item in waiting]), 1):
            if error:
                broken += 1
                print(error, flush=True)
            else:
                stream.write(source + "\n")
                stream.flush()
            if number % 100 == 0:
                print(f"{number}/{len(waiting)} {clock(time.perf_counter() - started)}", flush=True)
    print(f"Facts complete, {broken} failed, {clock(time.perf_counter() - started)}", flush=True)


def drop_unreadable(folder: Path) -> list[str]:
    """Leave out files that the system does not let us read, such as samples its antivirus blocks."""
    dropped = []
    for path in sorted(folder.rglob("*.py")):
        try:
            path.read_bytes()
        except OSError:
            dropped.append(path.relative_to(folder).as_posix())
            path.unlink(missing_ok=True)
    return dropped


def over_budget(project: dict, request: dict) -> set[str]:
    """Import roots of packages whose own build went over its limits: they stay without a graph."""
    roots = set()
    for ref in project["scope"]["wheels"]:
        ledger = Path(request["store"]) / "wheels" / f"{ref['sha256']}.json"
        if ref["sha256"] in project["wheels"] and read_json(ledger)["status"] != "DONE":
            names = _wheel_names(Path(request["workspace"]) / ref["path"])
            roots |= {name.split("/")[0].removesuffix(".py") for name in names}
    return roots


def _wheel_names(path: Path) -> list[str]:
    import zipfile

    with zipfile.ZipFile(path) as archive:
        return [name for name in archive.namelist() if name.endswith(".py")]


def build_graphs(folder: Path, store: Path, skipped: set[str] = frozenset()) -> dict[str, dict]:
    """Build or reuse the syntax facts and the graph of every import root below folder.

    Facts come first: a root in skipped, whose graph went over its limits, keeps its facts,
    which are all that T1 reads, and stays without a graph."""
    rows = {}
    for name, path in import_roots(folder).items():
        key = root_key(name, path)
        started = time.perf_counter()
        write_facts(store, key, path, folder)
        facts = round(time.perf_counter() - started, 2)
        if name in skipped:
            rows[name] = {"key": key, "built": False, "graph": False, "facts_seconds": facts, "seconds": facts}
            continue
        target = store / "graphs" / f"{key}.json.gz"
        built = not target.is_file()
        if built:
            write_json(target, graph_of(path, folder))
        rows[name] = {"key": key, "built": built, "graph": True, "facts_seconds": facts,
                      "seconds": round(time.perf_counter() - started, 2)}
    return rows


def extract(data: bytes, folder: Path) -> None:
    from pyshare.evaluation.reachability_run import _archive_sources

    folder.mkdir(parents=True)
    for name, content in _archive_sources(data, wheel=True)[0].items():
        target = folder / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(content)


def build_wheel(request: dict, scratch: Path) -> dict:
    data = (Path(request["workspace"]) / request["path"]).read_bytes()
    if hashlib.sha256(data).hexdigest() != request["sha256"]:
        raise ValueError("wheel content differs from its recorded hash")
    extract(data, scratch / "deps")
    return {"roots": build_graphs(scratch / "deps", Path(request["store"]))}


def build_project(request: dict, scratch: Path) -> dict:
    """Stage one repository with its packages and graph the application like a package."""
    from experiments.reachability_pipeline.step08_pyshare_only import resolve_package_shadows
    from pyshare.evaluation.reachability_run import _stage

    project, source = request["project"], scratch / "source"
    selected = set(project["wheels"])
    scope = project["scope"]
    scope = scope | {"wheels": [ref for ref in scope["wheels"] if ref["sha256"] in selected]}
    try:
        # The labels were drafted on sources where the first listed wheel keeps a contested path.
        _stage(scope, Path(request["workspace"]), source, first_wins=True)
    except ValueError as error:
        # Raised after staging; a module next to a package of the same name is resolvable.
        if (not str(error).startswith("more than one application source for module ")
                or not resolve_package_shadows(source, scope.get("root_files", {}))):
            raise
    store, app = Path(request["store"]), source / "app"
    unreadable, skipped = drop_unreadable(app), over_budget(project, request)
    key = root_key("", app)
    target = store / "graphs" / f"{key}.json.gz"
    started = time.perf_counter()
    if not target.is_file():
        write_json(target, graph_of(app, app))
    write_facts(store, key, app, app)
    seconds = round(time.perf_counter() - started, 2)
    graph = read_json(target)
    known = {node[0] for node in graph["nodes"]}
    # Files shared by several packages or shadowed by the application differ from
    # the wheel alone, so the staged content decides which graph is used.
    packages = build_graphs(source / "deps", store, skipped)
    starts = set(project["entry_points"])
    write_json(Path(request["output"]), {
        "scope_id": scope["scope_id"], "repo": project["repo"], "repo_id": project["repo_id"],
        "wheels": project["wheels"], "application": key,
        "packages": {name: row["key"] for name, row in packages.items()},
        "packages_without_graph": sorted(name for name, row in packages.items() if not row["graph"]),
        "entry_points": sorted(starts), "package_roots": project["package_roots"],
        "unmatched_entry_points": sorted(starts - set(project["package_roots"]) - known),
    })
    return {"application_seconds": seconds, "edges": len(graph["edges"]), "packages": len(packages),
            "unreadable_files": unreadable, "packages_over_budget": sorted(skipped),
            "packages_built_here": sum(row["built"] for row in packages.values())}


def copy_sources(origin: Path, folder: Path) -> None:
    for file in sorted(origin.rglob("*.py")):
        target = folder / file.relative_to(origin)
        if not target.exists():
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(file.read_bytes())


def build_folder(request: dict, scratch: Path) -> dict:
    (scratch / "deps").mkdir()
    copy_sources(Path(request["folder"]), scratch / "deps")
    return {"roots": build_graphs(scratch / "deps", Path(request["store"]))}


def build_dev(request: dict, scratch: Path) -> dict:
    """One application of the development set, from unpacked sources."""
    store, app, deps = Path(request["store"]), scratch / "source" / "app", scratch / "source" / "deps"
    app.mkdir(parents=True)
    deps.mkdir()
    copy_sources(Path(request["application"]), app)
    for folder in request["folders"]:
        copy_sources(Path(folder), deps)
    key = root_key("", app)
    target = store / "graphs" / f"{key}.json.gz"
    if not target.is_file():
        write_json(target, graph_of(app, app))
    write_facts(store, key, app, app)
    packages = build_graphs(deps, store)
    write_json(Path(request["output"]), {
        "repo": request["repo"], "application": key, "packages": {name: row["key"] for name, row in packages.items()},
        "entry_points": request["entry_points"], "package_roots": request["package_roots"]})
    return {"packages": len(packages), "packages_built_here": sum(row["built"] for row in packages.values())}


def worker(request_path: Path) -> None:
    import warnings

    from pyshare.evaluation.reachability_worker import install_source_guard

    warnings.simplefilter("ignore")
    request = json.loads(request_path.read_bytes())
    if engine_id() != request["engine"]:
        raise RuntimeError("ENGINE_CHANGED")
    install_speedups()
    scratch = request_path.parent
    install_source_guard(scratch / "source")
    if os.name == "nt":
        # Some packages, such as msgraph-sdk, hold files whose full path passes the 260 characters
        # Windows allows without long paths turned on; the \\?\ form has no such limit.
        scratch = Path("\\\\?\\" + str(scratch.resolve()))
        install_source_guard(scratch / "source")
    with open(os.devnull, "w") as quiet, redirect_stdout(quiet):
        build = {"wheel": build_wheel, "project": build_project,
                 "folder": build_folder, "dev": build_dev}[request["kind"]]
        result = build(request, scratch)
    print("RESULT " + json.dumps(result))


# ------------------------------------------------------------------ runner side

class Stopped(Exception):
    pass


def launch(request: dict, args, stop: threading.Event) -> dict:
    """Run one unit in its own process under the time and memory limits."""
    import psutil

    with TemporaryDirectory(prefix="psb-", ignore_cleanup_errors=True) as folder:
        path = Path(folder) / "request.json"
        path.write_text(json.dumps(request), encoding="utf-8")
        environment = os.environ | {"PYTHONHASHSEED": "0", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}
        environment.pop("GITHUB_TOKEN", None)
        outputs = Path(folder) / "out", Path(folder) / "err"
        started, peak, status = time.perf_counter(), 0, None
        with outputs[0].open("wb") as out, outputs[1].open("wb") as err:
            # Its own process group, so Ctrl+C reaches only this runner.
            child = subprocess.Popen([sys.executable, __file__, "_worker", str(path)], cwd=folder,
                                     env=environment, stdout=out, stderr=err,
                                     creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0))
            root = psutil.Process(child.pid)
            while child.poll() is None:
                total = 0
                try:
                    tree = [root, *root.children(recursive=True)]
                except psutil.NoSuchProcess:
                    tree = []
                for process in tree:
                    try:
                        total += process.memory_info().rss
                    except psutil.NoSuchProcess:
                        pass
                peak = max(peak, total)
                if total > args.memory_gib * 2**30:
                    status = "MEMORY_LIMIT"
                elif time.perf_counter() - started > args.timeout:
                    status = "TIMEOUT"
                if status or stop.is_set():
                    for process in reversed(tree):
                        try:
                            process.kill()
                        except psutil.NoSuchProcess:
                            pass
                    child.wait()
                    break
                time.sleep(0.1)
        if stop.is_set():
            raise Stopped
        row = {"seconds": round(time.perf_counter() - started, 1), "peak_gib": round(peak / 2**30, 2)}
        if status:
            return row | {"status": status}
        results = [line[7:] for line in outputs[0].read_text(encoding="utf-8").splitlines()
                   if line.startswith("RESULT ")]
        if child.returncode or len(results) != 1:
            error = outputs[1].read_text(encoding="utf-8", errors="replace").strip().splitlines()
            return row | {"status": "ERROR", "error": error[-1][:500] if error else f"exit {child.returncode}"}
        return row | {"status": "DONE"} | json.loads(results[0])


def clock(seconds: float) -> str:
    return f"{int(seconds) // 3600}:{int(seconds) % 3600 // 60:02}:{int(seconds) % 60:02}"


def run_units(units: list[dict], args) -> None:
    """units: label, weight, big, ledger and request. Big ones start in --big-jobs lanes."""
    import psutil

    waiting, finished, broken = [], 0, 0
    for unit in units:
        if unit["ledger"].is_file():
            done = read_json(unit["ledger"])["status"] == "DONE"
            if done or not args.retry:
                finished, broken = finished + done, broken + (not done)
                continue
        waiting.append(unit)
    print(f"{len(units)} units: {finished} done, {broken} failed earlier, {len(waiting)} to build", flush=True)
    if args.limit:
        waiting = waiting[:args.limit]
    big = [unit for unit in waiting if unit["big"]]
    small = [unit for unit in waiting if not unit["big"]]
    lock, stop, counts, problem = threading.Lock(), threading.Event(), Counter(), []
    started, total, spent = time.perf_counter(), sum(unit["weight"] for unit in waiting) or 1, 0

    def lane(first: bool) -> None:
        nonlocal spent
        while not stop.is_set():
            with lock:
                queue = big if first and big else small
                if not queue:
                    return
                unit = queue.pop(0)
                counts["running"] += 1
            # Wait for memory unless this is the only unit running.
            while (counts["running"] > 1 and not stop.is_set()
                   and psutil.virtual_memory().available < args.free_gib * 2**30):
                time.sleep(1)
            try:
                for wait in (30, 120, 300, 0):
                    try:
                        row = launch(unit["request"], args, stop)
                        break
                    except OSError:  # the machine is short of memory for a new process
                        if not wait:
                            raise
                        time.sleep(wait)
            except Stopped:
                return
            except Exception as error:  # a broken runner must not be stored as a broken unit
                problem.append(repr(error))
                stop.set()
                return
            if "ENGINE_CHANGED" in row.get("error", ""):
                problem.append("PyShare source changed during the build. Run the command again.")
                stop.set()
                return
            write_json(unit["ledger"], {"label": unit["label"], **row})
            with lock:
                counts["running"] -= 1
                counts[row["status"]] += 1
                spent += unit["weight"]
                elapsed = time.perf_counter() - started
                number = sum(counts.values()) - counts["running"]
                print(f"[{number}/{len(waiting)}] {row['status']:12} {row['seconds']:7.1f}s "
                      f"{row['peak_gib']:5.2f}GiB  {unit['label']}  | elapsed {clock(elapsed)}, "
                      f"left ~{clock(elapsed * (total - spent) / spent)}"
                      + (f"\n    {row['error']}" if "error" in row else ""), flush=True)

    threads = [threading.Thread(target=lane, args=(number < args.big_jobs,)) for number in range(args.jobs)]
    for thread in threads:
        thread.start()
    try:
        while any(thread.is_alive() for thread in threads):
            time.sleep(0.3)
    except KeyboardInterrupt:
        print("Stopping. Finished units are kept; run the same command to continue.", flush=True)
        stop.set()
    for thread in threads:
        thread.join()
    counts.pop("running", None)
    print("Finished this run:", dict(counts), clock(time.perf_counter() - started))
    if problem:
        raise SystemExit(problem[0])


def wheel_units(args, wheels: dict[str, dict], store: Path) -> list[dict]:
    return [{"label": f"{row['name']} {row['sha256'][:8]}", "weight": row["bytes"] + 100_000,
             "big": row["bytes"] >= BIG_BYTES, "ledger": store / "wheels" / f"{row['sha256']}.json",
             "request": {"kind": "wheel", "engine": store.name, "store": str(store),
                         "workspace": str(args.workspace), "path": row["path"], "sha256": row["sha256"]}}
            for row in sorted(wheels.values(), key=lambda row: (not row["has_vf"], row["bytes"], row["sha256"]))]


def project_units(args, projects: list[dict], wheels: dict[str, dict], store: Path) -> list[dict]:
    units = []
    for project in projects:
        output = project_file(store, project)
        units.append({"label": project["repo"], "weight": 1, "big": False, "project": project,
                      "ledger": output.with_name(output.name.replace(".json.gz", ".status.json")),
                      "request": {"kind": "project", "engine": store.name, "store": str(store),
                                  "workspace": str(args.workspace), "project": project, "output": str(output)}})
    return units


def describe(title: str, units: list[dict]) -> None:
    rows = [read_json(unit["ledger"]) | {"unit": unit} for unit in units if unit["ledger"].is_file()]
    counts = Counter(row["status"] for row in rows)
    print(f"{title}: {counts['DONE']}/{len(units)} done, {len(units) - len(rows)} not built",
          {key: value for key, value in sorted(counts.items()) if key != "DONE"} or "")
    for row in rows:
        if row["status"] != "DONE":
            print(f"  {row['status']} {row['label']} {row['seconds']}s {row['peak_gib']}GiB {row.get('error', '')}")


def main() -> None:
    if sys.argv[1:2] == ["_worker"]:
        return worker(Path(sys.argv[2]))
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("plan", "wheels", "facts", "projects", "status"))
    parser.add_argument("--slice", action="store_true", help="only vulnerable packages and their dependents")
    parser.add_argument("--merge", action="store_true", help="one build for the releases X.Y.* of a package outside the slice")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--big-jobs", type=int, default=1, help="how many of the jobs take big wheels first")
    parser.add_argument("--timeout", type=float, default=900, help="seconds per wheel or project")
    parser.add_argument("--memory-gib", type=float, default=10, help="memory per wheel or project")
    parser.add_argument("--free-gib", type=float, default=4, help="wait to start another unit below this free memory")
    parser.add_argument("--retry", action="store_true", help="build failed units again")
    parser.add_argument("--limit", type=int, help="build at most this many units now")
    parser.add_argument("--repo", nargs="*", help="only these owner/name repositories")
    parser.add_argument("--workspace", type=Path, default=DATA["workspace"])
    parser.add_argument("--inputs", type=Path, default=INPUTS, help="folder with queries and source_scopes")
    parser.add_argument("--entry-points", type=Path, default=DATA["entry_points"])
    parser.add_argument("--store", type=Path, default=RUNS / "pyshare-build")
    args = parser.parse_args()
    for name in ("workspace", "inputs", "entry_points", "store"):
        setattr(args, name, getattr(args, name).resolve())
    store = args.store / engine_id()
    print("Reading scopes and wheel metadata...", flush=True)
    projects, wheels = load(args)
    if args.repo:
        projects = [project for project in projects if project["repo"] in args.repo]
        used = {sha for project in projects for sha in project["wheels"]}
        wheels = {sha: row for sha, row in wheels.items() if sha in used}
    print(f"{len(projects)} projects, {sum(p['queries'] for p in projects)} queries, {len(wheels)} wheels "
          f"({sum(row['has_vf'] for row in wheels.values())} with a vulnerable function, "
          f"{sum(row['bytes'] >= BIG_BYTES for row in wheels.values())} big), "
          f"{sum(row['bytes'] for row in wheels.values()) / 1e6:.0f} MB of Python\nStore: {store}", flush=True)
    if args.action == "plan":
        return
    units = {"wheels": wheel_units(args, wheels, store), "projects": project_units(args, projects, wheels, store)}
    if args.action == "status":
        for title, rows in units.items():
            describe(title, rows)
        return
    if args.action == "projects":
        missing = sum(not unit["ledger"].is_file() for unit in units["wheels"])
        if missing:
            raise SystemExit(f"{missing} wheels are not built yet. Run the wheels step first.")
    if args.action == "facts":
        return backfill([str(args.workspace / row["path"]) for row in
                         sorted(wheels.values(), key=lambda row: row["bytes"])], store, args.jobs)
    store.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(args.store / f"{args.action}.lock", timeout=0)) as lock:
        try:
            lock.execute("BEGIN EXCLUSIVE")
        except sqlite3.OperationalError:
            raise SystemExit("Another build is running on this store.") from None
        run_units(units[args.action], args)


if __name__ == "__main__":
    main()
