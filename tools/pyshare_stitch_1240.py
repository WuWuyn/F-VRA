"""Run all four stitching policies on the frozen F-VRA v15 benchmark."""
from __future__ import annotations

import argparse
import ast
import gc
import hashlib
import json
import sqlite3
import sys
from collections import defaultdict
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from contextual_stitch_50000 import Sources, source_index
from pyshare_stitch_controls import ARMS, coordinates, measurements, publish
from pyshare.analysis.callgraph.project_builder import ProjectIndex, WorklistProjectAnalyzer
from pyshare.evaluation.reachability_dataset import Artifact, _artifact_bytes
from pyshare.evaluation.reachability_run import _archive_sources

BASE = Path(__file__).resolve().parents[1] / "artifacts/pipeline_runs"
CAPTURE = BASE / "measurement-v15-20261213/aggregate-1240"
OUT = CAPTURE.parent / "pyshare-stitch-1240"
APP = "<application>"


def cohort():
    plan = json.loads((CAPTURE / "progress.json").read_bytes())["plan"]

    def load(name, digest):
        data = (CAPTURE / "inputs" / (name + ".jsonl")).read_bytes()
        if hashlib.sha256(data).hexdigest() != plan[digest]:
            raise ValueError(f"Frozen input changed: {name}")
        return map(json.loads, data.splitlines())

    scopes = {s["scope_id"]: s for s in load("source_scopes", "scopes_sha256")}
    groups = defaultdict(list)
    seen = set()
    for q in load("queries", "queries_sha256"):
        if q["status"] != "READY_FOR_REVIEW":
            continue
        scope = scopes[q["scope_id"]]
        if (q["query_id"] in seen or not q["vf_anchors"]
                or set(q["entry_points"]) != set(scope["entry_points"])
                or q["distribution"] not in scope["package_wheels"]
                or any(a["package_id"] != q["affected_package_id"] for a in q["vf_anchors"])):
            raise ValueError("Inconsistent frozen query")
        seen.add(q["query_id"])
        groups[q["scope_id"]].append(q)
    if (len(groups), len(seen)) != (350, 1240):
        raise ValueError("Unexpected frozen cohort size")
    return [(scopes[sid], rows) for sid, rows in groups.items()]


def stage(tree, scope):
    """Bind the effective Python sources to their application or wheel owner."""
    owners, hashes = {}, defaultdict(dict)
    tree.mkdir()

    def extract(owner, ref):
        raw = _artifact_bytes(BASE / "reachability-v15", Artifact.model_validate(ref))
        files, _ = _archive_sources(raw, scope["application_prefix"] if owner == APP else "", wheel=owner != APP)
        for rel, data in sorted(files.items()):
            path = tree / rel
            sha = hashlib.sha256(data).hexdigest()
            if path in owners:
                previous = owners[path]
                if previous != APP and hashes[previous].get(rel) != sha:
                    raise ValueError("Conflicting wheel source files")
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            owners[path] = owner
            hashes[owner][rel] = sha

    extract(APP, scope["project_archive"])
    by_sha = {r["sha256"]: owner for owner, r in scope["package_wheels"].items()}
    for ref in scope["wheels"]:
        extract(by_sha[ref["sha256"]], ref)

    # Python imports the package when both foo.py and foo/__init__.py exist.
    for path in list(owners):
        if path.stem != "__init__" and path.with_suffix("").joinpath("__init__.py") in owners:
            del hashes[owners.pop(path)][path.relative_to(tree).as_posix()]
            path.unlink()
    return owners, Sources(dict.fromkeys(hashes, tree), hashes)


def score_scope(scope, queries, folder):
    tree = folder / "tree"
    owners, sources = stage(tree, scope)
    index = ProjectIndex(tree).build()
    nodes, symbols, definitions = {}, defaultdict(set), {}
    roots = []
    package_roots = scope.get("package_roots", {})
    for node in index.def_registry:
        path = Path(node.file_path)
        if path not in owners:
            continue
        owner, rel = owners[path], path.relative_to(tree).as_posix()
        name = node.qualified_name
        state = f"{owner}|{name}"
        nodes[node] = state
        symbols[owner].add(name)
        definitions[owner, rel, name] = state
        if ((owner == APP and rel in scope["root_files"].get(name, ()))
                or package_roots.get(name) == {"distribution": owner, "file": rel}):
            roots.append(node)

    graph, _ = WorklistProjectAnalyzer(index).run(roots)
    sites = {}
    edges = []
    for edge in graph.edges:
        if edge.caller not in nodes or edge.callee not in nodes or edge.callee.is_external:
            continue
        caller = edge.caller
        if caller not in sites:
            lines = defaultdict(list)
            for call in ast.walk(index.def_registry[caller].def_node):
                if isinstance(call, ast.Call):
                    lines[call.lineno].append(coordinates(call))
            sites[caller] = lines
        path = Path(caller.file_path)
        rel = path.relative_to(tree).as_posix()
        row = dict(edge_id=len(edges), caller_node=nodes[caller], callee_node=nodes[edge.callee],
                   source_path=rel, source_sha256=sources.hashes[owners[path]][rel])
        positions = sites[caller].get(edge.line_number, ())
        if len(positions) == 1:
            row["position"] = positions[0]
        edges.append(row)
    baseline = {"roots": [nodes[r] for r in roots], "baseline_reachable_edges": edges}
    incomplete_roots = {r.qualified_name for r in roots} != set(scope["entry_points"])
    targets = [[definitions.get((q["distribution"], a["file"], a["qualified_name"])) for a in q["vf_anchors"]]
               for q in queries]
    symbol_index = {"scope_symbols": {k: sorted(v) for k, v in symbols.items()}, "named": []}
    del graph, index, sites
    totals = {}
    for arm, endpoints in measurements(baseline, symbol_index, sources, folder):
        counts = dict(hit=0, no_hit=0, unresolved=0)
        for group in targets:
            if any(t in endpoints for t in group):
                counts["hit"] += 1
            elif incomplete_roots or None in group:
                counts["unresolved"] += 1
            else:
                counts["no_hit"] += 1
        totals[arm] = counts
    return totals


def signatures():
    repo = BASE.parents[1]
    code = {Path(m.__file__).resolve() for m in list(sys.modules.values())
            if getattr(m, "__file__", None) and m.__file__.endswith(".py")}
    fingerprint = hashlib.sha256()
    legacy = hashlib.sha256()
    for file in sorted(p for p in code if p.is_relative_to(repo / "tools") or p.is_relative_to(repo / "src")):
        name = file.relative_to(repo).as_posix().encode()
        digest = hashlib.sha256(file.read_bytes()).digest()
        fingerprint.update(name + digest)
        # Only the supervisor changed. Recreate the old signature using its
        # original file digest while still checking every other dependency.
        if file == Path(__file__).resolve():
            digest = bytes.fromhex("01db5d8d5285614e2751efcf81de622d4627994d9f20ed4ae6fda17452d53e7d")
        legacy.update(name + digest)
    plan = json.loads((CAPTURE / "progress.json").read_bytes())["plan"]
    return [[plan["queries_sha256"], plan["scopes_sha256"], h.hexdigest(), sys.version]
            for h in (fingerprint, legacy)]


def score_group(scope, queries):
    with TemporaryDirectory(prefix="ps-stitch-", ignore_cleanup_errors=True) as tmp:
        try:
            return score_scope(scope, queries, Path(tmp))
        finally:
            source_index.cache_clear()
            gc.collect()


def scope_results(groups, pending, workers):
    if workers == 1:
        for i in pending:
            print(f"Scope {i + 1}/{len(groups)}", flush=True)
            yield i, score_group(*groups[i])
        return

    with ProcessPoolExecutor(max_workers=workers) as pool:
        active = {}
        def submit_next():
            i = next(pending, None)
            if i is not None:
                print(f"Starting scope {i + 1}/{len(groups)}", flush=True)
                active[pool.submit(score_group, *groups[i])] = i

        for _ in range(workers):
            submit_next()
        while active:
            done, _ = wait(active, return_when=FIRST_COMPLETED)
            for future in done:
                yield active.pop(future), future.result()
                submit_next()


def run(workers=1):
    groups = cohort()
    progress = OUT / "progress.json"
    signature, legacy = signatures()
    state = dict(signature=signature, finished_scopes=0, scored_per_arm=0,
                 totals={arm: dict(hit=0, no_hit=0, unresolved=0) for arm in ARMS})
    if progress.exists():
        state = json.loads(progress.read_bytes())
        if state["signature"] == legacy and "completed_indices" not in state:
            state["signature"] = signature
        elif state["signature"] != signature:
            raise ValueError("Checkpoint inputs, code or Python version changed")
    finished = set(state.get("completed_indices", range(state["finished_scopes"])))
    if (not finished.issubset(range(len(groups))) or len(finished) != state["finished_scopes"]
            or sum(len(groups[i][1]) for i in finished) != state["scored_per_arm"]):
        raise ValueError("Inconsistent checkpoint scope counts")
    pending = (i for i in range(len(groups)) if i not in finished)
    for i, result in scope_results(groups, pending, workers):
        queries = groups[i][1]
        for arm in ARMS:
            if sum(result[arm].values()) != len(queries):
                raise ValueError("Incomplete scope")
            for key, value in result[arm].items():
                state["totals"][arm][key] += value
        finished.add(i)
        state["completed_indices"] = sorted(finished)
        state["finished_scopes"] = len(finished)
        state["scored_per_arm"] += len(queries)
        publish(progress, state)
    print(json.dumps(state, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["check", "run"])
    parser.add_argument("--workers", type=int, default=1, help="Number of concurrent scope processes")
    args = parser.parse_args()
    if not 1 <= args.workers <= 61:
        parser.error("--workers must be between 1 and 61")
    if args.action == "check":
        groups = cohort()
        print(f"{len(groups)} scopes, {sum(len(q) for _, q in groups)} queries, {len(ARMS)} policies")
    else:
        OUT.mkdir(exist_ok=True)
        with closing(sqlite3.connect(OUT / "writer.lock", timeout=0)) as lock:
            try:
                lock.execute("BEGIN EXCLUSIVE")
            except sqlite3.OperationalError as exc:
                if exc.sqlite_errorcode != sqlite3.SQLITE_BUSY:
                    raise
                parser.exit(1, "Runner already active. Stop it with Ctrl+C in its console before switching workers.\n")
            run(args.workers)
