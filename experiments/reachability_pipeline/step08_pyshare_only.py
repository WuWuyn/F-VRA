"""Run or watch the original PyShare aggregate benchmark with shared scope preparation."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import time
from collections import defaultdict
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from pyshare.core.models import ExternalNode
from pyshare.evaluation import reachability_worker
from pyshare.evaluation.reachability_run import _stage
from pyshare.reachability.engine import ReachabilityQueryEngine

from .common import Workspace, checksum, jsonl, read_json
from .execution import call_worker, runtime
from .source_worker import SummaryCache, build_application, package_seeds


BASE = Path(__file__).resolve().parents[2] / "artifacts/pipeline_runs"
OLD = BASE / "measurement-v15-20261213/aggregate-1240"
OUT = OLD.parent / "pyshare-original-1240"
STATUSES = {"COMPLETED": "completed", "TIMEOUT": "timeout", "MEMORY_LIMIT": "memory_limit",
            "ERROR": "error", "SOURCE_MODULE_COLLISION": "input_error"}


def scope_worker(request):
    """The worker only releases an aggregate decision. Scratch is private to this scope."""
    folder = Path(request["prepared"])
    deps = Path(request["source"]) / "deps"
    context_file = folder / "context.json"
    if request["mode"] == "prepare-aggregate-scope":
        folder.mkdir()
        roots = set(request["roots"])
        package_roots = set(request["package_roots"])
        graph, usage, _ = build_application(Path(request["source"]), roots - package_roots)
        keys = {p.stem: hashlib.sha256(p.stem.encode()).hexdigest()
                for p in deps.iterdir() if p.is_dir() or p.suffix == ".py"}
        summaries = SummaryCache(deps, folder, keys)
        summaries.warm()
        engine = ReachabilityQueryEngine(usage, summaries, set(), exact_targets=True)
        seeds, matched = package_seeds(engine, summaries, package_roots)
        starts = [n.identity_string for n in (*usage, *seeds)]

        # In the original worker the graph walk starts at the same roots for every
        # query. Only the intersection with the package path starts varies.
        adjacency = defaultdict(set)
        for edge in graph.edges:
            callee = edge.callee.identity_string if isinstance(edge.callee, ExternalNode) else edge.callee.qualified_name
            adjacency[edge.caller.qualified_name].add(callee)
        for root in matched:
            adjacency.setdefault(root, set())
        joined = reachability_worker._graph_observations(adjacency, roots, set(starts))["vf_hits"]
        context_file.write_text(json.dumps({"starts": starts, "joined": joined, "keys": keys}), encoding="utf-8")
        return {"prepared": True}

    context = read_json(context_file)
    # SummaryCache reads the exact JSON produced by warm(). A missing artifact
    # is a failed scope preparation, never permission to build a second graph.
    if not all((folder / (key + ".json")).is_file() for key in context["keys"].values()):
        raise ValueError("Prepared scope is incomplete")
    summaries = SummaryCache(deps, folder, context["keys"])
    usage = [ExternalNode(file_path="", function_name=name, target_name=name) for name in context["starts"]]
    engine = ReachabilityQueryEngine(usage, summaries, set(request["targets"]),
                                     max_depth=request["options"]["max_depth"], exact_targets=True)
    joined = set(context["joined"])
    return {"reachable": any(path.project_api in joined for path in engine.check_reachability().paths)}


def publish(state):
    temp = OUT / "progress.tmp"
    temp.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    for attempt in range(6):
        try:
            temp.replace(OUT / "progress.json")
            return
        except PermissionError:
            if attempt == 5:
                raise
            time.sleep(0.05 * (attempt + 1))


def display(state):
    counts = state["counts"]
    print(f"{state['status']} | scopes {state['finished_scopes']}/{state['plan']['scopes']}"
          f" | queries {counts['processed']}/{state['plan']['queries']} | {state['phase']}")
    counts = counts | {"no_hit": counts["completed"] - counts["reachable"], "input_error": counts.get("input_error", 0)}
    fields = ("completed", "reachable", "no_hit", "timeout", "memory_limit", "error", "input_error", "unknown")
    print("backend " + " ".join(f"{field:>12}" for field in fields))
    print("PyShare " + " ".join(f"{counts[field]:12}" for field in fields), flush=True)


def record(counts, outcome, n=1):
    status = STATUSES[outcome["status"]]
    counts["processed"] += n
    counts[status] += n
    counts["reachable" if status == "completed" and outcome["reachable"] else "unknown"] += n


def resolve_package_shadows(source, root_files):
    """Resolve only pkg.py next to pkg/__init__.py in the temporary analysis tree."""
    app = source / "app"
    by_module = defaultdict(list)
    for file in app.rglob("*.py"):
        relative = file.relative_to(app)
        parts = relative.with_suffix("").parts
        key = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
        by_module[key].append(relative)

    entry_files = {name for names in root_files.values() for name in names}
    shadowed = []
    for key, paths in by_module.items():
        if len(paths) == 1:
            continue
        if not all(part.isidentifier() for part in key.split(".")):
            return False
        package = Path(*key.split("."))
        module = package.with_suffix(".py")
        if set(paths) != {module, package / "__init__.py"} or module.as_posix() in entry_files:
            return False
        shadowed.append(module)
    for module in shadowed:
        (app / module).unlink()
        (source / "tree" / module).unlink()
    return bool(shadowed)


def run_scope(work, scope, queries, state, *, report=publish):
    plan = state["plan"]
    memory = plan["memory_bytes"]
    timeout = plan["timeout_seconds"]
    with TemporaryDirectory(prefix="ps-original-", ignore_cleanup_errors=True) as tmp:
        root = Path(tmp)
        source = root / "source"
        try:
            _stage(scope, work.root, source)
        except ValueError as exc:
            # This specific check runs after the verified sources have been staged.
            if not str(exc).startswith("more than one application source for module "):
                raise
            if not resolve_package_shadows(source, scope.get("root_files", {})):
                record(state["counts"], {"status": "SOURCE_MODULE_COLLISION"}, len(queries))
                return
        common = {"source": str(source), "prepared": str(root / "prepared"), "options": plan["options"]}
        prep = call_worker(root, common | {"mode": "prepare-aggregate-scope", "roots": scope["entry_points"],
                           "package_roots": sorted(scope.get("package_roots") or {})},
                           timeout=timeout, memory_bytes=memory)
        if prep["status"] != "COMPLETED":
            record(state["counts"], prep, len(queries))
            return
        state["prepared_scopes"] += 1
        remaining = timeout - prep["wall_seconds"]
        for query in queries:
            if remaining <= 0:
                record(state["counts"], {"status": "TIMEOUT"})
                continue
            with TemporaryDirectory(dir=root, ignore_cleanup_errors=True) as scratch:
                result = call_worker(Path(scratch), common | {"mode": "count-aggregate-query",
                                     "targets": [v["qualified_name"] for v in query["vf_anchors"]]},
                                     timeout=remaining, memory_bytes=memory)
            record(state["counts"], result)
            state["phase"] = "scoring"
            report(state)


def measure():
    inputs = OLD / "inputs"
    previous = read_json(OLD / "progress.json")["plan"]
    work = Workspace(BASE / "reachability-v15")
    for name, field in (("queries", "queries_sha256"), ("source_scopes", "scopes_sha256")):
        if checksum(inputs / (name + ".jsonl")) != previous[field]:
            raise ValueError("Frozen input hash differs from the original run")
    scopes = {s["scope_id"]: s for s in jsonl(inputs / "source_scopes.jsonl")}
    groups = defaultdict(list)
    seen = set()
    for q in jsonl(inputs / "queries.jsonl"):
        if q["status"] == "READY_FOR_REVIEW":
            sid = q["scope_id"]
            if q["query_id"] in seen or not q["vf_anchors"] or set(q["entry_points"]) != set(scopes[sid]["entry_points"]):
                raise ValueError("Duplicate or inconsistent ready query")
            groups[sid].append(q)
            seen.add(q["query_id"])
    fingerprint = runtime()
    plan = {"queries": len(seen), "scopes": len(groups), "queries_sha256": previous["queries_sha256"],
            "scopes_sha256": previous["scopes_sha256"], "options": previous["options"],
            "timeout_seconds": previous["worker_timeout_seconds"], "memory_bytes": previous["worker_memory_bytes"],
            "pyshare_sha256": fingerprint["pyshare_sha256"], "runner_sha256": fingerprint["protocol_source_sha256"],
            "python": fingerprint["python"]}
    if (plan["queries"], plan["scopes"]) != (1240, 350) or plan["pyshare_sha256"] != previous["runtime"]["pyshare_sha256"]:
        raise ValueError("Capture or PyShare source differs from the original benchmark")
    if work.protocol_ref["sha256"] != previous["protocol_sha256"] or work.config["analysis"] != plan["options"]:
        raise ValueError("Protocol differs from the original run")
    checkpoint = OUT / "progress.json"
    if checkpoint.exists():
        state = read_json(checkpoint)
        if state["plan"] != plan:
            raise ValueError("Checkpoint uses different inputs or code")
        if state["status"] == "COMPLETE":
            display(state)
            return
        # A scope is committed as a unit. Discard its partial preview after interruption.
        state["counts"] = state["committed_counts"].copy()
        state["prepared_scopes"] = state["committed_prepared"]
    else:
        counts = dict.fromkeys(("processed", "reachable", "unknown", *STATUSES.values()), 0)
        state = dict(plan=plan, finished_scopes=0, prepared_scopes=0, committed_prepared=0,
                     counts=counts, committed_counts=counts.copy())
    state.update(pid=os.getpid(), status="RUNNING", phase="starting")
    publish(state)
    try:
        for number, (sid, queries) in enumerate(groups.items(), 1):
            if number <= state["finished_scopes"]:
                continue
            state["phase"] = "preparing"
            publish(state)
            run_scope(work, scopes[sid], queries, state)
            state.update(finished_scopes=number, committed_counts=state["counts"].copy(),
                         committed_prepared=state["prepared_scopes"], phase="scope finished")
            publish(state)
        state.update(status="COMPLETE", phase="")
    except BaseException as exc:
        state.update(status="INTERRUPTED" if isinstance(exc, KeyboardInterrupt) else "FAILED", phase=type(exc).__name__)
        raise
    finally:
        publish(state)
        display(state)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("run", "watch"))
    action = parser.parse_args().action
    if action == "run":
        OUT.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(OUT / "writer.lock", timeout=0)) as lock:
            try:
                lock.execute("BEGIN EXCLUSIVE")
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc):
                    raise
                print("This benchmark is already running. Use watch for progress.")
                return
            measure()
        return
    import psutil
    last = None
    path = OUT / "progress.json"
    print("Watching", path, flush=True)
    try:
        while True:
            if path.exists():
                state = read_json(path)
                if state != last:
                    display(state)
                    last = state
                if state["status"] != "RUNNING":
                    return
                if not psutil.pid_exists(state["pid"]):
                    print("Runner stopped. Use run to resume the last committed scope.")
                    return
            time.sleep(2)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
