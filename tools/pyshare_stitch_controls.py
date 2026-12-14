"""Run or watch the four PyShare stitching policies on built-in positive and negative controls."""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

from contextual_stitch_50000 import Sources
from evaluate_context_filter_50000_873 import Evidence, Filter, coordinates, read_gzip
from evaluate_recall_first_stitch_50000_873 import Overlay
from evaluate_receiver_fallback_50000_873 import ReceiverHints, ScopedFilter
from pyshare.analysis.callgraph.project_builder import ProjectIndex, WorklistProjectAnalyzer


OUTPUT = Path(__file__).resolve().parents[1] / "artifacts/pipeline_runs/pyshare-stitch-controls"
ARMS = ("member_expansion", "context_filtered", "priority_import", "all_members_combined")
OUTCOMES = {(True, True): "TP", (True, False): "FN", (False, True): "FP", (False, False): "TN"}

# The external driver calls entry(Brush()) in the first scope and entry() in the second.
# The expected targets are used only for scoring, after each traversal.
CONTROLS = {
    "paint": (
        {
            "app": "from palette import Brush\n\ndef entry(obj):\n    obj.run()\n    obj.paint()\n",
            "palette": "class Brush:\n    def run(self): pass\n    def paint(self): pass\n",
            "sketch": "class Pencil:\n    def run(self): pass\n    def paint(self): pass\n",
        },
        {"palette.Brush.run": True, "palette.Brush.paint": True,
         "sketch.Pencil.run": False, "sketch.Pencil.paint": False},
    ),
    "dispatch": (
        {
            "app": (
                "from jobs import Red, Blue, after_red, after_blue\n\n"
                "def dispatch(worker, finish):\n    worker.run()\n    finish()\n\n"
                "def entry():\n    worker = Red()\n    dispatch(worker, after_red)\n"
            ),
            "jobs": (
                "class Red:\n    def run(self): pass\n\n"
                "class Blue:\n    def run(self): pass\n\n"
                "def after_red(): pass\n\ndef after_blue(): pass\n"
            ),
        },
        {"jobs.Red.run": True, "jobs.Blue.run": False,
         "jobs.after_red": True, "jobs.after_blue": False},
    ),
}


def prepare(scope, folder):
    programs, _ = CONTROLS[scope]
    hashes = {}
    for owner, text in programs.items():
        path = folder / (owner + ".py")
        raw = text.encode()
        path.write_bytes(raw)
        hashes[owner] = {path.name: hashlib.sha256(raw).hexdigest()}
    sources = Sources(dict.fromkeys(programs, folder), hashes)

    index = ProjectIndex(folder).build()
    symbols = defaultdict(list)
    nodes = {}
    for node in index.def_registry:
        owner = Path(node.file_path).stem
        symbols[owner].append(node.qualified_name)
        nodes[node.qualified_name] = f"{owner}|{node.qualified_name}"
    roots = [node for node in index.def_registry if node.qualified_name == "app.entry"]
    if len(roots) != 1:
        raise ValueError("Expected exactly one control entry point")
    native, _ = WorklistProjectAnalyzer(index).run(roots)
    edges = []
    for edge in native.edges:
        if edge.callee.is_external or edge.callee.qualified_name not in nodes:
            continue
        caller = edge.caller.qualified_name
        callee = edge.callee.qualified_name
        owner = Path(edge.caller.file_path).stem
        filename = owner + ".py"
        record = {
            "edge_id": len(edges), "caller_node": nodes[caller], "callee_node": nodes[callee],
            "source_path": filename, "source_sha256": hashes[owner][filename],
        }
        calls = [c for c in ast.walk(index.def_registry[edge.caller].def_node)
                 if isinstance(c, ast.Call) and c.lineno == edge.line_number]
        if len(calls) == 1:
            record["position"] = coordinates(calls[0])
        edges.append(record)

    named = []
    if scope == "dispatch":
        # Both callbacks are available in the fixture. The caller's binding selects one.
        _, definitions, _, _ = sources.index("app", "app.py")
        callback_site = definitions[("dispatch",)].body[1].value
        for symbol in ("jobs.after_red", "jobs.after_blue"):
            named.append({"caller": "app.dispatch", "callee": symbol, "owner": "app",
                          "source_path": "app.py", "source_sha256": hashes["app"]["app.py"],
                          "position": coordinates(callback_site)})
    graph = {"roots": [nodes["app.entry"]], "baseline_reachable_edges": edges}
    symbol_index = {"scope_symbols": dict(symbols), "named": named}
    return graph, symbol_index, sources, nodes


def measurements(graph, index, sources, folder):
    expansion = Overlay(graph, index, sources)
    yield "member_expansion", expansion.walk(open_callbacks=False).keys()
    # Share the very same candidate overlay with all downstream filters.
    path = folder / "overlay.json.gz"
    expansion.persist(path)
    overlay = read_gzip(path, hashlib.sha256(path.read_bytes()).hexdigest())
    evidence = Evidence(sources, index)
    hints = ReceiverHints(evidence, overlay)
    for arm in ARMS[1:]:
        if arm == "context_filtered":
            model = Filter(graph, overlay, evidence)
        else:
            model = ScopedFilter(graph, overlay, evidence, hints, arm)
        _, endpoints = model.walk()
        yield arm, endpoints.keys()


def publish(path, state):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(state, indent=2) + "\n", encoding="utf-8")
    # A Windows reader can briefly hold the previous checkpoint open.
    for attempt in range(6):
        try:
            temp.replace(path)
            return
        except PermissionError:
            if attempt == 5:
                raise
            time.sleep(0.02 * (attempt + 1))


def display(state):
    print(f"{state['run_id']}  {state['status']}  "
          f"prepared scopes {state['prepared_scopes']}/{len(CONTROLS)}  {state['phase']}")
    print(f"{'configuration':<22} {'scopes':>6} {'scored':>9} {'TP':>4} {'FP':>4} {'FN':>4} {'TN':>4}")
    for arm, counts in state["configurations"].items():
        scored = sum(counts[k] for k in ("TP", "FP", "FN", "TN"))
        print(f"{arm:<22} {counts['scopes']:>6} {scored:>5}/{state['queries']:<3}"
              + "".join(f" {counts[k]:>4}" for k in ("TP", "FP", "FN", "TN")), flush=True)


def run(output):
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ") + f"-{os.getpid()}"
    directory = output / run_id
    directory.mkdir(parents=True)
    path = directory / "progress.json"
    state = {
        "run_id": run_id, "pid": os.getpid(), "status": "RUNNING", "phase": "",
        "prepared_scopes": 0, "queries": sum(len(labels) for _, labels in CONTROLS.values()),
        "configurations": {arm: dict.fromkeys(("scopes", "TP", "FP", "FN", "TN"), 0) for arm in ARMS},
    }
    publish(path, state)
    try:
        for scope, (_, labels) in CONTROLS.items():
            state["phase"] = f"prepare {scope}"
            publish(path, state)
            with TemporaryDirectory(prefix="pyshare-control-") as tmp:
                folder = Path(tmp)
                graph, index, sources, nodes = prepare(scope, folder)
                state["prepared_scopes"] += 1
                state["phase"] = f"stitch {scope}"
                publish(path, state)
                for arm, endpoints in measurements(graph, index, sources, folder):
                    counts = state["configurations"][arm]
                    for name, positive in labels.items():
                        found = nodes[name] in endpoints
                        counts[OUTCOMES[positive, found]] += 1
                    counts["scopes"] += 1
                    state["phase"] = f"{scope} / finished {arm}"
                    publish(path, state)
        state.update(status="COMPLETE", phase="")
    except BaseException as exc:
        state.update(status="INTERRUPTED" if isinstance(exc, KeyboardInterrupt) else "FAILED",
                     phase=f"{state['phase']} ({type(exc).__name__})")
        raise
    finally:
        publish(path, state)
        display(state)
        print(path, flush=True)
    return path


def watch(output):
    path = None
    previous = None
    while True:
        if path is None:
            path = max(output.glob("*/progress.json"), default=None)
        if path:
            state = json.loads(path.read_bytes())
            if state != previous:
                display(state)
                previous = state
            if state["status"] != "RUNNING":
                return
            import psutil
            if not psutil.pid_exists(state["pid"]):
                print("Stopped before the final checkpoint.")
                return
        elif previous is None:
            print("Waiting for the first control run...", flush=True)
            previous = {}
        time.sleep(0.25)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("run", "watch"))
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    if args.action == "run":
        run(args.output)
    else:
        try:
            watch(args.output)
        except KeyboardInterrupt:
            pass
