"""Measure permissive stitching with the frozen 50,000-iteration fact snapshots."""

from __future__ import annotations

import argparse
import ast
from collections import Counter, defaultdict, deque
from concurrent.futures import ProcessPoolExecutor
import csv
import gzip
import json
from pathlib import Path
from time import perf_counter

import compare_verified_stitch_50000_873 as pair
from audit_b1_callsite_coverage_50000_873 import explicit_calls
from audit_vf_negative_closure_50000_873 import LexicalAudit
from declarative_di_binding import parts, stores
from index_vf_frontiers_50000_873 import BATCH, LIMIT, OUT as REVIEW, read_base
from review_vf_frontier_batch_50000_873 import pinned_source
from verify_di_batch_50000_873 import replay_proof


OUT = pair.basic.ART / "recall_first_stitch_50000_v1"
ARMS = ("baseline", "member_expansion", "open_callback_expansion")
ALL_CALLABLES = "open_callback"
MEMBER = "same_member:"


class FunctionBodies(LexicalAudit):
    """Retain definition tables for the project and release call/parent indexes."""

    def __init__(self, sources):
        super().__init__(sources)
        self.files = {}

    def definition(self, state):
        if state not in self.definitions:
            owner, _, symbol = state.partition("|")
            segments = symbol.split(".")
            self.definitions[state] = None
            for size in range(len(segments) - 1, 0, -1):
                prefix = "/".join(segments[:size])
                found = False
                for path in (prefix + ".py", prefix + "/__init__.py"):
                    if path not in self.sources.hashes[owner]:
                        continue
                    key = owner, path
                    if key not in self.files:
                        tree, definitions, _, _ = self.sources.index(owner, path)
                        self.files[key] = tree, definitions
                    tree, definitions = self.files[key]
                    function = definitions.get(tuple(segments[size:]))
                    if function is not None:
                        self.definitions[state] = owner, path, tree, function
                        found = True
                        break
                if found:
                    break
        return self.definitions[state]


class Overlay:
    def __init__(self, graph, index, sources):
        self.source = FunctionBodies(sources)
        self.roots = graph["roots"]
        self.b1, self.native, self.symbols, self.members = (
            defaultdict(dict), defaultdict(dict), defaultdict(list), defaultdict(list))
        self.exact, self.activations, self.groups = {}, {}, {}
        for owner, symbols in sorted(index["scope_symbols"].items()):
            if owner not in sources.roots:
                raise ValueError(f"SCOPE_OUTSIDE_BOUND_SOURCES:{owner}")
            for symbol in symbols:
                state = pair.node(owner, symbol)
                self.symbols[symbol].append(state)
                self.members[symbol.rsplit(".", 1)[-1]].append(state)
        for edge in graph["baseline_reachable_edges"]:
            self.b1[edge["caller_node"]].setdefault(edge["callee_node"], edge)
        for row in index["named"]:
            owner = row["owner"]
            if sources.hashes.get(owner, {}).get(row["source_path"]) != row["source_sha256"]:
                raise ValueError(f"NAMED_TRANSITION_SOURCE_DRIFT:{owner}:{row['source_path']}")
            caller = pair.node(owner, row["caller"])
            for callee in self.symbols.get(row["callee"], ()):
                if callee not in self.b1.get(caller, ()):
                    self.native[caller].setdefault(callee, {
                        **row, "caller_node": caller, "callee_node": callee,
                        "origin": "PERSISTED_NAMED_CANDIDATE", "possible_targets_complete": False})

    def calls_at(self, state):
        """Index source-only candidates once per reached function across both arms."""
        if state in self.exact:
            return self.exact[state], self.activations[state]
        direct, activations = {}, {}
        self.exact[state], self.activations[state] = direct, activations
        selected = self.source.definition(state)
        if selected is None:
            return direct, activations
        owner, path, tree, body = selected
        mod = self.source.module(owner, path, tree)
        formals = {arg.arg for arg in (*body.args.posonlyargs, *body.args.args, *body.args.kwonlyargs,
                                       body.args.vararg, body.args.kwarg) if arg is not None}
        locals_ = formals | set(stores(body))
        locals_.update(item.asname or item.name.partition(".")[0]
                       for item in ast.walk(body) if isinstance(item, ast.alias))
        locals_.update(item.name for item in ast.walk(body) if item is not body
                       and isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)))
        for call in explicit_calls(body):
            name, attrs = parts(call.func)
            ref = mod.bindings.get(name) if name not in locals_ and not mod.wildcard else None
            symbol = ".".join((ref, *attrs)) if ref else None
            targets = self.symbols.get(symbol, ())
            if ref and not attrs:
                targets = (*targets, *self.symbols.get(ref + ".__init__", ()))
            site = {"owner": owner, "caller_node": state, "source_path": mod.path,
                    "source_sha256": mod.sha, "position": [call.lineno, call.col_offset,
                                                           call.end_lineno, call.end_col_offset]}
            for target in targets:
                if target not in self.b1.get(state, ()) and target not in self.native.get(state, ()):
                    direct.setdefault(target, {**site, "callee_node": target, "origin": "SOURCE_QUALIFIED_CANDIDATE",
                                               "possible_targets_complete": False})
            if isinstance(call.func, ast.Attribute) and not targets:
                if call.func.attr in self.members:
                    activations.setdefault(MEMBER + call.func.attr, []).append(site)
            elif ((isinstance(call.func, ast.Name) and name in locals_)
                  or isinstance(call.func, (ast.Call, ast.Subscript, ast.IfExp))):
                activations.setdefault(ALL_CALLABLES, []).append(site)
        return direct, activations

    def group(self, key):
        if key not in self.groups:
            symbols = (self.members[key.removeprefix(MEMBER)] if key.startswith(MEMBER)
                       else (state for owners in self.symbols.values() for state in owners))
            # Keep only functions with a definition in the same pinned source universe.
            self.groups[key] = sorted({state for state in symbols if self.source.definition(state) is not None})
        return self.groups[key]

    def walk(self, open_callbacks):
        previous = dict.fromkeys(self.roots)
        pending = deque(self.roots)
        used_groups = set()
        while pending:
            caller = pending.popleft()
            source, activations = self.calls_at(caller)
            for outgoing in (self.b1.get(caller, {}), self.native.get(caller, {}), source):
                for target, edge in outgoing.items():
                    if target not in previous:
                        previous[target] = edge
                        pending.append(target)
            for key, sites in activations.items():
                if key in used_groups or (key == ALL_CALLABLES and not open_callbacks):
                    continue
                used_groups.add(key)
                # Each target in the group is a candidate at every site. BFS only
                # needs the first reached site to expose the group's successors.
                for target in self.group(key):
                    if target not in previous:
                        previous[target] = {**sites[0], "callee_node": target, "origin": key,
                                            "possible_targets_complete": False}
                        pending.append(target)
        return previous

    def persist(self, path):
        items = {}
        for caller in sorted(self.exact):
            native, exact = self.native.get(caller, {}), self.exact[caller]
            activations = {key: sites for key, sites in self.activations[caller].items() if self.groups.get(key)}
            if native or exact or activations:
                items[caller] = {"candidates": [*native.values(), *exact.values()], "groups": activations}
        temporary = path.with_suffix(".tmp")
        with gzip.open(temporary, "wt", encoding="utf-8", compresslevel=1) as stream:
            json.dump({"roots": self.roots, "group_targets": self.groups, "outgoing": items}, stream,
                      separators=(",", ":"))
        temporary.replace(path)
        return {"group_target_pairs": sum(len(group) for group in self.groups.values()),
                "activated_groups": sum(bool(group) for group in self.groups.values()),
                "candidate_callsite_target_pairs": sum(len(sites) * len(self.groups[key])
                                                       for item in items.values() for key, sites in item["groups"].items()),
                "additional_named_arcs": sum(len(item["candidates"]) for item in items.values())}


def path_to(previous, targets):
    if not (endpoints := targets & previous.keys()):
        return None
    current = min(endpoints)
    path = []
    while edge := previous[current]:
        path.append(edge)
        current = edge["caller_node"]
    return {"root_node": current, "edges": path[::-1]}


def project_run(project, stage, cases, spec, out):
    started = perf_counter()
    receipt_path = BATCH / "projects" / f"{project}.json"
    receipt, graph = read_base(project, pair.read(pair.check(receipt_path, spec["receipt_sha256"])))
    saved = REVIEW / "projects" / f"{project}.index.json.gz"
    index_receipt = pair.read(saved.with_suffix(".receipt.json"))
    if (index_receipt["max_iterations"] != LIMIT or index_receipt["graph_sha256"] != receipt["graph_sha256"]
            or index_receipt["receipt_sha256"] != spec["receipt_sha256"]
            or any(row["max_iterations"] != LIMIT for row in receipt["package_bindings"].values())):
        raise ValueError(f"PROJECT_INPUT_DRIFT:{project}")
    with gzip.open(pair.check(saved, index_receipt["index_sha256"]), "rt", encoding="utf-8") as stream:
        index = json.load(stream)
    overlay = Overlay(graph, index, pinned_source(project, receipt))
    walks = {arm: overlay.walk(open_callbacks) for arm, open_callbacks in zip(ARMS[1:], (False, True), strict=True)}
    if not walks[ARMS[1]].keys() <= walks[ARMS[2]].keys():
        raise ValueError(f"NONMONOTONE_EXPANSION:{project}")
    observations = {row["record_id"]: row for row in receipt["findings"]}
    b1_edges = {row["edge_id"]: row for row in graph["baseline_reachable_edges"]}
    rows = []
    for case in cases:
        rid = case["record_id"]
        saved_row = observations[rid]
        baseline = saved_row["baseline"]["bounded_graph"]
        owner = pair.package_owner(case["distribution"], case["version"])
        targets = {pair.node(owner, symbol) for symbol in saved_row["matched_targets"]}
        existing = saved_row["baseline"]["witness"]
        if existing:
            replay_proof(existing, targets, set(overlay.roots), b1_edges)
        row = {"record_id": rid, "project_id": project, "stage": stage,
               "targets": sorted(targets), "baseline": {"graph": baseline},
               "input_gap_reasons": saved_row["baseline"]["unknown_reasons"] if baseline == "UNKNOWN" else []}
        for arm, walk in walks.items():
            witness = path_to(walk, targets) if baseline == "Unreachable" else None
            row[arm] = {"graph": "Reachable" if witness else baseline, "new_witness": witness}
        rows.append(row)
    path = out / "projects" / f"{project}.overlay.json.gz"
    graph_counts = overlay.persist(path)
    result = {"baseline_graph_sha256": receipt["graph_sha256"], "source_index_sha256": index_receipt["index_sha256"],
              "overlay_sha256": pair.sha(path), "root_count": len(overlay.roots), "counts": graph_counts,
              "reachable_nodes": {arm: len(walk) for arm, walk in walks.items()}, "records": rows,
              "seconds": perf_counter() - started}
    pair.write(out / "projects" / f"{project}.json", result)
    pair.basic.progress(project=project, stage=stage, records=len(rows),
                        additional_paths={arm: sum(bool(row[arm]["new_witness"]) for row in rows) for arm in ARMS[1:]},
                        seconds=result["seconds"])
    return result


def main():
    start = perf_counter()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()
    out = args.out.resolve()
    specs = pair.read(REVIEW / "plan.json")
    for path, digest in specs["input_sha256"].items():
        pair.check(pair.BASE / path, digest)
    plan = pair.read(BATCH / "plan.json")
    if plan["max_iterations"] != LIMIT:
        raise ValueError("BASELINE_BUDGET_DRIFT")
    (out / "projects").mkdir(parents=True, exist_ok=True)
    projects = {}
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        for stage, jobs in plan["stages"].items():
            pending = {project: pool.submit(project_run, project, stage, cases, specs["projects"][project], out)
                       for project, cases in jobs.items()}
            projects.update((project, job.result()) for project, job in pending.items())
    # Reference labels are loaded after the per-project predictions are sealed.
    benchmark = {row["record_id"]: row for row in pair.basic.b1.rows(pair.check(pair.BENCHMARK, plan["benchmark_sha256"]))}
    observations = {row["record_id"]: row for item in projects.values() for row in item["records"]}
    if len(observations) != 810 or len(benchmark) != 873 or not observations.keys() <= benchmark.keys():
        raise ValueError("COHORT_MEMBERSHIP_DRIFT")
    rows = [{**row, "label": "Reachable" if benchmark[rid]["ground_truth"]["reachable"] == "true" else "Unreachable"}
            for rid, row in observations.items()]
    stages = {"pooled": rows, **{stage: [row for row in rows if row["stage"] == stage] for stage in plan["stages"]}}
    metrics = {stage: {arm: pair.score(group, arm, "graph") for arm in ARMS} for stage, group in stages.items()}
    with (BATCH / "accounting_873.csv").open(encoding="utf-8", newline="") as stream:
        accounting = {row["record_id"]: row for row in csv.DictReader(stream)}
    if accounting.keys() != benchmark.keys():
        raise ValueError("DISPOSITION_MEMBERSHIP_DRIFT")
    with (out / "accounting_873.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["record_id", "project_id", "work_queue", "input_status", *ARMS, "benchmark_label"])
        for rid, entry in accounting.items():
            row = observations.get(rid, {})
            writer.writerow([rid, entry["project_id"], entry["work_queue"], entry["run_status"],
                             *(row[arm]["graph"] if row else "NOT_IN_REPLAY" for arm in ARMS),
                             benchmark[rid]["ground_truth"]["reachable"]])
    report = {"reference": "canonical_benchmark_annotations", "scope": "graph_predictions",
              "max_iterations": LIMIT, "pyflow_invoked": False, "canonical_count": len(benchmark),
              "baseline_plan_sha256": pair.sha(BATCH / "plan.json"), "code_sha256": pair.sha(Path(__file__)),
              "metrics": metrics, "projects": {pid: pair.sha(out / "projects" / f"{pid}.json") for pid in projects},
              "wall_seconds": perf_counter() - start}
    pair.write(out / "summary.json", report)
    pair.basic.progress(output=str(out), metrics=metrics, wall_seconds=report["wall_seconds"])


if __name__ == "__main__":
    main()
