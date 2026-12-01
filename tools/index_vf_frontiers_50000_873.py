"""Index callsites and named transitions for the 810-query saved stitch run."""

from __future__ import annotations

import argparse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
import gzip
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

import compare_verified_stitch_50000_873 as pair
from run_di_batch_50000_873 import OUT as BATCH


OUT = pair.basic.ART / "vf_frontier_batch_review_50000_v1"
APP = "application"
LIMIT = 50_000


def selection():
    cohort = pair.read(BATCH / "pooled.json")
    plan = pair.read(BATCH / "plan.json")
    verified = pair.read(BATCH / "verification.json")
    unknown = defaultdict(list)
    for row in cohort["records"]:
        if row["di"]["selective_graph"] == "UNKNOWN":
            unknown[row["project_id"]].append(row["record_id"])
    if (sum(map(len, unknown.values())) != 794 or len(cohort["records"]) != 810
            or plan["max_iterations"] != LIMIT or cohort["errors"]
            or any(stage["execution_failures"] for stage in verified["stages"].values())):
        raise ValueError("INPUT_BATCH_DRIFT")
    paths = [BATCH / name for name in ("pooled.json", "plan.json", "verification.json")]
    paths.append(Path(__file__))
    return {"projects": {pid: {"stage": stage, "case_count": len(unknown[pid]),
                               "receipt_sha256": pair.sha(BATCH / "projects" / f"{pid}.json")}
                         for stage, by_project in plan["stages"].items() for pid in by_project},
            "input_sha256": {p.relative_to(pair.BASE).as_posix(): pair.sha(p) for p in paths if p.is_file()},
            "unknown_count": 794, "max_iterations": LIMIT, "pyflow_invoked": False}


def read_base(project, receipt=None):
    parent = BATCH / "projects" / f"{project}.json"
    receipt = receipt or pair.read(parent)
    with gzip.open(pair.check(parent.with_suffix(".graph.json.gz"), receipt["graph_sha256"]),
                   "rt", encoding="utf-8") as stream:
        graph = json.load(stream)
    if graph["max_iterations"] != LIMIT:
        raise ValueError(f"SNAPSHOT_BUDGET_DRIFT:{project}")
    return receipt, graph


def is_name(value):
    return bool(value) and not value.startswith(("<", "__pyshare_symbolic__")) and "[" not in value


class Index:
    def __init__(self, reached, source_hashes):
        self.reached = reached
        self.owners = {node.partition("|")[0] for node in reached}
        self.hashes = source_hashes
        self.named = {}
        self.frontiers = {}
        self.reached_calls = {}
        self.native_leaf_sites = set()
        self.scope_symbols = defaultdict(set)

    def fact(self, owner, row):
        caller, callee = row.get("caller"), row.get("callee")
        path, sha = row.get("source_path"), row.get("source_sha256")
        if not caller or not sha or self.hashes[owner].get(path) != sha:
            return
        self.scope_symbols[owner].add(caller)
        site = row.get("callsite_id")
        reached = pair.node(owner, caller) in self.reached
        if reached and callee == "<**PyList**>.append":
            self.native_leaf_sites.add((owner, caller, site, callee))
        origin = {"owner": owner, "caller": caller, "callee": callee, "callsite_id": site,
                  "source_path": path, "source_sha256": sha, "source_fact_id": row.get("source_fact_id")}
        if is_name(callee):
            self.named.setdefault((owner, caller, callee), origin)
        if reached and site:
            k = owner, caller, site
            self.reached_calls.setdefault(k, origin)
            if not is_name(callee) or not row.get("possible_targets_complete"):
                self.frontier(owner, {**origin, "kind": "NATIVE_OPEN_CALLSITE"})

    def frontier(self, owner, row):
        caller = row.get("caller")
        if (caller and pair.node(owner, caller) not in self.reached) or (not caller and owner not in self.owners):
            return
        kind = row.get("kind") or row.get("reason")
        site, callee = row.get("callsite_id"), row.get("callee")
        entry = {"owner": owner, "caller": caller, "callsite_id": site, "callee": callee, "kind": kind,
                 "source_path": row.get("source_path"), "source_sha256": row.get("source_sha256")}
        self.frontiers.setdefault((owner, caller, site, callee, kind), entry)


def index_project(out, project, plan):
    spec = plan["projects"][project]
    receipt_path = BATCH / "projects" / f"{project}.json"
    receipt, graph = read_base(project, pair.read(pair.check(receipt_path, spec["receipt_sha256"])))
    sources, paths, app_path, app = pair.contextual.get_frozen_inputs(project, receipt)
    reached = {*graph["roots"], *(e["callee_node"] for e in graph["baseline_reachable_edges"]),
               *(e["callee_node"] for e in graph["di_reached_edges"].values())}
    source_manifest = pair.read(sources.roots[APP].parent / "manifest.json")
    sources.hashes[APP] = {row["graph_path"]: row["sha256"] for row in source_manifest["source_files"]}
    index = Index(reached, sources.hashes)
    pair.basic.progress(stage=spec["stage"], project=project, action="INDEX_START", queries=spec["case_count"])
    for n, root in enumerate(app["root_runs"], 1):
        path = app_path.parent / root["fact_path"]
        payload = path.read_bytes()
        if sha256(payload).hexdigest() != root["fact_sha256"] or root["status"] != "BUILT":
            raise ValueError(f"APPLICATION_FACT_DRIFT:{project}:{n}")
        raw = json.loads(payload)["raw"]
        if any(sources.hashes[APP].get(row["path"]) != row["sha256"] for row in raw["source_files"]):
            raise ValueError(f"APPLICATION_SOURCE_HASH_DRIFT:{project}:{n}")
        for row in raw["transitions"]:
            index.fact(APP, row)
        for row in raw["unresolved_frontier"]:
            index.frontier(APP, row)
        index.scope_symbols[APP].update(row["scope"] for row in raw["analyzed_scope_contexts"])
        del payload, raw
        if n % 100 == 0:
            pair.basic.progress(project=project, action="APP_ROOT_FACTS", scanned=n, total=len(app["root_runs"]))

    for owner, path in sorted(paths.items()):
        if path.stat().st_size < 64 * 1024 * 1024:
            raw = json.loads(path.read_bytes())
            facts, frontiers = raw["transitions"], raw["unresolved_frontier"]
        else:
            facts = pair.contextual.raw_array(path, "transitions")
            frontiers = pair.contextual.raw_array(path, "unresolved_frontier")
            raw = None
        for row in facts:
            index.fact(owner, row)
        if owner in index.owners:
            for row in frontiers:
                index.frontier(owner, row)
        del raw, facts, frontiers
    for edge in (*graph["baseline_reachable_edges"], *graph["di_reached_edges"].values()):
        index.scope_symbols[edge["owner"]].add(edge["caller"])
        index.scope_symbols[edge["target_owner"]].add(edge["callee"])

    dest = out / "projects" / f"{project}.index.json.gz"
    with gzip.open(dest.with_suffix(".tmp"), "wt", encoding="utf-8", compresslevel=1) as stream:
        json.dump({"named": list(index.named.values()), "frontiers": list(index.frontiers.values()),
                   "reached_calls": list(index.reached_calls.values()),
                   "scope_symbols": {owner: sorted(symbols) for owner, symbols in index.scope_symbols.items()},
                   "native_leaf_sites": sorted(index.native_leaf_sites, key=str)}, stream, separators=(",", ":"))
    dest.with_suffix(".tmp").replace(dest)
    pair.write(dest.with_suffix(".receipt.json"), {**spec, "index_sha256": pair.sha(dest), "graph_sha256": receipt["graph_sha256"],
               "named": len(index.named), "frontiers": len(index.frontiers), "max_iterations": LIMIT})
    pair.basic.progress(stage=spec["stage"], project=project, action="INDEX_COMPLETE",
                        named=len(index.named), frontiers=len(index.frontiers), queries=spec["case_count"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--project")
    args = parser.parse_args()
    out = args.out.resolve()
    if args.project:
        plan = pair.read(out / "plan.json")
        for path, digest in plan["input_sha256"].items():
            pair.check(pair.BASE / path, digest)
        index_project(out, args.project, plan)
        return
    (out / "projects").mkdir(parents=True, exist_ok=True)
    plan = selection()
    pair.basic.b1.write_once(out / "plan.json", pair.basic.campaign.encoded(plan).decode())

    def child(project):
        path = out / "projects" / f"{project}.index.json.gz"
        receipt = path.with_suffix(".receipt.json")
        if receipt.is_file() and pair.sha(path) == pair.read(receipt)["index_sha256"]:
            return 0
        return subprocess.run([sys.executable, "-u", str(Path(__file__)), "--out", str(out),
                               "--project", project], check=False).returncode

    for stage in ("complete", "open"):
        projects = sorted((key for key, value in plan["projects"].items() if value["stage"] == stage),
                          key=lambda key: -plan["projects"][key]["case_count"])
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            futures = {pool.submit(child, key): key for key in projects}
            errors = {futures[future]: future.result() for future in as_completed(futures) if future.result()}
        pair.basic.progress(stage=stage, action="INDEX_STAGE_COMPLETE", errors=errors)
        if errors:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
