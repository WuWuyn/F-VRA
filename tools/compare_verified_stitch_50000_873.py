"""Paired comparison on selected 873-benchmark records from saved facts only."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import csv
import gzip
import json
from pathlib import Path
import subprocess
import sys
from time import perf_counter

import run_bounded_stitch_50000_873 as basic
import run_contextual_stitch_50000_873 as contextual
from basic_graph_stitch_873 import compose, node, package_owner


BASE = basic.BASE
OUT = basic.ART / "verified_stitch_comparison_50000_v2"
BENCHMARK = basic.b1.BENCHMARK
HISTORICAL_REVIEW = BASE / "data/benchmarks/pyshare_project_cve_eval_reviewed.jsonl"
read, sha, write, check = basic.b1.read, basic.campaign.sha, basic.write, basic.checked


def read_campaign():
    inventory = {}
    with basic.INVENTORY.open(encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            inventory[row["project_id"], row["distribution"], row["version"]] = row
    ready = read(basic.AUDIT)
    prior_path = basic.ART / "b1_incremental_873_v1" / ready["b1_run_id"] / "receipt.json"
    check(basic.INVENTORY, ready["inventory_sha256"])
    prior = read(prior_path)
    check(basic.b1.VF, prior["vf_sha256"])
    check(BENCHMARK, basic.b1.BENCHMARK_SHA)
    return inventory, prior_path, prior


def frozen_scope(project):
    relative = f"projects/{project}.json"
    folder = basic.b1.FROZEN
    return read(check(folder / relative, read(folder / "receipt.json")["output_sha256"][relative]))


def project_packages(project, frozen, installed):
    metadata = {row["name"]: row for row in frozen["dependency_scope"]["packages"]}
    for (owner, name), row in installed.items():
        if owner == project:
            metadata.setdefault(name, row)
    return metadata


def prepare(out, references_path):
    inv, prior_path, prior = read_campaign()
    references = read(references_path)
    benchmark = {row["record_id"]: row for row in basic.b1.rows(BENCHMARK)}
    oracle = {row["record_id"]: row for row in basic.b1.rows(HISTORICAL_REVIEW)}
    check(HISTORICAL_REVIEW, read(HISTORICAL_REVIEW.with_suffix(".manifest.json"))["benchmark_sha256"].lower())
    source_targets = {row["record_id"]: row for row in basic.b1.rows(basic.b1.VF)}
    installed = basic.b1.installed_packages(BASE)
    cases, required, reference_rows = defaultdict(list), defaultdict(set), []
    for ref in references["records"]:
        record_id = ref["record_id"]
        row, reviewed = source_targets[record_id], oracle.get(record_id)
        project = row["project_id"]
        frozen = frozen_scope(project)
        metadata = project_packages(project, frozen, installed)
        if (ref["snapshot_commit_sha"] != frozen["snapshot_commit_sha"]
                or ref["root_scope_sha256"] != frozen["root_scope_sha256"]):
            raise ValueError(f"REFERENCE_SOURCE_SCOPE_DRIFT:{record_id}")
        if (row["target_review_status"] != "CVE_OPERATION_CONFIRMED_IN_PINNED_SOURCE"
                or not row["target_set"] or not ref["source_evidence"]):
            raise ValueError(f"UNREVIEWED_TARGET_OR_REFERENCE:{record_id}")
        label = "Reachable" if benchmark[record_id]["ground_truth"]["reachable"] == "true" else "Unreachable"
        targets = [value["source_identity"] for value in row["target_set"]]
        if label != ref["label"] or row["installed_version"] != benchmark[record_id]["cve_package_version"]:
            raise ValueError(f"INDEPENDENT_REFERENCE_DRIFT:{record_id}")
        if label == "Unreachable":
            review = reviewed["reviewed_oracle"] if reviewed else {}
            if (not review.get("reviewed") or review.get("path_status") != "NEGATIVE_NO_PATH"
                    or reviewed["project"] != benchmark[record_id]["project"]
                    or reviewed["cve_package_version"] != row["installed_version"]
                    or reviewed["ground_truth"]["reachable"] != "false"
                    or not {item["symbol"] for item in targets} <= {item["symbol"] for item in review["selected_anchors"]}):
                raise ValueError(f"INDEPENDENT_NEGATIVE_REFERENCE_DRIFT:{record_id}")
            for paper in review["review_sources"]:
                check(BASE / paper["path"], paper["sha256"].lower())
        elif ref.get("root_symbol") not in frozen["root_scope"]["root_symbols"]:
            raise ValueError(f"POSITIVE_REFERENCE_ROOT_NOT_FROZEN:{record_id}")
        for evidence in ref["source_evidence"]:
            check(BASE / evidence["path"], evidence["sha256"])
        wanted = {row["distribution"], *ref.get("reference_packages", []),
                  *prior["project_receipts"][project]["reachable_call_demand_packages"]}
        for name in wanted:
            version = metadata[name]["version"]
            if inv.get((project, name, version), {}).get("coverage") != "CONVERGED":
                raise ValueError(f"NEEDED_50000_FACT_NOT_CONVERGED:{record_id}:{name}@{version}")
        if metadata[row["distribution"]]["version"] != row["installed_version"]:
            raise ValueError(f"VF_VERSION_DRIFT:{record_id}")
        required[project].update(wanted)
        cases[project].append({"stream": "RQ1", "record_id": record_id, "distribution": row["distribution"],
                               "version": row["installed_version"], "arms": {"verified": targets}})
        reference_rows.append(ref)
    ids = [x["record_id"] for x in reference_rows]
    if len(ids) != len(set(ids)) or {ref["label"] for ref in reference_rows} != {"Reachable", "Unreachable"}:
        raise ValueError("PAIR_REQUIRES_BOTH_REFERENCE_CLASSES_AND_UNIQUE_IDS")
    for project in cases:
        frozen = frozen_scope(project)
        prior_project = prior["project_receipts"][project]
        path, app = basic.b1.selected_app(BASE, project, frozen, {project: prior_project["app_run_id"]})
        if app["run_id"] != prior_project["app_run_id"] or read(path.with_name("run_spec.json"))["solver_budget"]["max_iterations"] != 50_000:
            raise ValueError(f"APP_50000_INPUT_DRIFT:{project}")
    code_paths = (Path(__file__), Path(contextual.__file__), Path(basic.__file__), Path(basic.b1.__file__),
                  BASE / "tools/basic_graph_stitch_873.py", BASE / "tools/b1_raw_projection_873.py",
                  BASE / "tools/contextual_stitch_50000.py", BASE / "tools/extract_benchmark_vf_sources.py")
    plan = {"project_cases": dict(cases), "required_packages": {key: sorted(value) for key, value in required.items()},
            "code_sha256": {path.relative_to(BASE).as_posix(): sha(path) for path in code_paths},
            "prior_receipt": str(prior_path), "prior_receipt_sha256": sha(prior_path),
            "source_reference_sha256": sha(references_path), "reference_rows_sha256": basic.campaign.digest(reference_rows),
            "max_iterations": 50_000, "balanced_development_sample": True, "pyflow_invoked": False}
    basic.b1.write_once(out / "reference_labels.json", basic.campaign.encoded(reference_rows).decode())
    basic.b1.write_once(out / "plan.json", basic.campaign.encoded(plan).decode())
    return plan


def baseline_project(out, project, plan):
    start = perf_counter()
    inv, prior_path, prior = read_campaign()
    check(prior_path, plan["prior_receipt_sha256"])
    frozen = frozen_scope(project)
    previous = prior["project_receipts"][project]
    app_path, app = basic.b1.selected_app(BASE, project, frozen, {project: previous["app_run_id"]})
    if app["run_id"] != previous["app_run_id"]:
        raise ValueError(f"APP_RECEIPT_DRIFT:{project}")
    source = Path(frozen["application_source_path"])
    raw, roots = basic.b1.compact_application_facts(app_path, app, source)
    metadata = project_packages(project, frozen, basic.b1.installed_packages(BASE))
    # Independently declared runtime scope, prior demand, and the preselected reference boundary packages.
    # Reserve newly discovered facts for a documented coverage gap rather than changing the paired input set.
    bindings, packages = {}, {}
    scope_sha = frozen["project_scope_sha256"]
    image = frozen["dependency_scope"]["docker_image_digest"]
    for name in plan["required_packages"][project]:
        info = metadata[name]
        inventory = inv[project, name, info["version"]]
        if inventory["coverage"] != "CONVERGED":
            raise ValueError(f"FACT_AVAILABILITY_DRIFT:{project}:{name}")
        packages[name], bindings[name] = basic.load_package(inventory, project, image, scope_sha, info)
    basic.progress(project=project, phase="BASELINE_COMPOSE", packages=len(bindings), roots=roots["root_fact_files"])
    graph = compose(project_id=project, application_roots=frozen["root_scope"]["root_symbols"],
                    dependency_roots=frozen["root_scope"]["dependency_entry_roots"], application_facts=[raw],
                    packages=packages, missing_packages={}, application_source_root=source)
    reached = set(graph["reachable_nodes"])
    other_imports = defaultdict(set)
    for name, info in metadata.items():
        if name not in packages:
            for imp in info["import_roots"]:
                other_imports[imp].add(name)
    added_demand = set()
    for row in graph["unresolved"]:
        if row.get("caller") and row.get("callee") and node(row["owner"], row["caller"]) in reached:
            added_demand.update(other_imports.get(row["callee"].split(".", 1)[0], ()))
    saved = {name: {"version": metadata[name]["version"], "reason": "OUTSIDE_FROZEN_COMPARISON_PACKAGE_SET"}
             for name in sorted(added_demand)}
    receipt = {"project_id": project, "package_bindings": bindings, "app_run_id": app["run_id"],
               "app_receipt_sha256": sha(app_path), "missing_packages": saved}
    observations, frontiers = basic.query_arms(plan["project_cases"][project], graph, packages, receipt)
    seen = set(graph["reachable_edge_ids"])
    snapshot = {"project_id": project, "roots": graph["roots"], "root_obligations": graph["root_obligations"],
                "reachable_edges": [edge for edge in graph["edges"] if edge["edge_id"] in seen],
                "reachable_frontiers": frontiers, "package_bindings": bindings, "missing_packages": saved,
                "max_iterations": 50_000}
    path = out / "baseline" / "projects" / f"{project}.graph.json.gz"
    with gzip.open(path, "wt", encoding="utf-8", compresslevel=1) as stream:
        json.dump(snapshot, stream, sort_keys=True, separators=(",", ":"))
    receipt.update(graph_sha256=sha(path), observations=observations, seconds=round(perf_counter() - start, 2),
                   relevant_frontier_records=len(frontiers), roots=len(graph["roots"]), root_obligations=graph["root_obligations"])
    write(path.with_name(f"{project}.json"), receipt)


def compare_project(out, project, plan):
    for relative, expected in plan["code_sha256"].items():
        check(BASE / relative, expected)
    basic.progress(project=project, phase="START")
    baseline_path = out / "baseline" / "projects" / f"{project}.json"
    if not baseline_path.is_file():
        baseline_project(out, project, plan)
    contextual.SOURCE = out / "baseline"
    contextual.run_project(project, out / "contextual", {**plan,
        "runner_sha256": plan["code_sha256"]["tools/run_contextual_stitch_50000_873.py"],
        "stitcher_sha256": plan["code_sha256"]["tools/contextual_stitch_50000.py"],
        "baseline_project_receipts": {project: sha(baseline_path)}})


def score(rows, method, field):
    cells, abstained = Counter(), Counter()
    for row in rows:
        prediction, actual = row[method][field], row["label"]
        if prediction == "UNKNOWN":
            abstained[actual] += 1
            continue
        if actual == "Reachable":
            cells["TP" if prediction == "Reachable" else "FN"] += 1
        else:
            cells["FP" if prediction == "Reachable" else "TN"] += 1
    tp, fp, fn, tn = (cells[key] for key in ("TP", "FP", "FN", "TN"))
    answers = sum(cells.values())
    positives = sum(row["label"] == "Reachable" for row in rows)
    return {"TP": tp, "FP": fp, "FN": fn, "TN": tn, "unknown_positive": abstained["Reachable"],
            "unknown_negative": abstained["Unreachable"], "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None,
            "recall_all_reference_positives": tp / positives if positives else None,
            "f1": 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None,
            "decision_coverage": answers / len(rows) if rows else None, "n": len(rows)}


def replay_graph(path, expected, root_to_nodes):
    with gzip.open(check(path, expected), "rt", encoding="utf-8") as f:
        graph = json.load(f)
    adjacency = defaultdict(set)
    if "contextual_arcs" in graph:
        def state(value):
            return tuple(tuple(item) if isinstance(item, list) else item for item in value)
        for left, right in graph["contextual_arcs"]:
            adjacency[state(left)].add(state(right))
        initial = {(root, None, None) for root in graph["roots"]}
    else:
        for edge in graph["reachable_edges"]:
            adjacency[(edge["caller_node"],)].add((edge["callee_node"],))
        initial = {(root,) for root in graph["roots"]}
    state_set = set(initial)
    queue = list(initial)
    for current in queue:
        more = adjacency[current] - state_set
        state_set.update(more)
        queue.extend(more)
    root_to_nodes.update(item[0] for item in state_set)
    return graph


def publish(out, plan):
    # Labels are opened only after both predictions and graph artifacts are sealed.
    refs = read(out / "reference_labels.json")
    if basic.campaign.digest(refs) != plan["reference_rows_sha256"]:
        raise ValueError("REFERENCE_LABEL_DRIFT")
    by_reference = {row["record_id"]: row for row in refs}
    compared, projects = [], {}
    for project, cases in plan["project_cases"].items():
        old_path = out / "baseline" / "projects" / f"{project}.json"
        new_path = out / "contextual" / "projects" / f"{project}.json"
        old, new = read(old_path), read(new_path)
        old_nodes, new_nodes = set(), set()
        old_graph = replay_graph(old_path.with_suffix(".graph.json.gz"), old["graph_sha256"], old_nodes)
        new_graph = replay_graph(new_path.with_suffix(".graph.json.gz"), new["graph_sha256"], new_nodes)
        if (old_graph["package_bindings"] != new_graph["package_bindings"] or old["app_run_id"] != new["app_run_id"]
                or new["baseline_graph_sha256"] != old["graph_sha256"] or old_graph["roots"] != new_graph["roots"]):
            raise ValueError(f"PAIRED_INPUT_DRIFT:{project}")
        basic_rows = {row["record_id"]: row["arms"]["verified"] for row in old["observations"]}
        new_rows = {row["record_id"]: row for row in new["observations"]}
        projects[project] = {"app_run_id": old["app_run_id"], "queries": len(cases), "roots": old["roots"],
                             "root_obligations": old["root_obligations"], "outside_package_demand": old["missing_packages"],
                             "package_bindings_reused": len(old["package_bindings"]), "baseline_seconds": old["seconds"],
                             "contextual_overlay_seconds": new["seconds"],
                             "new_contextual_callsite_targets": new["new_contextual_callsite_targets"],
                             "receiver_rejections": new["receiver_rejections"]}
        for case in cases:
            rid = case["record_id"]
            before, after = basic_rows[rid], new_rows[rid]
            ref = by_reference[rid]
            owner = package_owner(case["distribution"], case["version"])
            symbols = {item["symbol"] for item in case["arms"]["verified"]}
            enough = bool(old_graph["roots"]) and set(before["matched_target_symbols"]) == symbols and set(after["targets"]) == symbols
            targets = {node(owner, sym) for sym in symbols}
            methods = {}
            for name, row, reached in (("baseline", before, old_nodes), ("contextual", after, new_nodes)):
                path = bool(targets & reached) if enough else None
                if enough and path != row["path_observed"]:
                    raise ValueError(f"WITNESS_REPLAY_DRIFT:{rid}:{name}")
                methods[name] = {"bounded_graph": ("Reachable" if path else "Unreachable") if enough else "UNKNOWN",
                                 "selective_graph": row["disposition"] if enough else "UNKNOWN",
                                 "found_path": path, "witness": row["witness"], "blockers": row["blockers"]}
            compared.append({"record_id": rid, "project_id": project, "label": ref["label"],
                             "reference_kind": ref["reference_kind"], "dispatch": ref["dispatch"],
                             "enough_facts_for_graph_observation": enough, **methods})
    if {row["record_id"] for row in compared} != by_reference.keys():
        raise ValueError("COHORT_ACCOUNTING_DRIFT")
    metrics = {view: {method: score(compared, method, view) for method in ("baseline", "contextual")}
               for view in ("bounded_graph", "selective_graph")}
    write(out / "comparison.json", {"metrics": metrics, "projects": projects, "records": compared,
                                    "pyflow_invoked": False, "negative_closure_claimed": False,
                                    "independent_output_proof_claimed": False})
    fields = ["project_id", "record_id", "label", "dispatch", "baseline_graph", "contextual_graph", "baseline_selective", "contextual_selective"]
    with (out / "comparison.csv").open("w", encoding="utf-8", newline="") as stream:
        csv_writer = csv.writer(stream)
        csv_writer.writerow(fields)
        for row in compared:
            csv_writer.writerow([row[key] for key in fields[:4]] + [row[method][view] for view in ("bounded_graph", "selective_graph")
                                                                      for method in ("baseline", "contextual")])
    basic.progress(phase="COMPLETE", metrics=metrics)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--references", type=Path)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--project")
    args = parser.parse_args()
    out = args.out.resolve()
    if args.project:
        compare_project(out, args.project, read(out / "plan.json"))
        return
    for mode in ("baseline", "contextual"):
        (out / mode / "projects").mkdir(parents=True, exist_ok=True)
    plan = prepare(out, args.references or out / "source_reference_review.json")
    todo = [key for key in plan["project_cases"] if not (out / "contextual" / "projects" / f"{key}.json").exists()]
    basic.progress(phase="PREFLIGHT_COMPLETE", projects=len(plan["project_cases"]), cases=sum(map(len, plan["project_cases"].values())))
    def run(project):
        return project, subprocess.run([sys.executable, str(Path(__file__)), "--out", str(out), "--project", project], check=False).returncode
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        failures = [name for name, code in executor.map(run, todo) if code]
    if failures:
        raise ValueError(f"PROJECT_FAILURES:{failures}")
    publish(out, plan)


if __name__ == "__main__":
    main()
