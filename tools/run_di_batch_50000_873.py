"""Compare basic stitching and its declarative-DI overlay using saved 50,000 facts."""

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

import compare_verified_stitch_50000_873 as pair
import evaluate_declarative_di_50000_873 as di
from declarative_di_binding import APP, declarative_overlays


OUT = pair.basic.ART / "declarative_di_batch_50000_v1"
QUEUES = {"complete": ("STITCH_WITH_AVAILABLE_DEMAND_FACTS", 104),
          "open": ("STITCH_WITH_OPEN_PACKAGE_COVERAGE", 706)}


def prepare(out):
    inventory, prior_path, _ = pair.read_campaign()
    preflight_path = di.OUT / "full_preflight.json"
    queue_path = di.OUT / "full_work_queue.csv"
    preflight = pair.read(preflight_path)
    targets = {row["record_id"]: row for row in pair.basic.b1.rows(pair.basic.b1.VF)}
    with queue_path.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    if (len(rows) != 873 or {row["record_id"] for row in rows} != targets.keys()
            or preflight["max_iterations"] != 50_000
            or preflight["vf_ledger_sha256"] != pair.sha(pair.basic.b1.VF)
            or preflight["inventory_sha256"] != pair.sha(pair.basic.INVENTORY)
            or preflight["prior_receipt_sha256"] != pair.sha(prior_path)):
        raise ValueError("PREFLIGHT_INPUT_DRIFT")
    stages = {}
    for stage, (queue, count) in QUEUES.items():
        projects = defaultdict(list)
        for row in rows:
            if row["work_queue"] != queue:
                continue
            target = targets[row["record_id"]]
            key = (row["project_id"], row["distribution"], row["version"])
            if (key != (target["project_id"], target["distribution"], target["installed_version"])
                    or not target["target_set"] or inventory[key]["coverage"] != row["target_package_inventory"]):
                raise ValueError(f"VF_OR_INVENTORY_DRIFT:{row['record_id']}")
            projects[key[0]].append({"record_id": row["record_id"], "distribution": key[1], "version": key[2],
                                     "targets": [entry["source_identity"] for entry in target["target_set"]],
                                     "target_status": target["target_review_status"]})
        if sum(map(len, projects.values())) != count:
            raise ValueError(f"STAGE_SIZE_DRIFT:{stage}")
        stages[stage] = dict(projects)
    if stages["complete"].keys() & stages["open"].keys():
        raise ValueError("PROJECT_SPLIT_DRIFT")
    inputs = (preflight_path, queue_path, pair.basic.b1.VF, pair.basic.INVENTORY, prior_path,
              Path(__file__), Path(pair.__file__), Path(di.__file__), Path(pair.basic.__file__),
              Path(pair.basic.b1.__file__), pair.BASE / "tools/basic_graph_stitch_873.py",
              pair.BASE / "tools/declarative_di_binding.py")
    plan = {"max_iterations": 50_000, "stages": stages, "pyflow_invoked": False,
            "benchmark_sha256": preflight["benchmark_sha256"], "prior_receipt": str(prior_path),
            "input_sha256": {path.relative_to(pair.BASE).as_posix(): pair.sha(path) for path in inputs}}
    out.mkdir(parents=True, exist_ok=True)
    (out / "projects").mkdir(exist_ok=True)
    pair.basic.b1.write_once(out / "plan.json", pair.basic.campaign.encoded(plan).decode())
    return plan


def load_graph(project, cases, plan):
    basic = pair.basic
    inventory, _, previous = pair.read_campaign()
    prior = previous["project_receipts"][project]
    frozen = pair.frozen_scope(project)
    scope = frozen["root_scope"]
    source = Path(frozen["application_source_path"])
    app_path, app = basic.b1.selected_app(pair.BASE, project, frozen, {project: prior["app_run_id"]})
    if app["run_id"] != prior["app_run_id"] or pair.read(app_path.with_name("run_spec.json"))["solver_budget"]["max_iterations"] != 50_000:
        raise ValueError(f"APPLICATION_RUN_DRIFT:{project}")
    raw, app_stats = basic.b1.compact_application_facts(app_path, app, source)
    basic.progress(project=project, phase="APP_FACTS_READY", roots=app_stats["root_fact_files"])
    packages = pair.project_packages(project, frozen, basic.b1.installed_packages(pair.BASE))
    covered_names = {name for pid, name, version in inventory if pid == project and
                     packages.get(name, {}).get("version") == version}
    by_import = defaultdict(set)
    for name in covered_names:
        for module in packages[name]["import_roots"]:
            by_import[module].add(name)
    rule_packages = {"fastapi", "dependency-injector"}
    has_di_imports = rule_packages <= packages.keys() and any(
        b"dependency_injector" in (source / row["path"]).read_bytes() for row in raw["source_files"])
    requested = set(prior["reachable_call_demand_packages"]) | {row["distribution"] for row in cases}
    if has_di_imports:
        requested.update(rule_packages)
    loaded, bindings, missing, attempted = {}, {}, {}, set()
    passes = 0
    while requested:
        for name in sorted(requested):
            attempted.add(name)
            meta = packages[name]
            version = meta["version"]
            row = inventory.get((project, name, version), {})
            state = row.get("coverage", "NO_50000_ARTIFACT")
            if state not in {"CONVERGED", "PARTIAL_FACTS"}:
                missing[name] = {"version": version, "import_roots": meta["import_roots"], "reason": state}
                continue
            try:
                loaded[name], bindings[name] = basic.load_package(row, project, frozen["dependency_scope"]["docker_image_digest"],
                                                                 frozen["project_scope_sha256"], meta)
            except (OSError, ValueError, KeyError) as error:
                missing[name] = {"version": version, "import_roots": meta["import_roots"],
                                 "reason": "ARTIFACT_VALIDATION_FAILED", "detail": str(error)[:600]}
        basic.progress(project=project, phase="STITCH", pass_number=passes + 1, packages=len(loaded),
                       partial=sum(row["status"] == "NONCONVERGED" for row in bindings.values()), package_gaps=len(missing))
        graph = pair.compose(project_id=project, application_roots=scope["root_symbols"],
                             dependency_roots=scope["dependency_entry_roots"], application_facts=[raw], packages=loaded,
                             missing_packages=missing, application_source_root=source)
        receipt = {"app_run_id": app["run_id"], "app_receipt_sha256": pair.sha(app_path),
                   "package_bindings": bindings, "missing_packages": missing}
        passes += 1
        overlays = {}
        if has_di_imports and rule_packages <= loaded.keys():
            sources, _, _, _ = pair.contextual.get_frozen_inputs(project, receipt)
            manifest = pair.read(source.parent / "manifest.json")
            hashes = {row["graph_path"]: row["sha256"] for row in manifest["source_files"]}
            if (set(hashes) != {file.relative_to(source).as_posix() for file in source.rglob("*.py")}
                    or any(hashes.get(row["path"]) != row["sha256"] for row in raw["source_files"])):
                raise ValueError(f"RULE_SOURCE_MANIFEST_DRIFT:{project}")
            sources.hashes[APP] = hashes
            routes = {row["analysis_symbol"] for row in scope["roots"] if row["kind"] == "ROUTE"}
            overlays = declarative_overlays(sources, graph, di.pinned_api(sources, bindings), routes)
        enhanced = di.walk(graph, overlays) if overlays else None
        reached = set(graph["reachable_nodes"])
        if enhanced:
            reached.update(state[0] for state in enhanced[0])
        requested = {name for row in graph["unresolved"] if row.get("caller") and row.get("callee")
                     and pair.node(row["owner"], row["caller"]) in reached
                     for name in by_import[row["callee"].split(".", 1)[0]]} - attempted
        if not requested:
            return graph, loaded, receipt, overlays, enhanced, passes
        del graph, enhanced


def frontier_index(graph, reached, receipt):
    owners = {key.partition("|")[0] for key in reached}
    kinds = Counter()
    reached_missing = set()
    missing_imports = defaultdict(set)
    for name, row in receipt["missing_packages"].items():
        for module in row["import_roots"]:
            missing_imports[module].add(name)
    for row in graph["unresolved"]:
        caller = row.get("caller")
        if (caller and pair.node(row["owner"], caller) in reached) or (not caller and row["owner"] in owners):
            kinds[row.get("kind") or row["reason"]] += 1
            reached_missing.update(missing_imports[(row.get("callee") or "").split(".", 1)[0]])
    return owners, dict(kinds), sorted(reached_missing)


def observe(root_obligations, view, owners, kinds, missing, bindings, case, unmatched, proof):
    target_owner = pair.package_owner(case["distribution"], case["version"])
    partial = sorted(name for name, row in bindings.items() if row["status"] == "NONCONVERGED"
                     and pair.package_owner(name, row["version"]) in owners | {target_owner})
    reasons = []
    if not proof:
        if case["distribution"] not in bindings:
            reasons.append("TARGET_PACKAGE_FACTS_UNAVAILABLE")
        elif unmatched:
            reasons.append("TARGET_BODY_OR_SOURCE_UNAVAILABLE")
        if root_obligations or not view:
            reasons.append("ROOT_OBLIGATIONS_OR_NO_ANALYZED_ROOT")
        if missing:
            reasons.append("PACKAGE_FACTS_MISSING_ON_REACHED_FRONTIER")
        if partial:
            reasons.append("REACHABLE_OR_TARGET_NONCONVERGED_PACKAGE")
        if kinds:
            reasons.append("OPEN_REACHED_OR_UNATTRIBUTED_FRONTIER")
        if not reasons:
            reasons.append("NEGATIVE_CLOSURE_NOT_AUDITED")
    return {"bounded_graph": "Reachable" if proof else ("Unreachable" if view and not unmatched else "UNKNOWN"),
            "selective_graph": "Reachable" if proof else "UNKNOWN", "witness": proof,
            "unknown_reasons": reasons, "unmatched_target_symbols": unmatched,
            "reached_missing_packages": missing, "reached_or_target_nonconverged_packages": partial}


def run_project(out, stage, project, plan):
    start = perf_counter()
    cases = plan["stages"][stage][project]
    pair.basic.progress(project=project, stage=stage, phase="START", queries=len(cases))
    graph, loaded, receipt, overlays, enhanced, passes = load_graph(project, cases, plan)
    base_index = pair.basic.b1.witness_index(graph)
    reached = set(base_index[0])
    base_info = frontier_index(graph, reached, receipt)
    extended_info = frontier_index(graph, {state[0] for state in enhanced[0]}, receipt) if enhanced else base_info
    findings = []
    for case in cases:
        package = loaded.get(case["distribution"], {})
        owner = pair.package_owner(case["distribution"], case["version"])
        definitions = set(graph["definitions"].get(owner, ()))
        matched = {r["symbol"] for r in case["targets"] if r["symbol"] in definitions and
                   package["source_files"].get(r["source_file"]) == r["file_sha256"]}
        unmatched = sorted({r["symbol"] for r in case["targets"]} - matched)
        nodes = {pair.node(owner, symbol) for symbol in matched}
        before = pair.basic.b1.indexed_witness(base_index, nodes)
        after = before or (di.witness(enhanced[0], nodes) if enhanced else None)
        findings.append({"record_id": case["record_id"], "project_id": project, "stage": stage,
                         "target_status": case["target_status"], "matched_targets": sorted(matched),
                         "baseline": observe(graph["root_obligations"], bool(graph["roots"]), *base_info, receipt["package_bindings"], case, unmatched, before),
                         "di": observe(graph["root_obligations"], bool(graph["roots"]), *extended_info, receipt["package_bindings"], case, unmatched, after)})
    destination = out / "projects"
    snapshot = destination / (project + ".graph.json.gz")
    pending = snapshot.with_suffix(".tmp")
    used = set(graph["reachable_edge_ids"])
    with gzip.open(pending, "wt", encoding="utf-8", compresslevel=1) as stream:
        json.dump({"roots": graph["roots"], "baseline_reachable_edges": [row for row in graph["edges"] if row["edge_id"] in used],
                   "di_reached_edges": enhanced[1] if enhanced else {}, "di_contextual_arcs": enhanced[2] if enhanced else [],
                   "di_overlays": overlays, "max_iterations": 50_000}, stream, separators=(",", ":"))
    pending.replace(snapshot)
    pair.write(destination / (project + ".json"), {**receipt, "plan_sha256": pair.sha(out / "plan.json"), "project_id": project,
               "graph_sha256": pair.sha(snapshot), "stage": stage, "findings": findings, "root_obligations": graph["root_obligations"],
               "baseline_frontier_kinds": base_info[1], "di_frontier_kinds": extended_info[1],
               "di_candidates": len(overlays), "passes": passes, "seconds": round(perf_counter() - start, 2)})
    pair.basic.progress(project=project, stage=stage, phase="COMPLETE", queries=len(findings),
                        base_paths=sum(bool(row["baseline"]["witness"]) for row in findings),
                        di_paths=sum(bool(row["di"]["witness"]) for row in findings))


def score(out, stage, projects, errors, plan):
    records = []
    digest = pair.sha(out / "plan.json")
    for project, cases in projects.items():
        result_path = out / "projects" / (project + ".json")
        if project in errors:
            no_result = {"bounded_graph": "UNKNOWN", "selective_graph": "UNKNOWN", "unknown_reasons": ["PROJECT_ANALYSIS_FAILED"],
                         "witness": None, "unmatched_target_symbols": [], "reached_missing_packages": [],
                         "reached_or_target_nonconverged_packages": []}
            records.extend({"record_id": case["record_id"], "project_id": project, "stage": stage,
                            "baseline": no_result, "di": no_result, "target_status": case["target_status"]} for case in cases)
            continue
        result = pair.read(result_path)
        if result["plan_sha256"] != digest or {row["record_id"] for row in result["findings"]} != {row["record_id"] for row in cases}:
            raise ValueError(f"OUTPUT_RECEIPT_DRIFT:{project}")
        pair.check(result_path.with_suffix(".graph.json.gz"), result["graph_sha256"])
        records.extend(result["findings"])
    pair.check(pair.BENCHMARK, plan["benchmark_sha256"])
    labels = {row["record_id"]: ("Reachable" if row["ground_truth"]["reachable"] == "true" else "Unreachable")
              for row in pair.basic.b1.rows(pair.BENCHMARK)}
    for row in records:
        row["label"] = labels[row["record_id"]]
    return records


def publish(out, stage, records, errors):
    metrics = {view: {arm: pair.score(records, arm, view) for arm in ("baseline", "di")}
               for view in ("bounded_graph", "selective_graph")}
    reasons = {arm: dict(Counter(reason for row in records for reason in row[arm]["unknown_reasons"]))
               for arm in ("baseline", "di")}
    changes = dict(Counter(f'{row["baseline"]["selective_graph"]} -> {row["di"]["selective_graph"]}' for row in records))
    pair.write(out / (stage + ".json"), {"metrics": metrics, "unknown_reasons": reasons, "decision_transitions": changes,
               "projects": len({row["project_id"] for row in records}), "records": records, "errors": errors,
               "pyflow_invoked": False, "negative_closure_audited": False, "reference": "canonical_benchmark_annotations"})
    with (out / (stage + ".csv")).open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["record_id", "project", "stage", "label", "target_status", "baseline_graph", "di_graph",
                         "baseline_decision", "di_decision", "baseline_unknown_reasons", "di_unknown_reasons",
                         "di_missing_packages", "di_nonconverged_packages", "unmatched_targets"])
        for row in records:
            a, b = row["baseline"], row["di"]
            writer.writerow([row["record_id"], row["project_id"], row["stage"], row["label"], row["target_status"],
                             a["bounded_graph"], b["bounded_graph"], a["selective_graph"], b["selective_graph"],
                             " | ".join(a["unknown_reasons"]), " | ".join(b["unknown_reasons"]),
                             " | ".join(b["reached_missing_packages"]), " | ".join(b["reached_or_target_nonconverged_packages"]),
                             " | ".join(b["unmatched_target_symbols"])])
    pair.basic.progress(stage=stage, phase="SCORED", queries=len(records), errors=errors, metrics=metrics, unknown_reasons=reasons)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--stage", choices=QUEUES)
    parser.add_argument("--project")
    options = parser.parse_args()
    out = options.out.resolve()
    if options.project:
        plan = pair.read(out / "plan.json")
        for path, digest in plan["input_sha256"].items():
            pair.check(pair.BASE / path, digest)
        run_project(out, options.stage, options.project, plan)
        return
    plan = prepare(out)
    all_records, all_errors = [], {}
    for stage in ([options.stage] if options.stage else QUEUES):
        projects = plan["stages"][stage]
        errors = {}
        def run(project):
            receipt = out / "projects" / (project + ".json")
            if receipt.is_file() and pair.read(receipt)["plan_sha256"] == pair.sha(out / "plan.json"):
                return project, 0
            code = subprocess.run([sys.executable, "-u", str(Path(__file__)), "--out", str(out), "--stage", stage,
                                   "--project", project], check=False).returncode
            return project, code
        ordered = sorted(projects, key=lambda project: (-len(projects[project]), project))
        with ThreadPoolExecutor(max_workers=options.workers) as pool:
            for project, code in pool.map(run, ordered):
                if code:
                    project, code = run(project)
                if code:
                    errors[project] = code
        records = score(out, stage, projects, errors, plan)
        publish(out, stage, records, errors)
        all_records.extend(records)
        all_errors.update(errors)
    if not options.stage:
        publish(out, "pooled", all_records, all_errors)
    return bool(all_errors)


if __name__ == "__main__":
    raise SystemExit(main())
