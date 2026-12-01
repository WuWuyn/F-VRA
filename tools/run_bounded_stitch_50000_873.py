"""Recompose the 30 selected graph queries from 50,000-iteration facts."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
import gzip
import json
from pathlib import Path
import subprocess
import sys
from time import perf_counter

import cve_dependency_facts_873 as campaign
import run_b1_v4_reachable_demand_873 as b1
from basic_graph_stitch_873 import analyzed_scopes, compose, node, package_owner


BASE = campaign.BASE
ART = BASE / "artifacts/research/reachability"
AUDIT = ART / "package_readiness_50000_20261124/package_readiness.json"
INVENTORY = ART / "package_fact_budget_50000_20261124/all_pairs.csv"
RQ3 = BASE / "artifacts/rq3/downstream_graph_ready_343_v1"
RQ3_TARGETS = BASE / "data/processed/reachability/rq3_source_inputs_v3/records.jsonl"
LIMIT = 50_000


def checked(path, digest):
    if campaign.sha(path) != digest:
        raise ValueError(f"INPUT_DIGEST_DRIFT:{path}")
    return path


def write(path, value):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_bytes(campaign.encoded(value))
    temporary.replace(path)


def progress(**fields):
    print(json.dumps(fields, sort_keys=True), flush=True)


def prepare(out):
    audit = b1.read(AUDIT)
    if audit["max_iterations"] != LIMIT:
        raise ValueError("READINESS_LIMIT_DRIFT")
    baseline = ART / "b1_incremental_873_v1" / audit["b1_run_id"] / "receipt.json"
    prior = b1.read(baseline)
    rq3_plan = b1.read(checked(RQ3 / "plan.json", audit["rq3_graph_plan_sha256"]))
    vf = {r["record_id"]: r for r in b1.rows(checked(b1.VF, prior["vf_sha256"]))}
    rq3 = {r["record_id"]: r for r in b1.rows(checked(RQ3_TARGETS, rq3_plan["source_ledger_sha256"]))}
    grouped = defaultdict(list)
    for stream, count in (("RQ1", 23), ("RQ3", 7)):
        key = "b1_direct_package_gaps" if stream == "RQ1" else "rq3_direct_package_gaps"
        cases = [r for r in audit[key]["records"] if r["all_required_target_bodies_present"]]
        if len(cases) != count:
            raise ValueError(f"COHORT_SIZE_DRIFT:{stream}")
        for case in cases:
            record = case["record_id"]
            project, distribution, version = case["package_key"]
            if stream == "RQ1":
                arms = {"verified": [x["source_identity"] for x in vf[record]["target_set"]]}
            else:
                r = rq3[record]
                if r["installed_version"] != version or r["distribution"] != distribution:
                    raise ValueError(f"RQ3_TARGET_IDENTITY_DRIFT:{record}")
                withheld = set(r["input_readiness"]["distinct_graph_definition_required_ranks"])
                arms = {"verified": r["verified_control"]["targets"],
                        "predicted": [s["target"] for s in r["predicted_top5"]["slots"]
                                      if s["target"] and s["rank"] not in withheld]}
            if any([t["symbol"] for t in targets] != [t["symbol"] for t in case["targets"][arm]]
                   for arm, targets in arms.items()):
                raise ValueError(f"READINESS_TARGET_DRIFT:{record}")
            grouped[project].append({"stream": stream, "record_id": record, "distribution": distribution,
                                     "version": version, "arms": arms})

    frozen_receipt = b1.FROZEN / "receipt.json"
    files = (AUDIT, checked(INVENTORY, audit["inventory_sha256"]), baseline, frozen_receipt,
             b1.VF, RQ3_TARGETS, RQ3 / "plan.json", BASE / "artifacts/dependency_build/current/packages.json",
             Path(__file__).resolve(), Path(b1.__file__), BASE / "tools/basic_graph_stitch_873.py",
             BASE / "tools/b1_raw_projection_873.py", BASE / "tools/extract_benchmark_vf_sources.py")
    plan = {"schema": "pyshare.bounded_stitch.1", "max_iterations": LIMIT, "source_b1_run": prior["run_id"],
            "input_sha256": {str(path.relative_to(BASE)): campaign.sha(path) for path in files},
            "projects": dict(grouped), "benchmark_labels_used": False,
            "graph_labels": ["Reachable", "Unreachable"], "inconclusive": "UNKNOWN"}
    out.mkdir(parents=True, exist_ok=False)
    (out / "projects").mkdir()
    write(out / "plan.json", plan)
    return plan


def load_package(row, project, image, scope_sha, metadata):
    path = Path(row["fact_receipt"])
    report = b1.read(path)
    spec = b1.read(checked(path.with_name("run_spec.json"), report["run_spec_sha256"]))
    expected = ("BUILT", True) if row["coverage"] == "CONVERGED" else ("NONCONVERGED", False)
    if ((report["status"], report["converged"]) != expected
            or (report["project_id"], report["distribution"], report["version"]) != (project, row["distribution"], row["version"])
            or report.get("project_scope_sha256", report.get("frozen_project_scope_sha256")) != scope_sha
            or spec["model_id"] != campaign.MODEL or spec["target_environment"]["image_digest"] != image
            or spec["run_id"] != report["run_id"] or spec["solver_budget"]["max_iterations"] != LIMIT):
        raise ValueError(f"INCOMPATIBLE_PACKAGE_FACTS:{path}")
    raw_path = checked(path.with_name("raw.json"), report["raw_sha256"])
    source_root = Path(spec["source_path"])
    source = b1.verify_source(source_root.parent, project=project, package=row["distribution"],
                              version=row["version"], image_id=image)
    raw = b1.reduced_raw(raw_path)
    if ({item["path"]: item["sha256"] for item in raw["source_files"]} != source["files"]
            or campaign.sha(source_root.parent / "manifest.json") != report["source_manifest_sha256"]):
        raise ValueError(f"PACKAGE_SOURCE_DRIFT:{path}")
    if not analyzed_scopes(raw, package=True):
        raise ValueError(f"NO_ANALYZED_PACKAGE_BODY:{path}")
    for field in ("symbolic_solver_state", "solver_stats", "symbolic_seeds", "adjacency",
                  "package_boundary_candidates_ast", "package_boundary_frontiers"):
        raw.pop(field, None)
    return ({"version": row["version"], "import_roots": metadata["import_roots"],
             "source_files": source["files"], "raw": raw, "source_root": source_root},
            {"version": row["version"], "status": report["status"], "path": str(path),
             "max_iterations": LIMIT, "wall_seconds": spec["solver_budget"]["wall_seconds"],
             "raw_sha256": report["raw_sha256"], "run_spec_sha256": report["run_spec_sha256"]})


def compose_project(project, out, plan):
    for relative, digest in plan["input_sha256"].items():
        checked(BASE / relative, digest)
    cases = plan["projects"][project]
    prior_path = ART / "b1_incremental_873_v1" / plan["source_b1_run"] / "receipt.json"
    prior = b1.read(prior_path)["project_receipts"][project]
    frozen_path = b1.FROZEN / "projects" / f"{project}.json"
    frozen = b1.read(checked(frozen_path, b1.read(b1.FROZEN / "receipt.json")["output_sha256"][f"projects/{project}.json"]))
    app_path, app = b1.selected_app(BASE, project, frozen, {project: prior["app_run_id"]})
    if app["run_id"] != prior["app_run_id"] or b1.read(app_path.with_name("run_spec.json"))["solver_budget"]["max_iterations"] != LIMIT:
        raise ValueError(f"APP_RUN_OR_BUDGET_DRIFT:{project}")
    app_raw, app_projection = b1.compact_application_facts(app_path, app, Path(frozen["application_source_path"]))
    progress(project=project, stage="APPLICATION_FACTS_READY", roots=app_projection["root_fact_files"])

    closure = {row["name"]: row for row in frozen["dependency_scope"]["packages"]}
    installed = b1.installed_packages(BASE)
    vf = b1.target_packages(b1.rows(b1.VF)).get(project, {})
    versions = {name: row["version"] for name, row in closure.items()}
    for name, row in vf.items():
        if versions.setdefault(name, row["installed_version"]) != row["installed_version"]:
            raise ValueError(f"PACKAGE_CLOSURE_VERSION_DRIFT:{project}:{name}")
    for case in cases:
        if versions.setdefault(case["distribution"], case["version"]) != case["version"]:
            raise ValueError(f"QUERY_PACKAGE_VERSION_DRIFT:{case['record_id']}")
    metadata = {name: closure.get(name) or installed.get((project, name)) for name in versions}
    import_roots = defaultdict(set)
    for name, item in metadata.items():
        if item and item["version"] == versions[name]:
            for root in item["import_roots"]:
                import_roots[root].add(name)
    with INVENTORY.open(encoding="utf-8", newline="") as stream:
        inventory = {(r["distribution"], r["version"]): r for r in csv.DictReader(stream) if r["project_id"] == project}
    pending = set(prior["reachable_call_demand_packages"]) | {case["distribution"] for case in cases}
    attempted, loaded, missing, bindings = set(), {}, {}, {}
    image = frozen["dependency_scope"]["docker_image_digest"]
    passes = 0
    while pending:
        for name in sorted(pending):
            attempted.add(name)
            row = inventory.get((name, versions[name]), {})
            item = metadata[name]
            if not item or row.get("coverage") not in {"CONVERGED", "PARTIAL_FACTS"}:
                missing[name] = {"version": versions[name], "import_roots": (item or {}).get("import_roots", []),
                                 "reason": row.get("coverage", "NO_50000_ARTIFACT")}
                continue
            loaded[name], bindings[name] = load_package(row, project, image, frozen["project_scope_sha256"], item)
        progress(project=project, stage="STITCH", packages=len(loaded), partial=sum(r["status"] == "NONCONVERGED" for r in bindings.values()))
        graph = compose(project_id=project, application_roots=frozen["root_scope"]["root_symbols"],
                        dependency_roots=frozen["root_scope"]["dependency_entry_roots"], application_facts=[app_raw],
                        packages=loaded, missing_packages=missing,
                        application_source_root=Path(frozen["application_source_path"]))
        passes += 1
        reached = set(graph["reachable_nodes"])
        pending = {package for f in graph["unresolved"] if f.get("caller") and f.get("callee")
                   and node(f["owner"], f["caller"]) in reached
                   for package in import_roots.get(f["callee"].split(".", 1)[0], ())} - attempted
        if pending:
            del graph
    return graph, loaded, {"passes": passes, "package_bindings": bindings, "missing_packages": missing,
                           "app_run_id": app["run_id"], "app_receipt_sha256": campaign.sha(app_path)}


def query_arms(cases, graph, loaded, receipt):
    index = b1.witness_index(graph)
    reached = set(index[0])
    owners = {item.split("|", 1)[0] for item in reached}
    relevant = [row for row in graph["unresolved"]
                if (row.get("caller") and node(row["owner"], row["caller"]) in reached)
                or (not row.get("caller") and row["owner"] in owners)]
    frontier_counts = dict(Counter(row["reason"] for row in relevant))
    partial = {package_owner(name, saved["version"]) for name, saved in receipt["package_bindings"].items()
               if saved["status"] == "NONCONVERGED"}
    observations = []
    for case in cases:
        name, version = case["distribution"], case["version"]
        owner = package_owner(name, version)
        package = loaded.get(name, {})
        symbols = set(graph["definitions"].get(owner, []))
        arms = {}
        for arm, targets in case["arms"].items():
            matched = {target["symbol"] for target in targets if target["symbol"] in symbols
                       and package.get("source_files", {}).get(target["source_file"]) == target["file_sha256"]}
            missing = sorted({target["symbol"] for target in targets} - matched)
            witness = b1.indexed_witness(index, {node(owner, symbol) for symbol in matched})
            blockers = []
            if missing:
                blockers.append("TARGET_BODY_OR_SOURCE_UNAVAILABLE")
            if graph["root_obligations"]:
                blockers.append("ROOT_OBLIGATIONS")
            if relevant:
                blockers.append("REACHED_OR_UNATTRIBUTED_FRONTIERS")
            if partial & (owners | {owner}):
                blockers.append("RELEVANT_PACKAGE_ITERATION_LIMIT")
            label = "Reachable" if witness is not None else "Unreachable" if not blockers else None
            arms[arm] = {"graph_label": label, "disposition": label or "UNKNOWN", "path_observed": witness is not None,
                         "witness": witness, "missing_target_symbols": missing, "matched_target_symbols": sorted(matched),
                         "blockers": blockers, "reachable_frontier_counts": frontier_counts,
                         "reachable_or_target_partial_packages": sorted(partial & (owners | {owner}))}
        observations.append({"stream": case["stream"], "record_id": case["record_id"], "arms": arms})
    return observations, relevant


def run_one(out, project):
    start = perf_counter()
    plan = b1.read(out / "plan.json")
    progress(project=project, stage="START", requested_cases=len(plan["projects"][project]))
    graph, loaded, receipt = compose_project(project, out, plan)
    observations, frontiers = query_arms(plan["projects"][project], graph, loaded, receipt)
    seen = set(graph["reachable_edge_ids"])
    snapshot = {"project_id": project, "roots": graph["roots"], "root_obligations": graph["root_obligations"],
                "reachable_edges": [edge for edge in graph["edges"] if edge["edge_id"] in seen],
                "reachable_frontiers": frontiers, "package_bindings": receipt["package_bindings"],
                "missing_packages": receipt["missing_packages"], "max_iterations": LIMIT}
    path = out / "projects" / f"{project}.graph.json.gz"
    with gzip.open(path, "wt", encoding="utf-8", compresslevel=1) as stream:
        json.dump(snapshot, stream, sort_keys=True, separators=(",", ":"))
    result = {**receipt, "project_id": project, "graph_sha256": campaign.sha(path), "roots": len(graph["roots"]),
              "elapsed_seconds": round(perf_counter() - start, 3), "reachable_edges": len(seen),
              "relevant_frontier_records": len(frontiers), "observations": observations}
    write(out / "projects" / f"{project}.json", result)
    progress(project=project, stage="COMPLETE", seconds=result["elapsed_seconds"], reachable_edges=len(seen),
             cases=len(observations), path_arms=sum(arm["path_observed"] for row in observations for arm in row["arms"].values()))


def run(out):
    plan_path = out / "plan.json"
    plan = b1.read(plan_path) if plan_path.exists() else prepare(out)
    projects = sorted(plan["projects"], key=lambda p: (p == "eosphoros-ai__DB-GPT", p))
    errors = {}
    observations = []
    for project in projects:
        result_path = out / "projects" / f"{project}.json"
        if not result_path.exists():
            # Each project gets a separate heap and can be resumed from its output receipt.
            command = [sys.executable, str(Path(__file__).resolve()), "--out", str(out), "--project", project]
            child = subprocess.run(command, cwd=BASE, check=False)
            if child.returncode:
                errors[project] = child.returncode
                continue
        observations.extend(b1.read(result_path)["observations"])
    counts = defaultdict(Counter)
    for row in observations:
        for arm, result in row["arms"].items():
            counts[f"{row['stream']}_{arm}"][result["disposition"]] += 1
    summary = {"plan_sha256": campaign.sha(plan_path), "counts": dict(counts), "case_count": len(observations),
               "errors": errors, "observations": observations, "witness_audited": False, "negative_closure_claimed": False}
    write(out / "results.json", summary)
    progress(stage="RUN_COMPLETE", case_count=len(observations), counts=dict(counts), errors=errors)
    return int(bool(errors))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--project")
    args = parser.parse_args()
    if args.project:
        run_one(args.out.resolve(), args.project)
    else:
        raise SystemExit(run(args.out.resolve()))
