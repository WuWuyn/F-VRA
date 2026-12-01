"""Account for every canonical query against the current 50,000-iteration inventory."""

from __future__ import annotations

from collections import Counter, defaultdict
import csv

import compare_verified_stitch_50000_873 as pair
from evaluate_declarative_di_50000_873 import OUT


AVAILABLE = {"CONVERGED", "PARTIAL_FACTS"}


def main():
    inventory, prior_path, prior = pair.read_campaign()
    installed = pair.basic.b1.installed_packages(pair.BASE)
    canonical = {row["record_id"]: row for row in pair.basic.b1.rows(pair.BENCHMARK)}
    targets = {row["record_id"]: row for row in pair.basic.b1.rows(pair.basic.b1.VF)}
    if len(canonical) != 873 or canonical.keys() != targets.keys():
        raise ValueError("CANONICAL_BENCHMARK_OR_VF_LEDGER_DRIFT")
    by_project = defaultdict(list)
    for rid, target in targets.items():
        by_project[target["project_id"]].append(rid)
    if len(by_project) != 28 or by_project.keys() != prior["project_receipts"].keys():
        raise ValueError("FROZEN_PROJECT_SET_DRIFT")

    projects, rows = {}, []
    for project, ids in sorted(by_project.items()):
        frozen = pair.frozen_scope(project)
        pre = prior["project_receipts"][project]
        app = pair.basic.b1.selected_app(pair.BASE, project, frozen, {project: pre["app_run_id"]})
        app_ready = bool(app and pair.read(app[0].with_name("run_spec.json"))["solver_budget"]["max_iterations"] == 50_000)
        packages = pair.project_packages(project, frozen, installed)
        demand = {}
        for name in pre["reachable_call_demand_packages"]:
            version = packages[name]["version"]
            demand[name] = {"version": version, "coverage": inventory.get((project, name, version), {}).get("coverage", "NO_INVENTORY_ENTRY")}
        gaps = {name: item for name, item in demand.items() if item["coverage"] not in AVAILABLE}
        partial = {name: item for name, item in demand.items() if item["coverage"] == "PARTIAL_FACTS"}
        dep_obligations = frozen["dependency_scope"]["obligations"]
        projects[project] = {"queries": len(ids), "root_count": len(frozen["root_scope"]["root_symbols"]),
                             "app_50000_receipt_ready": app_ready,
                             "app_run_id": app[1]["run_id"] if app_ready else None,
                             "dependency_obligations": dep_obligations, "demand_package_gaps": gaps,
                             "demand_partial_packages": partial, "demand_counts": dict(Counter(item["coverage"] for item in demand.values()))}
        for rid in sorted(ids):
            target = targets[rid]
            version = target["installed_version"]
            dist = target["distribution"]
            if canonical[rid]["cve_package_version"] != version:
                raise ValueError(f"CANONICAL_INSTALLED_VERSION_DRIFT:{rid}")
            coverage = inventory.get((project, dist, version), {}).get("coverage", "NO_INVENTORY_ENTRY")
            if not target["target_set"]:
                queue = "TARGET_EVIDENCE_PENDING"
            elif not app_ready or dep_obligations:
                queue = "PROJECT_INPUT_REVIEW"
            elif coverage not in AVAILABLE:
                queue = "TARGET_PACKAGE_FACTS_UNAVAILABLE"
            elif gaps or partial or coverage == "PARTIAL_FACTS":
                queue = "STITCH_WITH_OPEN_PACKAGE_COVERAGE"
            else:
                queue = "STITCH_WITH_AVAILABLE_DEMAND_FACTS"
            rows.append({"record_id": rid, "project_id": project, "distribution": dist, "version": version,
                         "target_review_status": target["target_review_status"], "vf_candidates": len(target["target_set"]),
                         "target_package_inventory": coverage, "work_queue": queue})
    OUT.mkdir(exist_ok=True)
    summary = {"benchmark_count": len(rows), "project_count": len(projects), "max_iterations": 50_000,
               "benchmark_sha256": pair.sha(pair.BENCHMARK), "vf_ledger_sha256": pair.sha(pair.basic.b1.VF),
               "inventory_sha256": pair.sha(pair.basic.INVENTORY), "prior_receipt_sha256": pair.sha(prior_path),
               "queues": dict(Counter(row["work_queue"] for row in rows)),
               "direct_package_inventory": dict(Counter(row["target_package_inventory"] for row in rows)),
               "projects": projects, "pyflow_invoked": False, "eligibility_or_verdict_assigned": False}
    pair.write(OUT / "full_preflight.json", summary)
    with (OUT / "full_work_queue.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    pair.basic.progress(projects=len(projects), records=len(rows), queues=summary["queues"])


if __name__ == "__main__":
    main()
