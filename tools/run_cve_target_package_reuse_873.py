"""Resume the frozen CVE target batch with content-verified raw fact reuse.

Package-only PyFlow reads the selected source tree. A raw fact may be reused
across projects only when the full source file map and solver identity agree.
Each project still receives its own run spec, report, and reuse receipt.
"""

from __future__ import annotations

from collections import Counter
import json
import os
from pathlib import Path
import sys

from run_cve_target_package_batch_873 import digest, existing_fact, read, records


ROOT = Path(__file__).resolve().parents[1]
JOURNAL = ROOT / "artifacts/research/reachability/cve_target_package_reuse_873_v1/events.jsonl"
MATCH_FIELDS = (
    "distribution", "version", "source_file_count",
    "model_id", "solver_budget", "selected_pyflow_source_identity",
    "pyflow_sources_manifest_sha256", "code_sha256", "controller_python",
)


def contains_project_path(path: Path, project: str) -> bool:
    needles = (project.encode(), b"installed_sources_project_scope_873",
               b"installed_sources_873")
    longest = max(map(len, needles))
    carry = b""
    with path.open("rb") as stream:
        while block := stream.read(1024 * 1024):
            sample = carry + block
            if any(needle in sample for needle in needles):
                return True
            carry = sample[-longest:]
    return False


def donor_for(builder, roots: tuple[Path, ...], target: dict) -> tuple[Path, dict, dict] | None:
    paths = (path for root in roots for path in
             root.glob(f"*/{target['distribution']}/*/run.json"))
    for report_path in sorted(paths):
        spec_path = report_path.with_name("run_spec.json")
        raw_path = report_path.with_name("raw.json")
        if not spec_path.is_file() or not raw_path.is_file():
            continue
        try:
            spec, report = read(spec_path), read(report_path)
            if any(spec.get(key) != target.get(key) for key in MATCH_FIELDS):
                continue
            donor_files = read(Path(spec["source_path"]).parent / "manifest.json")["files"]
            if builder.sha(builder.encoded(donor_files)) != target["source_file_map_sha256"]:
                continue
            if (report.get("status") != "BUILT" or report.get("converged") is not True
                    or digest(spec_path) != report.get("run_spec_sha256")
                    or digest(raw_path) != report.get("raw_sha256")):
                continue
            # The raw format must remain project independent. Some future
            # adapter may add absolute paths; in that case, do a fresh run.
            if contains_project_path(raw_path, spec["project_id"]):
                continue
            builder.validate_raw(raw_path, spec)
            return raw_path, spec, report
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            continue
    return None


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: run_cve_target_package_reuse_873.py PLAN_FOLDER")
    folder = Path(sys.argv[1]).resolve()
    manifest = read(folder / "manifest.json")
    worklist_path = folder / "worklist.jsonl"
    repo = Path(manifest["repository"])
    if (digest(worklist_path) != manifest["worklist_sha256"]
            or digest(repo / "data/benchmarks/pyshare_project_cve_eval.jsonl")
            != manifest["benchmark_sha256"]
            or digest(repo / "data/processed/reachability/vf_cve_adjudication_873_v1/records.jsonl")
            != manifest["vf_sha256"]
            or digest(repo / "tools/build_project_package_graph_873.py")
            != manifest["package_builder_sha256"]):
        raise ValueError("FROZEN_INPUT_DRIFT")
    sys.path.insert(0, str(repo / "tools"))
    import build_project_package_graph_873 as builder

    common = builder.common_identity()
    root = repo / "artifacts/research/reachability/project_package_callgraphs_873_v2"
    donor_roots = (root, repo / "artifacts/research/reachability/docker_cve_target_callgraphs_873_v1")
    rows = records(worklist_path)
    JOURNAL.parent.mkdir(parents=True, exist_ok=True)
    counts: Counter[str] = Counter()
    for index, row in enumerate(rows, 1):
        project, name = row["project_id"], row["distribution"]
        try:
            scope = read(repo / "artifacts/research/reachability/project_graph_inputs_873_v1/projects"
                         / f"{project}.json")
            package = next(item for item in scope["dependency_scope"]["packages"]
                           if item["name"] == name)
            if (package["version"] != row["version"]
                    or scope["project_scope_sha256"] != row["project_scope_sha256"]):
                raise ValueError("PACKAGE_SCOPE_DRIFT")
            prior = existing_fact(repo, project, package, scope)
            event = {"index": index, "total": len(rows), "project_id": project,
                     "distribution": name}
            if prior:
                event.update(status="SKIP_BUILT", run_id=prior["run_id"])
            else:
                budget = {"wall_seconds": row["wall_seconds"], "max_iterations": 50000,
                          "max_values_per_binding": 64, "max_contexts_per_scope": 32}
                spec = builder.spec_for(project, name, budget, common)
                output = root / project / name / spec["run_id"]
                raw_path = output / "raw.json"
                donor = donor_for(builder, donor_roots, spec)
                if donor and not raw_path.exists():
                    donor_raw, donor_spec, donor_report = donor
                    output.mkdir(parents=True, exist_ok=True)
                    receipt = {
                        "schema": "pyshare.reachability.raw_reuse.1",
                        "source_project_id": donor_spec["project_id"],
                        "source_run_id": donor_spec["run_id"],
                        "source_report_path": str(donor_raw.with_name("run.json")),
                        "source_raw_sha256": donor_report["raw_sha256"],
                        "target_project_id": project, "target_run_id": spec["run_id"],
                        "source_file_map_sha256": spec["source_file_map_sha256"],
                        "identity_fields": list(MATCH_FIELDS),
                        "claim": "SAME_PACKAGE_ONLY_SOURCE_AND_SOLVER_IDENTITY",
                    }
                    builder.atomic_write(output / "reuse.json", builder.encoded(receipt))
                    os.link(donor_raw, raw_path)
                result = builder.run_one(project, name, budget, common, "build", 10.0)
                if result["status"] != "BUILT":
                    raise ValueError(f"PACKAGE_NOT_CONVERGED:{result['status']}")
                event.update(status="BUILT", run_id=result["run_id"],
                             reused_from=donor[1]["project_id"] if donor else None)
        except Exception as exc:
            event = {"index": index, "total": len(rows), "project_id": project,
                     "distribution": name, "status": "FAILED",
                     "reason": f"{type(exc).__name__}:{exc}"[:1000]}
        counts[event["status"]] += 1
        with JOURNAL.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(event, sort_keys=True) + "\n")
        print(json.dumps(event, sort_keys=True), flush=True)
    print(json.dumps({"summary": dict(counts), "journal": str(JOURNAL)}, sort_keys=True))
    if counts["FAILED"]:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
