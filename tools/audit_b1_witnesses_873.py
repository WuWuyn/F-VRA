"""Replay B1 candidate witnesses against frozen source and fact identities."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


BASE = Path(__file__).resolve().parents[1]
FROZEN = BASE / "artifacts/research/reachability/project_graph_inputs_873_v1/projects"
APP_FACTS = BASE / "artifacts/research/reachability/project_app_callgraphs_873_v3"
VF = BASE / "data/processed/reachability/vf_cve_operation_review_873_v2/records.jsonl"
PACKAGE_ROOTS = (
    BASE / "artifacts/research/reachability/cve_dependency_facts_873_v1/facts",
    BASE / "artifacts/research/reachability/project_package_callgraphs_873_v2",
    BASE / "artifacts/research/reachability/docker_cve_target_callgraphs_873_v1",
)


def sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def fact_id(row: dict) -> str:
    return row.get("source_fact_id") or hashlib.sha256(json.dumps(
        row, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def package_run(pid: str, name: str, binding: dict) -> Path:
    for root in PACKAGE_ROOTS:
        folder = root / pid / name / binding["run_id"]
        report = folder / "run.json"
        if report.is_file():
            if (sha(folder / "raw.json") != binding["raw_sha256"]
                    or sha(folder / "run_spec.json") != binding["run_spec_sha256"]
                    or read(report).get("run_id") != binding["run_id"]):
                raise ValueError("PACKAGE_RUN_IDENTITY_DRIFT")
            return folder
    raise ValueError("PACKAGE_RUN_NOT_FOUND")


def replay_edge(edge: dict, raw: dict, source_root: Path) -> str:
    relative = edge.get("source_path")
    expected = edge.get("source_sha256")
    if not relative or not expected or sha(source_root / relative) != expected:
        raise ValueError("EDGE_SOURCE_HASH_MISMATCH")
    rule = edge.get("binding_rule")
    if rule == "PYFLOW_PACKAGE_ALIAS":
        matching = [row for row in raw.get("package_boundary_relations", [])
                    if row.get("kind") == "import_alias"
                    and row.get("native_fact_id") == edge["source_fact_id"]
                    and row.get("source_path") == relative
                    and row.get("source_sha256") == expected
                    and row.get("solver_fact") == edge["binding_provenance"]["solver_fact"]]
        if not matching:
            raise ValueError("ALIAS_NATIVE_FACT_MISSING")
        return "SOURCE_VALIDATED_NATIVE_ALIAS"
    if rule == "PYFLOW_PACKAGE_MODULE_BINDING":
        solver = edge["binding_provenance"]["solver_fact"]
        if (solver not in raw.get("solver_package_state", {}).get("module_bindings", [])
                or edge["callee"] not in {value.partition(":")[2].partition("|")[0]
                                           for value in solver.get("values", [])}):
            raise ValueError("MODULE_NATIVE_BINDING_MISSING")
        return "SOURCE_VALIDATED_NATIVE_MODULE_BINDING"
    if rule:
        raise ValueError(f"UNSUPPORTED_BINDING_RULE:{rule}")
    matching = [row for row in raw.get("transitions", [])
                if row.get("caller") == edge["caller"]
                and row.get("callee") == edge["callee"]
                and row.get("callsite_id") == edge.get("callsite_id")
                and row.get("source_path") == relative
                and row.get("source_sha256") == expected
                and fact_id(row) == edge["source_fact_id"]]
    if not matching:
        raise ValueError(f"PYFLOW_TRANSITION_FACT_MISSING:{edge['owner']}:"
                         f"{edge['caller']}->{edge['callee']}:{edge.get('callsite_id')}")
    return "SOURCE_VALIDATED_NATIVE_TRANSITION"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("run_dir", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    folder = args.run_dir.resolve()
    receipt = read(folder / "receipt.json")
    observation_path = folder / "observations.jsonl"
    if (receipt.get("record_count") != 873
            or sha(observation_path) != receipt["observations_sha256"]):
        raise ValueError("COHORT_RECEIPT_DRIFT")
    vf = {row["record_id"]: row for row in
          (json.loads(line) for line in VF.read_text(encoding="utf-8").splitlines())}
    app_cache, app_runs, package_cache, source_cache = {}, {}, {}, {}
    audits = []
    for line in observation_path.read_text(encoding="utf-8").splitlines():
        observation = json.loads(line)
        if observation.get("graph_observation") != "REACHABLE_IN_GRAPH":
            continue
        pid, record_id = observation["project_id"], observation["record_id"]
        witness = observation["candidate_witness"]
        edges = witness["edges"]
        if (not edges or edges[0]["caller_node"] != witness["root_node"]
                or any(left["callee_node"] != right["caller_node"]
                       for left, right in zip(edges, edges[1:]))):
            raise ValueError(f"WITNESS_PATH_BROKEN:{record_id}")
        app_key = (pid, witness["root_node"].split("|", 1)[1])
        if app_key not in app_cache:
            project = receipt["project_receipts"][pid]
            app_folder = APP_FACTS / pid / project["app_run_id"]
            app_run = read(app_folder / "run.json")
            matching_roots = [row for row in app_run["root_runs"]
                              if row["root_symbol"] == app_key[1]]
            if len(matching_roots) != 1:
                raise ValueError(f"APPLICATION_ROOT_FACT_MISSING:{record_id}")
            root = matching_roots[0]
            path = app_folder / root["fact_path"]
            if sha(path) != root["fact_sha256"]:
                raise ValueError("APPLICATION_ROOT_FACT_DRIFT")
            app_cache[app_key] = read(path)["raw"]
            app_runs[pid] = (app_folder, app_run)
            source_cache[pid] = Path(read(FROZEN / f"{pid}.json")["application_source_path"])
        kinds = []
        cross_root_fact_edges = 0
        for edge in edges:
            owner = edge["owner"]
            if owner == "application":
                try:
                    kinds.append(replay_edge(edge, app_cache[app_key], source_cache[pid]))
                    continue
                except ValueError as error:
                    if not str(error).startswith("PYFLOW_TRANSITION_FACT_MISSING:"):
                        raise
                app_folder, app_run = app_runs[pid]
                found = None
                for other in app_run["root_runs"]:
                    if other["root_symbol"] == app_key[1]:
                        continue
                    path = app_folder / other["fact_path"]
                    if sha(path) != other["fact_sha256"]:
                        raise ValueError("APPLICATION_ROOT_FACT_DRIFT")
                    try:
                        found = replay_edge(edge, read(path)["raw"], source_cache[pid])
                        break
                    except ValueError as error:
                        if not str(error).startswith("PYFLOW_TRANSITION_FACT_MISSING:"):
                            raise
                if found is None:
                    raise ValueError(f"APPLICATION_EDGE_NOT_IN_ANY_ROOT:{record_id}:"
                                     f"{edge['caller']}->{edge['callee']}")
                cross_root_fact_edges += 1
                kinds.append(found + "_OTHER_ROOT_FACT")
                continue
            elif owner.startswith("package:"):
                name, version = owner[len("package:"):].rsplit("@", 1)
                package_key = (pid, name)
                if package_key not in package_cache:
                    binding = receipt["project_receipts"][pid]["package_bindings"][name]
                    package_folder = package_run(pid, name, binding)
                    package_spec = read(package_folder / "run_spec.json")
                    if package_spec["version"] != version:
                        raise ValueError("PACKAGE_VERSION_DRIFT")
                    package_cache[package_key] = (
                        read(package_folder / "raw.json"), Path(package_spec["source_path"]))
                raw, source_root = package_cache[package_key]
            else:
                raise ValueError(f"UNKNOWN_EDGE_OWNER:{owner}")
            kinds.append(replay_edge(edge, raw, source_root))
        target = vf[record_id]
        endpoint = edges[-1]["callee"]
        if endpoint not in observation["matched_target_symbols"]:
            raise ValueError("WITNESS_ENDPOINT_TARGET_MISMATCH")
        target_candidates = [row["source_identity"] for row in target["target_set"]
                             if row["source_identity"]["symbol"] == endpoint]
        target_package = package_cache[(pid, target["distribution"])][1]
        if not any(sha(target_package / row["source_file"]) == row["file_sha256"]
                   for row in target_candidates):
            raise ValueError("VF_INSTALLED_SOURCE_IDENTITY_MISMATCH")
        audits.append({"record_id": record_id, "edge_count": len(edges),
                       "edge_evidence": kinds, "root_node": witness["root_node"],
                       "cross_root_fact_edges": cross_root_fact_edges,
                       "target_symbol": endpoint,
                       "status": ("SOURCE_AND_FACT_REPLAYED_CONTEXT_JOIN_UNVALIDATED"
                                  if cross_root_fact_edges else
                                  "SOURCE_AND_FACT_REPLAYED_IN_ENTRY_ROOT_FACT"),
                       "context_validated": False,
                       "exploit_proof_claimed": False,
                       "negative_closure_claimed": False})
    result = {"schema": "pyshare.reachability.b1_witness_audit.2",
              "run_id": receipt["run_id"],
              "observations_sha256": receipt["observations_sha256"],
              "audited_witnesses": len(audits),
              "cross_root_context_unvalidated": sum(
                  row["cross_root_fact_edges"] > 0 for row in audits),
              "witnesses": audits,
              "exploit_proof_claimed": False, "negative_closure_claimed": False}
    content = json.dumps(result, sort_keys=True, indent=2) + "\n"
    args.output.parent.mkdir(parents=True, exist_ok=True)
    if args.output.exists() and args.output.read_text(encoding="utf-8") != content:
        raise ValueError("REFUSING_TO_OVERWRITE_WITNESS_AUDIT")
    if not args.output.exists():
        args.output.write_text(content, encoding="utf-8")
    print(json.dumps({"output": str(args.output),
                      "audited_witnesses": len(audits)}, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
