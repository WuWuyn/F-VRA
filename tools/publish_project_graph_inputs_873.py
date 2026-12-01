"""Freeze project-scoped graph roots and dependency selection before stitching."""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from packaging.utils import canonicalize_name
from audit_project_unavailable_imports_873 import build_one as audit_imports
from project_graph_source_transforms_873 import normalized_source

BASE = Path(__file__).resolve().parents[1]
BENCHMARK = BASE / "data/benchmarks/pyshare_project_cve_eval.jsonl"
ROOTS = BASE / "data/processed/reachability/project_roots_873_v2"
DEPENDENCIES = BASE / "data/processed/reachability/project_dependency_closure_873_v2"
GRAPH = BASE / "data/processed/reachability/project_graph_sources_873_v2"
IMPORT_REVIEW = BASE / "data/processed/reachability/project_import_review_873_v1"
IMPORT_OWNERS = BASE / "data/processed/reachability/project_import_owners_873_v1"
PRIOR = BASE / "artifacts/research/reachability/project_scope_873_20261123/projects"
OUTPUT = BASE / "artifacts/research/reachability/project_graph_inputs_873_v1"
BENCHMARK_SHA = "0db4808667c52ab0599f93acbfcaf2b0b3a2ee07839c74946d3028c5536fd5f5"


def encoded(value: object) -> bytes:
    return (json.dumps(value, sort_keys=True, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha(path: Path) -> str:
    return sha(path.read_bytes())


def digest(value: object) -> str:
    return sha(encoded(value))


def git(project: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(project), *args],
                          check=True, capture_output=True, text=True).stdout.strip()


def render() -> dict[str, bytes]:
    sys.path.insert(0, str(BASE / "src"))
    from pyshare.engine.facts.method_query import source_identity

    if file_sha(BENCHMARK) != BENCHMARK_SHA:
        raise ValueError("CANONICAL_BENCHMARK_DRIFT")
    ids = [json.loads(line)["record_id"] for line in BENCHMARK.read_text(encoding="utf-8").splitlines()]
    if len(ids) != 873 or len(set(ids)) != 873:
        raise ValueError("CANONICAL_ID_POPULATION_DRIFT")
    project_ids = {rid.split("::", 1)[0] for rid in ids}
    if len(project_ids) != 28:
        raise ValueError("PROJECT_COUNT_DRIFT")
    files: dict[str, bytes] = {}
    summaries = []
    by_project = {}
    for pid in sorted(project_ids):
        project = BASE / "data/raw/projects" / pid
        roots = json.loads((ROOTS / f"{pid}.json").read_text(encoding="utf-8"))
        dep = json.loads((DEPENDENCIES / f"{pid}.json").read_text(encoding="utf-8"))
        graph = json.loads((GRAPH / pid / "manifest.json").read_text(encoding="utf-8"))
        import_review_path = IMPORT_REVIEW / f"{pid}.json"
        import_review = json.loads(import_review_path.read_text(encoding="utf-8"))
        if import_review != audit_imports(pid):
            raise ValueError(f"UNAVAILABLE_IMPORT_REVIEW_DRIFT:{pid}")
        import_by_name = {row["import_root"]: row for row in import_review["imports"]}
        if set(import_by_name) != {row["import_root"] for row in dep["unavailable_imports"]}:
            raise ValueError(f"UNAVAILABLE_IMPORT_SET_DRIFT:{pid}")
        owner_path = IMPORT_OWNERS / f"{pid}.json"
        if dep["shared_imports"]:
            owner_review = json.loads(owner_path.read_text(encoding="utf-8"))
            owner_by_name = {row["import_root"]: row for row in owner_review["imports"]}
            if (owner_review["docker_image_digest"] != dep["docker_image_digest"]
                    or owner_review["installed_manifest_sha256"] != dep["installed_manifest_sha256"]
                    or set(owner_by_name) != {row["import_root"] for row in dep["shared_imports"]}):
                raise ValueError(f"SHARED_IMPORT_OWNER_REVIEW_DRIFT:{pid}")
            for row in dep["shared_imports"]:
                observed = owner_by_name[row["import_root"]]
                if (row["owner_review_sha256"] != file_sha(owner_path)
                        or row["candidates"] != observed["candidates"]
                        or row["runtime_owners"] != observed["matching_record_owners"]
                        or row["runtime_source_sha256"] != observed["source_sha256"]):
                    raise ValueError(f"SHARED_IMPORT_OWNER_DRIFT:{pid}:{row['import_root']}")
        prior = json.loads((PRIOR / f"{pid}.json").read_text(encoding="utf-8"))
        if (git(project, "rev-parse", "HEAD") != roots["snapshot_commit_sha"]
                or dep["snapshot_commit_sha"] != roots["snapshot_commit_sha"]
                or git(project, "rev-parse", "HEAD^{tree}") != prior["snapshot_git_tree_sha"]):
            raise ValueError(f"PROJECT_SOURCE_COMMIT_DRIFT:{pid}")
        if git(project, "status", "--porcelain", "--untracked-files=normal"):
            raise ValueError(f"PROJECT_SOURCE_DIRTY:{pid}")
        if not graph["root_symbols"]:
            raise ValueError(f"ROOT_SET_EMPTY:{pid}")
        if roots["obligations"] or graph["root_obligations"]:
            raise ValueError(f"ROOT_SELECTION_UNRESOLVED:{pid}")
        if (graph["dependency_entry_roots"] != roots["dependency_entry_roots"]
                or graph["blocked_entry_roots"] != roots["blocked_entry_roots"]
                or graph["root_frontiers"] != roots["frontiers"]):
            raise ValueError(f"ROOT_REVIEW_GRAPH_MANIFEST_DRIFT:{pid}")
        for row in graph["source_files"]:
            source = project / row["source_path"]
            copy = GRAPH / pid / "tree" / row["graph_path"]
            if not source.is_file() or file_sha(source) != row["original_sha256"]:
                raise ValueError(f"PROJECT_GRAPH_SOURCE_ORIGIN_DRIFT:{pid}:{row['source_path']}")
            normalized, transforms = normalized_source(pid, row["source_path"], source.read_bytes())
            if (sha(normalized) != row["sha256"] or transforms != row["transforms"]
                    or file_sha(copy) != row["sha256"]):
                raise ValueError(f"PROJECT_GRAPH_SOURCE_DRIFT:{pid}:{row['graph_path']}")
        if {p.relative_to(GRAPH / pid / "tree").as_posix() for p in (GRAPH / pid / "tree").rglob("*.py")} != {
                row["graph_path"] for row in graph["source_files"]}:
            raise ValueError(f"PROJECT_GRAPH_SOURCE_FILE_SET_DRIFT:{pid}")
        if {row["analysis_symbol"] for row in graph["roots"]} != set(graph["root_symbols"]):
            raise ValueError(f"GRAPH_ROOT_SET_DRIFT:{pid}")
        app_source_identity = source_identity(GRAPH / pid / "tree")
        dep_scope = {"project_id": pid, "env_id": dep["env_id"],
                     "docker_image_digest": dep["docker_image_digest"],
                     "installed_manifest_sha256": dep["installed_manifest_sha256"],
                     "declarations": dep["declarations"],
                     "packages": [{k: p[k] for k in ("name", "version", "source_hash", "wheel_hash",
                                                     "has_python", "has_native", "import_roots")}
                                  for p in dep["packages"]],
                     "edges": dep["edges"], "local_packages": dep["local_packages"],
                     "local_edges": dep["local_edges"],
                     "local_imports": dep["local_imports"],
                     "shared_imports": dep["shared_imports"],
                     "unavailable_imports": [{**row,
                                               "classification": import_by_name[row["import_root"]]["classification"],
                                               "occurrence_count": len(import_by_name[row["import_root"]]["occurrences"]),
                                               "query_impact": import_by_name[row["import_root"]]["query_impact"]}
                                              for row in dep["unavailable_imports"]],
                     "unavailable_import_review_sha256": file_sha(import_review_path),
                     "obligations": dep["obligations"]}
        if any(canonicalize_name(p["name"]) != p["name"] for p in dep_scope["packages"]):
            raise ValueError(f"DISTRIBUTION_NAME_NOT_NORMALIZED:{pid}")
        for entry in roots["dependency_entry_roots"]:
            package = next((p for p in dep_scope["packages"] if p["name"] == entry["distribution"]
                            and p["version"] == entry["version"]), None)
            if package is None:
                raise ValueError(f"DEPENDENCY_ENTRY_PACKAGE_OUTSIDE_CLOSURE:{pid}")
            extracted = BASE / "data/raw/reachability/installed_sources_project_scope_873" / pid
            extracted = extracted / entry["distribution"].replace("-", "_") / entry["version"]
            manifest_path = extracted / "manifest.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if (file_sha(manifest_path) != entry["source_manifest_sha256"]
                    or manifest["image_id"] != dep["docker_image_digest"]
                    or manifest["files"].get(entry["source_path"]) != entry["source_sha256"]
                    or file_sha(extracted / "tree" / entry["source_path"]) != entry["source_sha256"]
                    or file_sha(project / entry["url_path"]) != entry["url_sha256"]):
                raise ValueError(f"DEPENDENCY_ENTRY_SOURCE_DRIFT:{pid}")
        if roots["blocked_entry_roots"] and not graph["parse_failures"]:
            raise ValueError(f"BLOCKED_ROOT_WITHOUT_PARSE_FAILURE:{pid}")
        root_scope = {"project_id": pid, "policy": roots["policy"],
                      "roots": graph["roots"], "root_symbols": graph["root_symbols"],
                      "dependency_entry_roots": roots["dependency_entry_roots"],
                      "blocked_entry_roots": roots["blocked_entry_roots"],
                      "frontiers": roots["frontiers"],
                      "obligations": roots["obligations"], "exclusions": roots["exclusions"],
                      "selection_status": "FROZEN"}
        record = {"project_id": pid, "snapshot_commit_sha": roots["snapshot_commit_sha"],
                  "application_source_path": str((GRAPH / pid / "tree").resolve()),
                  "application_source_identity": app_source_identity,
                  "root_scope": root_scope, "dependency_scope": dep_scope,
                  "root_scope_sha256": digest(root_scope),
                  "dependency_scope_sha256": digest(dep_scope),
                  "parse_failures": graph["parse_failures"],
                  "source_normalizations": [{"source_path": row["source_path"],
                                             "original_sha256": row["original_sha256"],
                                             "graph_sha256": row["sha256"], "transforms": row["transforms"]}
                                            for row in graph["source_files"] if row["transforms"]],
                  "build_order": ["application_call_facts", "dependency_entry_root_facts",
                                  "dependency_package_facts", "stitch"]}
        record["project_scope_sha256"] = digest(record)
        by_project[pid] = record
        files[f"projects/{pid}.json"] = encoded(record)
        summaries.append({"project_id": pid, "roots": len(graph["root_symbols"]),
                          "dependency_entry_roots": len(roots["dependency_entry_roots"]),
                          "blocked_entry_roots": len(roots["blocked_entry_roots"]),
                          "normalized_roots": sum(r["kind"] == "NORMALIZED_ROUTE" for r in graph["roots"]),
                          "root_frontiers": len(roots["frontiers"]),
                          "dependencies": len(dep["packages"]),
                          "local_packages": len(dep["local_packages"]),
                          "root_obligations": len(roots["obligations"]),
                          "dependency_obligations": len(dep["obligations"]),
                          "unavailable_imports": len(dep["unavailable_imports"]),
                          "parse_failures": len(graph["parse_failures"])})
    rows = [{"record_id": rid, "project_id": rid.split("::", 1)[0],
             "root_scope_sha256": by_project[rid.split("::", 1)[0]]["root_scope_sha256"],
             "dependency_scope_sha256": by_project[rid.split("::", 1)[0]]["dependency_scope_sha256"],
             "project_scope_sha256": by_project[rid.split("::", 1)[0]]["project_scope_sha256"],
             "input_disposition": "APP_SOURCE_PARSE_BLOCKED" if by_project[rid.split("::", 1)[0]]["parse_failures"]
                                 else "ENVIRONMENT_VERSION_CONFLICT" if any(
                                     o["code"] == "INSTALLED_VERSION_CONFLICT" for o in
                                     by_project[rid.split("::", 1)[0]]["dependency_scope"]["obligations"])
                                 else "APP_SOURCE_NORMALIZED" if by_project[rid.split("::", 1)[0]]["source_normalizations"]
                                 else "IMPORT_FRONTIER_REVIEW_REQUIRED" if by_project[rid.split("::", 1)[0]]["dependency_scope"]["unavailable_imports"]
                                  else "PROJECT_GRAPH_INPUT_SELECTED",
             "eligibility": "UNDETERMINED"} for rid in ids]
    files["rows.jsonl"] = b"".join((json.dumps(r, sort_keys=True) + "\n").encode("utf-8") for r in rows)
    counts = Counter(row["input_disposition"] for row in rows)
    lines = ["# Project graph input selection", "",
             "One root set and installed/local dependency closure per pinned project. Build application call facts first; project dependency package facts and stitch only afterwards. No VF, label or reachability verdict enters this selection.", "",
             f"Projects: {len(summaries)}; canonical IDs: {len(rows)}; unique first-party root symbols: {sum(s['roots'] for s in summaries)} (including {sum(s['normalized_roots'] for s in summaries)} normalized routes); dependency entry roots: {sum(s['dependency_entry_roots'] for s in summaries)}; source-blocked declared routes: {sum(s['blocked_entry_roots'] for s in summaries)}; selected project-distribution pairs: {sum(s['dependencies'] for s in summaries)}; local workspace packages: {sum(s['local_packages'] for s in summaries)}.",
             f"Unmapped import roots: {sum(s['unavailable_imports'] for s in summaries)}; image-reviewed shared import roots: {sum(len(by_project[s['project_id']]['dependency_scope']['shared_imports']) for s in summaries)}; dependency environment obligations: {sum(s['dependency_obligations'] for s in summaries)}.",
             "", "Input dispositions: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())) + ".",
             "", "Application call-fact construction can be attempted for all 28 projects: each has source-anchored roots and a parseable analysis overlay. Input dispositions are later proof/readiness flags, not a ban on building application facts. Complete reachability queries require package facts, stitch, reviewed VF targets and query-specific frontier handling.",
             "", "Package source extraction is separate and follows graph demand. An installed package in this closure is not automatically a covered package body. Every unavailable import is source-located in data/processed/reachability/project_import_review_873_v1 and bound by hash. IMPORT_FRONTIER_REVIEW_REQUIRED is a project-level input flag; it does not assert that every CVE path uses a missing import. Eleven overlapping import namespaces were probed in pinned images. Robyn's two installed-version conflicts remain an environment input blocker, without assigning CVE eligibility.",
             "", "| Project | App roots | Dependency URL roots | Blocked routes | Root frontiers | Installed deps | Local deps | Root obligations | Dependency obligations | Unavailable imports | Parse failures |",
             "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for s in summaries:
        lines.append(f"| {s['project_id']} | {s['roots']} | {s['dependency_entry_roots']} | {s['blocked_entry_roots']} | {s['root_frontiers']} | {s['dependencies']} | {s['local_packages']} | {s['root_obligations']} | {s['dependency_obligations']} | {s['unavailable_imports']} | {s['parse_failures']} |")
    lines += ["", "Root selection is frozen by project digest with no unresolved root-selection obligations. Djoser's three JWT URL registrations and five inherited router actions resolve to handlers in pinned dependency source; its token-create POST resolves to a first-party inherited mixin. The 20 API routes in rtzll__flask-todolist use a seven-line, source-hashed Python 3 exception-syntax repair in the analysis overlay; the original snapshot is unchanged. Reachability for that project is under the documented normalized-source model. Dynamic imports and unavailable imports remain coverage frontiers. No negative reachability proof follows from this ledger.", ""]
    files["REPORT.md"] = "\n".join(lines).encode("utf-8")
    receipt = {"benchmark_sha256": BENCHMARK_SHA,
               "code_sha256": {name: file_sha(BASE / "tools" / name) for name in
                               ("publish_project_graph_inputs_873.py", "review_project_roots_873.py",
                                "project_graph_source_transforms_873.py",
                                "project_graph_source_policy_873.py",
                                "audit_project_unavailable_imports_873.py",
                                "audit_project_import_owners_873.py",
                                "prepare_project_graph_sources_873.py", "finalize_project_dependency_closure_873.py")},
               "output_sha256": {name: sha(data) for name, data in sorted(files.items())}}
    files["receipt.json"] = encoded(receipt)
    return files


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("build", "verify"))
    parser.add_argument("--replace", action="store_true", help="refresh this tool's own generated files")
    args = parser.parse_args()
    expected = render()
    existing = {p.relative_to(OUTPUT).as_posix(): p.read_bytes() for p in OUTPUT.rglob("*") if p.is_file()} if OUTPUT.exists() else {}
    if args.mode == "verify":
        if existing != expected:
            raise ValueError("PROJECT_GRAPH_INPUT_REPLAY_MISMATCH")
        print("Verified 28 project graph inputs and 873 canonical row references")
        return
    if existing and existing != expected and not args.replace:
        raise ValueError("REFUSING_TO_OVERWRITE_PROJECT_GRAPH_INPUTS")
    if set(existing) - set(expected):
        raise ValueError("UNEXPECTED_PROJECT_GRAPH_INPUT_FILE")
    for name, data in expected.items():
        path = OUTPUT / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if args.replace or not path.exists():
            path.write_bytes(data)
    print("Built 28 project graph inputs and 873 canonical row references")


if __name__ == "__main__":
    main()
