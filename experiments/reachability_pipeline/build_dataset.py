"""Build the publishable v16 reachability dataset: queries, agent labels, scopes, statistics and a ZIP.

  python -m experiments.reachability_pipeline.build_dataset --out <empty folder> [--report report.md] [--zip file.zip]

Reads the sealed stages of reachability-v16, the frozen evaluation inputs and the agents' decisions.
Nothing is fetched and no label is changed. Every label is an agent label without human review.
Source archives and wheels are not copied; their addresses and SHA-256 are.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
import re
from statistics import median
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from packaging.utils import canonicalize_name

RUNS = Path(__file__).resolve().parents[2] / "artifacts" / "pipeline_runs"
WORK, REVIEW, VF = RUNS / "reachability-v16", RUNS / "path-review-v16", RUNS / "vf-review-v15"
INPUTS = RUNS / "evaluation-v16-20261214" / "inputs"
HERE = Path(__file__).parent
LABELS = ("REACHABLE", "UNREACHABLE_IN_SCOPE")
# Labelled UNKNOWN and then left out of the benchmark: every chain runs through application files in
# Python 2, which do not parse as Python 3. Only these queries may be UNKNOWN.
PYTHON2 = {"7acce9c85091185e46b29caebe4afcf8757e90185b972b54187cc630e8f5fe6e",  # GloboNetworkAPI, CVE-2020-11078
           "6a624eb33b6c9668dae92788b9f5a56431e4e9fa27da5c8578684309a402ccdd"}  # GloboNetworkAPI, CVE-2021-21240
REASONS = {"VF_BINDING_MISSING": "No vulnerable function could be bound to the installed release",
           "NO_ENTRY_POINT": "No entry point was found in the application",
           "VF_ABSENT_IN_RELEASE": "The installed release does not contain the vulnerable code",
           "OUT_OF_SCOPE_PYTHON2": "Every call chain runs through application files in Python 2, which the Python 3 checker cannot parse"}


def sha(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def lines(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as stream:
        return [json.loads(line) for line in stream]


def sealed(stage: str, name: str) -> list[dict]:
    ref = json.loads((WORK / stage / "manifest.json").read_bytes())["outputs"][name + ".jsonl"]
    if sha(WORK / ref["path"]) != ref["sha256"]:
        raise SystemExit(f"{ref['path']} differs from its manifest")
    return lines(WORK / ref["path"])


def sheet(path: Path) -> list[dict]:
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def top(name: str) -> str:
    """The package folder of a file in site/."""
    return name.split("/")[1].removesuffix(".py")


def wheel_files(path: str) -> set[str]:
    """The files a wheel installs; a .data folder installs its purelib and platlib below site/."""
    with ZipFile(WORK / path) as wheel:
        return {name.split("/", 2)[2] if re.match(r"[^/]+\.data/(purelib|platlib)/", name) else name for name in wheel.namelist()}


def spread(values) -> dict:
    values = sorted(values)
    return {"n": len(values), "min": values[0], "p25": values[len(values) // 4], "median": median(values),
            "p75": values[len(values) * 3 // 4], "p95": values[int(len(values) * .95)], "max": values[-1],
            "mean": round(sum(values) / len(values), 2), "total": sum(values)}


def collect() -> tuple[dict[str, list[dict]], dict[str, list[dict]]]:
    """CSV tables and JSONL records."""
    every = lines(INPUTS / "queries.jsonl")
    queries = [row for row in every if row["status"] == "READY_FOR_REVIEW"]
    frozen = {row["query_id"]: row["decision"] for row in json.loads((INPUTS / "labels.json").read_bytes())}
    marks = {row["query_id"]: row for row in sheet(REVIEW / "path-review-sheet.csv")}
    if not {row["query_id"] for row in queries} == set(frozen) == set(marks):
        raise SystemExit("Queries, frozen labels and the review sheet cover different queries")
    if any(row["reviewer"] for row in marks.values()):
        raise SystemExit("The sheet holds human reviews; the dataset text says that there are none")
    if {key for key, label in frozen.items() if label == "UNKNOWN"} != PYTHON2:
        raise SystemExit("The UNKNOWN labels are not the queries that PYTHON2 lists")
    excluded = []
    for row in sorted(every, key=lambda row: (row["status"], row["repo"].lower(), row["cve_id"])):
        late = row["query_id"] in PYTHON2
        if row["status"] != "READY_FOR_REVIEW" or late:
            code = "OUT_OF_SCOPE_PYTHON2" if late else row["status"]
            excluded.append({field: row[field] for field in ("query_id", "repo", "repo_id", "commit_sha", "cve_id")}
                            | {"package": canonicalize_name(row["distribution"]), "version": row["version"],
                               "excluded_at": "labelling" if late else "query_building", "reason_code": code,
                               "reason": REASONS[code], "agent_label": frozen.get(row["query_id"], ""),
                               "agent_reason": marks[row["query_id"]]["agent_reason"] if late else ""})
    queries = [row for row in queries if row["query_id"] not in PYTHON2]
    used = {row["repo_id"] for row in queries}
    pairs = {(str(row["repo_id"]), row["cve_id"], canonicalize_name(row["distribution"])): row
             for row in sealed("downstream", "pairs")}
    weakness = {(row["cve_id"], canonicalize_name(row["distribution"])): row for row in sealed("cve_sample", "weakness")}
    sample = {(row["cve_id"], canonicalize_name(row["distribution"])): row for row in sealed("cve_sample", "sample")}
    vf_sheet = {(row["cve_id"], canonicalize_name(row["distribution"]), row["artifact_sha256"]): row
                for row in sheet(VF / "vf-review-sheet.csv")}
    bindings = {(row["cve_id"], canonicalize_name(row["distribution"]), row["artifact_sha256"]): row
                for row in lines(VF / "provisional/vf-bindings.jsonl")}
    collisions = set(json.loads((REVIEW / "queries-frozen/collision_scopes.json").read_bytes()))
    installs = {str(row["repo_id"]): row for row in sealed("install", "projects")}
    projects = {str(row["repo_id"]): row for row in sealed("downstream", "projects")}
    meta = {str(row["repo_id"]): row for row in sealed("repos", "repositories") if str(row.get("repo_id")) in used}
    profiles = {str(row["repo_id"]): row for row in sealed("profiles", "runtime_profiles")}
    scopes = {row["scope_id"]: row for row in lines(INPUTS / "source_scopes.jsonl")}

    chosen = json.loads((INPUTS.parent / "slice.json").read_bytes())  # wheels that hold a VF and their reverse dependents
    held: dict[str, set[str]] = {}
    flat, full, labels, functions = [], [], [], {}
    for query in sorted(queries, key=lambda row: (row["repo"].lower(), row["cve_id"], row["distribution"])):
        key, name = query["query_id"], canonicalize_name(query["distribution"])
        decision = json.loads((REVIEW / "queries" / key[:16] / "decision.json").read_bytes())
        if decision["query_id"] != key or decision["decision"] != frozen[key]:
            raise SystemExit(f"The decision of {key[:16]} differs from the frozen label")
        pair, weak = pairs[query["repo_id"], query["cve_id"], name], weakness[query["cve_id"], name]
        mapped = vf_sheet[query["cve_id"], name, query["artifact_sha256"]]
        anchors = [{field: row[field] for field in ("vf_id", "qualified_name", "file", "start_line", "end_line", "function_hash")}
                   for row in query["vf_anchors"]]
        base = {"query_id": key, "repo": query["repo"], "repo_id": query["repo_id"], "commit_sha": query["commit_sha"],
                "cve_id": query["cve_id"], "package": name, "version": query["version"],
                "artifact_sha256": query["artifact_sha256"]}
        path = decision["path"]
        if decision["decision"] == "REACHABLE":
            ends = [row["qualified_name"] for row in anchors if row["vf_id"] == decision["target_vf_id"]]
            starts_well = any(name == path[0] or name.endswith("." + path[0]) for name in query["entry_points"])
            sound = starts_well and path[-1:] == ends and len(decision["edges"]) == len(path) - 1
        else:
            sound = (not path and decision["frontier_complete"]
                     and set(decision["covered_vf_ids"]) == {row["vf_id"] for row in anchors})
        if not sound:
            raise SystemExit(f"The decision of {key[:16]} does not support its label")
        if path and query["repo"] not in held:
            held[query["repo"]] = set().union(*(
                wheel_files(ref["path"]) for ref in scopes[query["scope_id"]]["wheels"] if ref["sha256"] in chosen[query["repo"]]))
        used_files = {edge["file"].removeprefix("site/") for edge in decision["edges"] if edge["file"].startswith("site/")}
        flat.append(base | {
            "label": decision["decision"], "label_source": "agent", "human_reviewed": False,
            "dependency_type": query["dependency_type"], "dependency_depth": pair["depth"],
            "severity": weak["severity"], "weakness_group": weak["group"], "cwes": " ".join(weak["cwes"]),
            "vf_count": len(anchors), "entry_points": len(query["entry_points"]),
            "target_vf": next((row["qualified_name"] for row in anchors if row["vf_id"] == decision["target_vf_id"]), ""),
            "path_calls": len(path) - 1 if path else "",
            "implicit_calls": sum(edge["kind"] == "implicit" for edge in decision["edges"]) if path else "",
            "path_in_slice": used_files <= held[query["repo"]] if path else "",
            "vf_mapping": mapped["agent_decision"], "vf_concern": bool(decision.get("vf_concern")),
            "near_miss": bool(decision.get("if_entry")), "outside_scope_note": bool(decision.get("outside_scope_note")),
            "environment_incomplete": installs[query["repo_id"]]["status"] != "INSTALLED",
            "path_collision_scope": query["scope_id"] in collisions})
        full.append(base | {"scope_id": query["scope_id"], "dependency_type": query["dependency_type"], "vulnerable_functions": anchors})
        labels.append({"query_id": key, "label": decision["decision"], "label_source": "agent", "human_reviewed": False}
                      | {field: value for field, value in decision.items() if field not in {"query_id", "decision", "carried_from"}}
                      | {"carried_from_v15": "carried_from" in decision})
        for anchor in anchors:
            functions[query["cve_id"], name, query["artifact_sha256"], anchor["vf_id"]] = {
                "cve_id": query["cve_id"], "package": name, "version": query["version"],
                "artifact_sha256": query["artifact_sha256"]} | anchor | {
                "agent_decision": mapped["agent_decision"],
                "binding_used": bindings[query["cve_id"], name, query["artifact_sha256"]]["decision"],
                "agent_note": mapped["agent_note"], "annotation_concern": mapped["annotation_concern"], "human_reviewed": False}

    repositories, packages, missing, starts = [], [], [], []
    count = Counter(row["repo_id"] for row in queries)
    scope_of = {row["repo_id"]: scopes[row["scope_id"]] for row in queries}
    for repo in sorted(used, key=lambda repo: projects[repo]["repo"].lower()):
        project, info, install, profile, scope = projects[repo], meta[repo], installs[repo], profiles[repo], scope_of[repo]
        kinds = defaultdict(set)
        for item in [*profile["entry_point_scan"], *profile["package_entry_point_scan"]]:
            kinds[item["qualified_name"]].add(item["type"])
        repositories.append({
            "repo_id": repo, "repo": project["repo"], "url": f"https://github.com/{project['repo']}",
            "commit_sha": project["commit_sha"], "source_archive_sha256": project["source_archive"]["sha256"],
            "queries": count[repo], "frameworks": " ".join(project["web_frameworks"]), "mcp_server": project["mcp_server"],
            "mcp_transport": project["transport"] or "", "license": info["license"] or "", "stars": info["stars"],
            "python_bytes": info["python_bytes"], "application_ast_nodes": profile["app_size"]["ast_nodes"],
            "python_version": install["python"], "installed_packages": install["installed_packages"],
            "missing_packages": len(install["missing"]), "install_status": install["status"],
            "entry_points_application": len(scope["root_files"]), "entry_points_package": len(scope["package_roots"]),
            "path_collision": scope["scope_id"] in collisions, "scope_id": scope["scope_id"]})
        for row in profile["packages"]:
            artifact = row.get("artifact") or row.get("indexed_artifact") or {}
            packages.append({"repo_id": repo, "package": canonicalize_name(row["distribution"]), "version": row["version"],
                             "artifact_sha256": row.get("artifact_sha256", ""), "kind": artifact.get("kind", ""),
                             "filename": artifact.get("filename", ""), "url": artifact.get("url", ""),
                             "wheel_sha256": (row.get("wheel") or {}).get("sha256", ""),
                             "in_slice": (row.get("wheel") or {}).get("sha256") in chosen[project["repo"]],
                             "python_files": (row.get("size") or {}).get("python_files", ""),
                             "ast_nodes": (row.get("size") or {}).get("ast_nodes", ""), "status": row["status"]})
        for row in install["missing"]:
            missing.append({"repo_id": repo, "package": canonicalize_name(row["distribution"]), "version": row.get("version", ""),
                            "reason": row["reason"], "build": row.get("build", "")})
        roots = {*scope["root_files"], *scope["package_roots"]}
        if any(set(row["entry_points"]) != roots for row in queries if row["repo_id"] == repo):
            raise SystemExit(f"The queries of {project['repo']} use other entry points than its scope")
        for name in sorted(roots):
            owner = scope["package_roots"].get(name)
            starts.append({"repo_id": repo, "entry_point": name, "location": "package" if owner else "application",
                           "package": owner["distribution"] if owner else "",
                           "file": owner["file"] if owner else " ".join(scope["root_files"][name]),
                           "types": " ".join(sorted(kinds[name]))})
    cves = []
    for key in sorted({(row["cve_id"], canonicalize_name(row["distribution"])) for row in queries}):
        weak, mine = weakness[key], [row for row in flat if (row["cve_id"], row["package"]) == key]
        cves.append({"cve_id": key[0], "package": key[1], "published": sample[key]["published"], "severity": weak["severity"],
                     "weakness_group": weak["group"], "cwes": " ".join(weak["cwes"]),
                     "ghsa": " ".join(row["ghsa"] for row in weak["advisories"]), "package_type": sample[key]["package_type"],
                     "queries": len(mine), "repositories": len({row["repo_id"] for row in mine}),
                     "versions": len({row["version"] for row in mine}),
                     **{label.lower(): sum(row["label"] == label for row in mine) for label in LABELS}})
    tables = {"queries": flat, "repositories": repositories, "cves": cves,
              "vulnerable_functions": [functions[key] for key in sorted(functions)],
              "environment_packages": packages, "missing_packages": missing, "entry_points": starts,
              "excluded_queries": excluded}
    return tables, {"queries": full, "labels": labels}


def statistics(tables: dict, records: dict) -> dict:
    flat, repos, cves = tables["queries"], tables["repositories"], tables["cves"]
    repo_of = {row["repo_id"]: row for row in repos}

    def by(value, rows=flat) -> dict:
        found = defaultdict(Counter)
        for row in rows:
            keys = value(row)
            for key in keys if isinstance(keys, (list, set, tuple)) else [keys]:
                found[str(key)][row["label"]] += 1
        return {key: {"queries": sum(row.values()), **{label: row[label] for label in LABELS},
                      "reachable_share": round(row["REACHABLE"] / (row["REACHABLE"] + row["UNREACHABLE_IN_SCOPE"]), 4)}
                for key, row in sorted(found.items(), key=lambda item: -sum(item[1].values()))}

    def band(value, edges) -> str:
        low = 1
        for edge in edges:
            if value <= edge:
                return f"{low}-{edge}" if low != edge else str(edge)
            low = edge + 1
        return f">{edges[-1]}"

    label_of = {row["query_id"]: row["label"] for row in flat}
    positives = [row for row in records["labels"] if row["label"] == "REACHABLE"]
    crossed, between, starts_at = Counter(), Counter(), Counter()
    for row in positives:
        folders = {top(edge["file"]) for edge in row["edges"] if edge["file"].startswith("site/")}
        crossed[len(folders)] += 1
        starts_at["application" if row["edges"] and row["edges"][0]["file"].startswith("app/") else
                  "package" if row["edges"] else "entry point is the VF"] += 1
        for folder in sorted(folders):
            between[folder] += 1
    per_repo, per_cve = defaultdict(set), defaultdict(set)
    for row in flat:
        per_repo[row["repo_id"]].add(row["label"])
        per_cve[row["cve_id"], row["package"]].add(row["label"])
    kinds = Counter(edge["kind"] for row in positives for edge in row["edges"])
    return {
        "counts": {"queries": len(flat), "repositories": len(repos), "cves": len({row["cve_id"] for row in cves}),
                   "cve_package_pairs": len(cves), "packages": len({row["package"] for row in flat}),
                   "package_versions": len({(row["package"], row["version"]) for row in flat}),
                   "vulnerable_artifacts": len({row["artifact_sha256"] for row in flat}),
                   "vulnerable_function_bindings": len(tables["vulnerable_functions"]),
                   "distinct_function_names": len({(row["package"], row["qualified_name"]) for row in tables["vulnerable_functions"]}),
                   "entry_points": len(tables["entry_points"]), "environment_package_rows": len(tables["environment_packages"]),
                   "environment_distinct_packages": len({row["package"] for row in tables["environment_packages"]}),
                   "environment_distinct_wheels": len({row["wheel_sha256"] for row in tables["environment_packages"] if row["wheel_sha256"]})},
        "labels": dict(Counter(label_of.values())),
        "excluded": dict(Counter(row["reason_code"] for row in tables["excluded_queries"])),
        "by": {"dependency_type": by(lambda row: row["dependency_type"]),
               "dependency_depth": by(lambda row: row["dependency_depth"] or "unknown"),
               "severity": by(lambda row: row["severity"]), "weakness_group": by(lambda row: row["weakness_group"]),
               "package": by(lambda row: row["package"]),
               "framework": by(lambda row: repo_of[row["repo_id"]]["frameworks"].split() or ["none"]),
               "mcp_server": by(lambda row: repo_of[row["repo_id"]]["mcp_server"]),
               "cve_year": by(lambda row: row["cve_id"].split("-")[1]),
               "vf_count": by(lambda row: band(row["vf_count"], (1, 2, 5, 10))),
               "entry_points": by(lambda row: band(row["entry_points"], (5, 20, 50, 100, 300))),
               "environment_incomplete": by(lambda row: row["environment_incomplete"]),
               "path_collision_scope": by(lambda row: row["path_collision_scope"])},
        "cves": {field: {value: {"cves": len(rows), "with_reachable": sum(row["reachable"] > 0 for row in rows)}
                         for value, rows in sorted(groups.items(), key=lambda item: -len(item[1]))}
                 for field in ("severity", "weakness_group", "package_type")
                 for groups in [{name: [row for row in cves if row[field] == name] for name in sorted({row[field] for row in cves})}]},
        "concentration": {"queries_per_repository": spread([row["queries"] for row in repos]),
                          "queries_per_cve": spread([row["queries"] for row in cves]),
                          "top10_repository_share": round(sum(sorted((row["queries"] for row in repos), reverse=True)[:10]) / len(flat), 4),
                          "repositories_with_one_query": sum(row["queries"] == 1 for row in repos),
                          "repositories_with_reachable": sum("REACHABLE" in row for row in per_repo.values()),
                          "repositories_mixed": sum({"REACHABLE", "UNREACHABLE_IN_SCOPE"} <= row for row in per_repo.values()),
                          "cve_packages_with_reachable": sum("REACHABLE" in row for row in per_cve.values()),
                          "cve_packages_mixed": sum({"REACHABLE", "UNREACHABLE_IN_SCOPE"} <= row for row in per_cve.values())},
        "repositories": {"stars": spread([row["stars"] for row in repos]), "python_bytes": spread([row["python_bytes"] for row in repos]),
                         "ast_nodes": spread([row["application_ast_nodes"] for row in repos]),
                         "installed_packages": spread([row["installed_packages"] for row in repos]),
                         "entry_points": spread([row["entry_points_application"] + row["entry_points_package"] for row in repos]),
                         "slice_packages": spread(list(Counter(row["repo_id"] for row in tables["environment_packages"] if row["in_slice"]).values())),
                         "with_package_entry_points": sum(row["entry_points_package"] > 0 for row in repos),
                         "python_version": dict(Counter(row["python_version"] for row in repos).most_common()),
                         "install_status": dict(Counter(row["install_status"] for row in repos)),
                         "frameworks": dict(Counter(name for row in repos for name in row["frameworks"].split()).most_common()),
                         "mcp_servers": sum(row["mcp_server"] for row in repos),
                         "licenses": dict(Counter(row["license"] or "none" for row in repos).most_common()),
                         "missing_reasons": dict(Counter(row["reason"] for row in tables["missing_packages"]).most_common())},
        "entry_points": {"location": dict(Counter(row["location"] for row in tables["entry_points"])),
                         "types": dict(Counter(kind for row in tables["entry_points"] for kind in row["types"].split()).most_common()),
                         "package_owner": dict(Counter(row["package"] for row in tables["entry_points"] if row["package"]).most_common(10))},
        "vulnerable_functions": {"per_query": spread([row["vf_count"] for row in flat]),
                                 "lines": spread([row["end_line"] - row["start_line"] + 1 for row in tables["vulnerable_functions"]]),
                                 "agent_decision_by_query": dict(Counter(row["vf_mapping"] for row in flat)),
                                 "releases": dict(Counter({(row["cve_id"], row["artifact_sha256"], row["package"]): row["agent_decision"]
                                                           for row in tables["vulnerable_functions"]}.values()))},
        "paths": {"calls": spread([len(row["path"]) - 1 for row in positives]),
                  "calls_histogram": dict(sorted(Counter(len(row["path"]) - 1 for row in positives).items())),
                  "edge_kinds": dict(kinds), "with_implicit": sum(any(edge["kind"] == "implicit" for edge in row["edges"]) for row in positives),
                  "package_folders_crossed": dict(sorted(crossed.items())), "first_call_in": dict(starts_at),
                  "in_slice": dict(Counter(str(row["path_in_slice"]) for row in flat if row["label"] == "REACHABLE")),
                  "top_folders": dict(between.most_common(15))},
        "review_flags": {"near_miss": sum(row["near_miss"] for row in flat), "vf_concern": sum(row["vf_concern"] for row in flat),
                         "outside_scope_note": sum(row["outside_scope_note"] for row in flat),
                         "vf_unsure": sum(row["vf_mapping"] == "UNSURE" for row in flat),
                         "carried_from_v15": sum(row["carried_from_v15"] for row in records["labels"]),
                         "near_miss_kinds": dict(Counter(item["kind"] for row in records["labels"] for item in row.get("if_entry") or []))},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--readme", type=Path, help="data card to put in the folder")
    parser.add_argument("--report", type=Path, help="construction report to put in the folder")
    parser.add_argument("--zip", type=Path)
    args = parser.parse_args()
    if args.out.exists() and any(args.out.iterdir()):
        raise SystemExit(f"{args.out} is not empty")
    tables, records = collect()
    args.out.mkdir(parents=True, exist_ok=True)
    for name, rows in tables.items():
        with (args.out / f"{name}.csv").open("w", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator="\n")
            writer.writeheader()
            writer.writerows(rows)
    for name, rows in records.items():
        (args.out / f"{name}.jsonl").write_text(
            "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf-8", newline="\n")
    (args.out / "statistics.json").write_text(
        json.dumps(statistics(tables, records), indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    for source, name in ((args.readme, "README.md"), (args.report, "CONSTRUCTION_REPORT_VI.md"),
                         (HERE / "DATASET_V16_PROTOCOL_VI.md", "PROTOCOL_VI.md"),
                         (HERE / "DATASET_V16_STEPS_VI.md", "STEPS_VI.md"),
                         (HERE / "path_review/AGENT.md", "guidelines/path-labels.md"),
                         (HERE / "vf_review/AGENT.md", "guidelines/vulnerable-functions.md"),
                         (HERE.parent / "protocol/entrypoint-policy.md", "guidelines/entry-points.md"),
                         (RUNS / "protocol-v16.json", "protocol.json")):
        if source:
            (args.out / name).parent.mkdir(exist_ok=True)
            (args.out / name).write_bytes(source.read_bytes())
    files = sorted(path for path in args.out.rglob("*") if path.is_file())
    (args.out / "SHA256SUMS").write_text(
        "".join(f"{sha(path)}  {path.relative_to(args.out).as_posix()}\n" for path in files), encoding="utf-8", newline="\n")
    print({name: len(rows) for name, rows in (tables | {f"{name}.jsonl": rows for name, rows in records.items()}).items()})
    if args.zip:
        with ZipFile(args.zip, "x", ZIP_DEFLATED, compresslevel=9) as archive:
            for path in [*files, args.out / "SHA256SUMS"]:  # fixed dates, so the same data gives the same archive
                item = ZipInfo(f"{args.zip.stem}/{path.relative_to(args.out).as_posix()}", (2026, 12, 14, 0, 0, 0))
                item.compress_type = ZIP_DEFLATED
                archive.writestr(item, path.read_bytes())
        print(args.zip, args.zip.stat().st_size, sha(args.zip))


if __name__ == "__main__":
    main()
