"""Aggregate the four SCA scanners into one version-based baseline, per reachability query.

Reads the finished scans of sca-coverage-v15 (the same pinned packages for every tool); runs no scanner.
A query is alerted when a tool reports its CVE (or a verified alias) for its repository, distribution and version.

    python tools/sca_baseline.py --labels v16 --out <folder>
"""
import argparse
from collections import Counter, defaultdict
import csv
import gzip
import hashlib
import json
from pathlib import Path, PurePosixPath
import re

from packaging.utils import canonicalize_name, canonicalize_version

RUNS = Path(__file__).resolve().parents[1] / "artifacts" / "pipeline_runs"
SCAN = RUNS / "sca-coverage-v15"
TOOLS = ("osv", "pip-audit", "semgrep", "snyk")
QUERIES = {"v15": RUNS / "evaluation-v15-20261214/inputs/queries.jsonl",
           "v16": RUNS / "path-review-v16/queries-frozen/queries.jsonl"}
LABELS = {"v15": RUNS / "evaluation-v15-20261214/inputs/labels.json",
          "v16": RUNS / "path-review-v16/path-review-sheet.csv"}
ID = re.compile(r"CVE-\d{4}-\d{4,}|GHSA(?:-[A-Z0-9]{4}){3}", re.I)


def read(path: Path):
    return json.loads(gzip.decompress(path.read_bytes()) if path.suffix == ".gz" else path.read_bytes())


def lines(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def sealed(name: str) -> list[dict]:
    stage, _, output = name.partition("/")
    ref = read(RUNS / "reachability-v15" / stage / "manifest.json")["outputs"][output]
    path = RUNS / "reachability-v15" / ref["path"]
    if hashlib.sha256(path.read_bytes()).hexdigest() != ref["sha256"]:
        raise SystemExit(f"{path} differs from its manifest")
    return lines(path)


def study_aliases() -> dict[tuple[str, str], set[str]]:
    aliases = defaultdict(set)
    for row in sealed("cve_sample/sample.jsonl"):
        aliases[canonicalize_name(row["distribution"]), row["cve_id"].upper()].add(row["cve_id"])
    for row in sealed("cves/cve_scope.jsonl"):
        name = canonicalize_name(row["distribution"])
        if (name, row["cve_id"]) in aliases:
            for claim in row["claims"]:
                aliases[name, claim["ghsa"].upper()].add(row["cve_id"])
    return aliases


def pin(name: str, version: str) -> tuple[str, str]:
    return canonicalize_name(name), canonicalize_version(version)


def scans() -> tuple[dict[str, set], dict[str, set]]:
    """Alerts (repo, name, version, CVE) and scanned packages (repo, name, version) of each tool."""
    aliases = study_aliases()
    alerts, scanned = ({tool: set() for tool in TOOLS} for _ in range(2))

    def add(tool, repo, name, version, ids):
        name, version = pin(name, version)
        for found in ID.findall(json.dumps(ids)):
            alerts[tool].update((repo, name, version, cve) for cve in aliases.get((name, found.upper()), ()))

    def raw(tool, key):
        folder = SCAN / "raw" / tool
        code = int((folder / f"{key}.exit").read_text()) if tool == "osv" else read(folder / f"{key}.status.json")["exit"]
        if code not in (0, 1):
            raise SystemExit(f"{tool} {key} ended with {code}")
        return read(folder / f"{key}.json.gz")

    def owner(path):  # .../r<repo id>/v<layer>/requirements.txt
        return PurePosixPath(path).parts[-3].removeprefix("r")

    manifest = read(SCAN / "manifest.json")
    for row in manifest:
        repo = row["repo_id"]
        given = {(repo, *pin(part["name"], part["version"])) for part in read(SCAN / "sbom" / f"{repo}.cdx.json")["components"]}
        for tool in ("osv", "semgrep", "snyk"):  # measure.py of the scan verified that these read every package
            scanned[tool] |= given
        for layer in range(row["layers"]):
            for part in raw("pip-audit", f"r{repo}-v{layer:03}")["dependencies"]:
                if part.get("skip_reason"):
                    continue
                scanned["pip-audit"].add((repo, *pin(part["name"], part["version"])))
                for issue in part["vulns"]:
                    add("pip-audit", repo, part["name"], part["version"], [issue["id"], issue.get("aliases")])
        for issue in raw("snyk", repo)["vulnerabilities"]:
            ids = issue.get("identifiers", {})
            add("snyk", repo, issue["packageName"], issue["version"], [ids.get("CVE"), ids.get("GHSA")])
    for group in sorted({row["group"] for row in manifest}):
        for source in raw("osv", group).get("results", []):
            for part in source["packages"]:
                for issue in part.get("vulnerabilities", []):
                    add("osv", owner(source["source"]["path"]), part["package"]["name"], part["package"]["version"],
                        [issue["id"], issue.get("aliases")])
        for match in raw("semgrep", group)["results"]:
            part = match["extra"].get("sca_info", {}).get("dependency_match", {}).get("found_dependency", {})
            if str(part.get("ecosystem", "")).lower() == "pypi":
                meta = match["extra"]["metadata"]
                add("semgrep", owner(part.get("lockfile_path") or match["path"]), part["package"], part["version"],
                    [meta.get("cve"), meta.get("ghsa"), meta.get("sca-vuln-database-identifier")])
    return alerts, scanned


def labels(version: str) -> dict[str, str]:
    path = LABELS[version]
    if path.suffix == ".json":
        return {row["query_id"]: row["decision"] for row in read(path)}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        return {row["query_id"]: row["decision"] or row["agent_decision"] for row in csv.DictReader(stream)}


def rate(rows: list[dict], alerted) -> dict:
    """Alerted queries against the path labels; UNKNOWN labels are left out of the rates."""
    hits = Counter(row["label"] for row in rows if alerted(row))
    positives = sum(row["label"] == "REACHABLE" for row in rows)
    tp, fp = hits["REACHABLE"], hits["UNREACHABLE_IN_SCOPE"]
    return {"alerts": sum(hits.values()), "reachable": tp, "unreachable": fp, "unknown": hits["UNKNOWN"],
            "missed_reachable": positives - tp, "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / positives, "f1": 2 * tp / (tp + fp + positives)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--labels", choices=tuple(QUERIES), default="v16")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    alerts, scanned = scans()
    truth = labels(args.labels)
    commits = {row["repo_id"]: row["commit"] for row in read(SCAN / "manifest.json")}
    rows = []
    for query in lines(QUERIES[args.labels]):
        if query["status"] != "READY_FOR_REVIEW":
            continue
        if commits.get(query["repo_id"]) != query["commit_sha"]:
            raise SystemExit(f"{query['repo']} was scanned at another commit")
        package = (query["repo_id"], *pin(query["distribution"], query["version"]))
        answers = {tool: "ALERT" if (*package, query["cve_id"]) in alerts[tool] else
                   "NO_ALERT" if package in scanned[tool] else "NOT_SCANNED" for tool in TOOLS}
        rows.append({key: query[key] for key in ("query_id", "repo", "cve_id", "distribution", "version")} | answers
                    | {"tools_alerting": sum(value == "ALERT" for value in answers.values()),
                       "label": truth[query["query_id"]]})
    if {row["query_id"] for row in rows} != set(truth):
        raise SystemExit("The labels do not cover the queries")
    summary = {"labels": args.labels, "queries": len(rows), "label_counts": dict(Counter(row["label"] for row in rows)),
               "tools": {tool: rate(rows, lambda row: row[tool] == "ALERT")
                         | {"not_scanned": sum(row[tool] == "NOT_SCANNED" for row in rows)} for tool in TOOLS},
               "at_least": {str(n): rate(rows, lambda row: row["tools_alerting"] >= n) for n in range(1, 5)},
               "tools_alerting": dict(sorted(Counter(row["tools_alerting"] for row in rows).items())),
               "inputs": {path.relative_to(RUNS).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
                          for path in (QUERIES[args.labels], LABELS[args.labels], SCAN / "summary.json")}}
    args.out.mkdir(parents=True, exist_ok=True)
    with (args.out / "query_alerts.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    (args.out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
