"""Compare native reports on a single pinned cohort and the frozen PyPI CVE frame."""
import argparse
import csv
import gzip
import hashlib
import itertools
import json
import re
from collections import Counter, defaultdict
from pathlib import Path, PurePosixPath

import ijson
from packaging.utils import canonicalize_name, canonicalize_version

import sys; sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src")); from pyshare import paths  # noqa: E702
ROOT = paths.SCA_FOUR  # the scan folder in data/
PRIOR = paths.SCA / "scans/projects"
FRAME = paths.WORKSPACE  # steps 1 and 2 of the benchmark
TOOLS = ("osv", "pip-audit", "semgrep", "snyk")
PYTHON_MANAGERS = {"pip", "pipenv", "poetry", "uv", "python"}
ECOSYSTEM = {**dict.fromkeys(PYTHON_MANAGERS|{"pypi"},"PyPI"),
             **dict.fromkeys(("npm","pnpm","yarn"),"npm"), "cargo":"crates.io",
             "rubygems":"RubyGems","gem":"RubyGems","bundler":"RubyGems",
             "maven":"Maven","gradle":"Maven","pub":"Pub","golang":"Go","gomodules":"Go",
             "go":"Go","composer":"Packagist","nuget":"NuGet"}
ID = re.compile(r"CVE-\d{4}-\d{4,}|GHSA-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}", re.I)


def read_json(path):
    if path.suffix == ".gz":
        with gzip.open(path, "rb") as stream:
            return json.load(stream)
    return json.loads(path.read_bytes())


def stage_rows(stage, name):
    ref = read_json(FRAME / stage / "manifest.json")["outputs"][name]
    raw = (FRAME / ref["path"]).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == ref["sha256"]
    return list(map(json.loads, raw.splitlines()))


def study_aliases():
    aliases = defaultdict(set)
    for row in stage_rows("cve_sample", "sample.jsonl"):
        aliases[canonicalize_name(row["distribution"]), row["cve_id"].upper()].add(row["cve_id"])
    for row in stage_rows("cves", "cve_scope.jsonl"):
        name = canonicalize_name(row["distribution"])
        cve = row["cve_id"]
        if (name, cve) in aliases:
            for claim in row["claims"]:
                aliases[name, claim["ghsa"].upper()].add(cve)
    return aliases


def match(alerts, aliases, rid, name, version, ids):
    if not name or not version:
        return
    name = canonicalize_name(name)
    version = canonicalize_version(version)
    for key in ID.findall(json.dumps(ids)):
        alerts.update((rid, name, version, cve) for cve in aliases.get((name, key.upper()), ()))


def baseline(rows, alerts, aliases):
    for path in sorted((PRIOR / "osv").glob("*.json.gz")):
        assert path.with_name(path.name.split(".")[0]+".exitcode").read_text().strip() in {"0","1"}
        with gzip.open(path) as stream:
            for source in ijson.items(stream, "results.item"):
                rid = PurePosixPath(source["source"]["path"]).parts[3]
                for item in source["packages"]:
                    dep = item["package"]
                    if dep.get("ecosystem") != "PyPI":
                        continue
                    rows[rid]["osv_python"] = True
                    for vuln in item.get("vulnerabilities", []):
                        match(alerts["osv"], aliases, rid, dep["name"], dep.get("version"),
                              [vuln["id"], vuln.get("aliases", [])])
    lookup = {}
    for path in sorted((PRIOR / "pip-input").glob("*.txt")):
        versions = dict(line.split("==") for line in path.read_text().splitlines())
        dependencies = read_json(PRIOR / "pip" / (path.stem+".json"))["dependencies"]
        assert len(versions) == len(dependencies)
        for dep in dependencies:
            name = canonicalize_name(dep["name"])
            lookup[name, versions[name]] = dep
    for row in read_json(PRIOR / "python-inputs.json"):
        rid = row["repo_id"]
        for name, version in row["pins"]:
            dep = lookup[name, version]
            if dep.get("skip_reason"):
                continue
            rows[rid]["pip-audit_python"] = True
            for vuln in dep.get("vulns", []):
                match(alerts["pip-audit"], aliases, rid, name, version, [vuln["id"], vuln.get("aliases", [])])
    old = read_json(PRIOR / "summary.json")["all"]
    assert len(alerts["osv"]) == old["osv_study"]
    assert len(alerts["pip-audit"]) == old["pip_study"]
    assert len(alerts["osv"] & alerts["pip-audit"]) == old["study_alerts_in_both"]


def semgrep(report, row, alerts, aliases):
    subprojects = report.get("subprojects", [])
    resolved = [p["resolved_stats"] for p in subprojects if p.get("resolved") and p.get("resolved_stats")]
    ecosystems = {p["ecosystem"].lower() for p in resolved if p.get("ecosystem") and p.get("dependency_count",0)>0}
    row["semgrep_unresolved"] = sum(not p.get("resolved") for p in subprojects)
    row["semgrep_diagnostics"] = len(report.get("errors", []))
    row["semgrep_python"] = any(p.get("ecosystem") == "pypi" and p.get("dependency_count", 0) > 0
                                for p in resolved)
    positive, checked, all_findings = set(), set(), set()
    for finding in report.get("results", []):
        extra = finding.get("extra", {})
        dep = extra.get("sca_info", {}).get("dependency_match", {}).get("found_dependency", {})
        if dep.get("ecosystem"):
            ecosystems.add(str(dep["ecosystem"]).lower())
        if str(dep.get("ecosystem", "")).lower() != "pypi":
            continue
        row["semgrep_python"] = True
        metadata = extra.get("metadata", {})
        matches = set()
        match(matches, aliases, row["repo_id"], dep.get("package"), dep.get("version"),
              [metadata.get(k) for k in ("cve", "ghsa", "sca-vuln-database-identifier")])
        all_findings.update(matches)
        info = extra["sca_info"]
        if info.get("reachability_rule") is True:
            checked.update(matches)
            if info.get("reachable") is True:
                positive.update(matches)
    alerts.update(all_findings)
    row["semgrep_rule_positive"] = len(positive)
    row["semgrep_rule_without_positive"] = len(checked-positive)
    row["semgrep_no_reachability_rule"] = len(all_findings-checked)
    row["semgrep_has_components"] = any(p.get("dependency_count", 0) > 0 for p in resolved) or row["semgrep_python"]
    row["semgrep_ecosystems"] = "|".join(sorted({ECOSYSTEM.get(e,e) for e in ecosystems}))


def snyk(report, row, alerts, aliases):
    projects = report if isinstance(report, list) else [report]
    ecosystems = set()
    row["snyk_reported_targets"] = sum("vulnerabilities" in p for p in projects)
    row["snyk_target_errors"] = sum("error" in p for p in projects)
    for project in projects:
        if project.get("error") or "vulnerabilities" not in project:
            continue
        has_deps = bool(project.get("dependencyCount") or project["vulnerabilities"])
        if has_deps and project.get("packageManager"):
            manager = project["packageManager"].lower()
            ecosystems.add(ECOSYSTEM.get(manager,manager))
        row["snyk_has_components"] |= has_deps
        if str(project.get("packageManager", "")).lower() not in PYTHON_MANAGERS:
            continue
        row["snyk_python"] |= has_deps
        for vuln in project["vulnerabilities"]:
            ids = vuln.get("identifiers", {})
            match(alerts, aliases, row["repo_id"], vuln.get("packageName") or vuln.get("name"),
                  vuln.get("version"), [ids.get("CVE", []), ids.get("GHSA", [])])
    row["snyk_ecosystems"] = "|".join(sorted(ecosystems))


def scope_stats(ids, alerts, rows):
    eligible = {k:{rid for rid in ids if rows[rid][k+"_python"]} for k in TOOLS}
    subsets = {k:{v for v in values if v[0] in ids} for k, values in alerts.items()}
    pairs = {}
    for a,b in itertools.combinations(TOOLS, 2):
        left,right = subsets[a],subsets[b]
        pairs[a+" / "+b] = dict(shared=len(left & right), only_left=len(left-right),
                                only_right=len(right-left), python_both=len(eligible[a] & eligible[b]))
    return dict(repos=len(ids), tools={
        k:dict(python_repos=len(eligible[k]), study_alerts=len(values),
               affected_repos=len({v[0] for v in values}), unique_cves=len({v[-1] for v in values}),
               exclusive=len(values-set().union(*(subsets[j] for j in TOOLS if j!=k))))
        for k,values in subsets.items()}, pairs=pairs, union=len(set.union(*subsets.values())),
        intersection=len(set.intersection(*subsets.values())))


def write_csv(path, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)


def main(partial=False):
    assert (ROOT/"cohort.json").read_bytes() == (PRIOR/"cohort.json").read_bytes()
    cohort = read_json(ROOT/"cohort.json")
    receipts = {s["repo_id"]: s["sha256"] for s in read_json(ROOT/"source-receipts.json")}
    assert len(cohort) == len(receipts) == 376
    aliases = study_aliases()
    alerts = {k:set() for k in TOOLS}
    rows = {}
    for repo in cohort:
        rid = repo["repo_id"]
        assert receipts[rid] == repo["source_archive"]["sha256"]
        rows[rid] = dict(repo_id=rid, repo=repo["repo"], commit=repo["commit_sha"], cohort=repo["cohort"],
                         **{k+"_python":False for k in TOOLS},
                         semgrep_has_components=False,snyk_has_components=False,
                         semgrep_unresolved="",semgrep_diagnostics="",snyk_target_errors="",snyk_reported_targets="",
                         semgrep_rule_positive="",semgrep_rule_without_positive="",semgrep_no_reachability_rule="",
                         semgrep_retry_exit="",semgrep_primary_exit="",semgrep_ecosystems="",snyk_ecosystems="")
    baseline(rows, alerts, aliases)
    for name, parser in (("semgrep", semgrep), ("snyk", snyk)):
        for rid, row in rows.items():
            status = ROOT/name/(rid+".status.json")
            row[name+"_exit"] = ""
            row[name+"_seconds"] = ""
            if not status.is_file():
                if not partial:
                    raise RuntimeError(f"Pending {name}: {rid}")
                row[name+"_status"] = "pending"
                continue
            receipt = read_json(status)
            assert receipt["commit"] == row["commit"]
            rc = receipt["exitcode"]
            directory = ROOT/name
            if name=="semgrep":
                row["semgrep_primary_exit"] = rc
                redo_path = ROOT/"semgrep-retry"/(rid+".status.json")
                if rc not in (0,1) and redo_path.is_file():
                    redo = read_json(redo_path)
                    assert redo["commit"] == row["commit"]
                    row["semgrep_retry_exit"] = redo["exitcode"]
                    if redo["exitcode"] in (0,1):
                        receipt, rc, directory = redo, redo["exitcode"], redo_path.parent
            row[name+"_exit"] = rc
            row[name+"_seconds"] = receipt["seconds"]
            path = directory/(rid+".json.gz")
            try:
                data = read_json(path)
            except (FileNotFoundError, ValueError, EOFError):
                row[name+"_status"] = "no_valid_report"
                continue
            parser(data, row, alerts[name], aliases)
            if row[name+"_python"]:
                state = "python_components"
            elif row[name+"_has_components"]:
                state = "other_components"
            elif name == "snyk" and rc == 3:
                state = "no_supported_manifest"
            elif rc not in (0, 1):
                state = "scan_error"
            else:
                state = "no_reported_components"
            row[name+"_status"] = state
    before = set(alerts["snyk"])
    exported = set()
    exported_repos = set()
    for rid,row in rows.items():
        path = ROOT/"snyk-retry"/(rid+".status.json")
        row.update(snyk_primary_status=row["snyk_status"], snyk_retry_done=path.is_file(),
                   snyk_original_retry_targets=0, snyk_original_retry_valid=0,
                   snyk_uv_export_targets=0, snyk_uv_export_python=False, snyk_uv_export_study="")
        if not path.is_file():
            if not partial:
                raise RuntimeError(f"Pending Python manifest retry: {rid}")
            continue
        native_retry, uv_retry = set(), set()
        receipt = read_json(path)
        assert receipt["commit"] == row["commit"]
        for target in receipt["targets"]:
            converted = target["kind"]=="uv_export"
            counter = "snyk_uv_export_targets" if converted else "snyk_original_retry_targets"
            row[counter] += 1
            if not target.get("output"):
                continue
            try:
                doc = read_json(path.parent/target["output"])
            except (ValueError,EOFError,OSError):
                continue
            fields = dict(repo_id=rid, snyk_has_components=False, snyk_python=False)
            observed = set()
            snyk(doc,fields,observed,aliases)
            if not fields["snyk_python"]:
                continue
            if converted:
                pins = {(canonicalize_name(n),canonicalize_version(v)) for n,v in
                        (s.split("==",1) for s in target["pins"])}
                uv_retry.update(v for v in observed if v[1:3] in pins)
                row["snyk_uv_export_python"] = True
                exported_repos.add(rid)
            else:
                native_retry.update(observed)
                row.update(snyk_python=True,snyk_has_components=True,snyk_status="python_components")
                row["snyk_ecosystems"] = "|".join(sorted(set(filter(None,row["snyk_ecosystems"].split("|")))|{"PyPI"}))
                row["snyk_original_retry_valid"] += 1
        alerts["snyk"].update(native_retry)
        exported.update(uv_retry)
        if row["snyk_uv_export_python"]:
            row["snyk_uv_export_study"] = len(uv_retry)
    for name in TOOLS:
        counts = Counter(v[0] for v in alerts[name])
        for rid, row in rows.items():
            row[name+"_study"] = counts[rid] if row[name+"_python"] else ""
    common = {rid for rid,row in rows.items() if all(row[k+"_python"] for k in TOOLS)}
    scopes = {"all":set(rows),"common_python":common}
    for label in ("cve_discovery","dev"):
        scopes[label] = {rid for rid, row in rows.items() if row["cohort"] == label}
    summary = {k:scope_stats(ids, alerts, rows) for k,ids in scopes.items()}
    coverage = {"osv":{k:v["repos"] for k,v in read_json(PRIOR/"summary.json")["ecosystems"].items()},
                "pip-audit":{"PyPI":summary["all"]["tools"]["pip-audit"]["python_repos"]}}
    for k in ("semgrep","snyk"):
        coverage[k] = dict(Counter(e for row in rows.values() for e in row[k+"_ecosystems"].split("|") if e))
        assert coverage[k].get("PyPI",0)==summary["all"]["tools"][k]["python_repos"]
    summary["ecosystem_repos"] = coverage
    combined_rows = {rid:row|{"snyk_python":row["snyk_python"] or rid in exported_repos}
                     for rid,row in rows.items()}
    combined_common = {rid for rid,row in combined_rows.items() if all(row[k+"_python"] for k in TOOLS)}
    combined_alerts = alerts|{"snyk":alerts["snyk"]|exported}
    summary["with_uv_export"] = {k:scope_stats(ids,combined_alerts,combined_rows) for k,ids in
                                 {"all":set(rows),"common_python":combined_common}.items()}
    summary["status"] = {k:dict(Counter(r[k+"_status"] for r in rows.values())) for k in ("snyk","semgrep")}
    summary["diagnostics"] = dict(semgrep_repos_with_diagnostics=sum(bool(r["semgrep_diagnostics"]) for r in rows.values()),
              semgrep_repos_with_unresolved=sum(bool(r["semgrep_unresolved"]) for r in rows.values()),
              semgrep_retries=sum(r["semgrep_retry_exit"]!="" for r in rows.values()),
              semgrep_recovered=sum(r["semgrep_retry_exit"] in (0,1) for r in rows.values()),
              snyk_repos_with_target_errors=sum(bool(r["snyk_target_errors"]) for r in rows.values()))
    summary["semgrep_reachability"] = {k:sum(int(r[k] or 0) for r in rows.values()) for k in
        ("semgrep_rule_positive","semgrep_rule_without_positive","semgrep_no_reachability_rule")}
    assert sum(summary["semgrep_reachability"].values()) == len(alerts["semgrep"])
    summary["completed_attempts"] = {k:sum(r[k+"_status"]!="pending" for r in rows.values()) for k in ("snyk","semgrep")}
    summary["retry"] = dict(processed_repos=sum(r["snyk_retry_done"] for r in rows.values()),
            native_targets=sum(r["snyk_original_retry_targets"] for r in rows.values()),
            native_targets_with_python=sum(r["snyk_original_retry_valid"] for r in rows.values()),
            original_all_projects_alerts=len(before), native_added=len(alerts["snyk"]-before),
            uv_targets=sum(r["snyk_uv_export_targets"] for r in rows.values()), uv_repos=len(exported_repos),
            uv_alerts=len(exported), uv_added=len(exported-alerts["snyk"]),
            native_or_uv_repos=len(exported_repos|{rid for rid,r in rows.items() if r["snyk_python"]}),
            native_or_uv_alerts=len(exported|alerts["snyk"]))
    summary["complete"] = (all(n == len(rows) for n in summary["completed_attempts"].values())
                           and summary["retry"]["processed_repos"]==len(rows)
                           and all(r["semgrep_primary_exit"] in (0,1) or r["semgrep_retry_exit"]!=""
                                   for r in rows.values()))
    if partial:
        print(json.dumps(summary["completed_attempts"]))
    else:
        print(json.dumps(summary["all"], indent=2))
    write_csv(ROOT/"projects.tmp", list(rows.values()))
    (ROOT/"projects.tmp").replace(ROOT/"projects.csv")
    (ROOT/"summary.tmp").write_text(json.dumps(summary, indent=2)+"\n", encoding="utf-8")
    (ROOT/"summary.tmp").replace(ROOT/"summary.json")


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--partial", action="store_true")
    main(cli.parse_args().partial)
