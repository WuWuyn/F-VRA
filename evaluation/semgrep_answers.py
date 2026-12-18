"""Turn the stored Semgrep Supply Chain reports into one answer per query.

  python evaluation/semgrep_answers.py

Semgrep is not run again. Its reachability rules look for a risky use of the package in
the application's own code, not for a call path to the vulnerable function, so its row is
reported apart from the call-graph tools.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import csv
import sys

from packaging.utils import canonicalize_name, canonicalize_version

import build_store as build
from pyshare import paths

OUT = build.DATA["out"]
SCAN = paths.SCA_FOUR
SCRIPTS = paths.REPO / "evaluation/sca_scans/four"  # compare.py of the scan, kept with the code


def main() -> None:
    sys.path.insert(0, str(SCRIPTS))
    import compare as sca

    aliases = sca.study_aliases()
    with (SCAN / "projects.csv").open(encoding="utf-8-sig", newline="") as stream:
        rows = {row["repo_id"]: row for row in csv.DictReader(stream)}
    by_repo = defaultdict(list)
    for query in build.lines(OUT / "inputs/queries.jsonl"):
        if query["status"] == "READY_FOR_REVIEW":
            by_repo[query["repo_id"], query["repo"]].append(query)
    counts = Counter()
    for (repo_id, repo), queries in by_repo.items():
        folder = "semgrep-retry" if rows[repo_id]["semgrep_retry_exit"] in {"0", "1"} else "semgrep"
        path = SCAN / folder / f"{repo_id}.json.gz"
        try:
            report = sca.read_json(path)
        except (OSError, EOFError, ValueError):
            report = None
        found = {"reported": set(), "checked": set(), "positive": set()}
        for finding in (report or {}).get("results", []):
            extra = finding.get("extra", {})
            info = extra.get("sca_info", {})
            dependency = info.get("dependency_match", {}).get("found_dependency", {})
            if str(dependency.get("ecosystem", "")).lower() != "pypi":
                continue
            metadata, keys = extra.get("metadata", {}), set()
            sca.match(keys, aliases, repo_id, dependency.get("package"), dependency.get("version"),
                      [metadata.get(key) for key in ("cve", "ghsa", "sca-vuln-database-identifier")])
            found["reported"] |= keys
            if info.get("reachability_rule") is True:
                found["checked"] |= keys
                if info.get("reachable") is True:
                    found["positive"] |= keys
        answers = {}
        for query in queries:
            key = (repo_id, canonicalize_name(query["distribution"]), canonicalize_version(query["version"]), query["cve_id"])
            if key in found["positive"]:
                verdict, reason = "REACHABLE", ""
            elif key in found["checked"]:
                verdict, reason = "NO_PATH", ""
            else:
                verdict = "UNKNOWN"
                reason = ("NO_REPORT" if report is None else
                          "NO_REACHABILITY_RULE" if key in found["reported"] else "NOT_REPORTED")
            answers[query["query_id"]] = {"verdict": verdict, "reason": reason, "path": []}
            counts[verdict, reason] += 1
        build.write_json(paths.EVAL / "baselines/semgrep" / f"{repo.replace('/', '__')}.json",
                         {"status": "DONE" if report is not None else "NO_REPORT", "answers": answers})
    print(dict(counts))


if __name__ == "__main__":
    main()
