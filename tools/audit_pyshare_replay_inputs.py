"""Compare frozen F-VRA scope identities with the saved sibling PyShare replay."""

import csv
import gzip
import hashlib
import json
from collections import defaultdict
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
PIPELINE = ROOT / "artifacts/pipeline_runs"
RUN = PIPELINE / "measurement-v15-20261213"
CAPTURE = RUN / "aggregate-1240"
SIBLING = ROOT.parent / "pyshare"
RESEARCH = SIBLING / "artifacts/research/reachability"
REPLAY = RESEARCH / "rq1_internal_replay_50000_v1"
BATCH = RESEARCH / "declarative_di_batch_50000_v1"
FROZEN = RESEARCH / "project_scope_873_20261123"
ARMS = ("member_expansion", "context_filtered", "priority_import", "all_members_combined")


def read(path):
    return json.loads(path.read_bytes())


def verify(path, expected):
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != expected.lower():
            raise ValueError(f"Input digest differs: {path}")
    return path


def lines(path):
    with path.open(encoding="utf-8-sig") as stream:
        yield from map(json.loads, stream)


def main():
    capture = read(CAPTURE / "progress.json")["plan"]
    inputs = CAPTURE / "inputs"
    scopes = {s["scope_id"]: s for s in lines(verify(inputs / "source_scopes.jsonl", capture["scopes_sha256"]))}
    groups = defaultdict(list)
    seen = set()
    for q in lines(verify(inputs / "queries.jsonl", capture["queries_sha256"])):
        if q["status"] == "READY_FOR_REVIEW":
            if q["query_id"] in seen or not q["vf_anchors"]:
                raise ValueError("Duplicate query or absent anchors")
            seen.add(q["query_id"])
            groups[q["scope_id"]].append(q)
    if (len(groups), len(seen)) != (350, 1240):
        raise ValueError("Unexpected ready cohort")

    replay = read(REPLAY / "summary.json")
    projects = {k.replace("__", "/").casefold(): k for k in replay["projects"]}
    scope_digests = read(FROZEN / "receipt.json")["output_sha256"]
    cases = read(BATCH / "plan.json")["stages"]
    rows = []
    for sid, queries in sorted(groups.items()):
        scope = scopes[sid]
        repo, commit = queries[0]["repo"], queries[0]["commit_sha"]
        roots = set(scope["entry_points"])
        if any(q["repo"] != repo or q["commit_sha"] != commit or set(q["entry_points"]) != roots
               for q in queries):
            raise ValueError(f"Inconsistent scope identity: {sid}")
        files = [scope["project_archive"], *scope["wheels"]]
        row = dict(scope_id=sid, queries=len(queries), roots=len(roots),
                   absent_local_files=sum(not (PIPELINE / "reachability-v15" / f["path"]).is_file()
                                          for f in files),
                   replay_roots=None, common_roots=None, same_release_queries_in_replay=None,
                   status="repo_absent")
        project = projects.get(repo.casefold())
        if project:
            rel = f"projects/{project}.json"
            frozen = read(verify(FROZEN / rel, scope_digests[rel]))
            row["status"] = "commit_differs"
            if commit.lower() == frozen["snapshot_commit_sha"].lower():
                receipt = read(BATCH / rel)
                archive = (BATCH / rel).with_suffix(".graph.json.gz")
                with gzip.open(verify(archive, receipt["graph_sha256"]), "rt", encoding="utf-8") as stream:
                    graph = json.load(stream)
                replay_roots = set(graph["roots"])
                scoped_roots = {"application|" + entry for entry in roots}
                releases = {(item["distribution"], item["version"]) for stage in cases.values()
                            for item in stage.get(project, [])}
                row.update(replay_roots=len(replay_roots), common_roots=len(replay_roots & scoped_roots),
                           same_release_queries_in_replay=sum((q["distribution"], q["version"]) in releases
                                                              for q in queries),
                           status="roots_differ" if replay_roots != scoped_roots else "needs_dependency_and_anchor_check")
        rows.append(row)

    output = RUN / "pyshare-replay-input-audit"
    output.mkdir(exist_ok=True)
    with (output / "scope_comparison.csv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    report = []
    for status in sorted({r["status"] for r in rows}):
        matched = [r for r in rows if r["status"] == status]
        report.append(dict(status=status, scopes=len(matched), queries=sum(r["queries"] for r in matched)))
    accounting = verify(REPLAY / "accounting_873.csv", replay["accounting_sha256"])
    with accounting.open(encoding="utf-8", newline="") as stream:
        if len(list(csv.DictReader(stream))) != 873:
            raise ValueError("Unexpected historical accounting population")
    metrics = replay["metrics"]["pooled"]
    summary = dict(scopes=len(rows), queries=len(seen), comparison=report,
                   scopes_with_missing_files=sum(r["absent_local_files"] > 0 for r in rows),
                   historical_replay={arm: {k: metrics[arm][k] for k in ("n", "TP", "FP", "FN", "TN", "unknown")}
                                      for arm in ARMS})
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
