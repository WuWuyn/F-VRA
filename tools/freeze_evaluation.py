"""Copy the v16 queries, scopes, entry points and draft labels next to the evaluation, with their hashes.

  python tools/freeze_evaluation.py

Later label edits then do not move the results. An existing copy is never overwritten.
"""
from __future__ import annotations

import csv
import hashlib
import json

import build_reachability as build

REVIEW = build.RUNS / "path-review-v16"
OUT = build.DATASETS["v16"]["out"] / "inputs"


def main() -> None:
    if OUT.exists():
        raise SystemExit(f"{OUT} exists already")
    queries = build.lines(REVIEW / "queries-frozen/queries.jsonl")
    scopes = {row["scope_id"]: row for row in build.lines(REVIEW / "queries-frozen/source_scopes.jsonl")}
    ready = [row for row in queries if row["status"] == "READY_FOR_REVIEW"]
    starts = {}
    for query in ready:
        scope = scopes[query["scope_id"]]
        row = {"repo_id": query["repo_id"], "entry_points": sorted(query["entry_points"]),
               "root_files": scope["root_files"], "package_roots": scope["package_roots"]}
        if starts.setdefault(query["repo_id"], row) != row or set(row["entry_points"]) != {
                *scope["root_files"], *scope["package_roots"]}:
            raise SystemExit(f"{query['repo']}: the entry points of its queries and its scope differ")
    with (REVIEW / "path-review-sheet.csv").open(encoding="utf-8-sig", newline="") as stream:
        labels = [{"query_id": row["query_id"], "decision": row["decision"] or row["agent_decision"],
                   "source": "reviewer" if row["decision"] else "agent"} for row in csv.DictReader(stream)]
    if sorted(row["query_id"] for row in labels) != sorted(row["query_id"] for row in ready):
        raise SystemExit("The labels do not cover the ready queries")
    OUT.mkdir(parents=True)
    for name in ("queries.jsonl", "source_scopes.jsonl"):
        (OUT / name).write_bytes((REVIEW / "queries-frozen" / name).read_bytes())
    (OUT / "entrypoints.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in starts.values()), encoding="utf-8", newline="\n")
    build.write_json(OUT / "labels.json", labels)
    build.write_json(OUT / "digest.json", {path.name: {
        "bytes": path.stat().st_size, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        for path in sorted(OUT.iterdir())})
    print(f"{len(ready)} queries, {len(starts)} repositories in {OUT}")


if __name__ == "__main__":
    main()
