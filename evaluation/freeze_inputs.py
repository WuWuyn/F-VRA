"""Copy the queries, scopes, entry points and path labels into data/evaluation/inputs, with their hashes.

  python evaluation/freeze_inputs.py

Later label edits then do not move the results. An existing copy is never overwritten.
"""
from __future__ import annotations

import hashlib
import json

import build_store as build
from pyshare import paths
from pyshare.evaluation.reachability_dataset import READY, is_ready, read_label_sheet

LABELS = paths.PATH_LABELS
OUT = paths.INPUTS


def query_line(line: bytes) -> bytes:
    """A frozen query as the evaluation reads it: status READY, and the provenance of each VF without the
    name of who bound it."""
    row = json.loads(line)
    row["status"] = READY if is_ready(row["status"]) else row["status"]
    for anchor in row.get("vf_anchors") or []:
        anchor["provenance"] = anchor["provenance"].rsplit(":", 1)[-1]
    return (json.dumps(row) + "\n").encode("utf-8")


def main() -> None:
    if OUT.exists():
        raise SystemExit(f"{OUT} exists already")
    queries = build.lines(LABELS / "queries-frozen/queries.jsonl")
    scopes = {row["scope_id"]: row for row in build.lines(LABELS / "queries-frozen/source_scopes.jsonl")}
    ready = [row for row in queries if is_ready(row["status"])]
    starts = {}
    for query in ready:
        scope = scopes[query["scope_id"]]
        row = {"repo_id": query["repo_id"], "entry_points": sorted(query["entry_points"]),
               "root_files": scope["root_files"], "package_roots": scope["package_roots"]}
        if starts.setdefault(query["repo_id"], row) != row or set(row["entry_points"]) != {
                *scope["root_files"], *scope["package_roots"]}:
            raise SystemExit(f"{query['repo']}: the entry points of its queries and its scope differ")
    labels = [{"decision": row["decision"], "query_id": row["query_id"]} for row in read_label_sheet(paths.PATH_LABEL_SHEET)]
    if sorted(row["query_id"] for row in labels) != sorted(row["query_id"] for row in ready):
        raise SystemExit("The labels do not cover the ready queries")
    OUT.mkdir(parents=True)
    (OUT / "source_scopes.jsonl").write_bytes((LABELS / "queries-frozen/source_scopes.jsonl").read_bytes())
    (OUT / "queries.jsonl").write_bytes(b"".join(map(query_line, (LABELS / "queries-frozen/queries.jsonl").read_bytes()
                                                     .splitlines(keepends=True))))
    (OUT / "entrypoints.jsonl").write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in starts.values()), encoding="utf-8", newline="\n")
    build.write_json(OUT / "labels.json", labels)
    build.write_json(OUT / "digest.json", {path.name: {
        "bytes": path.stat().st_size, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        for path in sorted(OUT.iterdir())})
    print(f"{len(ready)} queries, {len(starts)} repositories in {OUT}")


if __name__ == "__main__":
    main()
