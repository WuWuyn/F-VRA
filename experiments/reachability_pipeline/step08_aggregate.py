"""Measure all ready queries of a local capture and publish per-backend totals."""

from __future__ import annotations

import argparse
import csv
import json
import sqlite3
import time
from collections import defaultdict
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory

from pyshare.evaluation.reachability_run import BACKENDS, _stage

from .common import Workspace, checksum, jsonl, read_json
from .execution import call_worker, runtime
from .step08_evaluate import _request


def publish(output: Path, state: dict) -> None:
    state["updated_at"] = datetime.now(UTC).isoformat()
    checkpoint = output / "progress.tmp"
    checkpoint.write_text(json.dumps(state, indent=2), encoding="utf-8")
    checkpoint.replace(output / "progress.json")
    table = output / "summary.tmp"
    with table.open("w", encoding="utf-8", newline="") as stream:
        rows = list(state["totals"].values())
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    table.replace(output / "summary.csv")


def measure(work: Workspace, inputs: Path, output: Path, timeout: int, memory: int) -> None:
    groups = defaultdict(list)
    seen = set()
    scopes = {s["scope_id"]: s for s in jsonl(inputs / "source_scopes.jsonl")}
    for q in jsonl(inputs / "queries.jsonl"):
        if q["status"] != "READY_FOR_REVIEW":
            continue
        sid = q["scope_id"]
        if (q["query_id"] in seen or not q["vf_anchors"] or not q["entry_points"]
                or set(q["entry_points"]) != set(scopes[sid]["entry_points"])):
            raise ValueError("Ready query has duplicate identity or inconsistent inputs")
        seen.add(q["query_id"])
        groups[sid].append(q)
    if not groups or min(timeout, memory) <= 0:
        raise ValueError("Expected ready queries and positive resource limits")

    plan = {
        "queries_sha256": checksum(inputs / "queries.jsonl"),
        "scopes_sha256": checksum(inputs / "source_scopes.jsonl"),
        "protocol_sha256": work.protocol_ref["sha256"],
        "runtime": runtime(), "options": work.config["analysis"],
        "policy": "fresh", "queries": len(seen), "scopes": len(groups),
        "backends": list(BACKENDS), "worker_timeout_seconds": timeout,
        "worker_memory_bytes": memory, "concurrency": 1,
    }
    checkpoint = output / "progress.json"
    if checkpoint.exists():
        state = read_json(checkpoint)
        if state["plan"] != plan:
            raise ValueError("Checkpoint inputs, runtime or budgets differ")
    else:
        state = {
            "plan": plan, "processed": 0, "expected": len(seen) * len(BACKENDS),
            "stage_seconds": 0.0, "status": "RUNNING",
            "started_at": datetime.now(UTC).isoformat(),
            "totals": {b: dict(backend=b, planned=len(seen), processed=0, completed=0,
                               reachable=0, unknown=0, timeout=0, memory_limit=0, error=0,
                               worker_seconds=0.0, peak_rss_mib=0.0) for b in BACKENDS},
        }
    publish(output, state)
    offset = 0
    for sid, queries in groups.items():
        end = offset + len(queries) * len(BACKENDS)
        if end <= state["processed"]:
            offset = end
            continue
        scope = scopes[sid]
        with TemporaryDirectory(prefix="psa-") as tmp:
            root = Path(tmp)
            started = time.perf_counter()
            _stage(scope, work.root, root / "source")
            state["stage_seconds"] += time.perf_counter() - started
            for q in queries:
                for backend in BACKENDS:
                    offset += 1
                    if offset <= state["processed"]:
                        continue
                    with TemporaryDirectory(dir=root) as worker:
                        request = _request(work, scope, root / "source", backend, "aggregate",
                                           [a["qualified_name"] for a in q["vf_anchors"]],
                                           {"policy": "fresh", "folder": None, "keys": {}})
                        result = call_worker(Path(worker), request, timeout=timeout, memory_bytes=memory)
                    totals = state["totals"][backend]
                    status = result["status"].lower()
                    hit = status == "completed" and result["reachable"]
                    totals[status] += 1
                    totals["processed"] += 1
                    totals["reachable" if hit else "unknown"] += 1
                    totals["worker_seconds"] = round(totals["worker_seconds"] + result["wall_seconds"], 6)
                    totals["peak_rss_mib"] = max(totals["peak_rss_mib"], round(result["peak_rss_bytes"] / 2**20, 3))
                    state["processed"] = offset
                    state["status"] = "COMPLETE" if offset == state["expected"] else "RUNNING"
                    publish(output, state)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--queries", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--timeout", type=int, required=True)
    parser.add_argument("--memory-mib", type=int, required=True)
    args = parser.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    # The OS releases the writer lock even if the supervisor is interrupted.
    with closing(sqlite3.connect(args.out / "writer.lock", timeout=0)) as lock:
        lock.execute("BEGIN EXCLUSIVE")
        measure(Workspace(args.work), args.queries, args.out, args.timeout, args.memory_mib * 2**20)


if __name__ == "__main__":
    main()
