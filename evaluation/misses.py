"""Where T1 loses the labelled path: the last function of that path T1 reaches, for every reachable query it missed.

  python evaluation/misses.py

Reads the T1 answers of the main run (data/evaluation/eval/slice-2/T1), the frozen labels and the labelled path
of each query from the path labels (data/benchmark/path_labels/queries/<id>/decision.json). Each application is
linked again with T1, 400 seconds at most. Writes data/evaluation/misses.json, which report/results_v16.py reads.
"""
from __future__ import annotations

from collections import Counter
from multiprocessing import Pool
import sys
import time

import build_store as build
from pyshare import paths
from pyshare.fvra import link
import run_eval as ev

FOUND = "REACHABLE"


def lost(task: tuple) -> list[dict]:
    """The last function on the labelled path that T1 reached, for every query it missed."""
    repo, project, rows = task
    sys.setrecursionlimit(50000)
    held = build.read_json(project)
    program = link.Program(build.STORE / build.store_id(), held["application"], held["packages"])
    linker = link.Linker(program, cap=5, deadline=time.perf_counter() + 400, **link.CONFIGS["T1"])
    try:
        linker.run([found for name in held["entry_points"] + held["package_roots"] if (found := program.start(name))], 300000)
    except link.Limit:
        pass
    found = []
    for row in rows:
        path, edges = row["path"], row["edges"]
        i = len(path) - 1
        while i >= 0 and path[i] not in linker.parent and path[i].removeprefix("app.") not in linker.parent:
            i -= 1
        edge = edges[i] if 0 <= i < len(edges) else {}
        found.append({"q": row["query_id"], "repo": repo, "i": i, "n": len(path), "last": path[i] if i >= 0 else None,
                      "next": path[i + 1] if i + 1 < len(path) else None, "kind": edge.get("kind"),
                      "file": edge.get("file"), "line": edge.get("line"), "why": edge.get("why")})
    return found


def main() -> None:
    cases = ev.cases(build.STORE / build.store_id(), only_slice=True)
    labels = {row["query_id"]: row for row in build.read_json(paths.INPUTS / "labels.json")}
    for key, row in labels.items():  # the labelled path; the frozen decision stays the truth
        drafted = build.read_json(paths.PATH_LABELS / "queries" / key[:16] / "decision.json")
        same = drafted.get("decision") == row["decision"]
        row["path"], row["edges"] = (drafted.get("path") or [], drafted.get("edges") or []) if same else ([], [])
    t1 = {key: value["verdict"] for row in ev.load_answers(paths.EVAL / "slice-2/T1").values()
          for key, value in row["answers"].items()}
    tasks = []
    for repo, case in cases.items():
        rows = [labels[q["id"]] for q in case["queries"] if labels[q["id"]]["decision"] == ev.POSITIVE
                and t1.get(q["id"], "UNKNOWN") != FOUND and labels[q["id"]]["path"]]
        if rows:
            tasks.append((repo, case["project"], rows))
    with Pool(3) as pool:
        rows = [row for found in pool.imap_unordered(lost, tasks) for row in found]
    build.write_json(paths.EVALUATION / "misses.json", sorted(rows, key=lambda row: row["q"]))
    print(len(rows), Counter(row["kind"] for row in rows))


if __name__ == "__main__":
    main()
