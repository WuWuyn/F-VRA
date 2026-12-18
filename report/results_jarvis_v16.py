"""Score the v16 JARVIS run (eval/baselines/jarvis) with the same rules as PyCG and PyFlow in results_v16.py.

  .venv/Scripts/python.exe report/results_jarvis_v16.py

Nothing is re-run. A query without an answer (timeout, error, memory limit) counts as not detected.
Writes results/rq1_jarvis.json.
"""
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import statistics

import numpy as np

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
DATA = REPO / "data/dataset/pyshare-reachability-v16"
RUN = REPO / "data/evaluation"
FOUND = "REACHABLE"

QUERIES = {row["query_id"]: row for row in csv.DictReader(open(DATA / "queries.csv", encoding="utf-8"))}
KEYS = sorted(QUERIES)
TRUTH = {key: QUERIES[key]["label"] == FOUND for key in KEYS}
REPO_OF = {key: QUERIES[key]["repo"] for key in KEYS}


def load(folder: Path):
    answers, runs = {}, {}
    for path in folder.glob("*.json"):
        row = json.loads(path.read_text(encoding="utf-8"))
        runs[path.stem] = row
        answers.update(row["answers"])
    return answers, runs


A, R = {}, {}
for tool, folder in (("jarvis", "eval/baselines/jarvis"), ("pycg", "eval/baselines/pycg"),
                     ("pyflow", "eval/baselines/pyflow"), ("T1", "eval/slice-2/T1"), ("S1", "eval/slice-2/S1"),
                     ("N", "eval/slice-2/N")):
    A[tool], R[tool] = load(RUN / folder)


def found(tool, key):
    return A[tool].get(key, {}).get("verdict", "UNKNOWN") == FOUND


def answered(tool, key):
    return A[tool].get(key, {}).get("verdict", "UNKNOWN") in {FOUND, "NO_PATH"}


def score(tool, keys=KEYS):
    tp = sum(found(tool, k) and TRUTH[k] for k in keys)
    fp = sum(found(tool, k) and not TRUTH[k] for k in keys)
    pos = sum(TRUTH[k] for k in keys)
    p = tp / (tp + fp) if tp + fp else float("nan")
    r = tp / pos if pos else float("nan")
    f = 2 * p * r / (p + r) if tp else 0.0
    return {"queries": len(keys), "positives": pos, "tp": tp, "fp": fp, "fn": pos - tp,
            "no_answer_reach": sum(TRUTH[k] and not answered(tool, k) for k in keys),
            "no_answer_unreach": sum(not TRUTH[k] and not answered(tool, k) for k in keys),
            "precision": 100 * p, "recall": 100 * r, "f1": 100 * f}


out = {"main": {t: score(t) for t in ("jarvis", "pycg", "pyflow", "T1")}}
out["runs"] = {t: dict(Counter(row.get("status", "DONE") for row in R[t].values())) for t in ("jarvis", "pycg", "pyflow")}
out["errors"] = Counter((row.get("error") or "")[:60] for row in R["jarvis"].values()
                        if row.get("status") == "ERROR").most_common(5)

done = {repo for repo, row in R["jarvis"].items() if row.get("status") == "DONE"}
keys = [k for k in KEYS if REPO_OF[k].replace("/", "__", 1) in done]
out["completed"] = {"repos": len(done), "jarvis": score("jarvis", keys), "T1": score("T1", keys)}

pos = {k for k in KEYS if TRUTH[k]}
sets = {t: {k for k in pos if found(t, k)} for t in ("jarvis", "pycg", "pyflow", "T1")}
out["overlap"] = {"jarvis_not_T1": len(sets["jarvis"] - sets["T1"]), "T1_not_jarvis": len(sets["T1"] - sets["jarvis"]),
                  "jarvis_not_pyflow": len(sets["jarvis"] - sets["pyflow"]),
                  "pyflow_not_jarvis": len(sets["pyflow"] - sets["jarvis"]),
                  "union_baselines": len(sets["jarvis"] | sets["pycg"] | sets["pyflow"]),
                  "union_baselines_not_T1": len((sets["jarvis"] | sets["pycg"] | sets["pyflow"]) - sets["T1"])}
fps = [k for k in KEYS if found("jarvis", k) and not TRUTH[k]]
out["false_positives"] = {"count": len(fps), "repos": len({REPO_OF[k] for k in fps}),
                          "also_T1": sum(found("T1", k) for k in fps)}


def bins(value, edges):
    if value == "":
        return None
    n = int(value)
    return next(name for name, lo, hi in edges if lo <= n <= hi)


STRATA = {"dependency": lambda q: q["dependency_type"],
          "calls": lambda q: bins(q["path_calls"], [("0-1", 0, 1), ("2-3", 2, 3), ("4-6", 4, 6), ("7-9", 7, 9), ("10+", 10, 10 ** 6)]),
          "implicit": lambda q: bins(q["implicit_calls"], [("0", 0, 0), ("1", 1, 1), ("2-3", 2, 3), ("4+", 4, 10 ** 6)]),
          "in_slice": lambda q: q["path_in_slice"] or None, "severity": lambda q: q["severity"]}
strata = {}
for title, get in STRATA.items():
    groups = defaultdict(list)
    for k in pos:
        if (v := get(QUERIES[k])) is not None:
            groups[v].append(k)
    strata[title] = {v: {"n": len(ks), "jarvis": round(100 * sum(found("jarvis", k) for k in ks) / len(ks), 1)}
                     for v, ks in sorted(groups.items())}
out["strata"] = strata


def spread(values):
    values = sorted(v for v in values if v is not None)
    return {"n": len(values), "median": statistics.median(values), "p90": float(np.percentile(values, 90)),
            "p95": float(np.percentile(values, 95)), "max": max(values), "total_hours": sum(values) / 3600}


out["seconds_all"] = spread(row.get("total_seconds") for row in R["jarvis"].values())
out["seconds_done"] = spread(row.get("total_seconds") for row in R["jarvis"].values() if row.get("status") == "DONE")
out["peak_gib_median"] = statistics.median(row.get("peak_gib", 0) for row in R["jarvis"].values())
(HERE / "results/rq1_jarvis.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
print(json.dumps(out, indent=1))
