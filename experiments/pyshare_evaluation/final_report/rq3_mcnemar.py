"""RQ3 numbers without intervals: the localization table with more cutoffs, and exact McNemar tests.

Localization: data/ranks.json.gz (via localization_stats). Reachability: data/reached_v16.json (as targets_stats, v16).
Writes data/rq3_mcnemar.json.
"""
from collections import Counter
from math import comb
import json
import os
from pathlib import Path
import statistics

HERE = Path(__file__).parent
import localization_stats as L


def mcnemar(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    return min(1.0, 2 * sum(comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n)


out = {"localization": {}, "localization_tests": {}, "reachability_tests": {}}
for mode in L.MODES:
    r = lambda c: L.D[mode][c]["ranks"]
    mean = lambda f: statistics.mean(f(c) for c in L.CASES)
    out["localization"][mode] = {"cases": len(L.CASES),
        **{f"hit{k}": round(100 * mean(lambda c: L.hit(r(c), k)), 1) for k in (1, 5, 10, 20)},
        **{f"recall{k}": round(100 * mean(lambda c: L.recall(r(c), k)), 1) for k in (5, 20)},
        "mrr20": round(mean(lambda c: L.mrr(r(c))), 3)}
H, P = L.H, L.P
for name, a, b, fa, fb in (("present vs hidden", P, H, "ranks", "ranks"), ("hidden vs lexical", H, "D_LEX", "ranks", "ranks"),
                           ("hidden vs semantic", H, "D_SEM", "ranks", "ranks"), ("semantic vs lexical", "D_SEM", "D_LEX", "ranks", "ranks"),
                           ("hidden: ranked vs pool order", H, H, "ranks", "pool"), ("present: ranked vs pool order", P, P, "ranks", "pool")):
    for k in (1, 5):
        x = [(L.hit(L.D[a][c][fa], k), L.hit(L.D[b][c][fb], k)) for c in L.CASES]
        only_a, only_b = int(sum(bool(u) and not v for u, v in x)), int(sum(bool(v) and not u for u, v in x))
        out["localization_tests"][f"{name} @{k}"] = {"only_first": only_a, "only_second": only_b, "p": mcnemar(only_a, only_b),
                                                     "first": round(100 * statistics.mean(u for u, _ in x), 1), "second": round(100 * statistics.mean(v for _, v in x), 1)}

# reachability with each choice of targets (same rows as targets_stats.py for v16)
os.environ["PYSHARE_DATASET"] = "v16"
RUN = HERE.resolve().parents[2] / "artifacts/pipeline_runs/evaluation-v16-20261214"
DATA = json.loads((HERE / "data/reached_v16.json").read_text(encoding="utf-8"))
TRUTH = {row["query_id"]: row["decision"] for row in json.loads((RUN / "inputs/labels.json").read_text(encoding="utf-8"))}
CHOICES = [("Reference functions", "REFERENCE", None), ("Changed by the fix", "MODIFIED", None)] + [
    (f"{name}, top {k}", mode, k) for mode, name in (("P_DUAL_PRESENT", "Patch present"), ("P_DUAL_HIDDEN", "Patch hidden")) for k in (1, 3, 5)]
rows = []
for repo, item in DATA.items():
    present, reached = set(item["present"]), set(item["reached"])
    for key, lists in item["queries"].items():
        row = {"truth": TRUTH[key]}
        for name, mode, k in CHOICES:
            if mode not in lists:
                row[name] = None
                continue
            targets = [x for x in (lists[mode][:k] if k else lists[mode]) if x]
            row[name] = bool(reached & set(targets))
        rows.append(row)
pool = [r for r in rows if r["truth"] != "UNKNOWN" and all(r[n] is not None for n, *_ in CHOICES)]
right = lambda r, n: r[n] == (r["truth"] == "REACHABLE")
pairs = [(n, "Reference functions") for n, *_ in CHOICES[1:]] + [("Patch hidden, top 3", "Patch present, top 3"), ("Patch hidden, top 5", "Patch present, top 5")]
for a, b in pairs:
    only_a = sum(right(r, a) and not right(r, b) for r in pool)
    only_b = sum(right(r, b) and not right(r, a) for r in pool)
    out["reachability_tests"][f"{a} vs {b}"] = {"only_first": only_a, "only_second": only_b, "p": mcnemar(only_a, only_b)}
out["reachability_queries"] = len(pool)
(HERE / "data/rq3_mcnemar.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
print(json.dumps(out, indent=1))
