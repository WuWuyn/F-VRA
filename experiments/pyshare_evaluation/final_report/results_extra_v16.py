"""Further descriptive analyses for the Results text (v16): breakdowns, overlaps, per-application spread, timing.

  $env:PYSHARE_DATASET = "v16"; .venv/Scripts/python.exe experiments/pyshare_evaluation/final_report/results_extra_v16.py
Reuses the data loading of results_v16.py (up to its measures section). Writes results/extra.json.
"""
from collections import Counter, defaultdict
import csv
import json
from pathlib import Path
import statistics

HERE = Path(__file__).resolve().parent
source = (HERE / "results_v16.py").read_text(encoding="utf-8")
exec(source[:source.index("# ---------------------------------------------------------------- measures")])

def verdict(name, key):
    return ANSWERS[name].get(key, {}).get("verdict", "UNKNOWN")

found = lambda name, key: verdict(name, key) == FOUND
OUTX: dict = {}
POSK = [k for k in KEYS if TRUTH[k]]
NEGK = [k for k in KEYS if not TRUTH[k]]
REPOROWS = {row["repo"]: row for row in csv.DictReader(open(DATA / "repositories.csv", encoding="utf-8"))}

def score(name, keys):
    tp = sum(found(name, k) and TRUTH[k] for k in keys); fp = sum(found(name, k) and not TRUTH[k] for k in keys)
    pos = sum(TRUTH[k] for k in keys)
    p = tp / (tp + fp) if tp + fp else None; r = tp / pos if pos else None
    f = 2 * p * r / (p + r) if p and r else 0.0
    return {"n": len(keys), "reach": pos, "tp": tp, "fp": fp, "precision": p and round(100 * p, 1), "recall": r and round(100 * r, 1), "f1": round(100 * f, 1)}

TOOLS = ("T1", "S1", "pyflow", "pycg", "B1", "sca:any")
# 1. by package
pk = Counter(QUERIES[k]["package"] for k in KEYS)
top = [p for p, _ in pk.most_common(6)]
OUTX["by_package"] = {p: {t: score(t, [k for k in KEYS if QUERIES[k]["package"] == p]) for t in TOOLS} for p in top}
OUTX["by_package"]["other"] = {t: score(t, [k for k in KEYS if QUERIES[k]["package"] not in top]) for t in TOOLS}
# 2. by framework of the application (first listed)
def fw(k):
    v = REPOROWS[REPO_OF[k]]["frameworks"].strip()
    return v.split()[0].split(";")[0].split(",")[0] if v else "none"
fk = Counter(fw(k) for k in KEYS)
OUTX["framework_counts"] = dict(fk.most_common())
groups = [f for f, n in fk.most_common() if n >= 40]
OUTX["by_framework"] = {f: {t: score(t, [k for k in KEYS if fw(k) == f]) for t in TOOLS} for f in groups}
OUTX["by_framework"]["other"] = {t: score(t, [k for k in KEYS if fw(k) not in groups]) for t in TOOLS}
# 3. by weakness group
wk = Counter(QUERIES[k]["weakness_group"] for k in KEYS)
OUTX["by_weakness"] = {w: {t: score(t, [k for k in KEYS if QUERIES[k]["weakness_group"] == w]) for t in ("T1", "pyflow", "B1")} for w, _ in wk.most_common()}
# 4. overlaps of true positives
S = {t: {k for k in POSK if found(t, k)} for t in ("T1", "S1", "pyflow", "pycg", "B1", "semgrep", "sca:any", "T3-3")}
OUTX["overlap"] = {
    "T1": len(S["T1"]), "pyflow_in_T1": len(S["pyflow"] & S["T1"]), "pyflow": len(S["pyflow"]),
    "pycg_in_T1": len(S["pycg"] & S["T1"]), "pycg": len(S["pycg"]),
    "semgrep": len(S["semgrep"]), "semgrep_in_T1": len(S["semgrep"] & S["T1"]), "semgrep_not_T1": len(S["semgrep"] - S["T1"]),
    "T1_not_pyflow_pycg": len(S["T1"] - S["pyflow"] - S["pycg"]),
    "B1": len(S["B1"]), "T1_not_B1": len(S["T1"] - S["B1"]), "B1_not_T1": len(S["B1"] - S["T1"]),
    "any_callgraph_or_T1": len(S["T1"] | S["pyflow"] | S["pycg"] | S["semgrep"]),
    "union_all_configs": len(S["T1"] | S["S1"] | S["T3-3"]),
    "found_by_no_path_tool": len(set(POSK) - S["T1"] - S["S1"] - S["T3-3"] - S["pyflow"] - S["pycg"] - S["semgrep"]),
}
# T1 TP not caught by import check: transitive?
OUTX["T1_not_B1_dependency"] = dict(Counter(QUERIES[k]["dependency_type"] for k in S["T1"] - S["B1"]))
# 5. per application spread
by_repo = defaultdict(list)
for k in KEYS:
    by_repo[REPO_OF[k]].append(k)
reach_repos = {r: [k for k in ks if TRUTH[k]] for r, ks in by_repo.items() if any(TRUTH[k] for k in ks)}
spread = Counter()
for r, ks in reach_repos.items():
    got = sum(found("T1", k) for k in ks)
    spread["all" if got == len(ks) else "some" if got else "none"] += 1
OUTX["apps_with_reachable"] = len(reach_repos)
OUTX["apps_spread_T1"] = dict(spread)
pf = Counter()
for r, ks in reach_repos.items():
    got = sum(found("pyflow", k) for k in ks)
    pf["all" if got == len(ks) else "some" if got else "none"] += 1
OUTX["apps_spread_pyflow"] = dict(pf)
fp_repos = Counter(REPO_OF[k] for k in NEGK if found("T1", k))
OUTX["fp_apps"] = len(fp_repos); OUTX["fp_top_app_share"] = fp_repos.most_common(3)
OUTX["apps_without_fp"] = len(REPOS) - len(fp_repos)
size = Counter(len(ks) for ks in reach_repos.values())
big = sorted(reach_repos, key=lambda r: -len(reach_repos[r]))[:10]
OUTX["top10_apps_reach_queries"] = sum(len(reach_repos[r]) for r in big)
OUTX["recall_without_top10_apps"] = score("T1", [k for k in KEYS if REPO_OF[k] not in big])
OUTX["environment_incomplete"] = {v: score("T1", [k for k in KEYS if QUERIES[k]["environment_incomplete"] == v]) for v in ("True", "False")}
OUTX["vf_mapping"] = {v: score("T1", [k for k in KEYS if QUERIES[k]["vf_mapping"] == v]) for v in ("CONFIRMED", "REMAPPED", "UNSURE")}
# 6. timing of linking against reached functions and loaded packages
def spearman(x, y):
    def rank(v):
        order = sorted(range(len(v)), key=lambda i: v[i]); r = [0.0] * len(v); i = 0
        while i < len(v):
            j = i
            while j + 1 < len(v) and v[order[j + 1]] == v[order[i]]:
                j += 1
            for m in range(i, j + 1):
                r[order[m]] = (i + j) / 2
            i = j + 1
        return r
    a, b = rank(x), rank(y); ma, mb = statistics.mean(a), statistics.mean(b)
    num = sum((p - ma) * (q - mb) for p, q in zip(a, b))
    return num / (sum((p - ma) ** 2 for p in a) * sum((q - mb) ** 2 for q in b)) ** .5
rows = [r for r in RUNS["T1"].values() if r.get("status") == "DONE"]
sec = [r["seconds"] for r in rows]; fn = [r["functions"] for r in rows]; pkg = [r["packages_loaded"] for r in rows]
inst = [int(REPOROWS[name]["installed_packages"] or 0) for name, r in RUNS["T1"].items() if r.get("status") == "DONE"] if all(n in REPOROWS for n in RUNS["T1"]) else []
OUTX["timing"] = {"apps": len(rows), "rho_seconds_functions": round(spearman(sec, fn), 2), "rho_seconds_packages_loaded": round(spearman(sec, pkg), 2),
                  "functions_median": statistics.median(fn), "functions_max": max(fn)}
full = [r for r in RUNS.get("T1@full", {}).values() if r.get("status") == "DONE"]
if full:
    OUTX["timing"]["full_rho_seconds_functions"] = round(spearman([r["seconds"] for r in full], [r["functions"] for r in full]), 2)
    OUTX["timing"]["full_rho_seconds_packages_loaded"] = round(spearman([r["seconds"] for r in full], [r["packages_loaded"] for r in full]), 2)
print(sorted(RUNS["T1"])[:2], list(REPOROWS)[:2])
(HERE / "results/extra.json").write_text(json.dumps(OUTX, indent=1, default=str), encoding="utf-8")
print(json.dumps(OUTX, indent=1, default=str))
