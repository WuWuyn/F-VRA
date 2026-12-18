"""Results tables of the v16 evaluation (RQ1, RQ2), computed from the frozen run; nothing is re-run.

  .venv/Scripts/python.exe report/results_v16.py

Sources
  labels, query features  data/dataset/pyshare-reachability-v16 (queries.csv, labels.jsonl)
  F-VRA answers           data/evaluation/eval/slice-2 (main scope: the vulnerable package and its
                          dependents, the scope PyCG and PyFlow also get), eval/final (whole environment),
                          eval/ablation, eval/context (both on the slice)
  baselines               eval/baselines/{pycg,pyflow,jarvis,semgrep}; SCA alerts per tool from data/sca/alerts/query_alerts.csv
  where T1 loses a path   data/evaluation/misses.json (slice T1, from evaluation/misses.py)
  facts timings           data/store/<engine>/facts_seconds.json
Writes results/*.csv and results/numbers.json. Intervals: 2,000 bootstrap draws of repositories (seed 7).
"""
from __future__ import annotations

from collections import Counter, defaultdict
import csv
import json
from math import comb
from pathlib import Path
import statistics
import sys

import numpy as np

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
sys.path[:0] = [str(REPO / "evaluation"), str(REPO / "src")]
import build_store as build  # noqa: E402
import run_eval as ev  # noqa: E402

DATA = REPO / "data/dataset/pyshare-reachability-v16"
RUN = REPO / "data/evaluation"
SCA = REPO / "data/sca/alerts/query_alerts.csv"
OUT = HERE / "results"
OUT.mkdir(exist_ok=True)
DRAWS, SEED = 2000, 7
POS = "REACHABLE"
FOUND = "REACHABLE"
NUMBERS: dict = {}

# ---------------------------------------------------------------- data
QUERIES = {row["query_id"]: row for row in csv.DictReader(open(DATA / "queries.csv", encoding="utf-8"))}
LABELS = {json.loads(line)["query_id"]: json.loads(line) for line in open(DATA / "labels.jsonl", encoding="utf-8")}
KEYS = sorted(QUERIES)
TRUTH = {key: QUERIES[key]["label"] == POS for key in KEYS}
REPO_OF = {key: QUERIES[key]["repo"] for key in KEYS}
REPOS = sorted(set(REPO_OF.values()))
INDEX = {repo: i for i, repo in enumerate(REPOS)}


def load(folder: Path) -> tuple[dict, dict]:
    """Answers by query and the run row by repository."""
    answers, runs = {}, {}
    for path in folder.glob("*.json"):
        row = json.loads(path.read_text(encoding="utf-8"))
        runs[path.stem] = row
        for key, answer in row["answers"].items():
            answers[key] = answer
    return answers, runs


ANSWERS: dict[str, dict] = {}
RUNS: dict[str, dict] = {}
for scope, folder in (("slice", "slice-2"), ("full", "final")):
    for config in ("T1", "S1", "N", "S0", "S2-5", "S3-5", "S4-5", "T3-3", "B1"):
        if (RUN / "eval" / folder / config).is_dir():
            name = config if scope == "slice" else f"{config}@full"
            ANSWERS[name], RUNS[name] = load(RUN / "eval" / folder / config)
for config in ("A-names", "A-params", "A-cross", "A-callback", "A-declared", "A-framework"):
    ANSWERS[config], RUNS[config] = load(RUN / "eval/ablation" / config)
ANSWERS["C1"], RUNS["C1"] = load(RUN / "eval/context/C1-16")
for tool in ("pycg", "pyflow", "jarvis", "semgrep"):
    ANSWERS[tool], RUNS[tool] = load(RUN / "eval/baselines" / tool)
SCA_ROWS = {row["query_id"]: row for row in csv.DictReader(open(SCA, encoding="utf-8"))}
SCA_TOOLS = {"osv": "OSV-Scanner", "pip-audit": "pip-audit", "semgrep": "Semgrep SC", "snyk": "Snyk"}
for tool in SCA_TOOLS:
    ANSWERS["sca:" + tool] = {key: {"verdict": {"ALERT": FOUND, "NO_ALERT": "NO_PATH"}.get(row[tool], "UNKNOWN"),
                                    "path": [], "reason": row[tool]} for key, row in SCA_ROWS.items()}
ANSWERS["sca:any"] = {key: {"verdict": FOUND if any(row[t] == "ALERT" for t in SCA_TOOLS) else
                            ("UNKNOWN" if all(row[t] == "NOT_SCANNED" for t in SCA_TOOLS) else "NO_PATH"),
                            "path": [], "reason": ""} for key, row in SCA_ROWS.items()}
NAMES = {"sca:osv": "OSV-Scanner", "sca:pip-audit": "pip-audit", "sca:semgrep": "Semgrep SC (dependency)",
         "sca:snyk": "Snyk", "sca:any": "Any SCA tool", "B1": "Import check", "pycg": "PyCG", "pyflow": "PyFlow", "jarvis": "JARVIS",
         "semgrep": "Semgrep SC (reachability rules)", "T1": "F-VRA (T1)"}


def verdict(name: str, key: str) -> str:
    return ANSWERS[name].get(key, {}).get("verdict", "UNKNOWN")


# ---------------------------------------------------------------- measures
def counts(name: str, keys=None) -> np.ndarray:
    """tp, fp, fn, unknown among positives, unknown among negatives, tn, per repository."""
    table = np.zeros((len(REPOS), 6))
    for key in keys if keys is not None else KEYS:
        found, real, answer = verdict(name, key) == FOUND, TRUTH[key], verdict(name, key)
        column = (0 if found else 2) if real else (1 if found else 5)
        table[INDEX[REPO_OF[key]], column] += 1
        if answer not in {FOUND, "NO_PATH"}:
            table[INDEX[REPO_OF[key]], 3 if real else 4] += 1
    return table


def prf(total: np.ndarray) -> tuple[float, float, float]:
    tp, fp, fn = total[..., 0], total[..., 1], total[..., 2]
    with np.errstate(invalid="ignore", divide="ignore"):
        p = np.where(tp + fp > 0, tp / (tp + fp), np.nan)
        r = np.where(tp + fn > 0, tp / (tp + fn), np.nan)
        f = np.where(p + r > 0, 2 * p * r / (p + r), 0.0)
    return p, r, f


RNG = np.random.default_rng(SEED)
SAMPLE = RNG.integers(0, len(REPOS), size=(DRAWS, len(REPOS)))
WEIGHTS = np.stack([np.bincount(row, minlength=len(REPOS)) for row in SAMPLE])  # draws x repos


def boot(table: np.ndarray) -> np.ndarray:
    return WEIGHTS @ table  # draws x 6


def ci(values: np.ndarray) -> tuple[float, float]:
    values = values[~np.isnan(values)]
    return float(np.percentile(values, 2.5)), float(np.percentile(values, 97.5))


def mcnemar(a: str, b: str, keys=None) -> tuple[int, int, float]:
    """Queries a answers right and b wrong, the reverse, and the exact two-sided p-value."""
    better = worse = 0
    for key in keys if keys is not None else KEYS:
        right_a = (verdict(a, key) == FOUND) == TRUTH[key]
        right_b = (verdict(b, key) == FOUND) == TRUTH[key]
        better += right_a and not right_b
        worse += right_b and not right_a
    n, low = better + worse, min(better, worse)
    p = min(1.0, 2 * sum(comb(n, i) for i in range(low + 1)) / 2 ** n) if n else 1.0
    return better, worse, p


def row_of(name: str, keys=None) -> dict:
    table = counts(name, keys)
    total = table.sum(0)
    p, r, f = prf(total)
    bp, br, bf = prf(boot(table))
    return {"tool": NAMES.get(name, name), "key": name, "queries": int(total[[0, 1, 2, 5]].sum()),
            "tp": int(total[0]), "fp": int(total[1]), "fn": int(total[2]), "unk_pos": int(total[3]),
            "unk_neg": int(total[4]), "tn": int(total[5]), "precision": float(p), "recall": float(r), "f1": float(f),
            "p_ci": ci(bp), "r_ci": ci(br), "f1_ci": ci(bf),
            "fpr": float(total[1] / (total[1] + total[5])) if total[1] + total[5] else float("nan")}


def write(name: str, rows: list[dict]) -> None:
    if not rows:
        return
    with open(OUT / f"{name}.csv", "w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(dict.fromkeys(k for row in rows for k in row)))
        writer.writeheader()
        writer.writerows(rows)
    NUMBERS[name] = rows


# ---------------------------------------------------------------- RQ1: main table
MAIN = ["sca:osv", "sca:pip-audit", "sca:semgrep", "sca:snyk", "sca:any", "B1", "semgrep", "pycg", "pyflow", "jarvis", "T1"]
main = []
for name in MAIN:
    row = row_of(name)
    if name != "T1":
        better, worse, p = mcnemar("T1", name)
        row |= {"t1_right_only": better, "tool_right_only": worse, "mcnemar_p": p}
    main.append(row)
write("rq1_main", main)

# runs: what each tool finished, by repository
status = []
for name in ("pycg", "pyflow", "jarvis", "T1", "T1@full"):
    held = Counter(row.get("status", "DONE") for row in RUNS[name].values())
    seconds = [row.get("total_seconds", row.get("seconds", 0) + row.get("load_seconds", 0)) for row in RUNS[name].values()]
    status.append({"tool": NAMES.get(name, name), "repos": len(RUNS[name]), **{k: held.get(k, 0) for k in
                   ("DONE", "TIMEOUT", "ERROR", "MEMORY_LIMIT")},
                   "unknown_queries": sum(verdict(name, key) not in {FOUND, "NO_PATH"} for key in KEYS)})
write("rq1_runs", status)
errors = Counter((row.get("error") or "")[:40] for row in RUNS["pycg"].values() if row.get("status") == "ERROR")
NUMBERS["pycg_errors"] = errors.most_common(8)

# baselines on the repositories they completed
completed = []
for name in ("pycg", "pyflow", "jarvis"):
    done = {repo for repo, row in RUNS[name].items() if row.get("status") == "DONE"}
    keys = [key for key in KEYS if REPO_OF[key].replace("/", "__", 1) in done]
    for tool in (name, "T1"):
        row = row_of(tool, keys)
        completed.append({"subset": f"{NAMES[name]} completed", "repos": len(done), "positives": sum(TRUTH[k] for k in keys),
                          **{k: row[k] for k in ("tool", "queries", "tp", "fp", "fn", "precision", "recall", "f1", "f1_ci")}})
    completed[-1]["mcnemar"] = mcnemar("T1", name, keys)
write("rq1_completed", completed)

# complementarity of the path finders
sets = {name: {k for k in KEYS if TRUTH[k] and verdict(name, k) == FOUND} for name in ("T1", "pyflow", "pycg", "jarvis", "S1")}
positives = {k for k in KEYS if TRUTH[k]}
NUMBERS["overlap"] = {
    "positives": len(positives), "T1": len(sets["T1"]), "pyflow": len(sets["pyflow"]), "pycg": len(sets["pycg"]),
    "T1_only_vs_pyflow": len(sets["T1"] - sets["pyflow"]), "pyflow_only_vs_T1": len(sets["pyflow"] - sets["T1"]),
    "both_T1_pyflow": len(sets["T1"] & sets["pyflow"]), "pycg_only_vs_T1": len(sets["pycg"] - sets["T1"]), "jarvis": len(sets["jarvis"]),
    "jarvis_only_vs_T1": len(sets["jarvis"] - sets["T1"]),
    "union_T1_pyflow_pycg": len(sets["T1"] | sets["pyflow"] | sets["pycg"]),
    "union_T1_pyflow_pycg_jarvis": len(sets["T1"] | sets["pyflow"] | sets["pycg"] | sets["jarvis"]),
    "none": len(positives - sets["T1"] - sets["pyflow"] - sets["pycg"]),
    "none_with_jarvis": len(positives - sets["T1"] - sets["pyflow"] - sets["pycg"] - sets["jarvis"])}

# ---------------------------------------------------------------- RQ1: strata
def bins(value: str, edges: list[tuple[str, int, int]]) -> str | None:
    if value == "":
        return None
    number = int(value)
    return next(name for name, low, high in edges if low <= number <= high)


LENGTH = [("0-1", 0, 1), ("2-3", 2, 3), ("4-6", 4, 6), ("7-9", 7, 9), ("10+", 10, 10 ** 6)]
IMPLICIT = [("0", 0, 0), ("1", 1, 1), ("2-3", 2, 3), ("4+", 4, 10 ** 6)]
STRATA = {
    "dependency": lambda q: q["dependency_type"],
    "path length (calls)": lambda q: bins(q["path_calls"], LENGTH),
    "implicit calls on path": lambda q: bins(q["implicit_calls"], IMPLICIT),
    "path inside analysed slice": lambda q: q["path_in_slice"] or None,
    "severity": lambda q: q["severity"],
    "weakness": lambda q: q["weakness_group"],
    "environment incomplete": lambda q: q["environment_incomplete"],
}
ORDER = {"severity": ["CRITICAL", "HIGH", "MODERATE", "LOW"], "path length (calls)": [b[0] for b in LENGTH],
         "implicit calls on path": [b[0] for b in IMPLICIT], "dependency": ["direct", "transitive"]}
strata = []
for title, get in STRATA.items():
    groups = defaultdict(list)
    for key in KEYS:
        if TRUTH[key] and (value := get(QUERIES[key])) is not None:
            groups[value].append(key)
    values = ORDER.get(title) or sorted(groups, key=lambda v: -len(groups[v]))
    for value in values:
        keys = groups.get(value, [])
        if not keys:
            continue
        row = {"stratum": title, "value": value, "positives": len(keys),
               "repos": len({REPO_OF[k] for k in keys})}
        for name in ("T1", "S1", "N", "pyflow", "pycg", "jarvis", "B1"):
            row[name] = sum(verdict(name, k) == FOUND for k in keys) / len(keys)
        strata.append(row)
write("rq1_strata_recall", strata)

# false positives among negatives: near misses
negatives = defaultdict(list)
for key in KEYS:
    if not TRUTH[key]:
        negatives["near miss" if QUERIES[key]["near_miss"] == "True" else "other negative"].append(key)
write("rq1_negatives", [{"group": g, "negatives": len(keys), **{name: sum(verdict(name, k) == FOUND for k in keys)
                         for name in ("T1", "S1", "T3-3", "S3-5", "N", "pyflow", "B1")}} for g, keys in negatives.items()])

# ---------------------------------------------------------------- RQ1: SCA alerts filtered by T1
triage = []
for tool in [*SCA_TOOLS, "any"]:
    name = "sca:" + tool
    alerts = [k for k in KEYS if verdict(name, k) == FOUND]
    real = [k for k in alerts if TRUTH[k]]
    for policy, keep in (("drop NO_PATH", lambda k: verdict("T1", k) != "NO_PATH"),
                         ("keep REACHABLE only", lambda k: verdict("T1", k) == FOUND)):
        kept = [k for k in alerts if keep(k)]
        lost = [k for k in real if not keep(k)]
        triage.append({"tool": NAMES[name], "policy": policy, "alerts": len(alerts), "reachable_alerts": len(real),
                       "precision_before": len(real) / len(alerts), "kept": len(kept),
                       "reduction": 1 - len(kept) / len(alerts),
                       "precision_after": sum(TRUTH[k] for k in kept) / len(kept) if kept else float("nan"),
                       "reachable_dropped": len(lost), "reachable_dropped_share": len(lost) / len(real)})
for severity in ("CRITICAL", "HIGH", "MODERATE", "LOW"):
    alerts = [k for k in KEYS if verdict("sca:any", k) == FOUND and QUERIES[k]["severity"] == severity]
    real = [k for k in alerts if TRUTH[k]]
    kept = [k for k in alerts if verdict("T1", k) == FOUND]
    triage.append({"tool": f"Any SCA, {severity}", "policy": "keep REACHABLE only", "alerts": len(alerts),
                   "reachable_alerts": len(real), "precision_before": len(real) / len(alerts), "kept": len(kept),
                   "reduction": 1 - len(kept) / len(alerts),
                   "precision_after": sum(TRUTH[k] for k in kept) / len(kept) if kept else float("nan"),
                   "reachable_dropped": len(real) - sum(TRUTH[k] for k in kept),
                   "reachable_dropped_share": 1 - sum(TRUTH[k] for k in kept) / len(real)})
write("rq1_triage", triage)
missed = []
for tool in SCA_TOOLS:
    rows = [k for k in KEYS if TRUTH[k] and verdict("sca:" + tool, k) != FOUND]
    missed.append({"tool": SCA_TOOLS[tool], "reachable_without_alert": len(rows),
                   "not_scanned": sum(SCA_ROWS[k][tool] == "NOT_SCANNED" for k in rows)})
write("rq1_sca_missed", missed)

# ---------------------------------------------------------------- RQ1: configurations, design choice, ablation
CONFIGS = ["N", "S0", "S1", "S2-5", "S3-5", "S4-5", "T1", "T3-3", "C1"]
configs = []
for name in CONFIGS:
    row = row_of(name)
    runs = RUNS[name].values()
    row |= {"guessed_edges": sum(r.get("guessed_edges", 0) for r in runs),
            "open_calls_median": statistics.median(r.get("open_calls", 0) for r in runs),
            "seconds_median": statistics.median(r.get("seconds", 0) for r in runs),
            "uses_package_graphs": name.startswith(("S", "N")), "name_guessing": name in {"N", "S2-5", "S3-5", "S4-5", "T3-3"}}
    if name != "T1":
        row["mcnemar_vs_T1"] = mcnemar("T1", name)
    configs.append(row)
write("rq1_configs", configs)


def kinds(name: str, key: str) -> set:
    return {step[2] for step in ANSWERS[name].get(key, {}).get("path", [])}


design = {}
for label, keys in (("S1 only TP", [k for k in KEYS if TRUTH[k] and verdict("S1", k) == FOUND and verdict("T1", k) != FOUND]),
                    ("T1 only TP", [k for k in KEYS if TRUTH[k] and verdict("T1", k) == FOUND and verdict("S1", k) != FOUND]),
                    ("S1 only FP", [k for k in KEYS if not TRUTH[k] and verdict("S1", k) == FOUND and verdict("T1", k) != FOUND]),
                    ("T1 only FP", [k for k in KEYS if not TRUTH[k] and verdict("T1", k) == FOUND and verdict("S1", k) != FOUND]),
                    ("both FP", [k for k in KEYS if not TRUTH[k] and verdict("T1", k) == FOUND and verdict("S1", k) == FOUND])):
    design[label] = {"queries": len(keys), "repos": len({REPO_OF[k] for k in keys}),
                     "S1 path uses a package-graph edge": sum("resolved" in kinds("S1", k) for k in keys),
                     "T1 status not DONE": sum(RUNS["T1"].get(REPO_OF[k].replace("/", "__", 1), {}).get("status") != "DONE" for k in keys),
                     "packages": Counter(QUERIES[k]["package"] for k in keys).most_common(5)}
NUMBERS["design_T1_vs_S1"] = design
s1_bad = [k for k in KEYS if not TRUTH[k] and verdict("S1", k) == FOUND and verdict("T1", k) != FOUND]
NUMBERS["s1_fp_examples"] = [{"q": k[:12], "repo": REPO_OF[k], "package": QUERIES[k]["package"],
                               "path": [f"{s[0]} [{s[2]}]" for s in ANSWERS["S1"][k]["path"]][-5:]} for k in s1_bad[:6]]

ablation = []
base = counts("T1")
for name in ("A-names", "A-params", "A-cross", "A-callback", "A-declared", "A-framework", "C1"):
    other = counts(name)
    _, _, f_base = prf(boot(base))
    _, _, f_other = prf(boot(other))
    t, o = base.sum(0), other.sum(0)
    _, _, fb = prf(t)
    _, _, fo = prf(o)
    ablation.append({"variant": name, "tp": int(o[0]), "fp": int(o[1]), "delta_tp": int(t[0] - o[0]),
                     "delta_fp": int(t[1] - o[1]), "f1": float(fo), "gain_of_T1": float(fb - fo),
                     "gain_ci": ci(f_base - f_other), "mcnemar": mcnemar("T1", name)})
write("rq1_ablation", ablation)

# ---------------------------------------------------------------- RQ1: where T1 misses, and its false positives
miss_rows = {row["q"]: row for row in json.loads((RUN / "misses.json").read_text(encoding="utf-8"))}
MECHANISMS = [  # read from the labeller's note on the edge T1 could not take; first match wins
    ("middleware / ASGI app chain", ("middleware", "self.app", "asgi", "build_middleware_stack")),
    ("registry or lookup table", ("regist", "lookup", "table", "mapping", "dict", "settings", "entry point", "plugin")),
    ("async protocol (__await__, __aenter__)", ("__await__", "__aenter__", "__aexit__", "awaits", "await ")),
    ("callback, thread or scheduler", ("callback", "thread", "executor", "calllater", "schedule", "signal", "hook")),
    ("decorator or wrapper", ("decorat", "wrapper", "wraps")),
    ("property or descriptor", ("property", "descriptor", "__get__")),
    ("dynamic attribute or getattr", ("getattr", "dynamic", "%s", "import_module")),
]


def mechanism(why: str) -> str:
    text = why.lower()
    return next((name for name, words in MECHANISMS if any(w in text for w in words)), "other")


fn = Counter()
mech = Counter()
for key in KEYS:
    if not TRUTH[key] or verdict("T1", key) == FOUND:
        continue
    answer = ANSWERS["T1"].get(key, {})
    if answer.get("verdict") == "UNKNOWN":
        fn["no answer: " + (answer.get("reason") or "?")] += 1
    elif QUERIES[key]["path_in_slice"] == "False":
        fn["reference path leaves the analysed slice"] += 1
    elif key in miss_rows:
        row = miss_rows[key]
        if row["i"] < 0:
            fn["breaks at the entry point"] += 1
        elif not row["kind"]:
            fn["reaches the last function, other target"] += 1
        else:
            where = "application code" if row["file"].startswith("app/") else "package code"
            fn[f"breaks in {where}, {'explicit call' if row['kind'] == 'call' else 'implicit call'}"] += 1
            mech[(row["kind"], mechanism(row["why"]))] += 1
    else:
        fn["no reference path recorded"] += 1
NUMBERS["t1_misses"] = fn.most_common()
NUMBERS["t1_miss_mechanisms"] = [[kind, name, n] for (kind, name), n in mech.most_common()]

fps = [k for k in KEYS if not TRUTH[k] and verdict("T1", k) == FOUND]
NUMBERS["t1_false_positives"] = {
    "count": len(fps), "repos": len({REPO_OF[k] for k in fps}), "near_miss": sum(QUERIES[k]["near_miss"] == "True" for k in fps),
    "vf_concern": sum(QUERIES[k]["vf_concern"] == "True" for k in fps),
    "packages": Counter(QUERIES[k]["package"] for k in fps).most_common(8),
    # kinds() is a set: break ties by name so the order does not follow string hashing.
    "edge_kinds": sorted(Counter(s for k in fps for s in kinds("T1", k)).items(), key=lambda item: (-item[1], item[0]))}

# witnesses of the true positives
tps = [k for k in KEYS if TRUTH[k] and verdict("T1", k) == FOUND]
inferred = {"receiver", "constructor", "callback", "property", "decorator"}
steps = Counter(step[2] for k in tps for step in ANSWERS["T1"][k]["path"][1:])
lengths = [len(ANSWERS["T1"][k]["path"]) - 1 for k in tps]
reference = [int(QUERIES[k]["path_calls"]) for k in tps if QUERIES[k]["path_calls"]]
NUMBERS["t1_witnesses"] = {
    "true_positives": len(tps), "edge_kinds": steps.most_common(),
    "with_inferred_edge": sum(bool(kinds("T1", k) & inferred) for k in tps),
    "with_callback_or_decorator_or_property": sum(bool(kinds("T1", k) & {"callback", "decorator", "property"}) for k in tps),
    "length_median": statistics.median(lengths), "length_p90": float(np.percentile(lengths, 90)),
    "reference_length_median": statistics.median(reference),
    "same_target_as_reference": sum(ANSWERS["T1"][k]["path"][-1][0] == QUERIES[k]["target_vf"] for k in tps),
    "length_equal": sum(len(ANSWERS["T1"][k]["path"]) - 1 == int(QUERIES[k]["path_calls"] or -9) for k in tps),
    "length_shorter": sum(len(ANSWERS["T1"][k]["path"]) - 1 < int(QUERIES[k]["path_calls"] or -9) for k in tps),
}

# ---------------------------------------------------------------- RQ2: cost per repository
store = build.STORE / build.store_id()
facts = build.read_json(store / "facts_seconds.json")
cases = ev.cases(store, only_slice=True)
full_cases = ev.cases(store, merged=True)  # the whole-environment run (eval/final) used these
cost = []
for repo, case in cases.items():
    if not Path(case["project"]).is_file():
        continue
    project = build.read_json(case["project"])
    app = facts.get("app:" + project["application"], {}).get("seconds")
    name = repo.replace("/", "__", 1)
    t1 = RUNS["T1"].get(name, {})
    link = t1.get("seconds", 0) + t1.get("load_seconds", 0)
    package = sum(facts[sha]["seconds"] for sha in case["slice"] if "seconds" in facts.get(sha, {}))
    full = RUNS["T1@full"].get(name, {})
    cost.append({"repo": repo, "slice_releases": len(case["slice"]), "app_facts": app, "package_facts": package,
                 "t1_link": link, "t1_scratch": (app or 0) + package + link,
                 "t1_full_link": full.get("seconds", 0) + full.get("load_seconds", 0),
                 "t1_full_packages_loaded": full.get("packages_loaded"),
                 "pycg": RUNS["pycg"].get(name, {}).get("total_seconds"), "pycg_status": RUNS["pycg"].get(name, {}).get("status"),
                 "pyflow": RUNS["pyflow"].get(name, {}).get("total_seconds"), "pyflow_status": RUNS["pyflow"].get(name, {}).get("status"),
                 "jarvis": RUNS["jarvis"].get(name, {}).get("total_seconds"), "jarvis_status": RUNS["jarvis"].get(name, {}).get("status")})
write("rq2_cost_repos", cost)


def spread_of(values) -> dict:
    values = sorted(v for v in values if v is not None)
    return {"n": len(values), "median": statistics.median(values), "p90": float(np.percentile(values, 90)),
            "p95": float(np.percentile(values, 95)), "max": max(values), "total_hours": sum(values) / 3600}


NUMBERS["rq2_cost"] = {column: spread_of(row[column] for row in cost)
                       for column in ("t1_link", "t1_scratch", "t1_full_link", "pycg", "pyflow", "jarvis", "app_facts", "package_facts")}
NUMBERS["rq2_cost"]["pycg_done"] = spread_of(r["pycg"] for r in cost if r["pycg_status"] == "DONE")
NUMBERS["rq2_cost"]["pyflow_done"] = spread_of(r["pyflow"] for r in cost if r["pyflow_status"] == "DONE")
NUMBERS["rq2_cost"]["jarvis_done"] = spread_of(r["jarvis"] for r in cost if r["jarvis_status"] == "DONE")

# reuse inside the v16 corpus itself
for label, chosen in (("slice", {repo: case["slice"] for repo, case in cases.items()}),
                      ("full", {repo: build.read_json(case["project"])["wheels"] for repo, case in full_cases.items()
                               if Path(case["project"]).is_file()})):
    uses = Counter(sha for shas in chosen.values() for sha in shas)
    timed = {sha: facts[sha]["seconds"] for sha in uses if "seconds" in facts.get(sha, {})}
    NUMBERS[f"rq2_reuse_{label}"] = {
        "repos": len(chosen), "release_uses": sum(uses.values()), "distinct_releases": len(uses),
        "used_by_2_or_more": sum(n >= 2 for n in uses.values()), "most_used": uses.most_common(1)[0][1],
        "timed_distinct": len(timed), "hours_once": sum(timed.values()) / 3600,
        "hours_per_application": sum(timed[sha] * uses[sha] for sha in timed) / 3600}

# ---------------------------------------------------------------- RQ2: scope, slice against whole environment
scope = []
for name in ("T1", "S1", "N", "T3-3"):
    for label, key in (("slice", name), ("whole environment", f"{name}@full")):
        row = row_of(key)
        outside = [k for k in KEYS if TRUTH[k] and QUERIES[k]["path_in_slice"] == "False"]
        runs = list(RUNS[key].values())
        scope.append({"config": name, "scope": label, "tp": row["tp"], "fp": row["fp"], "fn": row["fn"],
                      "unknown": row["unk_pos"] + row["unk_neg"], "precision": row["precision"], "recall": row["recall"],
                      "f1": row["f1"], "f1_ci": row["f1_ci"],
                      "found_outside_slice": sum(verdict(key, k) == FOUND for k in outside), "outside_slice": len(outside),
                      "packages_loaded_median": statistics.median(r.get("packages_loaded", 0) for r in runs),
                      "seconds_median": statistics.median(r.get("seconds", 0) + r.get("load_seconds", 0) for r in runs),
                      "not_done": sum(r.get("status") != "DONE" for r in runs)})
write("rq2_scope", scope)

(OUT / "numbers.json").write_text(json.dumps(NUMBERS, indent=1, default=str), encoding="utf-8")
print("wrote", OUT)
