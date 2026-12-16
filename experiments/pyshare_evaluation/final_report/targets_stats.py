"""Effect of the choice of targets on the v15 verdicts, from data/reached.json."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import random

HERE = Path(__file__).parent
REPO = HERE.resolve().parents[2]
import os
V16 = os.environ.get("PYSHARE_DATASET") == "v16"  # v16: labels v16, the sliced T1 run of the main table
RUN = REPO / ("artifacts/pipeline_runs/evaluation-v16-20261214" if V16 else "artifacts/pipeline_runs/evaluation-v15-20261214")
DATA = json.loads((HERE / ("data/reached_v16.json" if V16 else "data/reached.json")).read_text(encoding="utf-8"))
SUFFIX = "_v16" if V16 else ""
TRUTH = {row["query_id"]: row["decision"] for row in json.loads((RUN / "inputs/labels.json").read_text(encoding="utf-8"))}
OFFICIAL = {}
for path in (RUN / ("eval/slice-2/T1" if V16 else "eval/final/T1")).glob("*.json"):
    for key, answer in json.loads(path.read_text(encoding="utf-8"))["answers"].items():
        OFFICIAL[key] = answer["verdict"]
CHOICES = [("Reference functions", "REFERENCE", None), ("Changed by the fix", "MODIFIED", None)] + [
    (f"{name}, top {k}", mode, k) for mode, name in (("P_DUAL_PRESENT", "Patch present"), ("P_DUAL_HIDDEN", "Patch hidden")) for k in (1, 3, 5)]

rows = []
for repo, item in DATA.items():
    present, reached = set(item["present"]), set(item["reached"])
    for key, lists in item["queries"].items():
        row = {"q": key, "repo": repo, "truth": TRUTH[key], "status": item["status"]}
        for name, mode, k in CHOICES:
            if mode not in lists:
                row[name] = None  # no ranking exists for this CVE and package
                continue
            targets = [x for x in (lists[mode][:k] if k else lists[mode]) if x]
            row[name] = ("REACHABLE" if reached & set(targets) else "NOT_BOUND" if not present & set(targets)
                         else "UNKNOWN" if item["status"] != "DONE" else "NO_PATH")
        rows.append(row)
print("repositories", len(DATA), Counter(item["status"] for item in DATA.values()), "queries", len(rows))
base = "Reference functions"
print("differs from the stored T1 verdicts", sum((row[base] == "REACHABLE") != (OFFICIAL[row["q"]] == "REACHABLE") for row in rows))
print("missing lists", {name: sum(row[name] is None for row in rows) for name, *_ in CHOICES})
pool = [row for row in rows if row["truth"] != "UNKNOWN" and all(row[name] is not None for name, *_ in CHOICES)]
print("scored on", len(pool), Counter(row["truth"] for row in pool), "repos", len({row["repo"] for row in pool}))
bound = [row for row in pool if all(row[name] != "NOT_BOUND" for name, *_ in CHOICES)]
print("bound in every choice", len(bound))
by = defaultdict(list)
for row in pool:
    by[row["repo"]].append(row)
names, rnd = list(by), random.Random(20261215)
draws = [[row for name in rnd.choices(names, k=len(names)) for row in by[name]] for _ in range(2000)]


def rates(sample, name):
    tp = sum(r[name] == "REACHABLE" and r["truth"] == "REACHABLE" for r in sample)
    found = sum(r[name] == "REACHABLE" for r in sample)
    positive = sum(r["truth"] == "REACHABLE" for r in sample)
    p, r = tp / found if found else 0, tp / positive if positive else 0
    return p, r, 2 * p * r / (p + r) if p + r else 0


out = {"queries": len(pool), "bound": len(bound)}
for name, *_ in CHOICES:
    values, drawn = rates(pool, name), list(zip(*(rates(draw, name) for draw in draws)))
    spans = [(sorted(x)[50], sorted(x)[1949]) for x in drawn]
    count = Counter((row["truth"][:5], row[name]) for row in pool)
    moves = Counter((row[base], row[name]) for row in pool)
    alone = rates(bound, name)
    out[name] = {"rates": values, "spans": spans, "moves": {"->".join(k): v for k, v in moves.items()},
                 "tp": count["REACH", "REACHABLE"], "fp": count["UNREA", "REACHABLE"],
                 "gain": sum(v for (a, b), v in moves.items() if a != "REACHABLE" and b == "REACHABLE"),
                 "loss": sum(v for (a, b), v in moves.items() if a == "REACHABLE" and b != "REACHABLE")}
    print(f"{name:24} TP {count['REACH', 'REACHABLE']:3} FP {count['UNREA', 'REACHABLE']:3} not bound {sum(row[name] == 'NOT_BOUND' for row in pool):3}",
          " ".join(f"{k} {100 * v:.1f} [{100 * a:.1f}, {100 * b:.1f}]" for k, v, (a, b) in zip("PRF", values, spans)),
          "| gained", out[name]["gain"], "lost", out[name]["loss"], "| bound only F", round(100 * alone[2], 1), dict(moves))
(HERE / f"data/targets_stats{SUFFIX}.json").write_text(json.dumps(out, indent=1), encoding="utf-8")

print("\nF1 differences, same repositories drawn for both")
for a, b in [(name, base) for name, *_ in CHOICES[1:]] + [("Patch present, top 5", "Patch hidden, top 5"), ("Patch present, top 3", "Patch hidden, top 3"),
                                                       ("Changed by the fix", "Patch present, top 3"), ("Changed by the fix", "Patch present, top 5")]:
    drawn = sorted(rates(draw, a)[2] - rates(draw, b)[2] for draw in draws)
    print(f"{a} - {b}: {100 * (rates(pool, a)[2] - rates(pool, b)[2]):+.1f} [{100 * drawn[50]:.1f}, {100 * drawn[1949]:.1f}]")
moves = {}
for name, *_ in CHOICES[1:]:
    count = Counter()
    for row in pool:
        was, now, right = row[base] == "REACHABLE", row[name] == "REACHABLE", row["truth"] == "REACHABLE"
        if was != now:
            count[("gained" if now else "lost") + (" right" if right else " wrong")] += 1
    moves[name] = dict(count) | {"f1": rates(pool, name)[2]}
    print(name, moves[name], "repos with a change", len({row["repo"] for row in pool if (row[base] == "REACHABLE") != (row[name] == "REACHABLE")}))
(HERE / f"data/targets_moves{SUFFIX}.json").write_text(json.dumps(moves | {base: {"f1": rates(pool, base)[2]}}, indent=1), encoding="utf-8")
