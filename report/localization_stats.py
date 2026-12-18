"""Tables of the localization part, from data/ranks.json.gz. Intervals redraw packages 2,000 times."""
from collections import Counter, defaultdict
import gzip
import json
from pathlib import Path
import random
import statistics

HERE = Path(__file__).parent
MODES = ("D_LEX", "D_SEM", "P_DUAL_HIDDEN", "P_DUAL_PRESENT")
H, P = MODES[2:]
with gzip.open(HERE / "data/ranks.json.gz", "rt", encoding="utf-8") as stream:
    ROWS = json.load(stream)
D = {mode: {row["case"]: row for row in ROWS if row["mode"] == mode} for mode in MODES}
CASES = sorted(set.intersection(*(set(D[mode]) for mode in MODES)))
PACKAGES = defaultdict(list)
for case in CASES:
    PACKAGES[case.split("::", 1)[1].lower()].append(case)


def within(ranks, k):
    return [rank is not None and rank <= k for rank in ranks]


def hit(ranks, k): return float(any(within(ranks, k)))
def recall(ranks, k): return sum(within(ranks, k)) / len(ranks)
def full(ranks, k): return float(all(within(ranks, k)))
def mrr(ranks, k=20): return 1 / min([r for r in ranks if r and r <= k], default=float("inf"))


_names, _random = list(PACKAGES), random.Random(20261215)
DRAWS = [[case for name in _random.choices(_names, k=len(_names)) for case in PACKAGES[name]] for _ in range(2000)]


def spread(value, cases=None, digits=1, scale=100):
    values = {case: value(case) for case in (cases or CASES)}
    middle = sum(values.values()) / len(values)
    drawn = sorted(sum(values[c] for c in draw if c in values) / max(1, sum(c in values for c in draw)) for draw in DRAWS)
    return [round(scale * x, digits) for x in (middle, drawn[50], drawn[1949])]


def get(mode, field="ranks"):
    return lambda case: D[mode][case][field]


def main():
    out = {"cases": len(CASES), "packages": len(PACKAGES), "labels": sum(len(D[P][c]["ranks"]) for c in CASES)}
    print(out)
    for field in ("ranks", "strict"):
        for mode in MODES:
            at = get(mode, field)
            row = {"hit1": spread(lambda c: hit(at(c), 1)), "hit5": spread(lambda c: hit(at(c), 5)), "recall5": spread(lambda c: recall(at(c), 5)),
                   "full5": spread(lambda c: full(at(c), 5)), "mrr": spread(lambda c: mrr(at(c)), digits=3, scale=1), "hit20": spread(lambda c: hit(at(c), 20))}
            out[f"{field}/{mode}"] = row
            print(field, mode, row)
    root = [c for c in CASES if "root_cause_vf" in D[P][c]["roles"]]
    print("root cause only", len(root), {m: round(100 * statistics.mean(hit([r for r, role in zip(D[m][c]["ranks"], D[m][c]["roles"]) if role == "root_cause_vf"], 5) for c in root), 1) for m in MODES})
    for a, b, fa, fb, name in ((P, H, "ranks", "ranks", "present-hidden"), ("D_SEM", "D_LEX", "ranks", "ranks", "semantic-lexical"), (H, "D_LEX", "ranks", "ranks", "hidden-lexical"),
                               (H, H, "ranks", "pool", "rerank hidden"), (P, P, "ranks", "pool", "rerank present")):
        for k in (1, 5):
            out[f"{name}@{k}"] = spread(lambda c: hit(D[a][c][fa], k) - hit(D[b][c][fb], k))
            print(name, k, out[f"{name}@{k}"], "before", round(100 * statistics.mean(hit(D[b][c][fb], k) for c in CASES), 1))
    for mode in (H, P):
        where = Counter()
        for c in CASES:
            r, pool = D[mode][c]["ranks"], D[mode][c]["pool"]
            where["1" if hit(r, 1) else "2-5" if hit(r, 5) else "6-20" if hit(r, 20) else "dropped" if any(pool) else "absent"] += 1
        out[f"where/{mode}"] = where
        print(mode, {k: round(100 * v / len(CASES), 1) for k, v in where.items()})
    for low, high in ((1, 1), (2, 2), (3, 5), (6, 999)):
        chosen = [c for c in CASES if low <= len(D[P][c]["ranks"]) <= high]
        print("labels", low, high, len(chosen), {m: [round(100 * statistics.mean(f(D[m][c]["ranks"], 5) for c in chosen), 1) for f in (hit, recall, full)] for m in (H, P)})
    sizes = sorted(D[P][c]["functions"] for c in CASES)
    print("functions median", sizes[len(sizes) // 2], "p90", sizes[int(.9 * len(sizes))])
    # the fix itself as the answer
    have = [c for c in CASES if "modified" in D["D_LEX"][c]]
    found, removed, size = (lambda c: D["D_LEX"][c]["modified_found"]), (lambda c: D["D_LEX"][c]["removed_found"]), (lambda c: len(D["D_LEX"][c]["modified"]))
    sizes = [size(c) for c in have]
    print("modified", len(have), "empty", sum(s == 0 for s in sizes), "median", statistics.median(sizes), "mean", round(statistics.mean(sizes), 1), "<=5", sum(0 < s <= 5 for s in sizes) / len(have), "==1", sum(s == 1 for s in sizes) / len(have))
    for name, f in (("hunk lines", found), ("removed lines only", removed)):
        print(" ", name, "any", spread(lambda c: float(any(f(c))), have), "recall", spread(lambda c: sum(f(c)) / len(f(c)), have), "full", spread(lambda c: float(all(f(c))), have))
    some = [c for c in have if size(c)]
    print("  precision", round(100 * statistics.mean(sum(found(c)) / size(c) for c in some), 1), "ranking cut to the same size: recall",
          {m: round(100 * statistics.mean(recall(D[m][c]["ranks"], max(1, size(c))) for c in some), 1) for m in (H, P)}, "set recall there", round(100 * statistics.mean(sum(found(c)) / len(found(c)) for c in some), 1))
    few = [c for c in have if 0 < size(c) <= 5]
    print("  at most five changed", len(few), "set recall", round(100 * statistics.mean(sum(found(c)) / len(found(c)) for c in few), 1), {m: round(100 * statistics.mean(recall(D[m][c]["ranks"], 5) for c in few), 1) for m in (H, P)})
    not_changed = [c for c in have if not any(found(c))]
    print("  label outside the changed functions", len(not_changed), {m: round(100 * statistics.mean(hit(D[m][c]["ranks"], 5) for c in not_changed), 1) for m in MODES})
    for mode in (H, P):
        calls, time = sorted(D[mode][c]["calls"] for c in CASES), sorted(D[mode][c]["ms"] for c in CASES)
        print(mode, "calls median", calls[len(calls) // 2], "seconds median", round(time[len(time) // 2] / 1000))
    (HERE / "data/localization_stats.json").write_text(json.dumps(out, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
