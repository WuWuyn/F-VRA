"""RQ2b: which localization errors change a T1 verdict, and in which direction (v16, sliced scope).

  .venv/Scripts/python.exe experiments/pyshare_evaluation/final_report/rq2_errors.py

Reads data/reached_v16.json (from targets.py with PYSHARE_DATASET=v16) and the v16 labels; T1 is not run again.
What T1 reaches does not depend on the targets, so the verdict of each choice of targets is read from the reached set.
Writes results/rq2_errors.json.
"""
from collections import Counter
import json
from pathlib import Path

HERE = Path(__file__).parent
REPO = HERE.resolve().parents[2]
RUN = REPO / "artifacts/pipeline_runs/evaluation-v16-20261214"
DATA = json.loads((HERE / "data/reached_v16.json").read_text(encoding="utf-8"))
TRUTH = {row["query_id"]: row["decision"] for row in json.loads((RUN / "inputs/labels.json").read_text(encoding="utf-8"))}
CHOICES = [("Changed by the fix", "MODIFIED", None)] + [
    (f"{name}, top {k}", mode, k) for mode, name in (("P_DUAL_PRESENT", "Patch present"), ("P_DUAL_HIDDEN", "Patch hidden"))
    for k in (1, 3, 5)]
MODES = {"REFERENCE"} | {mode for _, mode, _ in CHOICES}


def module(name: str) -> str:
    """Module part of a dotted function name: drop the function and any class whose name starts with a capital."""
    parts = name.split(".")[:-1]
    while parts and parts[-1][:1].isupper():
        parts.pop()
    return ".".join(parts)


def classify(truth: bool, refs: set, targets: set, present: set, reached: set) -> str:
    """Effect of replacing the reference functions by the targets on one query."""
    ref_pos, loc_pos = bool(refs & reached), bool(targets & reached)
    hit = bool(targets & refs)
    if ref_pos and loc_pos:
        return "kept positive, same function" if targets & refs & reached else "kept positive, other function"
    if not ref_pos and not loc_pos:
        if not targets & present:
            return "kept negative, targets not installed"
        return "kept negative, hit" if hit else "kept negative, miss"
    if ref_pos:  # lost a positive
        if not targets & present:
            return "lost: E1 targets not installed"
        return "lost: E2a partial hit, reached function missing" if hit else "lost: E2b no reference function"
    # gained a positive; every reached target is a non-reference function here
    return "gained: E3 non-reference function reached"


pool = []
for repo, item in DATA.items():
    present, reached = set(item["present"]), set(item["reached"])
    for key, lists in item["queries"].items():
        if TRUTH.get(key, "UNKNOWN") == "UNKNOWN" or not MODES <= set(lists):
            continue
        pool.append((repo, key, TRUTH[key] == "REACHABLE", lists, present, reached))
print("queries", len(pool), "reachable", sum(p[2] for p in pool))

out = {"queries": len(pool), "reachable": sum(p[2] for p in pool), "choices": {}}
for name, mode, k in CHOICES:
    effects, extra = Counter(), Counter()
    for repo, key, truth, lists, present, reached in pool:
        refs = set(lists["REFERENCE"])
        targets = {x for x in (lists[mode][:k] if k else lists[mode]) if x}
        effect = classify(truth, refs, targets, present, reached)
        effects[effect, "reachable" if truth else "unreachable"] += 1
        if effect.startswith("gained"):
            other = (targets & reached) - refs
            ref_modules, ref_classes = {module(r) for r in refs}, {r.rpartition(".")[0] for r in refs}
            where = ("same class as a reference function" if any(o.rpartition(".")[0] in ref_classes for o in other)
                     else "same module" if any(module(o) in ref_modules for o in other) else "other module")
            extra[where, "FP" if not truth else "TP"] += 1
    rows = {f"{e} | {t}": v for (e, t), v in sorted(effects.items())}
    out["choices"][name] = {"effects": rows, "gained_location": {f"{w} | {t}": v for (w, t), v in sorted(extra.items())}}
    print(f"\n== {name}")
    for row, v in rows.items():
        print(f"  {v:4}  {row}")
    print("  gained, where the reached target lies:", dict(extra))
(HERE / "results/rq2_errors.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
