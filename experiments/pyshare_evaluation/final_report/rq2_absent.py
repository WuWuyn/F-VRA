"""RQ2a: why a localized function is not in the installed code (v16, sliced scope).

  .venv/Scripts/python.exe experiments/pyshare_evaluation/final_report/rq2_absent.py

For every query whose top-1 target (either mode) is absent from the installed code, the scope of its repository is
loaded again (facts only, no linking) and the absent name is placed in one of these groups:
  root not installed   the import root of the name is not a package of the scope (tests., tools., docs., src., ...)
  module not shipped   the root is installed, but the module is not in its release (a file left out of the wheel)
  function not there   the module is installed, but not the function or method (renamed, added later, or removed)
Writes results/rq2_absent.json.
"""
from collections import Counter, defaultdict
import json
import os
from pathlib import Path
import sys

os.environ["PYSHARE_DATASET"] = "v16"
HERE = Path(__file__).parent
REPO = HERE.resolve().parents[2]
sys.path[:0] = [str(REPO / "tools"), str(REPO / "src")]
import build_reachability as build  # noqa: E402
import pyshare_eval as ev  # noqa: E402
import pyshare_link as link  # noqa: E402

RUN = REPO / "artifacts/pipeline_runs/evaluation-v16-20261214"
DATA = json.loads((HERE / "data/reached_v16.json").read_text(encoding="utf-8"))
TRUTH = {row["query_id"]: row["decision"] for row in json.loads((RUN / "inputs/labels.json").read_text(encoding="utf-8"))}
MODES = ("P_DUAL_PRESENT", "P_DUAL_HIDDEN")


def main() -> None:
    store = build.RUNS / "pyshare-build" / build.engine_id()
    cases = ev.cases("eval", store, only_slice=True)
    wanted = defaultdict(set)  # repo -> absent top-1 names
    queries = []
    for repo, item in DATA.items():
        present = set(item["present"])
        for key, lists in item["queries"].items():
            if TRUTH.get(key, "UNKNOWN") == "UNKNOWN" or not {"REFERENCE", "MODIFIED", *MODES} <= set(lists):
                continue
            for mode in MODES:
                top = lists[mode][0] if lists[mode] else None
                if top and top not in present:
                    wanted[repo].add(top)
                    queries.append((repo, key, mode, top))
    groups, examples = {}, defaultdict(Counter)
    for repo, names in wanted.items():
        project = build.read_json(Path(cases[repo]["project"]))
        program = link.Program(Path(store), project["application"], project["packages"])
        for name in names:
            program.ensure(name)
            root = name.partition(".")[0]
            parts = name.split(".")
            prefixes = [".".join(parts[:i]) for i in range(len(parts) - 1, 0, -1)]
            if root not in program.keys:
                group = "root not installed"
            elif not any(p in program.modules for p in prefixes):
                group = "module not shipped"
            else:
                group = "function not there"
            groups[repo, name] = group
    out = {}
    for mode in MODES:
        rows = [(repo, key, top) for repo, key, m, top in queries if m == mode]
        count = Counter(groups[repo, top] for repo, _, top in rows)
        names = Counter((groups[repo, top], top) for repo, _, top in rows)
        for (group, top), v in names.most_common():
            examples[mode, group][top] = v
        out[mode] = {"queries": len(rows), "groups": dict(count),
                     "distinct_names": len({top for *_, top in rows}),
                     "examples": {g: dict(examples[mode, g].most_common(8)) for g in count}}
        print(f"\n== {mode}: {len(rows)} queries", dict(count))
        for g in count:
            print(" ", g, examples[mode, g].most_common(6))
    (HERE / "results/rq2_absent.json").write_text(json.dumps(out, indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
