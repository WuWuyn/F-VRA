"""Which functions T1 reaches in the evaluation repositories (sliced scope), for every way of choosing the targets.

  .venv/Scripts/python.exe report/targets.py

What T1 reaches does not depend on the targets, so each repository is linked once and the answer is read for the
reference functions, the functions the fix changes and the top 20 of both rankings. Needs data/ranks.json.gz.
Writes data/reached_v16.json; the evaluation folder is only read.
"""
from collections import defaultdict
import gzip
import json
from multiprocessing import Pool
from pathlib import Path
import sys

HERE = Path(__file__).parent
OUT_NAME = "reached_v16.json"
REPO = HERE.resolve().parent
sys.path[:0] = [str(REPO / "evaluation"), str(REPO / "src")]
import build_store as build  # noqa: E402
import run_eval as ev  # noqa: E402
from pyshare.fvra import link  # noqa: E402


def one(repo: str, row: dict, targets: list[str], store: str) -> tuple[str, dict]:
    project = build.read_json(Path(row["project"]))
    program = link.Program(Path(store), project["application"], project["packages"])
    for target in targets:
        program.ensure(target)
    present = [target for target in targets if target in program.functions]
    result = link.analyse(program, [*project["entry_points"], *project["package_roots"]], set(targets), "T1", cap=5,
                          seconds=600)
    return repo, {"status": result["status"], "present": present, "reached": sorted(result["paths"])}


def guarded(item: tuple) -> tuple[str, dict]:
    try:
        return one(*item)
    except Exception as error:  # one repository must not lose the rest; it is reported and counted
        return item[0], {"status": f"ERROR {error!r}"[:200], "present": [], "reached": []}


def main() -> None:
    store = build.STORE / build.store_id()
    lists = defaultdict(dict)
    with gzip.open(HERE / "data/ranks.json.gz", "rt", encoding="utf-8") as stream:
        for row in json.load(stream):
            cve, package = row["case"].split("::", 1)
            key = cve, build.canonical(package)
            if row["mode"].startswith("P_"):
                lists[key][row["mode"]] = row["top"]
            if "modified" in row:
                lists[key]["MODIFIED"] = row["modified"]
    print("engine", ev.OUT, ev.code_id(), flush=True)
    cases, plan = ev.cases(store, only_slice=True), {}
    for repo, row in cases.items():
        plan[repo] = {query["id"]: {"REFERENCE": query["targets"], **lists.get((query["cve"], query["distribution"]), {})}
                      for query in row["queries"]}
    out = {}
    jobs = [(repo, {"project": str(row["project"])},
             sorted({name for query in plan[repo].values() for many in query.values() for name in many if name}), str(store))
            for repo, row in cases.items()]
    with Pool(3, maxtasksperchild=20) as pool:
        for done, (repo, result) in enumerate(pool.imap_unordered(guarded, jobs), 1):
            out[repo] = result | {"queries": plan[repo]}
            if result["status"] != "DONE":
                print(repo, result["status"], flush=True)
            if done % 50 == 0:
                print(done, flush=True)
    # targets_stats.py draws its bootstrap samples over the repositories in the order of this file, so the order
    # is kept: that of the published file, then the rest by name. Workers finish in no fixed order.
    target = HERE / "data" / OUT_NAME
    known = list(json.loads(target.read_bytes())) if target.is_file() else []
    order = [repo for repo in known if repo in out] + sorted(set(out) - set(known))
    target.write_text(json.dumps({repo: out[repo] for repo in order}), encoding="utf-8")


if __name__ == "__main__":
    main()
