"""Answer every query of a data set from the build store, and score the answers.

  python tools/pyshare_eval.py run --set dev  --configs N,S0,S1,S2:5,S3:5,S4:5
  python tools/pyshare_eval.py run --set eval --configs S3:5
  python tools/pyshare_eval.py score --set eval

A configuration is NAME or NAME:CAP, and @slice after it leaves only the packages
that hold a vulnerable function and those that depend on them. Each repository runs in its own process
under a time and memory limit, and its answers are stored per configuration, so
a second run only does what is missing. Labels are read when scoring, never
while answering.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
import csv
import hashlib
import json
from pathlib import Path
import random
import subprocess
import sys
import time

import build_reachability as build
from pyshare_facts import FACTS_FORMAT
import pyshare_ablation
import pyshare_context
import pyshare_dev as dev
import pyshare_link as link

OUT = build.DATA["out"]
LABELS = build.RUNS / "path-review-all/queries"
OLD_LABELS = dev.OLD / "artifacts/research/reachability/receiver_fallback_50000_v1/accounting_873.csv"
POSITIVE, NEGATIVE = "REACHABLE", "UNREACHABLE_IN_SCOPE"


def cases(name: str, store: Path, only_slice: bool = False, merged: bool = False) -> dict[str, dict]:
    """Repository -> project file and queries with their target functions.

    only_slice takes the project files built with build_reachability.py projects --slice,
    merged those built with --merge.
    """
    found: dict[str, dict] = {}
    if name == "dev":
        for row in build.lines(dev.TARGETS):
            project = row["project_id"]
            if project not in found:
                found[project] = {"project": store / "dev" / f"{project}.json.gz", "queries": []}
            targets = sorted({item["source_identity"]["symbol"] for item in row["target_set"]
                              if item.get("source_identity", {}).get("symbol")})
            found[project]["queries"].append({"id": row["record_id"], "targets": targets,
                                              "distribution": row["distribution"]})
        kept = dev.scopes()
        return {project: row for project, row in found.items() if project in kept}
    args = argparse.Namespace(inputs=build.INPUTS, workspace=build.DATA["workspace"], slice=False,
                              entry_points=build.DATA["entry_points"])
    by_scope = defaultdict(list)
    for row in build.lines(args.inputs / "queries.jsonl"):
        if row["status"] == "READY_FOR_REVIEW":
            by_scope[row["scope_id"]].append({
                "id": row["query_id"], "targets": sorted({item["qualified_name"] for item in row["vf_anchors"]}),
                "distribution": build.canonical(row["distribution"]), "cve": row["cve_id"],
                "direct": row["dependency_type"]})
    repos = {row["scope_id"]: row["repo"] for row in build.lines(args.inputs / "queries.jsonl")}
    chosen = OUT / "slice.json"
    if not chosen.is_file():
        projects, _wheels = build.load(argparse.Namespace(**vars(args) | {"slice": True}))
        build.write_json(chosen, {project["repo"]: project["wheels"] for project in projects})
    chosen = build.read_json(chosen)
    # One scope can have a project file for the slice and one for the whole environment.
    wanted = {row["scope_id"]: sorted({ref["sha256"] for ref in row["wheels"]})
              for row in build.lines(args.inputs / "source_scopes.jsonl") if row["scope_id"] in by_scope}
    if only_slice:
        wanted = {scope: sorted(chosen[repos[scope]]) for scope in wanted}
    if merged:
        moves = build.read_json(OUT / "merged.json")["projects"]
        wanted = {scope: sorted({moves[repos[scope]].get(sha, sha) for sha in shas}) for scope, shas in wanted.items()}
    files = {}
    for path in (store / "projects").glob("*.json.gz"):
        row = build.read_json(path)
        if row["wheels"] == wanted.get(row["scope_id"]):
            files[row["scope_id"]] = path
    for scope, queries in by_scope.items():
        found[repos[scope]] = {"project": files.get(scope, store / "projects" / "missing"), "queries": queries,
                               "slice": chosen[repos[scope]]}
    return found


def sliced(row: dict, store: Path) -> list[str]:
    """Import roots of the vulnerable packages and of every package that depends on them."""
    ledgers = [store / "wheels" / f"{sha}.json" for sha in row.get("slice", ())]
    return sorted({root for path in ledgers if path.is_file() for root in build.read_json(path).get("roots", ())})


def labels(name: str) -> dict[str, str]:
    if name == "dev":
        with OLD_LABELS.open(encoding="utf-8") as stream:
            return {row["record_id"]: POSITIVE if row["benchmark_label"] == "true" else NEGATIVE
                    for row in csv.DictReader(stream)}
    # The copy of the drafts taken with the other inputs, so later label edits do not move the results.
    return {row["query_id"]: row["decision"] for row in build.read_json(OUT / "inputs/labels.json")}


def code_id() -> str:
    digest = hashlib.sha256(FACTS_FORMAT.encode())
    for name in ("pyshare_link.py", "pyshare_facts.py"):
        digest.update((Path(__file__).parent / name).read_bytes())
    return digest.hexdigest()[:10]


def answer(request: dict) -> dict:
    """Runs in its own process: every configuration of one repository."""
    project = build.read_json(Path(request["project"]))
    started = time.perf_counter()
    rows = {}
    link.HEIRS = request["heirs"]
    targets = {target for query in request["queries"] for target in query["targets"]}
    for config in request["configs"]:
        name, _, cap = config.removesuffix("@slice").partition(":")
        packages = project["packages"]
        if config.endswith("@slice"):
            packages = {root: key for root, key in packages.items() if root in request["slice"]}
        program = link.Program(Path(request["store"]), project["application"], packages)
        if name in {"B0", "B1"}:  # the package is installed; the application imports the package
            used = {item.partition(".")[0] for module in program.modules.values() for item in module["imports"]}
            rows[config] = {"status": "DONE", "answers": {query["id"]: {
                "verdict": "REACHABLE" if name == "B0" or any(target.partition(".")[0] in used for target in query["targets"])
                else "NO_PATH", "reason": "", "path": []} for query in request["queries"]}}
            continue
        for target in targets:
            program.ensure(target)
        loaded = time.perf_counter()
        starts = [*project["entry_points"], *project["package_roots"]]
        if name == "C1":  # T1 with the application context; the number is the limit of contexts per function
            result = pyshare_context.analyse(program, starts, targets, seconds=request["seconds"], wide=request["wide"],
                                             contexts=int(cap or pyshare_context.CONTEXTS))
        elif name in pyshare_ablation.PARTS:
            result = pyshare_ablation.analyse(program, starts, targets, name, seconds=request["seconds"], wide=request["wide"])
        else:
            result = link.analyse(program, starts, targets, name,
                                  cap=int(cap or 5), seconds=request["seconds"], wide=request["wide"])
        paths, answers = result.pop("paths"), {}
        absent = sorted(target for target in targets if target not in program.functions)
        for query in request["queries"]:
            hit = [target for target in query["targets"] if target in paths]
            if hit:
                verdict, reason = "REACHABLE", ""
            elif not result["starts"]:
                verdict, reason = "UNKNOWN", "NO_ENTRY_POINT"
            elif query["targets"] and not any(target.partition(".")[0] in program.keys for target in query["targets"]):
                verdict, reason = "NO_PATH", "PACKAGE_NOT_INSTALLED"
            elif not query["targets"] or set(query["targets"]) & set(absent):
                verdict, reason = "UNKNOWN", "TARGET_NOT_IN_GRAPH"
            elif result["status"] != "DONE":
                verdict, reason = "UNKNOWN", result["status"]
            else:
                verdict, reason = "NO_PATH", ""
            answers[query["id"]] = {"verdict": verdict, "reason": reason, "path": paths[hit[0]] if hit else []}
        rows[config] = {**result, "missing_packages": sorted(program.missing), "packages_loaded": len(program.loaded),
                        "load_seconds": round(loaded - started, 2), "answers": answers}
        started = time.perf_counter()
    return rows


def run(args, store: Path, folder: Path) -> None:
    import psutil

    (folder / "requests").mkdir(parents=True, exist_ok=True)
    work = []
    for repo, row in cases(args.set, store, args.slice, args.merge).items():
        if args.repo and repo not in args.repo:
            continue
        key = repo.replace("/", "__")
        missing = [config for config in args.configs.split(",")
                   if not (folder / config.replace(":", "-") / f"{key}.json").is_file()]
        if missing:
            work.append((key, repo, row, missing))
    print(f"{len(work)} repositories to run in {folder}", flush=True)
    counts, started = Counter(), time.perf_counter()

    def one(item) -> None:
        key, repo, row, configs = item
        if not row["project"].is_file():
            for config in configs:
                save(config, {"status": "NOT_BUILT", "answers": {
                    query["id"]: {"verdict": "UNKNOWN", "reason": "NOT_BUILT", "path": []} for query in row["queries"]}})
            counts["NOT_BUILT"] += 1
            return
        for config in configs:  # one process per configuration, so a failure costs only that one
            request = folder / "requests" / f"{key}-{config.replace(':', '-')}.json"
            request.write_text(json.dumps({"project": str(row["project"]), "queries": row["queries"], "configs": [config],
                                           "store": str(store), "seconds": args.seconds, "wide": args.wide, "slice": sliced(row, store) if config.endswith("@slice") else [], "heirs": args.heirs}))
            begun, peak, status = time.perf_counter(), 0, None
            output = request.with_suffix(".out")
            with output.open("wb") as out, request.with_suffix(".err").open("wb") as err:
                for wait in (10, 30, 120, 0):
                    try:
                        child = subprocess.Popen([sys.executable, "-X", "utf8", __file__, "_answer", str(request)],
                                                 stdout=out, stderr=err, env=build.os.environ | {"PYTHONHASHSEED": "0"})
                        break
                    except OSError:  # the machine is short of memory for a new process
                        if not wait:
                            raise
                        time.sleep(wait)
                process = psutil.Process(child.pid)
                while child.poll() is None:
                    total = 0
                    try:
                        for each in (process, *process.children(recursive=True)):
                            total += each.memory_info().rss
                    except psutil.NoSuchProcess:
                        pass
                    peak = max(peak, total)
                    if total > args.memory_gib * 2**30:
                        status = "MEMORY_LIMIT"
                    elif time.perf_counter() - begun > 2 * args.seconds + 60:
                        status = "TIMEOUT"
                    if status:
                        for each in (*process.children(recursive=True), process):
                            try:
                                each.kill()
                            except psutil.NoSuchProcess:
                                pass
                        child.wait()
                        break
                    time.sleep(0.05)
            if not status and child.returncode == 0:
                result = json.loads(output.read_text(encoding="utf-8"))[config]
            else:
                status = status or "ERROR"
                error = request.with_suffix(".err").read_text(encoding="utf-8", errors="replace").splitlines()
                result = {"status": status, "error": error[-1][:300] if error else "", "answers": {
                    query["id"]: {"verdict": "UNKNOWN", "reason": status, "path": []} for query in row["queries"]}}
            save(config, result | {"total_seconds": round(time.perf_counter() - begun, 2),
                                   "peak_gib": round(peak / 2**30, 2)})
            counts[result["status"]] += 1
            if result["status"] != "DONE":
                print(f"  {repo} {config}: {result['status']} {result.get('error', '')}", flush=True)
            for path in (request, output, request.with_suffix(".err")):
                path.unlink(missing_ok=True)
        counts["repos"] += 1
        if counts["repos"] % 25 == 0:
            print(f"{counts['repos']}/{len(work)} {build.clock(time.perf_counter() - started)}", flush=True)

    def save(config: str, result: dict) -> None:
        build.write_json(folder / config.replace(":", "-") / f"{key_of(result)}.json", result)

    def key_of(result: dict) -> str:
        first = next(iter(result["answers"]))
        return owner[first]

    owner = {query["id"]: key for key, _repo, row, _configs in work for query in row["queries"]}
    with ThreadPoolExecutor(args.jobs) as pool:
        for _ in pool.map(one, work):
            pass
    print("Finished:", dict(counts), build.clock(time.perf_counter() - started), flush=True)


# --------------------------------------------------------------------- scoring

def rates(rows: list[tuple[str, str]]) -> dict:
    """rows: (label, verdict). UNKNOWN answers count as missed in recall_all."""
    tp = sum(label == POSITIVE and verdict == "REACHABLE" for label, verdict in rows)
    fp = sum(label == NEGATIVE and verdict == "REACHABLE" for label, verdict in rows)
    fn = sum(label == POSITIVE and verdict == "NO_PATH" for label, verdict in rows)
    tn = sum(label == NEGATIVE and verdict == "NO_PATH" for label, verdict in rows)
    lost, open_negative = (sum(label == kind and verdict == "UNKNOWN" for label, verdict in rows)
                           for kind in (POSITIVE, NEGATIVE))

    def share(a, b):
        return a / b if b else None

    precision, recall, recall_all = share(tp, tp + fp), share(tp, tp + fn), share(tp, tp + fn + lost)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "unknown_positive": lost, "unknown_negative": open_negative,
            "precision": precision, "recall": recall, "recall_all": recall_all,
            "f1": share(2 * tp, 2 * tp + fp + fn + lost),
            "false_positive_rate": share(fp, fp + tn),
            "concluded": share(tp + fp + fn + tn, len(rows))}


def interval(groups: list[list[tuple[str, str]]], rounds: int = 2000) -> dict:
    """95 % bootstrap interval; whole repositories are drawn because their queries are not independent."""
    source, drawn = random.Random(20261214), defaultdict(list)
    for _ in range(rounds):
        sample = [row for group in source.choices(groups, k=len(groups)) for row in group]
        for name, value in rates(sample).items():
            if name in {"precision", "recall_all", "f1", "false_positive_rate"} and value is not None:
                drawn[name].append(value)
    return {name: [sorted(values)[int(len(values) * q)] for q in (0.025, 0.975)] for name, values in drawn.items()}


def load_answers(folder: Path) -> dict[str, dict]:
    return {path.stem: build.read_json(path) for path in sorted(folder.glob("*.json"))}


def score(folder: Path, truth: dict[str, str], keep=None, bootstrap: bool = True) -> dict:
    groups, seconds, peaks, statuses = [], [], [], Counter()
    for _repo, row in load_answers(folder).items():
        group = [(truth[key], value["verdict"]) for key, value in row["answers"].items()
                 if truth.get(key) in {POSITIVE, NEGATIVE} and (keep is None or key in keep)]
        if group:
            groups.append(group)
            statuses[row["status"]] += 1
            if "total_seconds" in row:
                seconds.append(row["total_seconds"])
                peaks.append(row["peak_gib"])
    rows = [row for group in groups for row in group]
    result = {"queries": len(rows), "repos": len(groups)} | rates(rows) | {"status": dict(statuses)}
    if seconds:
        seconds.sort()
        result |= {"seconds_median": seconds[len(seconds) // 2], "seconds_p95": seconds[int(len(seconds) * 0.95)],
                   "seconds_total": round(sum(seconds)), "peak_gib_max": max(peaks)}
    if bootstrap:
        result["interval"] = interval(groups)
    return result


def show(name: str, row: dict) -> None:
    def percent(value):
        return "   - " if value is None else f"{100 * value:5.1f}"
    print(f"{name:10} n={row['queries']:4} TP{row['tp']:4} FP{row['fp']:4} FN{row['fn']:4} TN{row['tn']:4} "
          f"UNK+{row['unknown_positive']:3} UNK-{row['unknown_negative']:3} P{percent(row['precision'])} "
          f"R{percent(row['recall_all'])} F1{percent(row['f1'])} FPR{percent(row['false_positive_rate'])} "
          f"med {row.get('seconds_median', 0):.1f}s p95 {row.get('seconds_p95', 0):.1f}s "
          f"max {row.get('peak_gib_max', 0)}GiB {row['status']}")


def main() -> None:
    if sys.argv[1:2] == ["_answer"]:
        print(json.dumps(answer(json.loads(Path(sys.argv[2]).read_bytes()))))
        return
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("run", "score"))
    parser.add_argument("--set", choices=("dev", "eval"), required=True)
    parser.add_argument("--configs", default="N,S0,S1,S2:5,S3:5,S4:5")
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--seconds", type=float, default=120, help="linking time per repository and configuration")
    parser.add_argument("--wide", type=int, default=link.WIDE, help="values of one expression before it is unknown")
    parser.add_argument("--heirs", type=int, default=link.HEIRS, help="subclasses tried for a declared type")
    parser.add_argument("--memory-gib", type=float, default=4)
    parser.add_argument("--repo", nargs="*")
    parser.add_argument("--slice", action="store_true", help="use the projects built with --slice; give the run its own --tag")
    parser.add_argument("--merge", action="store_true", help="use the projects built with --merge; give the run its own --tag")
    parser.add_argument("--tag", help="name of the run folder; default is the hash of the linker")
    parser.add_argument("--store", type=Path, default=build.RUNS / "pyshare-build")
    args = parser.parse_args()
    store = args.store.resolve() / build.engine_id()
    folder = OUT / args.set / (args.tag or code_id())
    if args.action == "run":
        run(args, store, folder)
    truth, results = labels(args.set), {}
    for path in sorted(folder.iterdir()):
        if path.is_dir() and path.name != "requests" and any(path.glob("*.json")):
            results[path.name] = score(path, truth)
            show(path.name, results[path.name])
    build.write_json(folder / "scores.json", results)


if __name__ == "__main__":
    main()
