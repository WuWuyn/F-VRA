"""Trial run of frontier linking on frozen v15 scopes, with the labels' entry points.

The draft labels were written against a larger entry-point list than the frozen
v15 scopes (framework hooks, console scripts, package views). Each case takes its
entry points from the label packet, so a tool and its label answer one question.
Labels and entry points are copied to ``cases.json`` when a run starts.

Needs a Python with PyFlow's dependencies (networkx) and
PYTHONPATH=src;vendor/pyflow/engine/src.

  python tools/frontier_link_v15.py run --per-label 40
  python tools/frontier_link_v15.py report
"""
from __future__ import annotations

import argparse
import ast
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from tempfile import TemporaryDirectory

from pyshare.engine.composition.frontier_linking import ANNOTATION, IMPORT, link_application

REPO = Path(__file__).resolve().parents[1]
RUNS = REPO / "artifacts/pipeline_runs"
OUT = RUNS / "measurement-v15-20261213/frontier-link-synced"
PACKETS = RUNS / "path-review-all/queries"
ARMS = {"links_without_values": {"bind_values": False},
        "held": {},
        "held+annotation": {"predictions": (ANNOTATION,)},
        "held+annotation+import": {"predictions": (ANNOTATION, IMPORT)}}
BASELINE = "pyflow_merged"
# Raised from the producer defaults, which truncate mid-sized packages.
FACT_OPTIONS = ("--max-contexts-per-scope", "4096", "--max-values-per-binding", "4096")


def package_facts(root: Path, cache: Path, timeout: float = 300) -> dict | None:
    """PyFlow facts of one package, reused whenever its sources are identical.

    None means PyFlow failed or ran out of time; that outcome is cached as well.
    """
    digest = hashlib.sha256(json.dumps(FACT_OPTIONS).encode())
    for tool in ("tools/pyflow_package_safe_873.py",
                 "src/pyshare/engine/facts/pyflow_symbolic_package.py"):
        digest.update((REPO / tool).read_bytes())
    for path in sorted(root.rglob("*.py")):
        digest.update(path.relative_to(root).as_posix().encode() + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    target = cache / f"{digest.hexdigest()}.json"
    failed = target.with_suffix(".failed")
    if failed.is_file():
        return None
    if not target.is_file():
        cache.mkdir(parents=True, exist_ok=True)
        partial = target.with_suffix(f".{os.getpid()}.partial")
        paths = os.pathsep.join(str(REPO / item) for item in ("src", "vendor/pyflow/engine/src"))
        try:
            subprocess.run(
                [sys.executable, str(REPO / "tools/pyflow_package_safe_873.py"),
                 "--source", str(root), "--output", str(partial), "--context-sensitive",
                 "--package-only", "--native-boundary", "--no-time-limit", *FACT_OPTIONS],
                check=True, timeout=timeout, env={**os.environ, "PYTHONPATH": paths},
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            partial.unlink(missing_ok=True)
            failed.write_text(f"{root.name}: {type(exc).__name__}\n{str(exc.stderr or '')[-1500:]}",
                              encoding="utf-8")
            return None
        partial.replace(target)
    return json.loads(target.read_text(encoding="utf-8"))


def packet(query_id: str) -> tuple[dict, str | None]:
    """Review packet and draft agent label of one query; labels are not adjudicated."""
    folder = PACKETS / query_id[:16]
    record = json.loads((folder / "query.json").read_text(encoding="utf-8"))
    if record["query_id"] != query_id:
        raise ValueError(f"Packet does not match query {query_id}")
    decision = folder / "decision.json"
    label = (json.loads(decision.read_text(encoding="utf-8")) if decision.is_file() else {})
    return record, label.get("decision")


def build_cases(groups, indexes) -> dict:
    """Entry points and labels of the chosen scopes, as they are now."""
    cases = {}
    for index in indexes:
        scope, queries = groups[index]
        entries, labels = None, {}
        for query in queries:
            record, labels[query["query_id"]] = packet(query["query_id"])
            found = {row["qualified_name"]: row["files"] for row in record["entry_points"]}
            if entries is not None and found != entries:
                raise ValueError(f"Scope {index} has two entry-point lists")
            entries = found
        application, packages = {}, {}
        for name, files in entries.items():
            for item in files:
                side, _, relative = item.partition("/")
                (application if side == "app" else packages).setdefault(name, []).append(relative)
        for name, files in scope["root_files"].items():
            if application.get(name) != files:
                raise ValueError(f"Scope {index}: frozen entry point {name} changed")
        cases[str(index)] = {"scope_id": scope["scope_id"], "root_files": application,
                             "package_roots": packages, "labels": labels}
    return cases


def choose(groups, per_label: int, max_wheel_mb: float) -> list[int]:
    """Scopes with the smallest vulnerable wheels, until each label has enough queries.

    Size is the only criterion, so the choice does not look at any result.
    """
    def size(index):
        scope, queries = groups[index]
        return max((RUNS / "reachability-v15" / scope["package_wheels"][query["distribution"]]["path"]
                    ).stat().st_size for query in queries)

    have, chosen = Counter(), []
    wanted = ("REACHABLE", "UNREACHABLE_IN_SCOPE")
    sizes = {index: size(index) for index in range(len(groups))}
    for index in sorted(sizes, key=lambda item: (sizes[item], item)):
        if sizes[index] > max_wheel_mb * 1e6:
            break
        counts = Counter(packet(query["query_id"])[1] for query in groups[index][1])
        if any(counts[label] and have[label] < per_label for label in wanted):
            chosen.append(index)
            have.update(counts)
    return chosen


def imported_names(path: Path) -> set[str]:
    try:
        tree = ast.parse(path.read_bytes())
    except (SyntaxError, ValueError, RecursionError):
        return set()
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(item.name.partition(".")[0] for item in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            found.add(node.module.partition(".")[0])
    return found


def package_slice(owners: dict[Path, str], tree: Path, application: str, vulnerable: set[str],
                  root_files: set[str]) -> set[str]:
    """Distributions on an import chain from the application, or from a package that
    holds an entry point, to a vulnerable distribution."""
    provides, uses = {}, {}
    for path, owner in owners.items():
        relative = path.relative_to(tree)
        if owner != application:
            provides.setdefault(relative.with_suffix("").parts[0], set()).add(owner)
        uses.setdefault(owner, set()).update(imported_names(path))
    edges = {owner: set().union(*(provides.get(name, set()) for name in names)) - {owner}
             for owner, names in uses.items()}

    def closure(start, graph):
        seen, pending = set(start), list(start)
        while pending:
            for item in graph.get(pending.pop(), ()):
                if item not in seen:
                    seen.add(item)
                    pending.append(item)
        return seen

    importers = {}
    for owner, targets in edges.items():
        for target in targets:
            importers.setdefault(target, set()).add(owner)
    starts = {application, *(owners[tree / item] for item in root_files if tree / item in owners)}
    return ((closure(starts, edges) & closure(vulnerable, importers)) | vulnerable) - {application}


class Staged:
    """Application and sliced packages of one scope, each under its own root."""

    def __init__(self, base: Path, scope: dict, queries: list[dict], case: dict):
        from pyshare_stitch_1240 import APP, stage
        tree = base / "tree"
        owners, _ = stage(tree, scope)
        root_files = {item for files in case["package_roots"].values() for item in files}
        names = package_slice(owners, tree, APP, {query["distribution"] for query in queries},
                              root_files)
        self.application = base / "app"
        self.packages = {name: base / "packages" / name for name in sorted(names)}
        for path, owner in owners.items():
            root = self.application if owner == APP else self.packages.get(owner)
            if root is not None:
                copy = root / path.relative_to(tree)
                copy.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(path, copy)


def run_links(scope: dict, queries: list[dict], case: dict, cache: Path) -> dict:
    with TemporaryDirectory() as folder:
        staged = Staged(Path(folder), scope, queries, case)
        seconds, started = {}, time.perf_counter()
        facts = [(root, package_facts(root, cache)) for root in staged.packages.values()]
        seconds["package_facts"] = time.perf_counter() - started
        started = time.perf_counter()
        linker, results = link_application(staged.application, case["root_files"], facts, ARMS,
                                           case["package_roots"])
        seconds["application_and_linking_all_arms"] = time.perf_counter() - started
        rows = {}
        for query in queries:
            names = [anchor["qualified_name"] for anchor in query["vf_anchors"]]
            rows[query["query_id"]] = {
                "distribution": query["distribution"], "targets": names,
                "targets_indexed": [name for name in names if name in linker.index.functions],
                "verdicts": {arm: result.verdict(names) for arm, result in results.items()},
                "paths": {arm: next((path for name in names
                                     if (path := result.path(name)) is not None), None)
                          for arm, result in results.items()}}
        return {"scope_id": scope["scope_id"], "queries": rows,
                "packages": {root.name: "missing" if found is None else "ok"
                             for root, found in facts},
                "seconds": {key: round(value, 2) for key, value in seconds.items()},
                "reached": {arm: len(result.parents) for arm, result in results.items()},
                "open_frontiers": {arm: dict(result.open_frontiers)
                                   for arm, result in results.items()},
                "missing_roots": linker.missing_roots}


def run_baseline(scope: dict, queries: list[dict], case: dict, missing: list[str]) -> dict:
    """PyFlow on the application and the same packages merged into one program."""
    from pyshare.evaluation.reachability_worker import _pyflow
    with TemporaryDirectory() as folder:
        staged = Staged(Path(folder), scope, queries, case)
        merged = Path(folder) / "merged" / "tree"
        for root in (*staged.packages.values(), staged.application):
            shutil.copytree(root, merged, dirs_exist_ok=True)
        targets = {anchor["qualified_name"] for query in queries for anchor in query["vf_anchors"]}
        roots = (case["root_files"].keys() | case["package_roots"].keys()) - set(missing)
        files = [item for side in ("root_files", "package_roots")
                 for names in case[side].values() for item in names if (merged / item).is_file()]
        started = time.perf_counter()
        found = _pyflow(merged.parent, files, roots, targets, {"pyflow_iterations": 50000})
        return {"vf_hits": found["vf_hits"], "converged": found["solver_converged"],
                "seconds": round(time.perf_counter() - started, 2)}


def report(folder: Path) -> dict:
    cases = json.loads((folder / "cases.json").read_text(encoding="utf-8"))
    table = {arm: Counter() for arm in (*ARMS, BASELINE)}
    incomplete = {}
    for index, case in cases.items():
        links, baseline = (
            json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {"error": "not run"}
            for path in (folder / f"links-{index}.json", folder / f"baseline-{index}.json"))
        errors = {name: str(row["error"]).strip().splitlines()[-1][:300]
                  for name, row in (("links", links), (BASELINE, baseline)) if "error" in row}
        if errors:
            incomplete[index] = errors
        for query_id, label in case["labels"].items():
            row = links.get("queries", {}).get(query_id)
            for arm in ARMS:
                table[arm][f"{label} -> {row['verdicts'][arm] if row else 'ERROR'}"] += 1
            if row is None or "error" in baseline:
                verdict = "ERROR"
            else:
                hit = set(row["targets"]) & set(baseline["vf_hits"])
                verdict = "CANDIDATE_PATH" if hit else "NO_HIT"
            table[BASELINE][f"{label} -> {verdict}"] += 1
    return {"labels": "draft agent labels, not human adjudicated",
            "counts": {arm: dict(sorted(counts.items())) for arm, counts in table.items()},
            "incomplete_scopes": incomplete}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("run", "links", "baseline", "report"))
    parser.add_argument("--output", type=Path, default=OUT)
    parser.add_argument("--scope", type=int, nargs="*", help="Cohort indexes instead of a sample")
    parser.add_argument("--per-label", type=int, default=40)
    parser.add_argument("--max-wheel-mb", type=float, default=1.0)
    parser.add_argument("--timeout", type=float, default=900, help="Seconds per scope and tool")
    parser.add_argument("--workers", type=int, default=3)
    args = parser.parse_args()
    folder = args.output
    folder.mkdir(parents=True, exist_ok=True)
    if args.action == "report":
        print(json.dumps(report(folder), indent=2))
        return
    from pyshare_stitch_1240 import cohort
    groups = cohort()
    frozen = folder / "cases.json"
    if args.action in {"links", "baseline"}:
        index = args.scope[0]
        case = json.loads(frozen.read_text(encoding="utf-8"))[str(index)]
        if args.action == "links":
            record = run_links(*groups[index], case, folder / "package-facts")
        else:
            links = folder / f"links-{index}.json"
            missing = json.loads(links.read_text(encoding="utf-8")).get("missing_roots", [])
            record = run_baseline(*groups[index], case, missing)
        (folder / f"{args.action}-{index}.json").write_text(
            json.dumps(record, indent=1) + "\n", encoding="utf-8")
        return
    if not frozen.is_file():
        chosen = args.scope or choose(groups, args.per_label, args.max_wheel_mb)
        frozen.write_text(json.dumps(build_cases(groups, chosen), indent=1) + "\n",
                          encoding="utf-8")
    cases = json.loads(frozen.read_text(encoding="utf-8"))

    def execute(index: str) -> None:
        for action in ("links", "baseline"):
            path = folder / f"{action}-{index}.json"
            if path.is_file():
                continue
            # A separate process keeps one crash or hang from ending the run.
            command = [sys.executable, __file__, action, "--scope", index, "--output", str(folder)]
            try:
                done = subprocess.run(command, capture_output=True, text=True, timeout=args.timeout)
                error = None if done.returncode == 0 else done.stderr[-2000:] or "no message"
            except subprocess.TimeoutExpired:
                error = f"timeout after {args.timeout}s"
            if error:
                path.write_text(json.dumps({"error": error}) + "\n", encoding="utf-8")
            print(index, action, "failed" if error else "done", flush=True)

    with ThreadPoolExecutor(args.workers) as pool:
        list(pool.map(execute, cases))
    print(json.dumps(report(folder), indent=2))


if __name__ == "__main__":
    main()
