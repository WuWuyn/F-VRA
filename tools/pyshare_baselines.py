"""Run PyCG and PyFlow once per repository and answer all its queries from that graph.

  python tools/pyshare_baselines.py pyflow --jobs 3 --timeout 900
  python tools/pyshare_baselines.py pycg
  python tools/pyshare_baselines.py pycg-patched

Both tools get the application and the sliced package set (packages that hold a
vulnerable function, and their dependents), the same entry points and the same
targets as PyShare. Answers have the layout of tools/pyshare_eval.py.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

import build_reachability as build

OUT = build.RUNS / "evaluation-v15-20261214"
PYTHON = OUT / "baseline-env/Scripts/python.exe"
ITERATIONS = {"pyflow_iterations": 50_000, "pycg_iterations": 256}


def worker() -> None:
    """In the baseline environment: one graph, every target."""
    from pyshare.evaluation import reachability_worker

    backend, source, request = sys.argv[2:]
    if backend.startswith("pycg"):
        # The repository's own wrapper finds modules by path, so it takes the name "app."
        # that PyCG tries last for "from . import x" as a new module and analyses the
        # package again without end. Python's import refuses that name, and so do we.
        import PyCG
        sys.modules["pycg"] = PyCG
        from pycg.machinery import imports

        patched = backend == "pycg-patched"

        def install(manager, load):
            def checked(mod_name, package):
                if mod_name.strip(".") and mod_name.endswith("."):
                    if not patched:
                        raise ImportError(f"No module named {mod_name!r}")
                    mod_name = mod_name.rstrip(".")
                return load(mod_name, package)
            manager.__dict__["_load"] = checked

        imports.ImportManager._do_import = property(lambda manager: manager.__dict__["_load"], install)
    if backend == "pycg-patched":
        # PyCG 0.0.8 itself stops on ordinary code in three ways: it forgets positional-only
        # parameters when it pairs defaults with names, it needs deep recursion, and one
        # file that Python 3 cannot parse (or that starts with a byte order mark) ends the run.
        sys.setrecursionlimit(20_000)
        import ast
        import symtable

        parse, table = ast.parse, symtable.symtable

        def lenient_table(code, filename, compile_type):
            try:
                return table(code.removeprefix("\ufeff"), filename, compile_type)
            except (SyntaxError, ValueError):
                return table("", filename, compile_type)

        symtable.symtable = lenient_table

        def lenient(source, *rest, **options):
            try:
                return parse(source.removeprefix("\ufeff") if isinstance(source, str) else source, *rest, **options)
            except (SyntaxError, ValueError):
                return ast.Module(body=[], type_ignores=[])

        ast.parse = lenient
        from pycg.processing import preprocessor

        pair = preprocessor.PreProcessor._get_fun_defaults

        def complete(self, node):
            held = node.args.args
            node.args.args = [*node.args.posonlyargs, *held]
            try:
                return pair(self, node)
            finally:
                node.args.args = held

        preprocessor.PreProcessor._get_fun_defaults = complete
        backend = "pycg"
    if backend == "pyflow":
        # The shared entry points also name functions of packages outside this repository's
        # slice. PyFlow rejects the whole run for one unknown name, so keep the known ones.
        import dataclasses

        from pyflow.analysis.callgraph.constraint_based.engine import ConstraintCallGraphBuilder

        solve = ConstraintCallGraphBuilder._run_fixpoint

        def solve_known(self):
            known = tuple(name for name in self.options.explicit_seed_scope_names if name in self.scopes)
            self.options = dataclasses.replace(self.options, explicit_seed_scope_names=known)
            return solve(self)

        ConstraintCallGraphBuilder._run_fixpoint = solve_known
    sys.argv = ["worker", backend, source, request]
    reachability_worker.main()


def one(project: dict, queries: list[dict], backend: str, args) -> dict:
    import psutil

    from experiments.reachability_pipeline.step08_pyshare_only import resolve_package_shadows
    from pyshare.evaluation.reachability_run import _stage

    selected, scope = set(project["wheels"]), project["scope"]
    scope = scope | {"wheels": [ref for ref in scope["wheels"] if ref["sha256"] in selected]}
    result = {"status": "ERROR", "stage_seconds": 0.0}
    with TemporaryDirectory(prefix="psl-", ignore_cleanup_errors=True) as folder:
        source, started = Path(folder) / "s", time.perf_counter()
        try:
            _stage(scope, args.workspace, source)
        except ValueError as error:
            if (not str(error).startswith("more than one application source for module ")
                    or not resolve_package_shadows(source, scope.get("root_files", {}))):
                return result | {"error": f"stage: {error}"[:300]}
        result["unreadable_files"] = build.drop_unreadable(source / "tree")
        result["stage_seconds"] = round(time.perf_counter() - started, 2)
        files = [name for name in project["root_files"] if (source / "tree" / name).is_file()]
        if not files:
            return result | {"status": "NO_ENTRY_POINT"}
        targets = sorted({target for query in queries for target in query["targets"]})
        request = Path(folder) / "request.json"
        request.write_text(json.dumps({
            "entry_files": files, "entry_points": sorted({*project["entry_points"], *project["package_roots"]}),
            "vf_targets": targets, "options": ITERATIONS}))
        environment = os.environ | {"PYTHONHASHSEED": "0", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1", "PYTHONWARNINGS": "ignore",
                                    "PYTHONPATH": os.pathsep.join(map(str, (
                                        build.REPO / "src", build.REPO / "vendor/pyflow/engine/src")))}
        environment.pop("GITHUB_TOKEN", None)
        # The time limit counts processor time, so a busy machine does not cost a tool its result.
        peak, used, status, started = 0, 0.0, None, time.perf_counter()
        with (Path(folder) / "out").open("wb") as out, (Path(folder) / "err").open("wb") as err:
            child = subprocess.Popen([str(PYTHON), __file__, "_worker", backend, str(source), str(request)],
                                     cwd=folder, env=environment, stdout=out, stderr=err)
            process = psutil.Process(child.pid)
            while child.poll() is None:
                total, spent = 0, 0.0
                try:
                    for each in (process, *process.children(recursive=True)):
                        held = each.memory_info()  # private bytes also count what was paged out
                        total += max(held.rss, getattr(held, "private", 0))
                        spent += sum(each.cpu_times()[:2])
                except psutil.NoSuchProcess:
                    pass
                peak, used = max(peak, total), max(used, spent)
                if total > args.memory_gib * 2**30:
                    status = "MEMORY_LIMIT"
                elif used > args.timeout or time.perf_counter() - started > 4 * args.timeout:
                    status = "TIMEOUT"
                if status:
                    for each in (*process.children(recursive=True), process):
                        try:
                            each.kill()
                        except psutil.NoSuchProcess:
                            pass
                    child.wait()
                    break
                time.sleep(0.1)
        result |= {"total_seconds": round(time.perf_counter() - started, 1), "cpu_seconds": round(used, 1), "peak_gib": round(peak / 2**30, 2)}
        if status:
            return result | {"status": status}
        output = [line[7:] for line in (Path(folder) / "out").read_text(encoding="utf-8", errors="replace").splitlines()
                  if line.startswith("RESULT ")]
        if len(output) != 1:
            error = (Path(folder) / "err").read_text(encoding="utf-8", errors="replace").strip().splitlines()
            return result | {"error": error[-1][:300] if error else f"exit {child.returncode}"}
        found = json.loads(output[0])
        return result | {"status": "DONE", "converged": found["solver_converged"], "starts": len(found["matched_entry_points"]),
                         "nodes": found["graph_nodes"], "edges": found["graph_edges"], "vf_nodes": found["vf_nodes"],
                         "paths": {row["target"]: row["chain"] for row in found["paths"]}}


def answers(result: dict, queries: list[dict]) -> dict:
    rows = {}
    for query in queries:
        hit = next((target for target in query["targets"] if target in result.get("paths", {})), None)
        if hit:
            row = {"verdict": "REACHABLE", "reason": "", "path": result["paths"][hit]}
        elif result["status"] != "DONE":
            row = {"verdict": "UNKNOWN", "reason": result["status"], "path": []}
        elif not result["starts"]:
            row = {"verdict": "UNKNOWN", "reason": "NO_ENTRY_POINT", "path": []}
        elif not result["converged"]:
            row = {"verdict": "UNKNOWN", "reason": "NOT_CONVERGED", "path": []}
        else:
            row = {"verdict": "NO_PATH", "reason": "", "path": []}
        rows[query["id"]] = row
    return rows


def main() -> None:
    if sys.argv[1:2] == ["_worker"]:
        return worker()
    import pyshare_eval

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("backend", choices=("pycg", "pycg-patched", "pyflow"))
    parser.add_argument("--jobs", type=int, default=3)
    parser.add_argument("--timeout", type=float, default=900)
    parser.add_argument("--memory-gib", type=float, default=10)
    parser.add_argument("--repo", nargs="*")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--retry-errors", action="store_true")
    args = parser.parse_args()
    options = argparse.Namespace(inputs=build.INPUTS, workspace=build.RUNS / "reachability-v15", slice=True,
                                 entry_points=build.RUNS / "path-review-v15/entrypoints-2026-12-14b.jsonl")
    args.workspace = options.workspace
    projects, wheels = build.load(options)
    starts = {row["repo_id"]: row for row in build.lines(options.entry_points)}
    cases = pyshare_eval.cases("eval", build.RUNS / "pyshare-build" / build.engine_id())
    folder = OUT / "eval" / "baselines" / args.backend
    work = []
    for project in projects:
        files = starts[project["repo_id"]]["root_files"]
        project["root_files"] = sorted({name for names in files.values() for name in names})
        output = folder / f"{project['repo'].replace('/', '__')}.json"
        if output.is_file() and args.retry_errors and build.read_json(output)["status"] == "ERROR":
            output.unlink()
        if args.backend == "pycg-patched" and not output.is_file():
            # The patches only matter where the released version stops with an error.
            first = folder.with_name("pycg") / output.name
            if first.is_file() and build.read_json(first)["status"] != "ERROR":
                build.write_json(output, build.read_json(first) | {"copied_from": "pycg"})
        if not output.is_file() and (not args.repo or project["repo"] in args.repo):
            work.append((sum(wheels[sha]["bytes"] for sha in project["wheels"]), project, output))
    work.sort(key=lambda item: item[0])  # small repositories first
    work = work[:args.limit]
    print(f"{args.backend}: {len(work)} repositories", flush=True)
    counts, begun = Counter(), time.perf_counter()

    def step(item) -> None:
        size, project, output = item
        queries = cases[project["repo"]]["queries"]
        for wait in (30, 120, 300, 0):
            try:
                result = one(project, queries, args.backend, args)
                break
            except OSError as error:  # the machine is short of memory for a new process
                if not wait:
                    result = {"status": "ERROR", "stage_seconds": 0.0, "error": f"{type(error).__name__}: {error}"[:300]}
                time.sleep(wait)
        build.write_json(output, result | {"answers": answers(result, queries), "package_bytes": size})
        counts[result["status"]] += 1
        print(f"[{sum(counts.values())}/{len(work)}] {result['status']:12} {result.get('total_seconds', 0):7.1f}s "
              f"{result.get('peak_gib', 0):5.2f}GiB {project['repo']} {size / 1e6:.1f}MB hits={len(result.get('paths', {}))} "
              f"{result.get('error', '')}", flush=True)

    with ThreadPoolExecutor(args.jobs) as pool:
        for _ in pool.map(step, work):
            pass
    print("Finished:", dict(counts), build.clock(time.perf_counter() - begun))


if __name__ == "__main__":
    main()
