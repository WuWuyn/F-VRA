"""Source-only calibration and evaluation worker for the benchmark protocol."""

from __future__ import annotations

import sys
import time
from collections import defaultdict
from itertools import pairwise
from pathlib import Path

from pyshare.analysis.callgraph.project_builder import (
    ProjectIndex,
    WorklistProjectAnalyzer,
)
from pyshare.core.models import ExternalNode, LibrarySummary
from pyshare.evaluation import reachability_worker
from pyshare.reachability.engine import ReachabilityQueryEngine
from pyshare.reachability.service import load_package_source_summaries

from .common import json_bytes, read_json, write_once


def build_application(source: Path, roots: set[str]) -> tuple:
    index = ProjectIndex(source / "app").build()
    seeds = [node for node in index.def_registry if node.qualified_name in roots]
    graph, usage = WorklistProjectAnalyzer(index).run(seeds)
    return graph, usage, {node.qualified_name for node in seeds}


def build_summaries(path: Path) -> dict:
    return load_package_source_summaries(
        [
            f"{item.stem}={item}"
            for item in sorted(path.iterdir())
            if item.is_dir() or item.suffix == ".py"
        ]
    )


class SummaryCache(dict):
    """Load compatible import-root summaries on demand or warm all known roots."""

    def __init__(self, source: Path, folder: Path | None, keys: dict[str, str]):
        super().__init__()
        self.sources = {
            item.stem: item
            for item in sorted(source.iterdir())
            if item.is_dir() or item.suffix == ".py"
        }
        self.folder = folder
        self.keys = keys
        self.events = []

    def get(self, root, default=None):
        if root in self:
            return super().get(root)
        if root not in self.sources:
            return default
        started = time.perf_counter()
        path = (
            self.folder / (self.keys[root] + ".json")
            if self.folder and root in self.keys
            else None
        )
        if path and path.exists():
            content = path.read_bytes()
            summary = LibrarySummary.model_validate_json(content)
            status = "HIT"
        else:
            summary = load_package_source_summaries([f"{root}={self.sources[root]}"])[
                root
            ]
            content = json_bytes(summary.model_dump(mode="json"))
            if path:
                write_once(path, content)
            status = "BUILD"
        self[root] = summary
        self.events.append(
            {
                "root": root,
                "key": self.keys.get(root),
                "status": status,
                "bytes": len(content),
                "wall_seconds": round(time.perf_counter() - started, 6),
            }
        )
        return summary

    def warm(self) -> None:
        for root in self.sources:
            self.get(root)


def package_seeds(
    engine: ReachabilityQueryEngine, summaries, package_roots: set[str]
) -> tuple[list[ExternalNode], set[str]]:
    """Usage entries for entry points in package code, as if the application called them.

    The framework calls such a handler (a view of an included URLconf, a hook a package
    registers), so the summaries of its package are walked from it as from an API the
    application uses. A root whose package has no summary entry for it stays unmatched.
    """
    seeds, matched = [], set()
    for root in sorted(package_roots):
        summary = summaries.get(root.split(".", 1)[0])
        if summary is None or not engine._resolve_api_keys(root, summary):
            continue
        module, _, name = root.rpartition(".")
        seeds.append(
            ExternalNode(
                file_path="<package-root>",
                function_name=name,
                qualified_name=root,
                target_module=module,
                target_name=name,
            )
        )
        matched.add(root)
    return seeds, matched


def pyshare(
    source: Path,
    roots: set[str],
    targets: set[str],
    options: dict,
    cache: dict | None = None,
    package_roots: set[str] = frozenset(),
) -> dict:
    graph, usage, matched = build_application(source, roots - set(package_roots))
    if cache is None:
        summaries = build_summaries(source / "deps")
        events = []
    else:
        summaries = SummaryCache(
            source / "deps",
            Path(cache["folder"]) if cache["folder"] else None,
            cache["keys"],
        )
        if cache["policy"] != "progressive-shared":
            summaries.warm()
        events = summaries.events
    engine = ReachabilityQueryEngine(
        usage, summaries, targets, max_depth=options["max_depth"], exact_targets=True
    )
    seeds, package_matched = package_seeds(engine, summaries, set(package_roots))
    engine.ui = [*usage, *seeds]
    matched |= package_matched
    answer = engine.check_reachability()
    adjacency = defaultdict(set)
    callsites = defaultdict(list)
    app_source = source / "app"
    for edge in graph.edges:
        caller = edge.caller.qualified_name
        callee = (
            edge.callee.identity_string
            if isinstance(edge.callee, ExternalNode)
            else edge.callee.qualified_name
        )
        adjacency[caller].add(callee)
        file = Path(edge.caller.file_path)
        if file.is_absolute() and file.is_relative_to(app_source):
            file = file.relative_to(app_source)
        callsites[caller, callee].append(
            {
                "file": file.as_posix(),
                "line": edge.line_number,
                "caller": caller,
                "callee": callee,
            }
        )
    for root in package_matched:
        adjacency.setdefault(root, set())
    starts = {path.project_api for path in answer.paths}
    prefixes = {
        path["target"]: path["chain"]
        for path in reachability_worker._graph_observations(adjacency, roots, starts)[
            "paths"
        ]
    }
    witnesses = []
    for path in answer.paths:
        if path.project_api in prefixes:
            prefix = prefixes[path.project_api]
            witnesses.append(
                {
                    "target": path.vulnerable_target,
                    "chain": [*prefix[:-1], *path.tpl_chain],
                    "summaries": list(path.used_summaries),
                    "app_callsites": [
                        item
                        for pair in pairwise(prefix)
                        for item in sorted(
                            callsites[pair], key=lambda row: (row["file"], row["line"])
                        )
                    ],
                }
            )
    recorded = {node.identity_string for node in engine.ui}
    incoming = defaultdict(int)
    for name in recorded:
        incoming[name] += 1
    for summary in summaries.values():
        recorded.update(summary.inner_summary)
        for reachable in (
            *summary.inner_summary.values(),
            *summary.outer_summary.values(),
        ):
            recorded.update(reachable)
            for name in reachable:
                incoming[name] += 1
    return {
        "matched_entry_points": sorted(matched),
        "vf_nodes": sorted(targets & recorded),
        "vf_with_incoming": sorted(targets & incoming.keys()),
        "vf_hits": sorted({path["target"] for path in witnesses}),
        "paths": witnesses,
        "unjoined_package_paths": len(answer.paths) - len(witnesses),
        "app_graph_edges": len(graph.edges),
        "package_summaries": len(summaries),
        "unresolved_frontier": len(answer.unresolved_frontier),
        "summary_events": events,
        "usage_apis": sorted({node.identity_string for node in usage}),
    }


def run(request: dict) -> dict:
    source = Path(request["source"])
    roots = set(request["roots"])
    mode = request["mode"]
    if mode == "prebuild":
        cache = request["cache"]
        summaries = SummaryCache(source / "deps", Path(cache["folder"]), cache["keys"])
        summaries.warm()
        return {"summary_events": summaries.events}
    if mode == "package":
        summaries = build_summaries(source)
        # A native-only wheel can legitimately contain no Python summaries.
        return {"package_summaries": len(summaries)}
    if mode == "app":
        graph, _, matched = build_application(source, roots)
        return {
            "app_graph_edges": len(graph.edges),
            "matched_entry_points": sorted(matched),
        }
    targets = set(request.get("targets", []))
    options = request["options"]
    backend = request["backend"]
    if backend == "pyshare":
        return pyshare(
            source, roots, targets, options, request.get("cache"),
            set(request.get("package_roots", [])),
        )
    analyze = {
        "pyflow": reachability_worker._pyflow,
        "pycg": reachability_worker._pycg,
    }[backend]
    return analyze(source, request["entry_files"], roots, targets, options)


def main() -> None:
    request = read_json(Path(sys.argv[1]))
    reachability_worker.install_source_guard(Path(request["source"]))
    if request["mode"] in {"aggregate", "prepare-aggregate-scope", "count-aggregate-query"}:
        from contextlib import redirect_stderr, redirect_stdout
        from os import devnull

        with open(devnull, "w") as quiet, redirect_stderr(quiet), redirect_stdout(quiet):
            if request["mode"] == "aggregate":
                result = {"reachable": bool(run(request)["vf_hits"])}
            else:
                from .step08_pyshare_only import scope_worker

                result = scope_worker(request)
    else:
        result = run(request)
    print("RESULT " + json_bytes(result).decode(), end="")


if __name__ == "__main__":
    main()
