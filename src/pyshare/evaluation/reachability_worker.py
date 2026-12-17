"""Source-only backends used by the reachability benchmark worker process."""

from __future__ import annotations

import importlib.util
import json
import platform
import sys
import tokenize
from collections import deque
from pathlib import Path


def _graph_observations(adjacency, roots, targets) -> dict:
    available = roots & adjacency.keys()
    parents = dict.fromkeys(available)
    queue = deque(sorted(available))
    while queue:
        caller = queue.popleft()
        for callee in sorted(set(adjacency.get(caller, ())) - parents.keys()):
            parents[callee] = caller
            queue.append(callee)
    hits = sorted(targets & parents.keys())
    paths = []
    for target in hits:
        chain = [target]
        while (caller := parents[chain[-1]]) is not None:
            chain.append(caller)
        paths.append({"target": target, "chain": chain[::-1]})
    callees = {callee for outgoing in adjacency.values() for callee in outgoing}
    return {
        "matched_entry_points": sorted(available), "vf_nodes": sorted(targets & (adjacency.keys() | callees)),
        "vf_with_incoming": sorted(targets & callees), "vf_hits": hits, "paths": paths,
        "graph_nodes": len(adjacency),
        "graph_edges": sum(map(len, adjacency.values())),
    }


def _pyshare(source: Path, entry_files, roots, targets, options) -> dict:
    from pyshare.analysis.callgraph.project_builder import ProjectIndex, WorklistProjectAnalyzer
    from pyshare.reachability.engine import ReachabilityQueryEngine
    from pyshare.reachability.service import load_package_source_summaries

    app = source / "app"
    index = ProjectIndex(app).build()
    seeds = [node for node in index.def_registry if node.qualified_name in roots]
    graph, usage = WorklistProjectAnalyzer(index).run(seeds)
    summaries = load_package_source_summaries([
        f"{path.stem}={path}" for path in sorted((source / "deps").iterdir()) if path.is_dir() or path.suffix == ".py"
    ])
    query = ReachabilityQueryEngine(usage, summaries, targets, max_depth=options["max_depth"], exact_targets=True)
    answer = query.check_reachability()
    recorded = {node.identity_string for node in usage}
    for root, summary in summaries.items():
        # Summaries name their own functions relative to the import root.
        inner = set(summary.inner_summary).union(*summary.inner_summary.values())
        recorded.update(inner, (f"{root}.{name}" for name in inner))
        recorded.update(*summary.outer_summary.values())
    return {
        "matched_entry_points": sorted({node.qualified_name for node in seeds}),
        "vf_nodes": sorted(targets & recorded), "vf_hits": sorted({path.vulnerable_target for path in answer.paths}),
        "app_graph_edges": len(graph.edges), "package_summaries": len(summaries),
        "unresolved_frontier": len(answer.unresolved_frontier),
    }


def _source(path: Path) -> str:
    with tokenize.open(path) as stream:
        return stream.read()


def _pyflow_names(builder, tree: Path, roots) -> dict:
    """Scanner name -> PyFlow name for each root.

    The entry-point scanner names modules by their path below the source tree
    (``wacruit.src.apps.views``); PyFlow names them by the source root it infers
    from import evidence (``apps.views``). A root keeps its lexical tail and takes
    the PyFlow name of the longest module path that prefixes it.
    """
    modules = {}
    for path in tree.rglob("*.py"):
        parts = list(path.relative_to(tree).with_suffix("").parts)
        if parts[-1] == "__init__":
            parts.pop()
        if parts:
            modules[".".join(parts)] = path
    names = {}
    for root in roots:
        parts = root.split(".")
        for cut in range(len(parts) - 1, 0, -1):
            module = ".".join(parts[:cut])
            if module in modules:
                renamed = builder.project_context.module_name_from_path(
                    str(modules[module]), allow_absolute_fallback=False
                )
                names[root] = ".".join([renamed or module, *parts[cut:]])
                break
        else:
            names[root] = root
    return names


def _pyflow(source: Path, entry_files, roots, targets, options) -> dict:
    import dataclasses

    from pyflow.analysis.callgraph.constraint_based.engine import ConstraintCallGraphBuilder
    from pyflow.analysis.callgraph.constraint_based.model import AnalysisOptions

    tree = source / "tree"
    entry = tree / entry_files[0]  # the caller lists application files first
    builder = ConstraintCallGraphBuilder(
        _source(entry), entry_path=str(entry), project_root=str(tree), canonical_entry_names=True,
        additional_sources={str(path): _source(path) for path in sorted(tree.rglob("*.py")) if path != entry},
        options=AnalysisOptions(
            context_sensitive=True, context_depth=1, allow_fixture_graph_loading=False,
            analyze_reachable_only=True, explicit_seed_scope_names=(),
            skip_external_modules=True, skip_stdlib_modules=True, fixpoint_max_seconds=None,
            fixpoint_max_iterations=options["pyflow_iterations"],
        ),
    )
    names = _pyflow_names(builder, tree, set(roots) | set(targets))
    builder.options = dataclasses.replace(
        builder.options, explicit_seed_scope_names=tuple(sorted({names[root] for root in roots}))
    )
    adjacency = builder.build().get()
    back = {renamed: name for name, renamed in names.items()}
    adjacency = {
        back.get(caller, caller): {back.get(callee, callee) for callee in callees}
        for caller, callees in adjacency.items()
    }
    return _graph_observations(adjacency, roots, targets) | {
        "indexed_modules": len(builder.modules), "solver_converged": not builder.fixpoint_truncated,
        "renamed_roots": sum(name != renamed for name, renamed in names.items() if name in roots),
    }


def _pycg(source: Path, entry_files, roots, targets, options) -> dict:
    if importlib.util.find_spec("pycg") is None:
        import PyCG
        sys.modules["pycg"] = PyCG
    from pycg import utils
    from pyflow.analysis.callgraph import pycg_based

    normalize = utils.to_mod_name
    utils.to_mod_name = lambda name, *args: normalize(name.replace("\\", "/"), *args)
    tree = source / "tree"
    entry = tree / entry_files[0]  # the caller lists application files first
    files = sorted(str(path) for path in tree.rglob("*.py"))
    telemetry = {}

    class FullScope(pycg_based.CallGraphGeneratorPyCG):
        def __init__(self, entry_points, package, max_iter, operation):
            super().__init__(files, package, options["pycg_iterations"], operation)

        def do_pass(self, processor, *args, **kwargs):
            if processor.__name__ == "CallGraphProcessor":
                telemetry["solver_converged"] = self.has_converged()
            super().do_pass(processor, *args, **kwargs)

        def analyze(self):
            super().analyze()
            telemetry.update(_graph_observations(self.output(), roots, targets))
            indexed = {Path(row["filename"]).as_posix() for row in self.output_internal_mods().values() if row["filename"]}
            telemetry["indexed_files"] = len(indexed & {Path(path).relative_to(tree).as_posix() for path in files})

    pycg_based.CallGraphGeneratorPyCG = FullScope
    pycg_based.extract_call_graph_pycg(
        _source(entry), source_path=str(entry), project_root=str(tree), max_import_depth=None, use_fixture_fallback=False,
    )
    return telemetry


def _jarvis(source: Path, entry_files, roots, targets, options) -> dict:
    """JARVIS (vendored upstream, unchanged) in its application-centred mode.

    It reads every module of the source tree that PyCG reads (the
    application and the package slice) and starts from the shared entry
    functions; the tree is its package, so package code counts as its own.
    Two adjustments concern only the process, not the analysis:
    ``importlib.metadata`` is loaded before JARVIS installs its import hook,
    which on Python >= 3.9 would otherwise intercept the standard library;
    and JARVIS's own top-level modules (``utils``, ``formats``, ...) leave
    ``sys.modules`` once loaded, since its import manager answers a module
    name from ``sys.modules`` first and would take them for the
    application's modules of the same name. As for PyCG, module names are
    made from paths with either separator, so that JARVIS, written for
    POSIX paths, names ``a\\b.py`` ``a.b`` on Windows too.
    """
    import importlib.metadata  # noqa: F401

    tool = (Path(options["jarvis_root"]) / "tool" / "Jarvis").resolve()
    sys.path.insert(0, str(tool))
    from jarvis import CallGraphGenerator

    sys.path.remove(str(tool))
    utils = sys.modules["utils"]
    normalize = utils.to_mod_name
    utils.to_mod_name = lambda name, *args: normalize(name.replace("\\", "/"), *args)
    for name in [name for name, module in sys.modules.items()
                 if str(getattr(module, "__file__", "") or "").startswith(str(tool))]:
        del sys.modules[name]
    tree = source / "tree"
    modules = sorted(str(path) for path in tree.rglob("*.py"))
    generator = CallGraphGenerator(modules, str(tree), decy=False, precision=False, moduleEntry=sorted(roots))
    generator.analyze()
    adjacency = {caller: set(callees) for caller, callees in generator.output().items()}
    return _graph_observations(adjacency, roots, targets) | {
        "solver_converged": True, "indexed_files": len(modules),
    }


def install_source_guard(source: Path) -> None:
    source = source.resolve()

    def guard(event, args):
        if event == "exec" and args and hasattr(args[0], "co_filename"):
            if not args[0].co_names and set(args[0].co_consts) <= {None}:
                return  # an empty module body: JARVIS's import loader reads every module as ""
            filename = args[0].co_filename
            if filename and not filename.startswith("<") and Path(filename).resolve().is_relative_to(source):
                raise RuntimeError("analysis input must not execute")
        if event in {"socket.connect", "subprocess.Popen"}:
            raise RuntimeError("benchmark worker is source-only")

    platform.machine()
    sys.addaudithook(guard)


def main() -> None:
    backend, source_path, request_path = sys.argv[1:]
    source = Path(source_path).resolve()
    request = json.loads(Path(request_path).read_bytes())
    install_source_guard(source)
    adapter = {"pyshare": _pyshare, "pyflow": _pyflow, "pycg": _pycg, "jarvis": _jarvis}[backend]
    result = adapter(source, request["entry_files"], set(request["entry_points"]),
                     set(request["vf_targets"]), request["options"])
    print("RESULT " + json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
