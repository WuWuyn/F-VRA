"""Analyse one application scope with the PyShare call-graph engine; source_worker.py calls scope_worker for step 5."""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from pathlib import Path

from pyshare.core.models import ExternalNode
from pyshare.evaluation import reachability_worker
from pyshare.reachability.engine import ReachabilityQueryEngine

from .common import read_json
from .source_worker import SummaryCache, build_application, package_seeds


def scope_worker(request):
    """The worker only releases an aggregate decision. Scratch is private to this scope."""
    folder = Path(request["prepared"])
    deps = Path(request["source"]) / "deps"
    context_file = folder / "context.json"
    if request["mode"] == "prepare-aggregate-scope":
        folder.mkdir()
        roots = set(request["roots"])
        package_roots = set(request["package_roots"])
        graph, usage, _ = build_application(Path(request["source"]), roots - package_roots)
        keys = {p.stem: hashlib.sha256(p.stem.encode()).hexdigest()
                for p in deps.iterdir() if p.is_dir() or p.suffix == ".py"}
        summaries = SummaryCache(deps, folder, keys)
        summaries.warm()
        engine = ReachabilityQueryEngine(usage, summaries, set(), exact_targets=True)
        seeds, matched = package_seeds(engine, summaries, package_roots)
        starts = [n.identity_string for n in (*usage, *seeds)]

        # In the original worker the graph walk starts at the same roots for every
        # query. Only the intersection with the package path starts varies.
        adjacency = defaultdict(set)
        for edge in graph.edges:
            callee = edge.callee.identity_string if isinstance(edge.callee, ExternalNode) else edge.callee.qualified_name
            adjacency[edge.caller.qualified_name].add(callee)
        for root in matched:
            adjacency.setdefault(root, set())
        joined = reachability_worker._graph_observations(adjacency, roots, set(starts))["vf_hits"]
        context_file.write_text(json.dumps({"starts": starts, "joined": joined, "keys": keys}), encoding="utf-8")
        return {"prepared": True}

    context = read_json(context_file)
    # SummaryCache reads the exact JSON produced by warm(). A missing artifact
    # is a failed scope preparation, never permission to build a second graph.
    if not all((folder / (key + ".json")).is_file() for key in context["keys"].values()):
        raise ValueError("Prepared scope is incomplete")
    summaries = SummaryCache(deps, folder, context["keys"])
    usage = [ExternalNode(file_path="", function_name=name, target_name=name) for name in context["starts"]]
    engine = ReachabilityQueryEngine(usage, summaries, set(request["targets"]),
                                     max_depth=request["options"]["max_depth"], exact_targets=True)
    joined = set(context["joined"])
    return {"reachable": any(path.project_api in joined for path in engine.check_reachability().paths)}


def resolve_package_shadows(source, root_files):
    """Resolve only pkg.py next to pkg/__init__.py in the temporary analysis tree."""
    app = source / "app"
    by_module = defaultdict(list)
    for file in app.rglob("*.py"):
        relative = file.relative_to(app)
        parts = relative.with_suffix("").parts
        key = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
        by_module[key].append(relative)

    entry_files = {name for names in root_files.values() for name in names}
    shadowed = []
    for key, paths in by_module.items():
        if len(paths) == 1:
            continue
        if not all(part.isidentifier() for part in key.split(".")):
            return False
        package = Path(*key.split("."))
        module = package.with_suffix(".py")
        if set(paths) != {module, package / "__init__.py"} or module.as_posix() in entry_files:
            return False
        shadowed.append(module)
    for module in shadowed:
        (app / module).unlink()
        (source / "tree" / module).unlink()
    return bool(shadowed)


