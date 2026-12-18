from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import Any, Mapping, Sequence, Set

from pyshare.core.models import (
    AnalysisFingerprint,
    EntryPointType,
    LibrarySummary,
    PackageIdentity,
    PackageSummaryArtifact,
    ReachabilityPath,
    ScanResult,
    Verdict,
)
from pyshare.analysis.package.callgraph import LibraryAnalyzer
from pyshare.analysis.package.summary import (
    build_library_summary,
    filter_verdict_affecting_warnings,
    is_verdict_noise_symbol,
)
from pyshare.analysis.project.project_graph import build_project_graph
from pyshare.reachability.engine import ReachabilityQueryEngine


def _matches_qualified_suffix(value: str, suffix: str) -> bool:
    return value == suffix or value.endswith(f".{suffix}")


def _root_module(dotted: str) -> str:
    return dotted.split(".", 1)[0] if dotted else ""


def _leaf_name(dotted: str) -> str:
    return dotted.rsplit(".", 1)[-1] if dotted else ""


def _target_roots(targets: Set[str]) -> set[str]:
    roots: set[str] = set()
    for target in targets:
        parts = [part for part in str(target or "").split(".") if part]
        if not parts:
            continue
        roots.add(parts[0])
        if parts[0] == "src" and len(parts) > 1:
            roots.add(parts[1])
    return roots


def _target_related_symbol(
    symbol: str,
    targets: Set[str],
    summary_roots: set[str],
) -> bool:
    symbol = str(symbol or "").strip()
    if not symbol:
        return False
    symbol_root = _root_module(symbol)
    symbol_leaf = _leaf_name(symbol)
    target_roots = _target_roots(targets)
    for target in targets:
        target = str(target or "").strip()
        if not target:
            continue
        if _matches_qualified_suffix(symbol, target) or _matches_qualified_suffix(target, symbol):
            return True
        if symbol_leaf and symbol_leaf == _leaf_name(target) and ("." not in symbol or "." not in target):
            return True
    return False


def _usage_roots(usage_index: Sequence[Any]) -> set[str]:
    roots: set[str] = set()
    for item in usage_index:
        identity = getattr(item, "identity_string", item)
        root = _root_module(str(identity or ""))
        if root:
            roots.add(root)
    return roots


def _usage_identities(usage_index: Sequence[Any]) -> list[str]:
    out: list[str] = []
    for item in usage_index:
        identity = getattr(item, "identity_string", item)
        text = str(identity or "").strip()
        if text:
            out.append(text)
    return out


def _potential_usage_symbols(graph: Any) -> set[str]:
    out: set[str] = set()
    for edge in getattr(graph, "external_edges", []):
        if str(getattr(edge, "edge_type", "")).startswith("potential"):
            identity = getattr(edge.callee, "identity_string", "")
            if identity:
                out.add(identity)
    return out


def _is_unresolved_noise_symbol(symbol: str, target_roots: set[str]) -> bool:
    root = _root_module(str(symbol or ""))
    if root and root in target_roots and "." in str(symbol or ""):
        return False
    return is_verdict_noise_symbol(symbol)


def _graph_warning_related_items(
    graph_metadata: Mapping[str, Any] | None,
    targets: Set[str],
    summary_roots: set[str],
) -> list[dict[str, Any]]:
    if not graph_metadata:
        return []
    filtered = filter_verdict_affecting_warnings(graph_metadata)
    related: list[dict[str, Any]] = []
    for item in filtered.get("unresolved_calls") or []:
        probes = [
            str(item.get("call_name", "")),
            str(item.get("call_expr", "")).split("(", 1)[0],
            ".".join(part for part in (str(item.get("receiver", "")), str(item.get("call_name", ""))) if part),
        ]
        if any(_target_related_symbol(probe, targets, summary_roots) for probe in probes):
            related.append(item)
    candidate_items = (
        filtered.get("llm_kept_edges")
        if graph_metadata.get("llm_pruning")
        else filtered.get("candidate_edges")
    ) or []
    for item in candidate_items:
        probes = [str(item.get("callee", "")), str(item.get("caller", ""))]
        if any(_target_related_symbol(probe, targets, summary_roots) for probe in probes):
            related.append(item)
    return related


def _summary_keys_for_usage(
    root: str,
    summary: LibrarySummary,
    usage_index: Sequence[Any],
) -> set[str]:
    keys = set(summary.inner_summary) | set(summary.outer_summary)
    if not keys:
        return set()
    selected: set[str] = set()
    for identity in _usage_identities(usage_index):
        if _root_module(identity) != root:
            continue
        for key in keys:
            if _matches_qualified_suffix(identity, key) or _matches_qualified_suffix(key, identity):
                selected.add(key)
    return selected


def _summary_warning_item_related(
    item: Mapping[str, Any],
    *,
    selected_api_keys: set[str],
    selected_callers: set[str],
    targets: Set[str],
    summary_roots: set[str],
) -> bool:
    caller = str(item.get("caller") or "")
    caller_selected = bool(caller and (
        caller in selected_callers
        or any(_matches_qualified_suffix(caller, selected) for selected in selected_callers)
    ))
    probes = [
        str(item.get("target", "")),
        str(item.get("callee", "")),
        str(item.get("call_name", "")),
        str(item.get("call_expr", "")).split("(", 1)[0],
    ]
    probe_target_related = any(_target_related_symbol(probe, targets, summary_roots) for probe in probes)
    if probe_target_related:
        return caller_selected
    call_name = str(item.get("call_name") or str(item.get("call_expr", "")).split("(", 1)[0])
    callee = str(item.get("callee") or item.get("target") or "")
    if caller_selected and callee and not _is_unresolved_noise_symbol(callee, _target_roots(targets)):
        target_roots = _target_roots(targets)
        if target_roots and target_roots.isdisjoint(summary_roots):
            return True
    high_risk_dynamic = call_name in {
        "getattr",
        "setattr",
        "delattr",
        "__import__",
        "importlib.import_module",
        "import_module",
        "eval",
        "exec",
        "compile",
    }
    return high_risk_dynamic and (
        caller in selected_api_keys
        or any(_matches_qualified_suffix(caller, target.rsplit(".", 1)[0]) for target in targets if "." in target)
    )


def _summary_has_verdict_affecting_warning(
    root: str,
    summary: LibrarySummary,
    usage_index: Sequence[Any],
    targets: Set[str],
    summary_roots: set[str],
) -> bool:
    filtered = filter_verdict_affecting_warnings(summary.analysis_warnings)
    if not filtered:
        return False

    selected_api_keys = _summary_keys_for_usage(root, summary, usage_index)
    if not selected_api_keys:
        return False
    selected_callers = set(selected_api_keys)
    for api_key in selected_api_keys:
        selected_callers.update(summary.inner_summary.get(api_key, set()))

    for key, value in filtered.items():
        if key == "unresolved_public_exports":
            continue
        if not isinstance(value, list):
            return bool(value)
        for item in value:
            if isinstance(item, Mapping) and _summary_warning_item_related(
                item,
                selected_api_keys=selected_api_keys,
                selected_callers=selected_callers,
                targets=targets,
                summary_roots=summary_roots,
            ):
                return True
    return False


def _summary_warning_related_roots(
    summaries: Mapping[str, LibrarySummary],
    usage_index: Sequence[Any],
    targets: Set[str],
) -> list[str]:
    roots = _usage_roots(usage_index)
    summary_roots = set(summaries)
    warning_roots = getattr(summaries, "warning_roots", None)
    if warning_roots is not None:
        candidate_roots = sorted(set(warning_roots) & roots)
        return [
            root
            for root in candidate_roots
            if (summary := summaries.get(root)) is not None
            and _summary_has_verdict_affecting_warning(root, summary, usage_index, targets, summary_roots)
        ]
    return sorted(
        root
        for root, summary in summaries.items()
        if root in roots
        and _summary_has_verdict_affecting_warning(root, summary, usage_index, targets, summary_roots)
    )


def _unresolved_frontier_target_related(
    symbol: str,
    targets: Set[str],
    summary_roots: set[str],
) -> bool:
    target_roots = _target_roots(targets)
    if _is_unresolved_noise_symbol(symbol, target_roots):
        return False
    unresolved_root = _root_module(symbol)
    if unresolved_root in summary_roots and unresolved_root in target_roots:
        return _target_related_symbol(symbol, targets, summary_roots)
    if target_roots and target_roots.isdisjoint(summary_roots):
        return bool(unresolved_root and not is_verdict_noise_symbol(unresolved_root))
    return _target_related_symbol(symbol, targets, summary_roots)


def classify_reachability_uncertainty(
    report: Any,
    targets: Set[str],
    summaries: Mapping[str, LibrarySummary],
    usage_index: Sequence[Any],
    graph_metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Partition incomplete analysis evidence into target-related and unrelated."""
    summary_roots = set(summaries)
    transitive_frontier = set(getattr(report, "unresolved_frontier", []) or [])
    target_related: list[str] = []
    unrelated: list[str] = []
    for target in getattr(report, "unresolved_targets", []) or []:
        unresolved_root = _root_module(str(target or ""))
        if (
            _target_related_symbol(target, targets, summary_roots)
            or (
                unresolved_root in _target_roots(targets)
                and unresolved_root not in summary_roots
                and not _is_unresolved_noise_symbol(target, _target_roots(targets))
            )
            or (
                target in transitive_frontier
                and _unresolved_frontier_target_related(target, targets, summary_roots)
            )
        ):
            target_related.append(target)
        else:
            unrelated.append(target)
    return {
        "unresolved_target_related": sorted(set(target_related)),
        "unresolved_unrelated": sorted(set(unrelated)),
        "summary_warning_roots": _summary_warning_related_roots(summaries, usage_index, targets),
        "graph_warning_related": _graph_warning_related_items(graph_metadata, targets, summary_roots),
    }


def decide_reachability_verdict(
    report: Any,
    targets: Set[str],
    summaries: Mapping[str, LibrarySummary],
    usage_index: Sequence[Any],
    *,
    graph_metadata: Mapping[str, Any] | None = None,
    potential_usage_symbols: set[str] | None = None,
) -> tuple[Verdict, dict[str, Any]]:
    uncertainty = classify_reachability_uncertainty(
        report,
        targets,
        summaries,
        usage_index,
        graph_metadata,
    )
    potential_symbols = potential_usage_symbols or set()
    if getattr(report, "is_vulnerable", False):
        if any(path.project_api in potential_symbols for path in getattr(report, "paths", [])):
            return Verdict.POTENTIALLY_REACHABLE, uncertainty
        return Verdict.REACHABLE, uncertainty
    if (
        uncertainty["unresolved_target_related"]
        or uncertainty["summary_warning_roots"]
        or uncertainty["graph_warning_related"]
    ):
        return Verdict.POTENTIALLY_REACHABLE, uncertainty
    return Verdict.NOT_REACHABLE, uncertainty


def _package_input(spec: str, kind: str) -> tuple[str, Path]:
    root, sep, raw_path = spec.partition("=")
    if not sep or not root.strip() or not raw_path.strip():
        raise ValueError(f"package {kind} must use ROOT=PATH")
    return root.strip(), Path(raw_path.strip()).expanduser()


def load_package_source_summaries(specs: Sequence[str]) -> dict[str, LibrarySummary]:
    """Build summaries from ROOT=PATH specs for local Python source."""
    summaries: dict[str, LibrarySummary] = {}
    for spec in specs:
        root, path = _package_input(spec, "source")
        _, artifact = _build_package_summary_from_source(root, path, root, "")
        summaries[root] = artifact.summary
    return summaries


def _entry_points(graph) -> list[str]:
    return sorted(
        node.qualified_name or node.function_name
        for node in graph.internal_nodes
        if node.entry_type != EntryPointType.UNKNOWN
    )


def _node_name(node: Any) -> str:
    return getattr(node, "qualified_name", "") or getattr(node, "function_name", "")


def _project_callers_by_target(graph: Any) -> dict[str, list[str]]:
    callers: dict[str, set[str]] = {}
    for edge in getattr(graph, "external_edges", []) or []:
        target = getattr(edge.callee, "identity_string", "") or _node_name(edge.callee)
        caller = _node_name(edge.caller)
        if not target or not caller:
            continue
        callers.setdefault(target, set()).add(caller)
    return {target: sorted(values) for target, values in callers.items()}


def _with_project_callers(paths: Sequence[ReachabilityPath], graph: Any) -> list[ReachabilityPath]:
    callers_by_target = _project_callers_by_target(graph)
    expanded: list[ReachabilityPath] = []
    seen: set[tuple[str, ...]] = set()

    for path in paths:
        if not path.tpl_chain:
            continue
        first_hop = path.tpl_chain[0]
        callers = callers_by_target.get(first_hop, [])
        if not callers:
            key = tuple(path.tpl_chain)
            if key not in seen:
                seen.add(key)
                expanded.append(path)
            continue

        for caller in callers:
            chain = path.tpl_chain if path.tpl_chain[0] == caller else [caller, *path.tpl_chain]
            key = tuple(chain)
            if key in seen:
                continue
            seen.add(key)
            expanded.append(
                ReachabilityPath(
                    project_api=caller,
                    tpl_chain=chain,
                    vulnerable_target=path.vulnerable_target,
                    used_summaries=list(path.used_summaries),
                )
            )

    return expanded


def _normalize_name(name: str) -> str:
    return name.replace("_", "-").lower()


def _package_key(identity: PackageIdentity) -> str:
    return f"{identity.normalized_name or _normalize_name(identity.name)}=={identity.version}"


def _build_package_summary_from_source(
    root: str,
    source: Path,
    package: str,
    version: str,
    *,
    provenance: Mapping[str, Any] | None = None,
    python_version: str = "",
) -> tuple[str, PackageSummaryArtifact]:
    """Build a summary from an explicitly captured source path.

    The runtime-aware benchmark uses this entry point so the analyzer never
    asks the pyshare environment which distribution owns an import root.
    """
    # Keep a single-module distribution scoped to its captured file.  Using
    # ``source.parent`` here would analyze the entire runtime site-packages
    # directory for modules such as ``mypy_extensions.py``.
    analysis_root = source
    # Package summaries only consume the call graph and verdict-affecting
    # warnings.  Per-function type graphs and assignment/return diagnostics
    # are not serialized into ``LibrarySummary``; avoid retaining them across
    # thousands of definitions in large distributions such as pip.
    analyzer = LibraryAnalyzer(retain_analysis_details=False)
    graph = analyzer.build_library_graph(analysis_root)
    public_apis = analyzer.index.public_api if analyzer.index is not None else []
    summary = build_library_summary(
        graph,
        public_apis,
        public_api_aliases=analyzer.index.public_api_aliases() if analyzer.index is not None else {},
        import_root=root,
    )
    identity = PackageIdentity(
        name=package or root,
        normalized_name=_normalize_name(package or root),
        version=version,
        python_version=python_version or f"{sys.version_info.major}.{sys.version_info.minor}",
    )
    artifact = PackageSummaryArtifact(
        package=identity,
        fingerprint=AnalysisFingerprint(python_version=identity.python_version),
        summary=summary,
        source_path=str(source),
        provenance=dict(provenance or {"source": "explicit_source", "root": root}),
    )
    return _package_key(identity), artifact


def query(
    cve_id: str,
    project: Path,
    vf: str,
    explain: bool = False,
    *,
    summaries: Mapping[str, LibrarySummary] | None = None,
    vulnerabilities: Set[str] | None = None,
    max_depth: int = 25,
    max_paths: int = 100,
) -> ScanResult:
    """Run direct or transitive vulnerable-function reachability."""
    started = time.perf_counter()
    targets = set(vulnerabilities or ())
    if vf:
        targets.add(vf)

    if not targets:
        return ScanResult(
            cve_id=cve_id,
            project=project,
            verdict=Verdict.UNKNOWN,
            query_time_ms=(time.perf_counter() - started) * 1000,
        )

    graph, usage_index = build_project_graph(project)
    report = ReachabilityQueryEngine(
        usage_index,
        dict(summaries or {}),
        targets,
        max_depth=max_depth,
        max_paths=max_paths,
    ).check_reachability()

    entry_points = _entry_points(graph)
    verdict, _uncertainty = decide_reachability_verdict(
        report,
        targets,
        dict(summaries or {}),
        usage_index,
        graph_metadata=graph.metadata,
        potential_usage_symbols=_potential_usage_symbols(graph),
    )
    report.paths = _with_project_callers(report.paths, graph)

    return ScanResult(
        cve_id=cve_id,
        project=project,
        verdict=verdict,
        vf=vf or (sorted(targets)[0] if len(targets) == 1 else ""),
        entry_points=entry_points,
        hit_set=sorted({path.vulnerable_target for path in report.paths}),
        call_chain=report.paths[0].tpl_chain if report.paths and explain else [],
        query_time_ms=(time.perf_counter() - started) * 1000,
    )
