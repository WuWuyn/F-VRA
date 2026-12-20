from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

from fvra.core.models import (
    AnalysisFingerprint,
    LibrarySummary,
    PackageIdentity,
    PackageSummaryArtifact,
)
from fvra.analysis.package.callgraph import LibraryAnalyzer
from fvra.analysis.package.summary import (
    build_library_summary,
)


def _matches_qualified_suffix(value: str, suffix: str) -> bool:
    return value == suffix or value.endswith(f".{suffix}")


def _root_module(dotted: str) -> str:
    return dotted.split(".", 1)[0] if dotted else ""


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


def _node_name(node: Any) -> str:
    return getattr(node, "qualified_name", "") or getattr(node, "function_name", "")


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
    asks the fvra environment which distribution owns an import root.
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
