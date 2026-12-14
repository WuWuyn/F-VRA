from unittest.mock import patch
from types import SimpleNamespace
from importlib.machinery import PathFinder

import pytest

from experiments.reachability_pipeline import step08_pyshare_only as scoped
from experiments.reachability_pipeline.source_worker import pyshare


def test_scope_preparation_matches_independent_cold_queries(tmp_path):
    source = tmp_path / "source"
    app = source / "app"
    package = source / "deps" / "arithmetic"
    app.mkdir(parents=True)
    package.mkdir(parents=True)
    (app / "service.py").write_text("from arithmetic.ops import increment\ndef main():\n    return increment(2)\n")
    (package / "__init__.py").write_text("")
    (package / "ops.py").write_text("def increment(x):\n    return x + 1\n\ndef double(x):\n    return 2*x\n")
    options = {"max_depth": 25}
    queries = [{"arithmetic.ops.increment"}, {"arithmetic.ops.double"},
               {"arithmetic.ops.increment", "arithmetic.ops.double"}]
    for index, package_roots in enumerate((set(), {"arithmetic.ops.double"})):
        roots = {"service.main"} | package_roots
        expected = [bool(pyshare(source, roots, targets, options, {"policy": "fresh", "folder": None, "keys": {}},
                                 package_roots)["vf_hits"]) for targets in queries]
        request = {"source": str(source), "prepared": str(tmp_path / str(index)), "options": options}
        with (patch.object(scoped, "build_application", wraps=scoped.build_application) as graph,
              patch.object(scoped.SummaryCache, "warm", autospec=True, side_effect=scoped.SummaryCache.warm) as warm):
            scoped.scope_worker(request | {"mode": "prepare-aggregate-scope", "roots": sorted(roots),
                                           "package_roots": sorted(package_roots)})
            results = [scoped.scope_worker(request | {"mode": "count-aggregate-query", "targets": sorted(targets)})
                       for targets in queries]
        assert expected[0] and (index or not expected[1])
        assert results == [{"reachable": result} for result in expected]
        assert graph.call_count == warm.call_count == 1


def test_ambiguous_input_accounted_separately_from_worker_failures(tmp_path):
    state = {"counts": dict.fromkeys(("processed", "reachable", "unknown", *scoped.STATUSES.values()), 0),
             "plan": {"memory_bytes": 1024, "timeout_seconds": 60}}
    with patch.object(scoped, "_stage", side_effect=ValueError("more than one application source for module demo")):
        scoped.run_scope(SimpleNamespace(root=tmp_path), {}, [{}, {}], state)
    assert state["counts"] == {"processed": 2, "completed": 0, "reachable": 0, "unknown": 2, "input_error": 2,
                               "error": 0, "timeout": 0, "memory_limit": 0}
    with patch.object(scoped, "_stage", side_effect=ValueError("artifact hash mismatch")):
        with pytest.raises(ValueError, match="hash mismatch"):
            scoped.run_scope(SimpleNamespace(root=tmp_path), {}, [{}], state)


def test_shadow_resolution_preserves_import_choice_and_explicit_file_roots(tmp_path):
    for area in ("app", "tree"):
        root = tmp_path / area
        (root / "demo").mkdir(parents=True)
        (root / "demo" / "__init__.py").write_text("")
        (root / "demo" / "child.py").write_text("value = 2")
        (root / "demo.py").write_text("value = 1")
    expected = tmp_path / "app" / "demo" / "__init__.py"
    assert PathFinder.find_spec("demo", [str(tmp_path / "app")]).origin == str(expected)
    assert not scoped.resolve_package_shadows(tmp_path, {"demo.start": ["demo.py"]})
    assert scoped.resolve_package_shadows(tmp_path, {})
    for area in ("app", "tree"):
        assert not (tmp_path / area / "demo.py").exists()
        assert (tmp_path / area / "demo" / "child.py").is_file()
    assert PathFinder.find_spec("demo", [str(tmp_path / "app")]).origin == str(expected)
