from pathlib import Path

from pyshare.analysis.dependencies.resolver import resolve_dependency_graph_from_runtime
from pyshare.runtime.conda import RuntimeEnvironment, RuntimePackage, select_python_version


def test_python_selection_honors_project_metadata(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text('[project]\nrequires-python = ">=3.13,<3.14"\n', encoding="utf-8")
    assert select_python_version(tmp_path, ["3.14", "3.13", "3.12"]) == "3.13"


def test_python_selection_intersects_pyproject_and_lock_constraints(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text('[project]\nrequires-python = ">=3.11"\n', encoding="utf-8")
    (tmp_path / "uv.lock").write_text('version = 1\nrequires-python = ">=3.11, <3.14"\n', encoding="utf-8")
    assert select_python_version(tmp_path, ["3.14", "3.13", "3.12"]) == "3.13"


def test_runtime_graph_has_one_record_per_captured_distribution(tmp_path: Path) -> None:
    package = RuntimePackage(
        name="Requests",
        normalized_name="requests",
        version="2.32.5",
        source_path=str(tmp_path / "requests"),
        import_roots=("requests",),
        python_source=True,
        source_fingerprint="source-a",
        requires_dist=("urllib3<3,>=1.21.1",),
    )
    runtime = RuntimeEnvironment(
        project_id="project-a",
        project_path=str(tmp_path),
        prefix=str(tmp_path / "env"),
        python_executable=str(tmp_path / "env" / "python.exe"),
        python_version="3.12.1",
        fingerprint="environment-a",
        packages=(package,),
    )
    graph = resolve_dependency_graph_from_runtime(tmp_path, runtime)
    assert [(item.normalized_name, item.version) for item in graph.dependencies] == [("requests", "2.32.5")]
    assert graph.fingerprint.config_hash == "environment-a"
    assert graph.dependencies[0].dependencies == ["urllib3"]


def test_runtime_serialization_preserves_environment_identity(tmp_path: Path) -> None:
    runtime = RuntimeEnvironment(
        project_id="project-a",
        project_path=str(tmp_path),
        prefix=str(tmp_path / "env"),
        python_executable=str(tmp_path / "env" / "python.exe"),
        python_version="3.12.1",
        fingerprint="environment-a",
        packages=(RuntimePackage("requests", "requests", "2.32.5"),),
        conda_packages=({"name": "python", "version": "3.12.1"},),
        pip_inspect={"installed": []},
    )
    restored = RuntimeEnvironment.from_json(runtime.to_json())
    assert restored == runtime
