from __future__ import annotations

import json
from pathlib import Path, PurePosixPath


from pyshare.evaluation.contracts import PackageID
from pyshare.evaluation.io import write_json, write_parquet
from pyshare.evaluation.environment_probe import _anchor, _hash_files, _root_paths
from pyshare.evaluation import environment as environment_module
from pyshare.evaluation.vf import _patch_candidates


def _package(**changes) -> PackageID:
    values = dict(
        distribution="example", version="1.0", source_hash="source-a", python_abi="cpython-311",
        platform_tag="linux-x86_64", wheel_hash="", backend_version="jarvis-a",
        ast_adapter_version="ast-v1", analysis_config_hash="config-a",
    )
    return PackageID(**(values | changes))


class FakeAdapter:
    fragment_timeout_s = 300

    def __init__(self) -> None:
        self.builds = 0

    def fragment(self, package, root, env):
        self.builds += 1
        return {
            "root": root, "inner_paths": {"example.sink": [root, "example.sink"]},
            "outer_paths": {}, "functions_analyzed": 2, "unique_functions_analyzed": 2,
            "call_edges_materialized": 1, "wall_clock_ms": 4, "cpu_time_ms": 3,
            "peak_rss_mb": 2, "parse_errors": [], "analyzed_functions": [root, "example.sink"],
        }

    def inventory(self, package, env):
        return ["example.entry"]


def _fixture_dataset(tmp_path: Path) -> Path:
    dataset = tmp_path / "dataset"
    dataset.mkdir()
    write_json(dataset / "dataset.json", {"dataset_id": "fixture"})
    write_parquet(dataset / "projects.parquet", [{"snapshot_id": "p1"}, {"snapshot_id": "p2"}])
    write_parquet(dataset / "environments.parquet", [
        {"env_id": "e1", "docker_image_digest": "image"}, {"env_id": "e2", "docker_image_digest": "image"},
    ])
    write_parquet(dataset / "packages.parquet", [
        {"env_id": "e1", "package_id": "shared-package", "import_roots": ["example"], "source_status": "SOURCE_AVAILABLE"},
        {"env_id": "e2", "package_id": "shared-package", "import_roots": ["example"], "source_status": "SOURCE_AVAILABLE"},
    ])
    write_parquet(dataset / "queries.parquet", [
        {"query_id": "q1", "candidate_id": "c1", "project_id": "app1", "project_snapshot_id": "p1", "env_id": "e1", "cve_id": "CVE-1", "affected_package_id": "shared-package", "affected_distribution": "example", "vf_set": [{"qualified_name": "example.sink"}], "eligibility_reason": "eligible"},
        {"query_id": "q2", "candidate_id": "c2", "project_id": "app2", "project_snapshot_id": "p2", "env_id": "e2", "cve_id": "CVE-1", "affected_package_id": "shared-package", "affected_distribution": "example", "vf_set": [{"qualified_name": "example.sink"}], "eligibility_reason": "eligible"},
    ])
    return dataset


def test_probe_keeps_pep420_namespace_directory(tmp_path: Path) -> None:
    namespace = tmp_path / "shared_ns"
    namespace.mkdir()
    (namespace / "module.py").write_text("def value(): return 1\n", encoding="utf-8")

    class Distribution:
        def locate_file(self, value):
            return tmp_path / str(value)

    assert _root_paths(Distribution(), ["shared_ns"]) == {"shared_ns": str(namespace)}


def test_probe_source_hash_ignores_nondeterministic_native_binary_bytes(tmp_path: Path) -> None:
    files = [
        PurePosixPath("pkg/module.py"), PurePosixPath("pkg/_native.so"),
        PurePosixPath("example-1.0.dist-info/WHEEL"),
    ]
    for name, data in ((files[0], b"def value(): return 1\n"), (files[1], b"native-build-a"), (files[2], b"Tag: cp311-cp311-linux_x86_64\n")):
        path = tmp_path / name.as_posix()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

    class Distribution:
        def __init__(self, distribution_files):
            self.files = distribution_files

        def locate_file(self, value):
            return tmp_path / value.as_posix()

        def read_text(self, name):
            return "Name: example\nVersion: 1.0\n" if name == "METADATA" else ""

    distribution = Distribution(files)
    first = _hash_files(distribution)
    (tmp_path / files[1].as_posix()).write_bytes(b"native-build-b-with-new-build-id")
    second = _hash_files(distribution)
    assert first[:3] == second[:3]
    (tmp_path / files[2].as_posix()).write_text(
        "Generator: setuptools (999.0)\nTag: cp311-cp311-linux_x86_64\n", encoding="utf-8",
    )
    assert _hash_files(distribution)[1] == first[1]
    (tmp_path / files[0].as_posix()).write_text("def value(): return 2\n", encoding="utf-8")
    assert _hash_files(distribution)[0] != first[0]


def test_anchor_resolves_repository_prefix_and_unique_class_method(tmp_path: Path) -> None:
    root = tmp_path / "langchain_core"
    root.mkdir()
    (root / "prompts.py").write_text(
        "class Template:\n    def render(self):\n        return 'ok'\n",
        encoding="utf-8",
    )
    package = {"import_root_paths": {"langchain_core": str(root)}}

    bound = _anchor(package, "libs.core.langchain_core.prompts.render")

    assert bound["status"] == "BOUND"
    assert bound["qualified_name"] == "langchain_core.prompts.Template.render"
    assert bound["requested_qualified_name"] == "libs.core.langchain_core.prompts.render"


def test_anchor_keeps_ambiguous_missing_class_as_vf_mismatch(tmp_path: Path) -> None:
    root = tmp_path / "example"
    root.mkdir()
    (root / "module.py").write_text(
        "class One:\n    def run(self):\n        pass\n\nclass Two:\n    def run(self):\n        pass\n",
        encoding="utf-8",
    )
    package = {"import_root_paths": {"example": str(root)}}

    assert _anchor(package, "example.module.run")["status"] == "UNKNOWN_VF_MISMATCH"


def test_manifest_replay_does_not_install_local_project(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "requirements.txt").write_text("requests==2.32.5\n", encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "local-app"\n', encoding="utf-8")
    monkeypatch.setattr(environment_module, "_pinned_base", lambda tag: f"{tag}@sha256:test")
    dockerfile, _, _ = environment_module._dockerfile(
        tmp_path, "3.11", prior_lock={
            "packages": [
                {"name": "requests", "version": "2.32.5"},
                {"name": "local-app", "version": "1.0"},
            ]
        },
    )
    assert "requests==2.32.5" in dockerfile
    assert "local-app==1.0" not in dockerfile
    assert " -e ." not in dockerfile


def test_uv_environment_installs_complete_original_lock_universe(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "example"\n', encoding="utf-8")
    (tmp_path / "uv.lock").write_text('version = 1\n', encoding="utf-8")
    monkeypatch.setattr(environment_module, "_pinned_base", lambda tag: f"{tag}@sha256:test")

    dockerfile, lock_type, _ = environment_module._dockerfile(tmp_path, "3.11")

    assert lock_type == "uv.lock"
    assert "uv sync --frozen --all-groups --all-extras --no-install-project" in dockerfile
    assert "--no-dev" not in dockerfile


def test_uv_environment_does_not_combine_declared_conflicting_extras(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "example"\n[tool.uv.workspace]\nmembers = ["packages/member"]\n',
        encoding="utf-8",
    )
    member = tmp_path / "packages" / "member"
    member.mkdir(parents=True)
    (member / "pyproject.toml").write_text(
        '[project]\nname = "member"\n[tool.uv]\nconflicts = [[{ extra = "cpu" }, { extra = "gpu" }]]\n',
        encoding="utf-8",
    )
    (tmp_path / "uv.lock").write_text('version = 1\n', encoding="utf-8")
    monkeypatch.setattr(environment_module, "_pinned_base", lambda tag: f"{tag}@sha256:test")

    dockerfile, _, _ = environment_module._dockerfile(tmp_path, "3.11")

    assert "uv sync --frozen --no-dev --all-packages --no-install-workspace" in dockerfile
    assert "--all-extras" not in dockerfile


def test_poetry_environment_materializes_original_lock_without_regeneration(tmp_path: Path, monkeypatch) -> None:
    project = tmp_path / "sparckles__Robyn"
    project.mkdir()
    (project / "pyproject.toml").write_text(
        '[tool.poetry]\nname = "robyn-app"\nversion = "1.0"\n[tool.poetry.extras]\ntemplating = ["jinja2"]\n',
        encoding="utf-8",
    )
    (project / "poetry.lock").write_text(
        '[[package]]\nname = "requests"\nversion = "2.28.2"\npython-versions = ">=3.8"\n'
        '[[package]]\nname = "colorama"\nversion = "0.4.6"\npython-versions = ">=3.8"\nmarkers = "sys_platform == \'win32\'"\n'
        '[[package]]\nname = "jinja2"\nversion = "3.1.4"\npython-versions = ">=3.8"\nmarkers = "extra == \'templating\'"\n'
        '[metadata]\nlock-version = "2.1"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(environment_module, "_pinned_base", lambda tag: f"{tag}@sha256:test")
    dockerfile, lock_type, _ = environment_module._dockerfile(project, "3.11")
    assert lock_type == "poetry.lock"
    assert "'requests==2.28.2'" in dockerfile
    assert "'jinja2==3.1.4'" in dockerfile
    assert "colorama" not in dockerfile
    assert "poetry lock" not in dockerfile
    assert "poetry install" not in dockerfile


def test_patch_vf_candidates_support_dict_and_list_shapes(tmp_path: Path) -> None:
    path = tmp_path / "patch.jsonl"
    path.write_text(
        '\n'.join([
            json.dumps({"cve_id": "CVE-1", "package": "Example", "candidates": {"patch_modified": [{"qualified_name": "example.sink"}]}}),
            json.dumps({"cve_id": "CVE-2", "package": "Other", "candidates": [{"qualified_name": "other.vf"}]}),
        ]) + '\n', encoding="utf-8",
    )
    parsed = _patch_candidates(path)
    assert parsed[("CVE-1", "example")] == ["example.sink"]
    assert parsed[("CVE-2", "other")] == ["other.vf"]


