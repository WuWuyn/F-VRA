from __future__ import annotations

import hashlib
import json
from pathlib import Path
from shutil import copytree
from zipfile import ZipFile

import pytest
from typer.testing import CliRunner

from pyshare.cli.main import app
from pyshare.evaluation.reachability_dataset import freeze_reachability_dataset


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_json(path: Path, value: object) -> Path:
    path.write_bytes(json.dumps(value, sort_keys=True).encode("utf-8"))
    return path


def _rows(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def captures(tmp_path: Path) -> Path:
    root = tmp_path / "capture"
    root.mkdir()

    def artifact(name: str) -> dict:
        return {"path": name, "sha256": _sha(root / name)}

    (root / "policy.txt").write_bytes(b"One frozen synthetic client and one recorded capture failure.")
    (root / "requirements.lock").write_bytes(b"demo-reader==1.0\ndemo-other==1.0\ndemo-missing==1.0\ndemo-fixed==2.0\n")
    with ZipFile(root / "client.zip", "w") as source:
        source.writestr("client.py", "from demo_reader import Reader\n\ndef main():\n    return Reader().read()\n")
    installed, report, wheels, advisories = [], [], [], []
    for suffix, target, version in [("reader", "Reader", "1.0"), ("other", "Reader", "1.0"),
                                    ("missing", "Missing", "1.0"), ("fixed", "Reader", "2.0")]:
        module = f"demo_{suffix}"
        name = f"demo-{suffix}"
        wheel_path = f"{module}-{version}-py3-none-any.whl"
        with ZipFile(root / wheel_path, "w") as wheel:
            wheel.writestr(f"{module}-{version}.dist-info/METADATA", f"Name: {name}\nVersion: {version}\n")
            wheel.writestr(f"{module}.py", "class Reader:\n    def read(self):\n        return 1\n"
                          "\nclass Sibling:\n    def read(self):\n        return 2\n")
        wheel_ref = artifact(wheel_path)
        metadata = {"name": name, "version": version}
        installed.append({"metadata": metadata})
        report.append({"metadata": metadata, "download_info": {"archive_info": {"hashes": {"sha256": wheel_ref["sha256"]}}}})
        wheels.append(wheel_ref)
        advisories.append({
            "cve_id": "CVE-2099-9000", "distribution": f"Demo_{suffix}", "affected": [">=1,<2"],
            "source_record": "synthetic-advisory",
            "releases": [] if suffix == "fixed" else [{
                "version": version, "artifact_sha256": wheel_ref["sha256"], "targets": [{
                    "file": f"{module}.py", "qualified_name": f"{module}.{target}.read", "provenance": "synthetic-review",
                }],
            }],
        })
    common = {"version": "1", "pip_version": "25.1", "environment": {"python_full_version": "3.11.12"}}
    _write_json(root / "inspect.json", common | {"installed": installed})
    _write_json(root / "install.json", common | {"install": report})
    _write_json(root / "advisory-snapshot.json", advisories)
    snapshot = {"project_id": "client", "git_url": "https://example.invalid/client", "commit_sha": "a" * 40, "source_hash": "b" * 64}
    return _write_json(root / "inputs.json", {
        "schema_version": "pyshare.reachability-dataset.v1", "cohort_policy": artifact("policy.txt"),
        "advisory_revision": "c" * 40, "advisory_snapshot": artifact("advisory-snapshot.json"), "advisories": advisories,
        "projects": [{"snapshot": snapshot, "source_archive": artifact("client.zip"), "environments": [{
            "lockfile": artifact("requirements.lock"), "pip_inspect": artifact("inspect.json"),
            "pip_install_report": artifact("install.json"), "image_digest": "sha256:" + "a" * 64,
            "python_version": "3.11.12", "platform": "linux/amd64", "resolver_version": "pip 25.1",
            "install_profile": "runtime", "entry_points": ["client.main"], "direct_dependencies": ["demo-reader"],
            "wheels": wheels,
        }]}, {"snapshot": snapshot | {"project_id": "unresolved"}, "capture_failures": ["LOCK_UNRESOLVED"]}],
    })


def test_freeze_reachability_replays_cohort_and_labels_byte_for_byte(tmp_path: Path, captures: Path) -> None:
    collected = tmp_path / "collected"
    result = CliRunner().invoke(app, [
        "eval", "freeze-reachability", "--inputs", str(captures), "--inputs-sha256", _sha(captures),
        "--output", str(collected),
    ])
    assert result.exit_code == 0, result.output
    manifest = json.loads(result.output)
    queries = {row["distribution"]: row for row in _rows(collected / "queries.jsonl")}
    assert len({row["query_id"] for row in queries.values()}) == manifest["exposures"] == 3
    assert manifest["captured_environments"] == manifest["snapshots_without_environment"] == 1
    assert {row["distribution"] for row in _rows(collected / "review_queue.jsonl")} == {"demo-reader", "demo-other"}
    assert queries["demo-missing"]["status"] == "VF_VERIFICATION_FAILED"
    assert queries["demo-reader"]["dependency_type"] == "direct"
    assert queries["demo-other"]["dependency_type"] == "transitive"

    evidence = captures.parent / "evidence.txt"
    evidence.write_bytes(b"Synthetic caller and closed-frontier review notes.")
    common = {"reviewer": "fixture-reviewer", "reason": "Synthetic source inspection", "evidence": {"path": evidence.name, "sha256": _sha(evidence)}}
    reachable = queries["demo-reader"]
    unreachable = queries["demo-other"]
    entries = [common | {
        "query_id": reachable["query_id"], "decision": "REACHABLE", "path": ["client.main", "demo_reader.Reader.read"],
        "target_vf_id": reachable["vf_anchors"][0]["vf_id"],
    }, common | {
        "query_id": unreachable["query_id"], "decision": "UNREACHABLE", "frontier_complete": True,
        "covered_vf_ids": [unreachable["vf_anchors"][0]["vf_id"]],
    }]
    reviews = _write_json(captures.parent / "reviews.json", {"dataset_id": manifest["dataset_id"], "reviews": entries})
    first, second = tmp_path / "release-a", tmp_path / "release-b"
    revised = freeze_reachability_dataset(captures, _sha(captures), first, reviews=reviews, reviews_sha256=_sha(reviews))
    copied = tmp_path / "moved"
    copytree(captures.parent, copied)
    replay = freeze_reachability_dataset(copied / captures.name, _sha(captures), second, reviews=copied / reviews.name, reviews_sha256=_sha(reviews))
    assert replay == revised
    assert revised["dataset_id"] == manifest["dataset_id"]
    assert revised["release_id"] != manifest["release_id"]
    assert revised["reviewed_label_counts"] == {"REACHABLE": 1, "UNREACHABLE": 1}
    assert {row["decision"] for row in _rows(first / "labels.jsonl")} == {"REACHABLE", "UNREACHABLE", "UNKNOWN"}
    for filename in [*revised["file_sha256"], "manifest.json"]:
        assert (first / filename).read_bytes() == (second / filename).read_bytes()

    entries[1]["frontier_complete"] = False
    _write_json(reviews, {"dataset_id": manifest["dataset_id"], "reviews": entries})
    with pytest.raises(ValueError, match="complete frontier coverage"):
        freeze_reachability_dataset(captures, _sha(captures), tmp_path / "incomplete", reviews=reviews, reviews_sha256=_sha(reviews))
    assert not (tmp_path / "incomplete").exists()


def test_freeze_reachability_rejects_drift_in_archived_release(tmp_path: Path, captures: Path) -> None:
    expected = _sha(captures)
    wheel = next(captures.parent.glob("demo_reader-*.whl"))
    wheel.write_bytes(wheel.read_bytes() + b"changed")
    with pytest.raises(ValueError, match="SHA-256 mismatch for demo_reader"):
        freeze_reachability_dataset(captures, expected, tmp_path / "drifted")
    assert not (tmp_path / "drifted").exists()


def test_cve_capture_runs_from_frozen_sources(tmp_path: Path, captures: Path) -> None:
    from packaging.version import Version
    from pyshare.evaluation.reachability_advisories import reviewed_osv
    from pyshare.evaluation.reachability_run import run_reachability_dataset

    payload = json.loads(captures.read_bytes())
    frozen_advisories = payload.pop("advisories")
    revision = payload["advisory_revision"]
    cve = "CVE-2099-9000"
    payload["cve_ids"] = [cve, "CVE-2099-9001"]
    payload["vf_bindings"] = [{key: row[key] for key in ("cve_id", "distribution", "releases")}
                              for row in frozen_advisories if row["releases"]]
    reviewed = {"id": "GHSA-fixt-demo-test", "aliases": [cve], "affected": [
        {"package": {"ecosystem": "PyPI", "name": row["distribution"]}, "ranges": [
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}]},
        ]} for row in frozen_advisories
    ]}
    snapshot = captures.parent / "reviewed.zip"
    with ZipFile(snapshot, "w") as archive:
        archive.comment = revision.encode("ascii")
        archive.writestr("advisories/github-reviewed/reviewed.json", json.dumps(reviewed))
        archive.writestr("advisories/github-reviewed/withdrawn.json", json.dumps(reviewed | {
            "id": "GHSA-with-draw-test", "withdrawn": "2099-01-01T00:00:00Z",
        }))
    payload["advisory_snapshot"] = {"path": snapshot.name, "sha256": _sha(snapshot)}
    _write_json(captures, payload)
    source_claims, _ = reviewed_osv(snapshot.read_bytes(), revision, (cve,))
    claim, = source_claims[cve, "demo-reader"]
    assert claim.contains(Version("2.0rc1"))
    assert not claim.contains(Version("2.0"))

    dataset = tmp_path / "dataset"
    manifest = freeze_reachability_dataset(captures, _sha(captures), dataset)
    assert manifest["exposures"] == 3
    assert manifest["advisory_status_counts"] == {"IMPORTED": 4, "WITHDRAWN": 1, "NOT_IN_REVIEWED_SNAPSHOT": 1}
    queries = _rows(dataset / "queries.jsonl")
    assert all(row["advisory_sources"] == [reviewed["id"]] for row in queries)
    peak = next(row for row in queries if row["distribution"] == "demo-reader")
    first, second = tmp_path / "run-a", tmp_path / "run-b"
    args = (dataset, _sha(dataset / "manifest.json"), captures)
    left = run_reachability_dataset(*args, first, backends=("pyshare",), query_ids=(peak["query_id"],))
    right = run_reachability_dataset(*args, second, backends=("pyshare",), query_ids=(peak["query_id"],))
    assert left["protocol_id"] == right["protocol_id"]
    assert (first / "results.jsonl").read_bytes() == (second / "results.jsonl").read_bytes()
    row, = _rows(first / "results.jsonl")
    assert row["status"] == "COMPLETED"
    assert row["matched_entry_points"] == ["client.main"]
    assert row["vf_hits"] == ["demo_reader.Reader.read"]
    assert _rows(first / "timings.jsonl")[0]["wall_ms"] > 0


def test_repeated_timings_do_not_multiply_reviewed_queries() -> None:
    from pyshare.evaluation.reachability_run import _summarize

    labels = {"stable": {"reviewed": True, "decision": "REACHABLE"},
              "unstable": {"reviewed": True, "decision": "UNREACHABLE"}}
    positive = {"decision": "REACHABLE", "status": "COMPLETED"}
    rows = [positive | {"query_id": "stable"}] * 3 + [
        positive | {"query_id": "unstable"}, {"query_id": "unstable", "decision": "UNKNOWN", "status": "TIMEOUT"},
    ]
    summary = _summarize(rows, labels)
    assert summary["unstable_query_ids"] == ["unstable"]
    assert summary["reviewed_outcomes"] == [
        {"reference": "REACHABLE", "prediction": "REACHABLE", "queries": 1},
        {"reference": "UNREACHABLE", "prediction": "UNKNOWN", "queries": 1},
    ]
