"""Regression coverage for the offline CVE reachability benchmark hand-off."""

import gzip
import hashlib
import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path
from zipfile import ZipFile

import pytest
from packaging.markers import default_environment

from experiments.reachability_pipeline import (
    capture_runtime,
    collection,
    common,
    step01_cves,
    step02_cve_sample,
    step02_downstream,
    step02_eda,
    step03_cohort,
    step03_discovery,
    step03a_search,
    step03b_repos,
    step03b_sbom,
    step03c_lockfiles,
    step04_library,
    step04b_pins,
    step04c_install,
    step04_screen,
    step03_comparison,
    step04_profiles,
    step05_calibrate,
    step06_queries,
    step06_vf_map,
    step07_agent,
    step07_reviews,
    step08_evaluate,
    step09_lookup,
)
from experiments.reachability_pipeline.common import (
    EvidenceError,
    Workspace,
    checksum,
    digest,
    json_bytes,
    rank,
    read_json,
    write_once,
    write_rows,
)

CVE = "CVE-2026-9999999"
GHSA = "GHSA-2222-3333-4444"
REV = "a" * 40
HEAD = "b" * 40
TREE = "c" * 40
REPO = "fixture/source"
ARTIFACT = "d" * 64

SIMPLE_ACCEPT = "application/vnd.pypi.simple.v1+json"
NEWER = "e" * 40
DISCOVERY = {
    "source": "github-repository-search",
    "readme_evidence_terms": [
        "pip install {package}",
        "uv add {package}",
        "poetry add {package}",
        "pypi.org/project/{package}",
    ],
    "repository_scope": (
        "in:readme language:Python is:public archived:false pushed:>={since}"
    ),
    "activity_window_days": 7,
    "search_created_from": "2026-11-30T00:00:00Z",
    "search_page": {"per_page": 2, "sort": "updated", "order": "desc"},
    "screen_limit": 3,
    "screen_limit_cap": 2500,
    "repo_target": 97,
}


def stored(work, name, url, body, *, params=None, accept=None, status=200):
    path = work.path("raw/" + name)
    write_once(path, body if isinstance(body, bytes) else json_bytes(body))
    write_once(
        path.with_name(path.name + ".receipt.json"),
        json_bytes(
            {
                "request": {"url": url, "params": params or {}, "accept": accept},
                "artifact": work.ref(path),
                "captured_at": "2026-12-07T00:00:00Z",
                "status": status,
                "headers": {},
            }
        ),
    )
    return path


@pytest.fixture
def work(tmp_path):
    protocol = tmp_path / "protocol.json"
    protocol.write_bytes(
        json_bytes(
            {
                "cutoff": "2026-12-01T00:00:00Z",
                "activity_start": "2026-11-30T23:00:00Z",
                "seed": "fixture",
                "repo_limit": 3,
                "query_limit": 2,
                "discovery": DISCOVERY,
                "analysis": {
                    "backend": "pyshare",
                    "ast_adapter": "stdlib-ast",
                    "max_depth": 20,
                    "pyflow_iterations": 100,
                    "pycg_iterations": 20,
                },
            }
        )
    )
    return Workspace(tmp_path / "work", protocol)


def cve_fixture(work, artifact=ARTIFACT, vulnerable_ref=None, cwe_ids=None, severity=None):
    seed = work.path("raw/seed/seed.jsonl")
    write_rows(
        seed,
        [
            ({"vulnerable_ref": vulnerable_ref} if vulnerable_ref else {})
            | {
                "advisory_id": GHSA,
                "package_name": "Fixture_Lib",
                "ecosystem": "PIP",
                "aliases": {"ghsa": [GHSA]},
                "affected_versions": ">=0, nonsense",
                "root_cause_functions": [
                    {"qualified_name": "fixture_lib.api", "file_path": "fixture_lib.py"}
                ],
            }
        ],
    )
    advisory = work.path("raw/seed/reviewed.zip")
    with ZipFile(advisory, "w") as zipped:
        zipped.comment = REV.encode("ascii")
        zipped.writestr(
            "advisories/github-reviewed/2026/" + GHSA + ".json",
            json_bytes(
                {
                    "id": GHSA,
                    "aliases": [CVE],
                    "published": "2026-01-02T00:00:00Z",
                    **(
                        {
                            "database_specific": {
                                key: value
                                for key, value in (("cwe_ids", cwe_ids), ("severity", severity))
                                if value
                            }
                        }
                        if cwe_ids or severity
                        else {}
                    ),
                    "affected": [
                        {
                            "package": {"ecosystem": "PyPI", "name": "fixture-lib"},
                            "ranges": [
                                {
                                    "type": "ECOSYSTEM",
                                    "events": [{"introduced": "0"}, {"fixed": "2.0"}],
                                }
                            ],
                        }
                    ],
                }
            ),
        )
    cve_list = work.path("raw/seed/cve-list.zip")
    with ZipFile(cve_list, "w") as zipped:
        zipped.writestr(
            "cves/2026/" + CVE + ".json",
            json_bytes(
                {
                    "cveMetadata": {
                        "cveId": CVE,
                        "state": "PUBLISHED",
                        "datePublished": "2026-01-02T00:00:00Z",
                    },
                }
            ),
        )
    entries = [
        {
            "filename": f"fixture_lib-{version}-py3-none-any.whl",
            "hashes": {"sha256": artifact},
            "url": f"https://files.pythonhosted.org/fixture_lib-{version}-py3-none-any.whl",
            "upload-time": uploaded,
        }
        for version, uploaded in (
            ("1.0", "2025-09-01T00:00:00Z"),
            ("2.0", "2026-09-01T00:00:00Z"),
            ("1.1", "2026-12-01T00:00:00Z"),
        )
    ]
    index = stored(
        work,
        "pypi/fixture-lib.json",
        "https://pypi.org/simple/fixture-lib/",
        {"files": entries},
        accept=SIMPLE_ACCEPT,
    )
    return {
        "seed_ref": work.ref(seed),
        "advisory_ref": work.ref(advisory),
        "advisory_revision": REV,
        "cve_ref": work.ref(cve_list),
        "fetch": False,
    }, index


def source_archive(files):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        for name, content in files.items():
            item = tarfile.TarInfo(name)
            item.size = len(content)
            tar.addfile(item, io.BytesIO(content))
    return data.getvalue()


def repo_fixture(
    work, names=("fixture/source",), *, archive_missing=False, github_eda=False
):
    cache = step02_eda.CACHE if github_eda else "github"
    events = []

    def event(repo_id, name, number, minute, branch):
        return {
            "id": str(repo_id * 100 + number),
            "type": "PushEvent",
            "public": True,
            "created_at": f"2026-11-30T23:{minute}:00Z",
            "repo": {"id": repo_id, "name": name},
            "payload": {
                "ref": "refs/heads/" + branch,
                "head": HEAD if branch == "main" else REV,
            },
        }

    for repo_id, name in enumerate(names, start=1):
        stored(
            work,
            f"{cache}/repos/{digest(name)}.json",
            f"https://api.github.com/repos/{name}",
            {"id": repo_id, "full_name": name, "default_branch": "main", "fork": False},
        )
        if github_eda:
            stored(
                work,
                f"{cache}/heads/{repo_id}.json",
                f"https://api.github.com/repos/{name}/branches/main",
                {
                    "name": "main",
                    "commit": {
                        "sha": HEAD,
                        "commit": {
                            "tree": {"sha": TREE},
                            "committer": {"date": "2026-11-30T23:01:00Z"},
                        },
                    },
                },
            )
        else:
            events.extend(
                [
                    event(repo_id, name, 1, "01", "main"),
                    event(repo_id, name, 2, "02", "dev"),
                ]
            )
            stored(
                work,
                f"{cache}/commits/{repo_id}/{HEAD}.json",
                f"https://api.github.com/repos/{name}/git/commits/{HEAD}",
                {"sha": HEAD, "tree": {"sha": TREE}},
            )
        stored(
            work,
            f"{cache}/trees/{repo_id}/{HEAD}.json",
            f"https://api.github.com/repos/{name}/git/trees/{TREE}",
            {
                "sha": TREE,
                "tree": [
                    {"path": "pylock.toml", "mode": "100644", "type": "blob"},
                    {"path": "app/main.py", "mode": "100644", "type": "blob"},
                ],
            },
            params={"recursive": 1},
        )
        stored(
            work,
            f"{cache}/archives/{repo_id}/{HEAD}.tar.gz",
            f"https://api.github.com/repos/{name}/tarball/{HEAD}",
            source_archive(
                {
                    "repo/pylock.toml": b'lock-version = "1.0"\n',
                    "repo/app/main.py": b"from fixture_lib import api\n\ndef main():\n    return api()\n",
                }
            ),
            status=404 if archive_missing else 200,
        )
    if not github_eda:
        stored(
            work,
            "gharchive/2026-11-30-23.json.gz",
            "https://data.gharchive.org/2026-11-30-23.json.gz",
            gzip.compress(
                b"".join(json_bytes(event) for event in reversed(events)), mtime=0
            ),
        )


def test_cve_release_replay_and_tamper(work):
    args, index = cve_fixture(work)
    saved = step01_cves.collect(work, **args)
    assert step01_cves.collect(work, **args) == saved
    [affected] = work.rows("cves", "affected_releases.jsonl")
    assert (affected["cve_id"], affected["version"], affected["artifact_sha256"]) == (
        CVE,
        "1.0",
        ARTIFACT,
    )
    assert (
        work.rows("cves", "vf_candidates.jsonl")[0]["qualified_name"]
        == "fixture_lib.api"
    )
    index.write_bytes(b"{}")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        step01_cves.collect(work, **args)


def test_collection_requires_a_complete_codeload_snapshot(tmp_path):
    full = tmp_path / "full.zip"
    pilot = tmp_path / "pilot.zip"
    record = "cves/2026/9999xxx/CVE-2026-9999999.json"
    prefix = f"cvelistV5-{collection.CVE_REVISION}/"
    with ZipFile(full, "w") as archive:
        archive.comment = collection.CVE_REVISION.encode("ascii")
        archive.writestr(prefix + "cves/", b"")
        archive.writestr(prefix + record, b"{}")
    with ZipFile(pilot, "w") as archive:
        archive.comment = collection.CVE_REVISION.encode("ascii")
        archive.writestr(record, b"{}")
    collection.check_full_cve_archive(full)
    with pytest.raises(ValueError, match="complete CVE List codeload ZIP"):
        collection.check_full_cve_archive(pilot)
    full.write_bytes(full.read_bytes()[:32])
    with pytest.raises(ValueError, match="incomplete or unreadable"):
        collection.check_full_cve_archive(full)


def test_activity_frame_keeps_failed_capture(work):
    repo_fixture(work, archive_missing=True)
    saved = step02_downstream.collect(work, fetch=False, screen_limit=12, dev_limit=0)
    assert (
        step02_downstream.collect(work, fetch=False, screen_limit=12, dev_limit=0)
        == saved
    )
    [project] = work.rows("downstream", "projects.jsonl")
    assert saved["repo_frame_size"] == saved["activity_selected"] == 1
    assert project["commit_sha"] == HEAD
    assert project["status"] == "SOURCE_UNAVAILABLE"


@pytest.mark.parametrize("valid_checksum", (True, False))
def test_opendigger_archive_hour_is_distinct_from_push_creation(
    work, tmp_path, valid_checksum
):
    protocol = tmp_path / "opendigger-protocol.json"
    write_once(
        protocol,
        json_bytes(
            work.config
            | {
                "activity_archive_source": "opendigger",
                "activity_archive_start": "2026-11-30T23:00:00Z",
                "activity_start": "2026-11-01T00:00:00Z",
            }
        ),
    )
    alternate = Workspace(tmp_path / "opendigger", protocol)
    repo_fixture(alternate)
    original = alternate.path("raw/gharchive/2026-11-30-23.json.gz")
    events = [
        json.loads(line) for line in gzip.decompress(original.read_bytes()).splitlines()
    ]
    delayed = gzip.compress(
        b"".join(
            json_bytes(row | {"created_at": "2026-11-28T17:35:47Z"}) for row in events
        ),
        mtime=0,
    )
    archive = stored(
        alternate,
        "opendigger/2026-11-30-23.json.gz",
        "https://gharchive.open-digger.cn/2026-11-30-23.json.gz",
        delayed,
    )
    stored(
        alternate,
        "opendigger/2026-11-30-23.manifest.json",
        "https://gharchive.open-digger.cn/2026-11-30-23.manifest.json",
        {
            "compressed_bytes": len(delayed),
            "sha256": checksum(archive) if valid_checksum else "0" * 64,
        },
    )
    if valid_checksum:
        result = step02_downstream.collect(
            alternate, fetch=False, screen_limit=2, dev_limit=0
        )
        assert result["expected_hours"] == result["activity_selected"] == 1
        assert result["inputs"]["hourly_captures"][0]["provider_manifest"]
    else:
        with pytest.raises(ValueError, match="disagrees with its published manifest"):
            step02_downstream.collect(
                alternate, fetch=False, screen_limit=2, dev_limit=0
            )


@pytest.mark.parametrize("legacy", [False, True], ids=["readme-evidence", "keyword"])
def test_downstream_eda_reuses_cve_snapshot_and_replays_without_selecting(
    work, monkeypatch, capsys, legacy
):
    cve_arguments, _ = cve_fixture(work)
    step01_cves.collect(work, **cve_arguments)
    cve_stage = work.stage_ref("cves")
    detached = work.path("cves/manifest.sha256")
    write_once(detached, f"{cve_stage['sha256']}  manifest.json\n".encode("ascii"))
    new_plan = step02_eda.eda_plan(work)
    assert new_plan["commit_since"] == "2026-11-24"
    assert new_plan["screen_limit"] == 3 and new_plan["seed"] == work.seed
    ids = sorted("1234", key=lambda repo_id: rank(work.seed, "repo", repo_id))
    active, archived, stale, _ = ids
    search_items = [
        {"id": int(repo_id), "full_name": f"fixture/repo-{repo_id}", "fork": False}
        for repo_id in reversed(ids)
    ]
    scope = "in:readme language:Python is:public archived:false pushed:>=2026-11-24"
    keyword_query = f'"fixture-lib" {scope}'
    evidence_query = (
        '("pip install fixture-lib" OR "uv add fixture-lib" OR '
        '"poetry add fixture-lib" OR "pypi.org/project/fixture-lib") '
        f"{scope}"
    )
    stage = step02_eda.LEGACY_STAGE if legacy else step02_eda.STAGE
    discovery_stage = f"{stage}/discovery"
    cache = f"github/{stage}"
    query = keyword_query if legacy else evidence_query
    previous_protocol = work.path(f"{step02_eda.LEGACY_STAGE}/protocol.json")
    previous_plan = new_plan.copy()
    previous_plan.pop("readme_evidence_terms")
    previous_plan.update(
        query_template=(
            '"{package}" in:readme language:Python is:public archived:false '
            "pushed:>={since}"
        ),
        search_created_before="2026-11-30T00:00:04Z",
    )
    previous_bytes = json_bytes(previous_plan)
    write_once(previous_protocol, previous_bytes)

    def reject_network(*args, **kwargs):
        pytest.fail("Discovery fixture must use the recorded pages.")

    monkeypatch.setattr("requests.Session.get", reject_network)
    for start, end, page, count, items, incomplete in (
        ("00", "03", 1, 1001, search_items[:2], False),
        ("00", "01", 1, 4, search_items[:2], False),
        ("00", "01", 2, 4, search_items[1:3], False),
        ("02", "03", 1, 1, search_items[3:], True),
    ):
        params = new_plan["search_page"] | {
            "q": f"{query} created:2026-11-30T00:00:{start}Z..2026-11-30T00:00:{end}Z",
            "page": page,
        }
        stored(
            work,
            f"{cache}/search/{digest(params)}.json",
            "https://api.github.com/search/repositories",
            {"items": items, "total_count": count, "incomplete_results": incomplete},
            params=params,
        )
    discovery = step02_eda.collect(work, fetch=not legacy, discovery_only=True)
    assert previous_protocol.read_bytes() == previous_bytes
    progress = [line for line in capsys.readouterr().out.splitlines() if " | pages " in line]
    assert len(progress) == 4
    assert "SHARD_SPLIT (1,001 matches in this range)" in progress[0]
    assert "pages 1 (1 for keyword) | valid rows 0 | unique repos 0" in progress[0]
    assert progress[-1].endswith(
        "pages 4 (4 for keyword) | valid rows 5 | unique repos 4 | duplicates 1 (20.0%)"
    )
    assert discovery["stage"] == discovery_stage
    assert not work.path(f"{stage}/manifest.json").exists()
    assert step09_lookup.verify(work)["verified_stages"] == [
        "cves",
        discovery_stage,
    ]
    for repo_id in ids[:3]:
        name = f"fixture/repo-{repo_id}"
        stored(
            work,
            f"{cache}/repos/{digest(name)}.json",
            f"https://api.github.com/repos/{name}",
            {
                "id": int(repo_id),
                "full_name": name,
                "default_branch": "release/main",
                "fork": False,
                "archived": repo_id == archived,
                "size": 20,
            },
        )
    for repo_id, sha, timestamp in (
        (active, NEWER, "2026-12-02T00:00:00Z"),
        (stale, HEAD, "2026-11-23T23:59:59Z"),
    ):
        stored(
            work,
            f"{cache}/heads/{repo_id}.json",
            f"https://api.github.com/repos/fixture/repo-{repo_id}/branches/release%2Fmain",
            {
                "name": "release/main",
                "commit": {
                    "sha": sha,
                    "commit": {"tree": {"sha": TREE}, "committer": {"date": timestamp}},
                },
            },
        )
    # The active head postdates the cutoff, so screening pins the last earlier commit.
    stored(
        work,
        f"{cache}/history/{active}.json",
        f"https://api.github.com/repos/fixture/repo-{active}/commits",
        [
            {
                "sha": HEAD,
                "commit": {
                    "tree": {"sha": TREE},
                    "committer": {"date": "2026-11-30T12:00:00Z"},
                },
            }
        ],
        params={"sha": "release/main", "until": "2026-12-01T00:00:00Z", "per_page": 1},
    )
    stored(
        work,
        f"{cache}/trees/{active}/{HEAD}.json",
        f"https://api.github.com/repos/fixture/repo-{active}/git/trees/{TREE}",
        {
            "sha": TREE,
            "tree": [
                {"path": "pylock.toml", "mode": "100644", "type": "blob"},
                {"path": "app/main.py", "mode": "100644", "type": "blob"},
            ],
        },
        params={"recursive": 1},
    )
    saved = step02_eda.collect(work, fetch=False)
    monkeypatch.setattr(
        sys, "argv", ["step02_eda", "--work", str(work.root), "--offline"]
    )
    step02_eda.main()
    assert work.manifest(stage) == saved
    assert work.path(f"{stage}/manifest.sha256").read_text().split() == [
        work.stage_ref(stage)["sha256"],
        "manifest.json",
    ]
    assert saved["inputs"]["cves"] == work.stage_ref("cves") == cve_stage
    rows = work.rows(stage, "repo_screening.jsonl")
    assert [row["repo_id"] for row in rows] == ids[:3]
    assert [row["status"] for row in rows] == [
        "ELIGIBLE_PROJECT",
        "REPO_ARCHIVED",
        "STALE_DEFAULT_BRANCH",
    ]
    assert rows[0]["commit_sha"] == HEAD and rows[0]["tree_sha"] == TREE
    assert rows[0]["commit_date"] == "2026-11-30T12:00:00+00:00"
    assert rows[0]["revision_source"] == "history_walk"
    assert rows[0]["head_sha"] == NEWER
    assert rows[2]["revision_source"] == "head_before_cutoff"
    assert rows[0]["package_keywords"] == ["fixture-lib"]
    searches = work.rows(discovery_stage, "search_queries.jsonl")
    assert [row["page"] for row in searches] == [1, 1, 2, 1]
    assert [row["status"] for row in searches] == [
        "SHARD_SPLIT",
        "CAPTURED",
        "CAPTURED",
        "INDEX_INCOMPLETE",
    ]
    assert searches[0]["query"].startswith(query)
    plan = json.loads(work.path(f"{stage}/protocol.json").read_bytes())
    assert plan["search_created_before"] == previous_plan["search_created_before"]
    assert saved["inputs"]["discovery"] == work.stage_ref(discovery_stage)
    report = json.loads(work.checked(saved["outputs"]["report.json"]).read_bytes())
    assert report["candidate_repos"] == 4
    assert report["screened_repos"] == 3 and report["eligible_repos"] == 1
    assert report["manifest_type_repo_counts"] == {"pylock.toml": 1}
    assert report["returned_rows_in_frame"] == 5
    assert report["unique_repos_by_keyword"] == {"fixture-lib": 4}
    assert report["keywords_with_coverage_exceptions"] == ["fixture-lib"]
    assert not work.path("raw/opendigger").exists()
    assert not work.path("downstream/manifest.json").exists()
    assert "projects.jsonl" not in saved["outputs"]
    assert step09_lookup.verify(work)["verified_stages"] == [
        "cves",
        discovery_stage,
        stage,
    ]

    if not legacy:
        options = {"repo_limit": 2, "dev_limit": 1, "fetch": False}
        with pytest.raises(
            FileNotFoundError, match="raw response missing: .*archives/"
        ):
            step03_cohort.collect(work, **options)
        assert work.path("downstream/selection_plan.json").is_file()
        assert not work.path("downstream/manifest.json").exists()
        name = f"fixture/repo-{active}"
        stored(
            work,
            f"{cache}/archives/{active}/{HEAD}.tar.gz",
            f"https://api.github.com/repos/{name}/tarball/{HEAD}",
            {},
            status=404,
        )
        cohort = step03_cohort.collect(work, **options)
        [project] = work.rows("downstream", "projects.jsonl")
        assert cohort["main_selected"] == 1 and cohort["development_selected"] == 0
        assert project["status"] == "SOURCE_UNAVAILABLE"
        assert (project["repo_id"], project["commit_sha"], project["tree_sha"]) == (
            active,
            HEAD,
            TREE,
        )
        assert step03_cohort.collect(work, **options) == cohort
        with pytest.raises(
            EvidenceError, match="frozen artifact differs: .*selection_plan"
        ):
            step03_cohort.collect(work, **(options | {"repo_limit": 3}))
        shortlist = work.checked(saved["outputs"]["repo_screening.jsonl"])
        shortlist.write_bytes(shortlist.read_bytes() + b"\n")
        with pytest.raises(EvidenceError, match="SHA-256 mismatch: .*repo_screening"):
            step03_cohort.collect(work, **options)

    detached.write_text("wrong manifest.json\n", encoding="ascii")
    with pytest.raises(EvidenceError, match="Step 1 manifest SHA-256"):
        step02_eda.collect(work, fetch=False)


def test_new_discovery_caps_creation_window_at_cutoff(work, monkeypatch):
    cve_arguments, _ = cve_fixture(work)
    step01_cves.collect(work, **cve_arguments)
    legacy = work.path(f"{step02_eda.LEGACY_STAGE}/protocol.json")
    write_once(
        legacy,
        json_bytes(
            step02_eda.eda_plan(work)
            | {"search_created_before": "2026-12-07T04:01:15Z"}
        ),
    )
    monkeypatch.setattr(
        step02_eda, "discover", lambda *args, **kwargs: ([], [])
    )
    step02_eda.collect(work, fetch=True, discovery_only=True)
    plan = json.loads(work.path(f"{step02_eda.STAGE}/protocol.json").read_bytes())
    assert plan["search_created_before"] == "2026-12-01T00:00:00Z"
    report = work.rows(step02_eda.DISCOVERY, "search_queries.jsonl")
    assert report == []


def test_discovery_requires_protocol_settings(tmp_path):
    protocol = tmp_path / "protocol.json"
    protocol.write_bytes(
        json_bytes(
            {
                "cutoff": "2026-12-01T00:00:00Z",
                "activity_start": "2026-11-30T23:00:00Z",
                "seed": "fixture",
                "repo_limit": 1,
                "query_limit": 1,
            }
        )
    )
    bare = Workspace(tmp_path / "work", protocol)
    with pytest.raises(EvidenceError, match="lacks discovery settings"):
        step02_eda.eda_plan(bare)


def test_exposure_levels_nest_and_exclude_incompatible_artifacts():
    audit = [
        {"status": "ARTIFACT_MATCH", "reason": "ARTIFACT_PYTHON_MISMATCH"},
        {"status": "ARTIFACT_MATCH", "reason": "ARTIFACT_PLATFORM_MISMATCH"},
        {"status": "LOCK_MATCH"},
        {"status": "ARTIFACT_ORIGIN_UNVERIFIED"},
        {"status": "UPSTREAM_SELF_MATCH"},
        {"status": "NOT_AFFECTED"},
    ]
    assert step06_queries.exposure_levels(3, audit) == {
        "EXPOSURE_CONFIRMED": 3,
        "ARTIFACT_MATCH": 5,
        "LOCK_MATCH": 7,
    }


def test_live_capture_refuses_dirty_source_when_required(work, monkeypatch):
    monkeypatch.setitem(work.config, "require_clean_source", True)
    monkeypatch.setattr(
        common,
        "source_state",
        lambda: {"source_commit": REV, "source_dirty": True, "changes": [" M x"]},
    )
    monkeypatch.setattr(
        "requests.Session.get",
        lambda *args, **kwargs: pytest.fail("refused capture must not reach the network"),
    )
    raw = common.RawCapture(work, fetch=True)
    with pytest.raises(EvidenceError, match="requires committed pipeline source"):
        raw.get("github/probe.json", "https://api.github.com/rate_limit")
    assert not work.path("raw/github/probe.json").exists()


def test_repository_search_splits_long_evidence_queries_without_a_bare_keyword(work):
    package = "long-distribution-name-" * 4 + "fixture"
    queries = step02_eda.repository_queries(package, step02_eda.eda_plan(work))
    assert [query.split(" in:readme", 1)[0] for query in queries] == [
        f'"pip install {package}"',
        f'"uv add {package}"',
        f'"poetry add {package}"',
        f'"pypi.org/project/{package}"',
    ]


def test_reverse_index_uses_frozen_head_and_budget(work):
    args, _ = cve_fixture(work)
    step01_cves.collect(work, **args)
    repo_fixture(work)
    step02_downstream.collect(work, fetch=False, screen_limit=10, dev_limit=0)
    stored(
        work,
        "ecosystems/fixture-lib/1.json",
        "https://repos.ecosyste.ms/api/v1/usage/pypi/fixture-lib/dependent_repositories",
        [{"full_name": REPO, "host": {"name": "GitHub"}}],
        params={"page": 1},
    )
    historical = work.root.parent / "alfadel.csv"
    historical.write_text(
        f"repo,dependencies\nhttps://github.com/{REPO},1\n", encoding="utf-8"
    )
    manifest = step03_comparison.collect(
        work,
        fetch=False,
        reverse_pages=1,
        github_pages=0,
        screen_limit=3,
        alfadel=historical,
    )
    [alfadel, project] = work.rows("comparison", "projects.jsonl")
    assert alfadel["cohort"] == "alfadel" and alfadel["repo_id"] == project["repo_id"]
    assert project["cohort"] == "reverse_index" and project["commit_sha"] == HEAD
    assert json.loads(
        work.checked(manifest["outputs"]["pending_pages.json"]).read_bytes()
    )["reverse_index"] == [
        {"distribution": "fixture-lib", "next_page": 2},
    ]


def _ref(path, base):
    return {"path": path.relative_to(base).as_posix(), "sha256": checksum(path)}


def _fixture_release(work):
    wheel = work.path("raw/fixture_lib-1.0-py3-none-any.whl")
    wheel.parent.mkdir(exist_ok=True, parents=True)
    with ZipFile(wheel, "w") as archive:
        archive.writestr(
            "fixture_lib.py",
            b"def api():\n    return helper()\n\ndef helper():\n    return 17\n",
        )
        archive.writestr(
            "fixture_lib-1.0.dist-info/METADATA", "Name: fixture-lib\nVersion: 1.0\n"
        )
    return wheel


def _create_profiles(work, wheel, base):
    base.mkdir()
    package = {
        "distribution": "fixture-lib",
        "version": "1.0",
        "artifact_sha256": checksum(wheel),
        "dependency_type": "direct",
    }
    environment = {
        "python_version": "3.13.15",
        "image_digest": "sha256:" + "f" * 64,
        "resolver": "fixture",
        "python_abi": "cp313",
        "sys_platform": "win32",
        "platform_machine": "AMD64",
        "wheel_tags": ["py3-none-any"],
        "groups": ["main"],
        "extras": [],
    }
    lock_hash = hashlib.sha256(b'lock-version = "1.0"\n').hexdigest()
    files = {
        "active.json": {
            "environment": environment,
            "packages": [package],
            "lockfile_sha256": lock_hash,
        },
        "installed.json": {
            "environment": environment,
            "packages": [package],
            "capture_method": "fixture-installed",
        },
        "profile.json": {"evidence": "Synthetic profile starts in main.main"},
        "target.json": {"evidence": "Synthetic reference source root"},
    }
    for name, payload in files.items():
        write_once(base / name, json_bytes(payload))
    wheel_copy = base / wheel.name
    write_once(wheel_copy, wheel.read_bytes())
    profile = base / "profiles.jsonl"
    write_rows(
        profile,
        [
            {
                "repo_id": item["repo_id"],
                "commit_sha": item["commit_sha"],
                "lockfile": "repo/pylock.toml",
                "lockfile_sha256": lock_hash,
                "environment": environment,
                "profile_evidence": _ref(base / "profile.json", base),
                "active_lock": _ref(base / "active.json", base),
                "installed": _ref(base / "installed.json", base),
                "wheels": {package["artifact_sha256"]: _ref(wheel_copy, base)},
                "profile": {
                    "name": "cli",
                    "command": "fixture",
                    "entry_points": ["main.main"],
                    "application_prefix": "repo/app",
                },
            }
            for item in work.rows("downstream", "projects.jsonl")
        ],
    )
    bindings = base / "vf.jsonl"
    write_rows(
        bindings,
        [
            {
                "cve_id": CVE,
                "distribution": "fixture-lib",
                "version": "1.0",
                "artifact_sha256": checksum(wheel),
                "targets": [
                    {"file": "fixture_lib.py", "qualified_name": "fixture_lib.helper"}
                ],
                "reviewer": "release-reader",
                "complete": True,
                "evidence": _ref(base / "target.json", base),
            }
        ],
    )
    return profile, bindings


@pytest.mark.parametrize("github_eda", [False, True], ids=["activity", "github-eda"])
def test_frozen_benchmark_through_review_and_source_run(
    work, tmp_path, monkeypatch, github_eda
):
    wheel = _fixture_release(work)
    args, _ = cve_fixture(work, checksum(wheel))
    step01_cves.collect(work, **args)
    names = ("fixture/source", "fixture/another", "fixture/third", "fixture/fourth", "fixture/fifth")
    repo_fixture(work, names, github_eda=github_eda)
    if github_eda:
        plan = step02_eda.eda_plan(work) | {
            "search_created_from": "1970-01-01T00:00:00Z",
            "search_page": {"per_page": 100, "sort": "updated", "order": "desc"},
            "screen_limit": 300,
            "search_created_before": "2026-12-01T00:00:00Z",
        }
        write_once(work.path(f"{step02_eda.STAGE}/protocol.json"), json_bytes(plan))
        [query] = step02_eda.repository_queries("fixture-lib", plan)
        params = plan["search_page"] | {
            "q": f"{query} created:1970-01-01T00:00:00Z..2026-11-30T23:59:59Z",
            "page": 1,
        }
        stored(
            work,
            f"{step02_eda.CACHE}/search/{digest(params)}.json",
            step02_eda.SEARCH_URL,
            {
                "items": [
                    {"id": repo_id, "full_name": name, "fork": False}
                    for repo_id, name in reversed(list(enumerate(names, start=1)))
                ],
                "total_count": len(names),
                "incomplete_results": False,
            },
            params=params,
        )
        step02_eda.collect(work, fetch=False, discovery_only=True)
        with pytest.raises(
            EvidenceError, match="complete filtered GitHub Search screening"
        ):
            step03_cohort.collect(work, repo_limit=3, dev_limit=1, fetch=False)
        assert not work.path("downstream/selection_plan.json").exists()
        step02_eda.collect(work, fetch=False)
        assert not work.path("downstream/manifest.json").exists()
        monkeypatch.setattr(
            sys,
            "argv",
            [
                "step03_cohort", "--work", str(work.root),
                "--repo-limit", "3", "--dev-limit", "1",
            ],
        )
        step03_cohort.main()
        downstream = work.manifest("downstream")
        projects = work.rows("downstream", "projects.jsonl")
        cohort_plan = json.loads(
            work.checked(downstream["inputs"]["selection_plan"]).read_bytes()
        )
        assert downstream["primary_cohort"] == step03_cohort.COHORT
        assert downstream["inputs"]["screening"] == work.stage_ref(step02_eda.STAGE)
        assert downstream["inputs"]["discovery"] == work.stage_ref(step02_eda.DISCOVERY)
        assert cohort_plan["seed"] == work.seed
        ordered = sorted("12345", key=lambda repo_id: rank(work.seed, "repo", repo_id))
        development = min(
            ordered[3:], key=lambda repo_id: rank(work.seed, "dev", repo_id)
        )
        assert [row["repo_id"] for row in projects] == [*ordered[:3], development]
        assert [row["cohort"] for row in projects] == [step03_cohort.COHORT] * 3 + ["dev"]
        assert all(
            row["commit_sha"] == HEAD and row["tree_sha"] == TREE for row in projects
        )
        assert work.path("downstream/manifest.sha256").read_text().split() == [
            work.stage_ref("downstream")["sha256"],
            "manifest.json",
        ]
    else:
        step02_downstream.collect(work, fetch=False, screen_limit=10, dev_limit=1)
    annotations = tmp_path / "annotations"
    profile, bindings = _create_profiles(work, wheel, annotations)
    profiles = step04_profiles.collect(work, profile, fetch=False)
    assert profiles["inputs"]["downstream"] == work.stage_ref("downstream")
    measured = step05_calibrate.calibrate(
        work, worker_hours=1.0, scheduled_slots=120, memory_mib=768
    )
    assert measured["development_profiles"] == 1
    assert {row["status"] for row in work.rows("calibration", "trials.jsonl")} == {
        "COMPLETED"
    }
    preview = step06_queries.collect(work, None, preview=True)
    assert preview["confirmed_exposures"] == 3
    assert len(work.rows("vf_preview", "vf_review_queue.jsonl")) == 1
    frozen = step06_queries.collect(work, bindings)
    assert step06_queries.collect(work, bindings) == frozen
    assert frozen["sampled_queries"] == 2
    assert frozen["possible_reused_builds"] == 2
    [reuse] = work.rows("queries", "reuse_workload.jsonl")
    assert len(reuse["repo_ids"]) == 2
    [sample, _] = work.rows("queries", "review_queue.jsonl")
    assert sample["cohorts"] == [step03_cohort.COHORT if github_eda else "activity"]
    query_id = sample["query_id"]
    reviews = annotations / "reviews.jsonl"
    evidence = _ref(annotations / "target.json", annotations)
    base = {
        "query_id": query_id,
        "query_stage_id": frozen["stage_id"],
        "reason": "fixture source inspection",
        "evidence": evidence,
    }
    positive = base | {
        "decision": "REACHABLE",
        "path": ["main.main", "fixture_lib.api", "fixture_lib.helper"],
        "target_vf_id": sample["vf_anchors"][0]["vf_id"],
    }
    write_rows(
        reviews,
        [
            positive | {"reviewer": "A"},
            base | {"reviewer": "B", "decision": "UNKNOWN"},
            positive | {"reviewer": "C", "role": "adjudicator"},
        ],
    )
    step07_reviews.collect(work, reviews)
    result = step08_evaluate.evaluate(
        work, name="run", backends=("pyshare",), reviews="reviews"
    )
    assert result["status"] == "MEASURED"
    rows = work.rows("run", "results.jsonl")
    assert {row["decision"] for row in rows} == {"REACHABLE"}
    assert any(row["paths"][0]["chain"][-1] == "fixture_lib.helper" for row in rows)
    step08_evaluate.evaluate(
        work,
        name="run-reuse",
        backends=("pyshare",),
        policy="progressive-shared",
        workload="reuse",
    )
    assert [
        event["status"]
        for row in work.rows("run-reuse", "results.jsonl")
        for event in row["summary_events"]
    ] == ["BUILD", "HIT"]
    report = step09_lookup.lookup(
        work, query_id=query_id, reviews="reviews", runs=("run",)
    )
    assert report["labels"][0]["status"] == "ADJUDICATED"
    assert report["results"]["run"][0]["decision"] == "REACHABLE"
    verified = step09_lookup.verify(work)
    assert "reviews" in verified["verified_stages"]


def test_caps_stop_at_failed_size_tie():
    def attempt(size, status):
        return {
            "dimension": "package",
            "ast_nodes": size,
            "status": status,
            "wall_seconds": 1.0,
            "peak_rss_bytes": 10,
        }

    trials = [
        attempt(100, "COMPLETED"),
        attempt(200, "COMPLETED"),
        attempt(200, "TIMEOUT"),
        attempt(300, "COMPLETED"),
    ]
    assert step05_calibrate.prefix_caps(trials, 10, 20) == {
        "app": None,
        "package": 100,
        "environment": None,
    }


def test_capture_runtime_checks_installed_wheel_bytes(work, tmp_path):
    wheel = _fixture_release(work)
    installed = tmp_path / "site-packages"
    installed.mkdir()
    with ZipFile(wheel) as archive:
        for name in archive.namelist():
            write_once(installed / name, archive.read(name))
    lock = tmp_path / "uv.lock"
    lock.write_text("version = 1\n", encoding="utf-8")
    export = tmp_path / "requirements.txt"
    export.write_text(
        f"fixture-lib==1.0 --hash=sha256:{checksum(wheel)}\n", encoding="utf-8"
    )
    runtime = {
        "markers": default_environment(),
        "wheel_tags": ["py3-none-any"],
        "direct_dependencies": ["fixture-lib"],
    }
    output = tmp_path / "captured"
    captured = capture_runtime.capture(
        export, lock, runtime, installed, wheel.parent, output
    )
    assert json.loads((output / "installed.json").read_bytes())["packages"][0][
        "artifact_sha256"
    ] == checksum(wheel)
    assert captured["packages"] == 1
    (installed / "fixture_lib.py").write_text("def api(): return 99", encoding="utf-8")
    with pytest.raises(ValueError, match="could not verify a unique locked wheel"):
        capture_runtime.capture(export, lock, runtime, installed, wheel.parent, output)


CATALOG = {
    "url": "https://cwe.mitre.org/data/xml/cwec_v9.9.xml.zip",
    "member": "cwec_v9.9.xml",
    "version": "9.9",
    "view": "1000",
}
SAMPLE_CONFIG = {
    "cwe_catalog": CATALOG,
    "groups": [
        {"name": "injection", "cwe_anchors": ["CWE-74"]},
        {"name": "access_control", "cwe_anchors": ["CWE-284"]},
    ],
    "fallback_group": "other_weakness",
    "unclassified_group": "no_cwe",
    "package_types": {
        "groups": [
            {
                "name": "web_http",
                "classifier_prefixes": ["Topic :: Internet :: WWW/HTTP", "Framework :: Django"],
            },
            {"name": "data", "classifier_prefixes": ["Topic :: Database"]},
        ],
        "fallback": "other",
        "unclassified": "unclassified",
    },
}


def weakness(cwe, *parents, status="Draft", view="1000", pillar=False):
    links = "".join(
        f'<Related_Weakness Nature="ChildOf" CWE_ID="{parent}" View_ID="{view}"/>'
        for parent in parents
    )
    return (
        f'<Weakness ID="{cwe}" Status="{status}"'
        + (' Abstraction="Pillar"' if pillar else "")
        + ">"
        f"<Related_Weaknesses>{links}</Related_Weaknesses></Weakness>"
    )


def catalog_zip(version="9.9"):
    xml = (
        f'<Weakness_Catalog xmlns="http://cwe.mitre.org/cwe-9" Version="{version}"><Weaknesses>'
        + weakness(74, 707)
        + weakness(707, pillar=True)
        + weakness(79, 74)
        + weakness(80, 79)
        + weakness(284, pillar=True)
        + weakness(862, 284)
        + weakness(22, 706)
        + weakness(706, 284, view="1003")
        + weakness(613, status="Deprecated")
        + '</Weaknesses><Categories><Category ID="1035"/></Categories></Weakness_Catalog>'
    )
    data = io.BytesIO()
    with ZipFile(data, "w") as zipped:
        zipped.writestr(CATALOG["member"], xml)
    return data.getvalue()


def test_cve_sample_classifies_on_classifier_boundaries():
    classify = step02_cve_sample.classify
    types = SAMPLE_CONFIG["package_types"]
    assert classify(["Framework :: Pytest"], types) == ("other", None)
    assert classify(["Topic :: Internet :: WWW/HTTPS"], types) == ("other", None)
    assert classify(
        ["Topic :: Database", "Topic :: Internet :: WWW/HTTP :: WSGI"], types
    ) == ("web_http", "Topic :: Internet :: WWW/HTTP :: WSGI")
    assert classify(["Framework :: Django :: 4.2"], types)[0] == "web_http"


def test_cve_sample_maps_cwes_through_the_pinned_view(tmp_path):
    path = tmp_path / "catalog.zip"
    path.write_bytes(catalog_zip())
    catalog = step02_cve_sample.load_catalog(path, CATALOG)
    classify = step02_cve_sample.classify_cwes
    deep = classify(["CWE-80"], catalog, SAMPLE_CONFIG)
    assert (deep["group"], deep["matched_cwe"], deep["anchor"]) == ("injection", "CWE-80", "CWE-74")
    # Group order wins over CWE order, and ancestry only follows the pinned view.
    both = classify(["CWE-862", "CWE-79"], catalog, SAMPLE_CONFIG)
    assert (both["group"], both["matched_cwe"], both["cwes"]) == (
        "injection",
        "CWE-79",
        ["CWE-79", "CWE-862"],
    )
    assert classify(["CWE-22"], catalog, SAMPLE_CONFIG)["group"] == "other_weakness"
    odd = classify(["CWE-613", "CWE-1035", "CWE-99999"], catalog, SAMPLE_CONFIG)
    assert (odd["group"], odd["rule"]) == ("other_weakness", "FALLBACK")
    assert odd["unmapped_cwes"] == ["CWE-613", "CWE-1035", "CWE-99999"]
    assert classify([], catalog, SAMPLE_CONFIG) | {"unmapped_cwes": []} == {
        "cwes": [],
        "unmapped_cwes": [],
        "pillars": [],
        "group": "no_cwe",
        "rule": "NO_CWE",
    }
    path.unlink()
    path.write_bytes(catalog_zip(version="9.8"))
    with pytest.raises(EvidenceError, match="not version 9.9"):
        step02_cve_sample.load_catalog(path, CATALOG)


def test_cve_sample_freezes_frame_classification_and_replays(work, monkeypatch):
    monkeypatch.setitem(work.config, "cve_sample", SAMPLE_CONFIG)
    args, _ = cve_fixture(
        work, vulnerable_ref=REV, cwe_ids=["CWE-862", "CWE-80"], severity="HIGH"
    )
    step01_cves.collect(work, **args)
    stored(work, "cwe/cwec_v9.9.xml.zip", CATALOG["url"], catalog_zip(), accept="application/zip")
    stored(
        work,
        "pypi-json/fixture-lib/1.0.json",
        "https://pypi.org/pypi/fixture-lib/1.0/json",
        {
            "info": {
                "name": "Fixture_Lib",
                "classifiers": ["Framework :: Django", "Topic :: Database"],
            }
        },
        accept="application/json",
    )
    monkeypatch.setattr(
        "requests.Session.get",
        lambda *args, **kwargs: pytest.fail("sample must replay recorded evidence"),
    )
    saved = step02_cve_sample.collect(work, fetch=False)
    assert step02_cve_sample.collect(work, fetch=False) == saved
    [frame] = work.rows("cve_sample", "frame.jsonl")
    assert (frame["status"], frame["group"], frame["package_type"], frame["vf_candidates"]) == (
        "ELIGIBLE",
        "injection",
        "web_http",
        1,
    )
    [weak] = work.rows("cve_sample", "weakness.jsonl")
    assert (weak["cwes"], weak["matched_cwe"], weak["anchor"]) == (
        ["CWE-80", "CWE-862"],
        "CWE-80",
        "CWE-74",
    )
    assert weak["advisories"] == [
        {"ghsa": GHSA, "cwe_ids": ["CWE-80", "CWE-862"], "severity": "HIGH"}
    ]
    assert (frame["severity"], weak["severity"]) == ("HIGH", "HIGH")
    [kind] = work.rows("cve_sample", "package_types.jsonl")
    assert (kind["version"], kind["rule"], kind["matched_classifier"]) == (
        "1.0",
        "CLASSIFIER_PREFIX",
        "Framework :: Django",
    )
    [picked] = work.rows("cve_sample", "sample.jsonl")
    assert (picked["cve_id"], picked["distribution"], picked["severity"]) == (
        CVE,
        "fixture-lib",
        "HIGH",
    )
    report = json.loads(work.checked(saved["outputs"]["report.json"]).read_bytes())
    assert report["groups"]["injection"] == {
        "pairs": 1,
        "cves": 1,
        "distributions": 1,
        "severity": {"HIGH": 1},
        "package_types": {"web_http": 1},
    }
    assert report["eligible_pairs"] == 1
    assert weak["pillars"] == ["CWE-284", "CWE-707"]
    assert report["pillar_pairs"] == {"CWE-284": 1, "CWE-707": 1}
    assert report["groups"]["no_cwe"]["pairs"] == 0
    assert report["cwe_catalog"]["version"] == "9.9"
    assert "cve_sample" in step09_lookup.verify(work)["verified_stages"]


def test_cve_sample_without_upstream_reference_is_not_eligible(work, monkeypatch):
    monkeypatch.setitem(work.config, "cve_sample", SAMPLE_CONFIG)
    args, _ = cve_fixture(work)
    step01_cves.collect(work, **args)
    stored(work, "cwe/cwec_v9.9.xml.zip", CATALOG["url"], catalog_zip(), accept="application/zip")
    step02_cve_sample.collect(work, fetch=False)
    [frame] = work.rows("cve_sample", "frame.jsonl")
    assert frame["status"] == "NO_VF_CANDIDATE"
    assert work.rows("cve_sample", "sample.jsonl") == []


def test_discovery_parsers_read_dependency_fields_only():
    reqs = step03_discovery.parse_requirements(
        "# fixture_lib==9\n-r base.txt\nFixture_Lib[extra]==1.0 ; python_version>'3'  # pin\nother>=2\n"
    )
    assert reqs == {
        "fixture-lib": [{"section": "main", "version": "1.0", "specifier": "==1.0"}],
        "other": [{"section": "main", "version": None, "specifier": ">=2"}],
    }
    pyproject = step03_discovery.parse_pyproject(
        """
[project]
dependencies = ["fixture-lib>=1,<2"]
[project.optional-dependencies]
web = ["other==3"]
[tool.poetry.dependencies]
python = "^3.10"
fixture_lib = "^0.2.3"
[tool.poetry.group.dev.dependencies]
third = {version = "~1.4"}
"""
    )
    assert pyproject["fixture-lib"] == [
        {"section": "main", "version": None, "specifier": "<2,>=1"},
        {"section": "main", "version": None, "specifier": ">=0.2.3,<0.3"},
    ]
    assert pyproject["other"][0]["section"] == "extra:web"
    assert pyproject["third"][0] == {"section": "group:dev", "version": None, "specifier": ">=1.4,<1.5"}
    assert "python" not in pyproject
    lock = step03_discovery.parse_poetry_lock(
        '[[package]]\nname = "Fixture_Lib"\nversion = "1.0"\ngroups = ["dev"]\n'
    )
    assert lock == {"fixture-lib": [{"section": "group:dev", "version": "1.0", "specifier": "==1.0"}]}
    uv = step03_discovery.parse_uv_lock(
        '[[package]]\nname = "app"\nversion = "0.1"\nsource = { editable = "." }\n'
        '[[package]]\nname = "fixture-lib"\nversion = "2.0"\n'
    )
    assert list(uv) == ["fixture-lib"]
    pipfile = step03_discovery.parse_pipfile_lock(
        json.dumps({"default": {"fixture-lib": {"version": "==1.0"}}, "develop": {"x": {}}})
    )
    assert pipfile["fixture-lib"][0]["version"] == "1.0"
    assert pipfile["x"][0] == {"section": "dev", "version": None, "specifier": None}


def test_discovery_match_levels():
    from packaging.version import Version

    affected = {Version("1.0"), Version("1.1")}
    entry = lambda version, spec: {"section": "main", "version": version, "specifier": spec}
    level = step03_discovery.match_level
    assert level([entry("1.0", "==1.0")], affected)[0] == "LOCK_MATCH"
    assert level([entry("2.0", "==2.0")], affected)[0] == "NO_MATCH"
    assert level([entry(None, ">=1.1,<2")], affected)[0] == "CONSTRAINT_MATCH"
    assert level([entry(None, ">=1.1"), entry("1.1", "==1.1")], affected)[0] == "LOCK_MATCH"
    assert level([entry(None, None)], affected)[0] == "CONSTRAINT_MATCH"


def discovery_fixture(work, monkeypatch):
    monkeypatch.setitem(
        work.config,
        "cve_sample",
        SAMPLE_CONFIG,
    )
    monkeypatch.setitem(
        work.config,
        "code_search",
        {
            "files": [
                {
                    "kind": "poetry.lock",
                    "query": "filename:poetry.lock extension:lock",
                    "name_pattern": r"poetry\.lock",
                }
            ],
            "per_page": 100,
            "pages": 1,
            "fetch_per_query": 3,
            "search_interval_seconds": 0,
        },
    )
    args, _ = cve_fixture(work, vulnerable_ref=REV, cwe_ids=["CWE-79"])
    step01_cves.collect(work, **args)
    stored(work, "cwe/cwec_v9.9.xml.zip", CATALOG["url"], catalog_zip(), accept="application/zip")
    stored(
        work,
        "pypi-json/fixture-lib/1.0.json",
        "https://pypi.org/pypi/fixture-lib/1.0/json",
        {"info": {"name": "fixture-lib", "classifiers": []}},
        accept="application/json",
    )
    step02_cve_sample.collect(work, fetch=False)

    def item(repo_id, name, fork=False, sha=None):
        return {
            "name": "poetry.lock",
            "path": "poetry.lock",
            "sha": sha or f"sha{repo_id}",
            "repository": {"id": repo_id, "node_id": f"R_{repo_id}", "full_name": name, "fork": fork},
        }

    pages = {
        "fixture-lib": [
            item(1, "acme/app"),
            item(2, "acme/new"),
            item(3, "acme/fork", fork=True),
            item(4, "acme/other"),
            item(5, "acme/backup") | {"name": "poetry.lock.bak", "path": "poetry.lock.bak"},
        ],
        "fixture_lib": [item(1, "acme/app")],
    }
    for term, items in pages.items():
        params = {
            "q": f'"{term}" filename:poetry.lock extension:lock',
            "per_page": 100,
            "page": 1,
        }
        stored(
            work,
            f"github/code-search/{digest(params)}.json",
            step03_discovery.SEARCH_URL,
            {"total_count": len(items), "incomplete_results": False, "items": items},
            params=params,
            accept="application/vnd.github+json",
        )
    locks = {
        1: '[[package]]\nname = "fixture_lib"\nversion = "1.0"\n',
        2: '[[package]]\nname = "fixture-lib"\nversion = "2.0"\n',
        4: '[[package]]\nname = "fixture-lib-extra"\nversion = "1.0"\n',
    }
    names = {1: "acme/app", 2: "acme/new", 4: "acme/other"}
    for repo_id, text in locks.items():
        stored(
            work,
            f"github/blobs/{repo_id}/sha{repo_id}",
            step03_discovery.BLOB_URL.format(repo=names[repo_id], sha=f"sha{repo_id}"),
            text.encode(),
            accept="application/vnd.github.raw+json",
        )


def test_discovery_keeps_declared_files_and_replays(work, monkeypatch):
    discovery_fixture(work, monkeypatch)
    monkeypatch.setattr(
        "requests.Session.get",
        lambda *args, **kwargs: pytest.fail("discovery must replay recorded evidence"),
    )
    saved = step03_discovery.collect(work, fetch=False)
    assert step03_discovery.collect(work, fetch=False) == saved
    files = {row["repo_id"]: row["status"] for row in work.rows("discovery", "files.jsonl")}
    assert files == {1: "DECLARED", 2: "DECLARED", 3: "FORK", 4: "NOT_DECLARED"}
    levels = {row["repo_id"]: row["level"] for row in work.rows("discovery", "candidates.jsonl")}
    assert levels == {1: "LOCK_MATCH", 2: "NO_MATCH"}
    report = json.loads(work.checked(saved["outputs"]["report.json"]).read_bytes())
    assert (report["lock_matched_pairs"], report["lock_matched_repositories"]) == (1, 1)
    assert report["per_cve"][CVE]["LOCK_MATCH"] == 1
    assert report["share"]["pinned_versions"] == 2
    assert "discovery" in step09_lookup.verify(work)["verified_stages"]



SCREEN_CONFIG = {
    "request_interval_seconds": 0,
    "commit_batch_size": 25,
    "dev_repos": 1,
    "dev_frameworks": ["mcp", "flask"],
    "mcp": {
        "distributions": ["mcp", "fastmcp"],
        "http_patterns": [r"\.(?:sse_app|streamable_http_app|http_app)\("],
    },
    "library": {"pypi_json_url": "https://pypi.org/pypi/{name}/json", "name_prefixes": ["flask"]},
    "web_patterns": {
        "mcp": [r"\bFastMCP\("],
        "flask": [r"\bFlask\(\s*__name__"],
        "django": [r"^\s*urlpatterns\s*="],
    },
}


def test_screen_scan_archive_skips_tests_and_reads_manifests(tmp_path):
    path = tmp_path / "source.tar.gz"
    path.write_bytes(
        source_archive(
            {
                "repo/tests/test_app.py": b"app = Flask(__name__)\nmcp.http_app()\n",
                "repo/web/urls.py": b"from x import y\nurlpatterns = []\n",
                "repo/server.py": b"mcp = FastMCP('x')\napp = mcp.sse_app()\n",
                "repo/requirements.txt": b"fastmcp==2.0\n",
            }
        )
    )
    scan = step04_screen.scan_archive(path, SCREEN_CONFIG["web_patterns"], SCREEN_CONFIG["mcp"]["http_patterns"], {"requirements.txt"})
    assert scan["python_files_scanned"] == 2
    assert scan["web_frameworks"]["django"] == {"file": "web/urls.py", "line": 2, "pattern": r"^\s*urlpatterns\s*="}
    assert scan["web_frameworks"]["mcp"]["file"] == "server.py"
    assert "flask" not in scan["web_frameworks"]
    assert (scan["mcp_http"]["file"], scan["mcp_http"]["line"]) == ("server.py", 2)
    assert scan["manifests"] == {"requirements.txt": b"fastmcp==2.0\n"}


def test_screen_development_keeps_every_cve_covered():
    rows = [
        {"repo_id": "1", "cves": ["A"], "web_frameworks": {"mcp": {}}},
        {"repo_id": "2", "cves": ["A", "B"], "web_frameworks": {"flask": {}}},
        {"repo_id": "3", "cves": ["B"], "web_frameworks": {"django": {}}},
    ]
    chosen = step04_screen.development(rows, "fixture", 3, ["mcp", "flask"])
    remaining = [row for row in rows if row not in chosen]
    assert {cve for row in remaining for cve in row["cves"]} == {"A", "B"}
    assert {row["repo_id"] for row in chosen} == {"1", "3"}


SCREEN_REPOS = (
    # repo_id, name, greedy rank, CVEs, files in the archive
    ("1", "acme/web", 1, ["CVE-A", "CVE-B"], {"repo/requirements.txt": b"flask==1.0\n", "repo/pyproject.toml": b'[project]\nname = "Acme_Web"\n', "repo/app/main.py": b"app = Flask(__name__)\n"}),
    ("2", "acme/mcp", 2, ["CVE-B"], {"repo/requirements.txt": b"fastmcp==2.0\n", "repo/server.py": b"mcp = FastMCP('x')\nmcp.run()\n"}),
    ("3", "acme/cli", 3, ["CVE-C"], {"repo/requirements.txt": b"click==8.0\n", "repo/cli.py": b"print('cli')\n"}),
)


def stored_commit_graphql(work, batch, data):
    body = {"query": step04_screen.commit_query(batch)}
    path = work.path(f"raw/github/graphql/commit/{digest(body)}.json")
    write_once(path, json_bytes({"data": data | {"rateLimit": {"cost": 1}}}))
    write_once(
        path.with_name(path.name + ".receipt.json"),
        json_bytes({"request": {"url": step03b_repos.GRAPHQL_URL, "method": "POST", "body": body}, "artifact": work.ref(path), "captured_at": "2026-12-10T00:00:00Z", "status": 200, "headers": {}}),
    )


def screen_fixture(work, monkeypatch, *, missing_commit=None):
    monkeypatch.setitem(work.config, "screen", SCREEN_CONFIG)
    work.seal(
        "cve_sample",
        {"sample.jsonl": [{"cve_id": cve, "group": "injection", "severity": "HIGH", "package_type": "web"} for cve in ("CVE-A", "CVE-B", "CVE-C")]},
        inputs={},
    )
    work.seal("repos", {"repositories.jsonl": [{"repo_id": int(repo_id), "node_id": f"R_{repo_id}", "status": "PASS"} for repo_id, *_ in SCREEN_REPOS]}, inputs={})
    work.seal(
        "lockfiles",
        {
            "repo_screening.jsonl": [
                {"repo_id": int(repo_id), "full_name": name, "status": "PASS", "head_before_cutoff": HEAD, "files": [{"path": "requirements.txt"}, {"path": "pyproject.toml"}, {"path": "poetry.lock"}]}
                for repo_id, name, *_ in SCREEN_REPOS
            ],
            "pairs.jsonl": [
                {"cve_id": cve, "repo_id": int(repo_id), "full_name": name, "status": "PASS", "compiled_twin": False, "distribution": "lib", "dependency": "direct"}
                for repo_id, name, _, cves, _ in SCREEN_REPOS
                for cve in cves
            ]
            + [{"cve_id": "CVE-Z", "repo_id": 1, "full_name": "acme/web", "status": "NOT_LOCKED_AT_CUTOFF"}],
            "selection.jsonl": [
                {"repo_id": int(repo_id), "full_name": name, "rank": order, "large_environment": False, "python_bytes": 1000}
                for repo_id, name, order, *_ in SCREEN_REPOS
            ],
        },
        inputs={},
    )
    _, repos, _ = step04_screen.inputs_of(work)
    stored_commit_graphql(
        work,
        repos,
        {
            f"a{index}": {"object": None if repo["repo_id"] == missing_commit else {"oid": HEAD, "committedDate": "2026-11-30T12:00:00Z", "tree": {"oid": TREE}}}
            for index, repo in enumerate(repos)
        },
    )
    for repo_id, name, _, _, files in SCREEN_REPOS:
        stored(
            work,
            f"{step04_screen.CACHE}/archives/{repo_id}/{HEAD}.tar.gz",
            f"https://api.github.com/repos/{name}/tarball/{HEAD}",
            source_archive(files),
        )
    stored(
        work,
        "pypi/projects/acme-web.json",
        "https://pypi.org/pypi/acme-web/json",
        {
            "info": {"summary": "Acme web toolkit", "project_urls": {"Source": "https://www.github.com/Acme/web.git"}},
            "releases": {"1.0": [{"upload_time_iso_8601": "2025-01-01T00:00:00.000000Z"}]},
        },
    )


def review_library(work, tmp_path, agent_label, reviewed, note=""):
    rows = step04_library.flagged(work)
    agent = tmp_path / "agent.csv"
    agent.write_text("repo_id,label,note\n" + "".join(f"{row['repo_id']},{agent_label},evidence\n" for row in rows), encoding="utf-8")
    sheet = step04_library.sheet(rows, step04_library.read_labels(agent))
    review = tmp_path / "review.csv"
    review.write_text(sheet.replace(f",{agent_label},\n", f",{reviewed},{note}\n"), encoding="utf-8")
    return step04_library.collect(work, agent, review)


def test_library_kappa():
    assert step04_library.cohen_kappa(["A", "A", "L", "L"], ["A", "L", "L", "L"]) == 0.5
    assert step04_library.cohen_kappa(["A", "A"], ["A", "A"]) is None


def test_screen_freezes_cohort_with_mcp_labels(work, monkeypatch, tmp_path):
    screen_fixture(work, monkeypatch)
    result = step04_screen.collect(work, fetch=False, workers=2)
    assert step04_screen.collect(work, fetch=False, workers=2) == result
    rows = {row["repo"]: row for row in work.rows("screen", "repo_screening.jsonl")}
    assert rows["acme/web"]["library_flag"]["reasons"] == ["published_on_pypi"]
    assert rows["acme/web"]["library_flag"]["pypi_name"] == "acme-web"
    assert rows["acme/mcp"]["library_flag"]["flagged"] is False
    assert rows["acme/cli"]["library_flag"] is None
    with pytest.raises(ValueError, match="possible libraries"):
        step04_screen.freeze(work)
    library = review_library(work, tmp_path, "APPLICATION", "application")
    assert library["excluded"] == 0
    result = step04_screen.freeze(work)
    assert {name: row["status"] for name, row in rows.items()} == {
        "acme/web": "PINNED_IN_SCOPE",
        "acme/mcp": "PINNED_IN_SCOPE",
        "acme/cli": "OUT_OF_SCOPE_APP_TYPE",
    }
    assert (rows["acme/mcp"]["mcp_server"], rows["acme/mcp"]["transport"]) == (True, "stdio")
    assert rows["acme/mcp"]["mcp_declarations"] == [{"path": "requirements.txt", "distribution": "fastmcp"}]
    assert (rows["acme/web"]["mcp_server"], rows["acme/web"]["transport"]) == (False, None)
    assert rows["acme/web"]["tree_sha"] == TREE
    projects = {row["repo"]: row for row in work.rows("downstream", "projects.jsonl")}
    assert {name: row["cohort"] for name, row in projects.items()} == {"acme/web": "cve_discovery", "acme/mcp": "dev"}
    assert projects["acme/web"]["repo_id"] == "1" and projects["acme/web"]["cves"] == ["CVE-A", "CVE-B"]
    report = read_json(work.checked(result["outputs"]["report.json"]))
    assert report["cves_lost_from_step3c"] == ["CVE-C"]
    assert report["primary_cve_repo_pairs"] == 2 and report["library_review"] == {"APPLICATION": 1}
    screen_report = read_json(work.checked(work.manifest("screen")["outputs"]["report.json"]))
    assert screen_report["mcp_servers"]["transport"] == {"stdio": 1}
    assert screen_report["library_flags"]["flagged"] == 1
    pairs = work.rows("downstream", "pairs.jsonl")
    assert {(pair["repo_id"], pair["cve_id"], pair["cohort"]) for pair in pairs} == {
        ("1", "CVE-A", "cve_discovery"),
        ("1", "CVE-B", "cve_discovery"),
        ("2", "CVE-B", "dev"),
    }
    assert work.manifest("downstream")["primary_cohort"] == "cve_discovery"


def test_screen_freeze_removes_reviewed_libraries(work, monkeypatch, tmp_path):
    screen_fixture(work, monkeypatch)
    step04_screen.collect(work, fetch=False)
    with pytest.raises(ValueError, match="needs a note"):
        review_library(work, tmp_path, "APPLICATION", "LIBRARY")
    library = review_library(work, tmp_path, "APPLICATION", "LIBRARY", note="toolkit only")
    report = read_json(work.checked(library["outputs"]["report.json"]))
    assert (report["agreement"], report["changed"], report["confusion_agent_to_final"]) == (0.0, 1, {"APPLICATION->LIBRARY": 1})
    labels = work.rows("library", "labels.jsonl")
    assert labels[0]["status"] == "CHANGED" and labels[0]["agent_label"] == "APPLICATION" and labels[0]["note"] == "toolkit only"
    result = step04_screen.freeze(work)
    report = read_json(work.checked(result["outputs"]["report.json"]))
    assert report["status"]["OUT_OF_SCOPE_LIBRARY"] == 1
    assert [row["repo"] for row in work.rows("downstream", "projects.jsonl")] == ["acme/mcp"]


def test_screen_reports_unavailable_commit(work, monkeypatch):
    screen_fixture(work, monkeypatch, missing_commit="3")
    step04_screen.collect(work, fetch=False)
    rows = {row["repo"]: row for row in work.rows("screen", "repo_screening.jsonl")}
    assert rows["acme/cli"]["status"] == "COMMIT_UNAVAILABLE"
    assert rows["acme/cli"]["source_archive"] is None


def test_search_records_hits_without_downloading(work, monkeypatch):
    discovery_fixture(work, monkeypatch)
    monkeypatch.setattr(
        "requests.Session.get",
        lambda *args, **kwargs: pytest.fail("search must replay recorded evidence"),
    )
    saved = step03a_search.collect(work, fetch=False)
    assert step03a_search.collect(work, fetch=False) == saved
    hits = {row["repo_id"]: row for row in work.rows("search", "hits.jsonl")}
    assert set(hits) == {1, 2, 3, 4}
    assert hits[1]["node_id"] == "R_1" and hits[3]["fork"]
    report = json.loads(work.checked(saved["outputs"]["report.json"]).read_bytes())
    assert (report["hits"], report["repositories"], report["fork_hits"]) == (4, 4, 1)


REPO_SCREEN = {
    "light_batch_size": 2,
    "history_batch_size": 25,
    "request_interval_seconds": 0,
    "language_limit": 10,
    "topic_limit": 20,
    "web_terms": ["web", "rest-api", "django", "flask"],
    "nonapp_terms": ["library", "tutorial"],
    "python_bytes_min": 100,
    "python_bytes_max": 10000,
    "python_share_min": 0.25,
    "max_disk_kib": 1000,
    "min_commits_before_cutoff": 10,
    "min_commits_in_window": 1,
    "activity_window_days": 90,
}
SBOM_CONFIG = {
    "request_interval_seconds": 0,
    "web_frameworks": ["Flask", "django"],
    "max_pypi_packages": 150,
}


def repo_node(node_id, name, *, description=None, topics=(), archived=False):
    return {
        "id": node_id,
        "databaseId": int(node_id[2:]),
        "nameWithOwner": name,
        "isArchived": archived,
        "isMirror": False,
        "isTemplate": False,
        "isFork": False,
        "isPrivate": False,
        "createdAt": "2025-01-01T00:00:00Z",
        "pushedAt": "2026-12-05T00:00:00Z",
        "diskUsage": 120,
        "stargazerCount": 4,
        "forkCount": 1,
        "description": description,
        "primaryLanguage": {"name": "HTML"},
        "languages": {"totalSize": 1000, "edges": [{"size": 300, "node": {"name": "Python"}}, {"size": 700, "node": {"name": "HTML"}}]},
        "repositoryTopics": {"nodes": [{"topic": {"name": topic}} for topic in topics]},
        "licenseInfo": None,
    }


def history_node(node_id, *, total=40, window=3):
    return {
        "id": node_id,
        "defaultBranchRef": {
            "name": "main",
            "target": {
                "before": {"totalCount": total, "nodes": [{"oid": "f" * 40, "committedDate": "2026-11-20T00:00:00Z"}]},
                "window": {"totalCount": window},
            },
        },
    }


def stored_graphql(work, kind, ids, nodes, *, status=200):
    if kind == "light":
        query, variables = step03b_repos.LIGHT_QUERY, {"languages": 10, "topics": 20}
    else:
        query, variables = step03b_repos.HISTORY_QUERY, {"since": "2026-09-02T00:00:00Z", "until": "2026-12-01T00:00:00Z"}
    body = {"query": query, "variables": variables | {"ids": ids}}
    path = work.path(f"raw/github/graphql/{kind}/{digest(body)}.json")
    if nodes is None:
        write_once(path, b"")
    else:
        write_once(path, json_bytes({"data": {"rateLimit": {"cost": 1}, "nodes": nodes}} if status == 200 else {}))
    write_once(
        path.with_name(path.name + ".receipt.json"),
        json_bytes({"request": {"url": step03b_repos.GRAPHQL_URL, "method": "POST", "body": body}, "artifact": work.ref(path), "captured_at": "2026-12-09T00:00:00Z", "status": status, "headers": {}}),
    )


def sbom_document(*purls):
    packages = [{"name": "com.github.acme/app", "externalRefs": [{"referenceType": "purl", "referenceLocator": "pkg:github/acme/app"}]}]
    packages += [{"name": purl, "externalRefs": [{"referenceType": "purl", "referenceLocator": purl}]} for purl in purls]
    return {"sbom": {"spdxVersion": "SPDX-2.3", "packages": packages}}


def screened_fixture(work, monkeypatch):
    discovery_fixture(work, monkeypatch)
    monkeypatch.setitem(work.config, "repo_screen", REPO_SCREEN)
    monkeypatch.setitem(work.config, "sbom", SBOM_CONFIG)
    monkeypatch.setitem(work.config, "screen", {"activity_window_days": 90})
    step03a_search.collect(work, fetch=False)
    app = repo_node("R_1", "acme/app", description="A Flask web app", topics=["rest-api"])
    new = repo_node("R_2", "acme/new", description="Python library for parsing")
    stored_graphql(work, "light", ["R_1", "R_2"], None)
    stored_graphql(work, "light", ["R_1"], [app])
    stored_graphql(work, "light", ["R_2"], [new])
    stored_graphql(work, "light", ["R_4"], [None])
    stored_graphql(work, "history", ["R_1"], [history_node("R_1")])
    monkeypatch.setattr(
        "requests.Session.post",
        lambda *args, **kwargs: pytest.fail("repository screening must replay recorded evidence"),
    )
    monkeypatch.setattr(
        "requests.Session.get",
        lambda *args, **kwargs: pytest.fail("SBOM screening must replay recorded evidence"),
    )


def test_repo_screen_keeps_first_failed_rule_splits_timeouts_and_replays(work, monkeypatch):
    screened_fixture(work, monkeypatch)
    saved = step03b_repos.collect(work, fetch=False)
    assert step03b_repos.collect(work, fetch=False) == saved
    rows = {row["node_id"]: row for row in work.rows("repos", "repositories.jsonl")}
    assert {key: row["status"] for key, row in rows.items()} == {"R_1": "PASS", "R_2": "NO_WEB_TERM", "R_4": "NO_METADATA"}
    assert rows["R_1"]["web_terms"] == ["flask", "rest-api", "web"] and rows["R_1"]["python_share"] == 0.3
    assert rows["R_1"]["head_before_cutoff"] == "f" * 40
    assert rows["R_2"]["light_failures"] == ["NO_WEB_TERM", "NONAPP_TERM"] and "history" not in rows["R_2"]
    report = json.loads(work.checked(saved["outputs"]["report.json"]).read_bytes())
    funnel = {step["after"]: step["repositories"] for step in report["funnel"]}
    assert (funnel["NO_METADATA"], funnel["NO_WEB_TERM"], funnel["INACTIVE"]) == (2, 1, 1)
    assert report["fails_rule_alone"]["NONAPP_TERM"] == 1
    assert report["graphql_requests"] == {"light": 4, "history": 1} and report["split_requests"] == 1


def test_sbom_screen_requires_web_framework_and_affected_lock(work, monkeypatch):
    screened_fixture(work, monkeypatch)
    step03b_repos.collect(work, fetch=False)
    stored(
        work,
        "github/sbom/1.json",
        step03b_sbom.SBOM_URL.format(repo="acme/app"),
        sbom_document("pkg:pypi/flask@3.0.0", "pkg:pypi/fixture_lib@1.0", "pkg:pypi/requests"),
        accept="application/vnd.github+json",
    )
    saved = step03b_sbom.collect(work, fetch=False)
    assert step03b_sbom.collect(work, fetch=False) == saved
    [row] = work.rows("sbom", "sbom_screening.jsonl")
    assert (row["status"], row["web_frameworks"], row["pypi_packages"], row["locked_packages"]) == ("PASS", ["flask"], 3, 2)
    [pair] = work.rows("sbom", "matches.jsonl")
    assert (pair["cve_id"], pair["level"], pair["version"]) == (CVE, "LOCK_MATCH", "1.0")
    report = json.loads(work.checked(saved["outputs"]["report.json"]).read_bytes())
    assert (report["passed"], report["cves_with_passing_repo"]) == (1, 1)


def test_sbom_levels_and_term_matching():
    affected = {step03b_sbom.Version("1.0")}
    assert step03b_sbom.level({"1.0", "2.0"}, affected) == ("LOCK_MATCH", "1.0")
    assert step03b_sbom.level({"2.0"}, affected) == ("NO_MATCH", "2.0")
    assert step03b_sbom.level({None}, affected) == ("UNPINNED", None)
    assert step03b_sbom.level(None, affected) == ("NOT_IN_SBOM", None)
    pattern = step03b_repos.term_pattern(["web", "rest-api"])
    assert step03b_repos.matched(pattern, ["web", "rest-api"], "Webhooks for cobweb", []) == []
    assert step03b_repos.matched(pattern, ["web", "rest-api"], "A REST API (web)", ["rest_api"]) == ["rest-api", "web"]


LOCKFILES_CONFIG = {
    "request_interval_seconds": 0,
    "compiled_suffixes": [".c", ".pyx", ".rs"],
    "extension_markers": ["Extension(", "ext_modules"],
    "max_files": 20,
    "max_folders": 10,
    "tree_batch_size": 25,
    "blob_batch_size": 20,
}


def stored_lockfile_graphql(work, kind, batch, data, *, status=200):
    build = step03c_lockfiles.tree_query if kind == "tree" else step03c_lockfiles.blob_query
    body = {"query": build(batch)}
    path = work.path(f"raw/github/graphql/{kind}/{digest(body)}.json")
    write_once(path, json_bytes({"data": data | {"rateLimit": {"cost": 1}}}) if data is not None else b"")
    write_once(
        path.with_name(path.name + ".receipt.json"),
        json_bytes({"request": {"url": step03b_repos.GRAPHQL_URL, "method": "POST", "body": body}, "artifact": work.ref(path), "captured_at": "2026-12-09T00:00:00Z", "status": status, "headers": {}}),
    )


def blob(text):
    return {"object": {"byteSize": len(text), "isTruncated": False, "isBinary": False, "text": text}}


def wheel_bytes(files):
    buffer = io.BytesIO()
    with ZipFile(buffer, "w") as zipped:
        for name, content in files.items():
            zipped.writestr(name, content)
    return buffer.getvalue()


def test_lockfile_screen_confirms_pair_at_cutoff_and_orders_repositories(work, monkeypatch):
    screened_fixture(work, monkeypatch)
    monkeypatch.setitem(work.config, "lockfiles", LOCKFILES_CONFIG)
    step03b_repos.collect(work, fetch=False)
    stored(
        work,
        "github/sbom/1.json",
        step03b_sbom.SBOM_URL.format(repo="acme/app"),
        sbom_document("pkg:pypi/flask@3.0.0", "pkg:pypi/fixture_lib@1.0"),
        accept="application/vnd.github+json",
    )
    step03b_sbom.collect(work, fetch=False)
    [app] = [row for row in work.rows("repos", "repositories.jsonl") if row.get("repo_id") == 1]
    lock = (
        '[[package]]\nname = "flask"\nversion = "3.0.0"\n[package.dependencies]\nfixture-lib = "*"\n\n'
        '[[package]]\nname = "fixture_lib"\nversion = "1.0"\n'
    )
    entries = [{"path": name, "type": "blob", "object": {}} for name in ("app.py", "poetry.lock", "pyproject.toml")]
    stored_lockfile_graphql(work, "tree", [(app, ["."])], {"a0": {"t0": {"entries": entries}}})
    files = [(app, "poetry.lock"), (app, "pyproject.toml")]
    stored_lockfile_graphql(work, "blob", files, None, status=502)
    stored_lockfile_graphql(work, "blob", files[:1], {"a0": blob(lock)})
    truncated = {"object": {"byteSize": 900000, "isTruncated": True, "isBinary": False, "text": None}}
    stored_lockfile_graphql(work, "blob", files[1:], {"a0": truncated})
    stored(
        work,
        f"github/contents/1/{digest({'path': 'pyproject.toml', 'ref': 'f' * 40})}",
        step03c_lockfiles.CONTENTS_URL.format(repo="acme/app", path="pyproject.toml"),
        b'[tool.poetry.dependencies]\npython = "^3.12"\nflask = "3.0.0"\n',
        params={"ref": "f" * 40},
        accept="application/vnd.github.raw+json",
    )
    stored(
        work,
        f"pypi-files/{ARTIFACT}/fixture_lib-1.0-py3-none-any.whl",
        "https://files.pythonhosted.org/fixture_lib-1.0-py3-none-any.whl",
        wheel_bytes({"fixture_lib.py": "def api():\n    return 1\n"}),
    )
    monkeypatch.setattr(step03c_lockfiles, "checksum", lambda path: ARTIFACT)
    saved = step03c_lockfiles.collect(work, fetch=False)
    assert step03c_lockfiles.collect(work, fetch=False) == saved
    [repo] = work.rows("lockfiles", "repo_screening.jsonl")
    assert (repo["status"], repo["source"], repo["web_frameworks"], repo["lock_packages"]) == ("PASS", "sbom", ["flask"], 2)
    assert repo["large_environment"] is False and [item["path"] for item in repo["files"]] == ["poetry.lock", "pyproject.toml"]
    [pair] = work.rows("lockfiles", "pairs.jsonl")
    assert (pair["status"], pair["version"], pair["file"], pair["archive"]) == ("PASS", "1.0", "poetry.lock", "PURE_WHEEL")
    assert (pair["compiled_parts"], pair["compiled_twin"]) == (False, False)
    assert (pair["dependency"], pair["depth"], pair["scope"], pair["vfs_in_version"], pair["vf_match"]) == ("transitive", 2, "runtime", 1, "exact")
    [order] = work.rows("lockfiles", "selection.jsonl")
    assert (order["rank"], order["full_name"], order["new_cves"]) == (1, "acme/app", 1)
    report = json.loads(work.checked(saved["outputs"]["report.json"]).read_bytes())
    assert (report["passed_repositories"], report["passed_pairs"], report["cves_covered"]) == (1, 1, 1)
    assert report["graphql_requests"] == {"tree": 1, "blob": 3} and report["split_requests"] == 1
    assert report["files_read"] == {"OK": 1, "TRUNCATED": 1} and report["files_read_by_rest"] == {"200": 1}


def test_lockfiles_order_covers_cves_then_raises_sharing():
    winners = {key: {"full_name": key, "python_bytes": 100, "large_environment": False} for key in "ABCD"}
    cover = {"A": {"c1", "c2"}, "B": {"c3"}, "C": {"c1"}, "D": {"c1"}}
    dists = {"A": {"x"}, "B": {"y"}, "C": {"z", "w"}, "D": {"x"}}
    releases = {"A": {("x", "1")}, "B": {("y", "1")}, "C": {("z", "1"), ("w", "1")}, "D": {("x", "1")}}
    order = step03c_lockfiles.greedy_order(winners, cover, dists, releases)
    assert [row["repo_id"] for row in order] == ["A", "B", "D", "C"]
    assert [row["new_cves"] for row in order] == [2, 1, 0, 0]
    assert [row["shared_releases"] for row in order] == [0, 0, 1, 0]
    assert [row["rank"] for row in order] == [1, 2, 3, 4]


def test_lockfile_helpers_purity_vf_and_depth():
    members = {"pkg-1.0/src/pkg/views.py": b"class View:\n    def get(self):\n        pass\n", "pkg-1.0/setup.py": b"setup(ext_modules=[])"}
    assert step03c_lockfiles.vf_present(members, {"file": "src/pkg/views.py", "qualified_name": "pkg.views.View.get"}) == "exact"
    assert step03c_lockfiles.vf_present(members, {"file": "src/pkg/views.py", "qualified_name": "src.pkg.views.View.get"}) == "exact"
    assert step03c_lockfiles.vf_present(members, {"file": "src/pkg/views.py", "qualified_name": "pkg.views.get"}) == "name_in_file"
    assert step03c_lockfiles.vf_present(members, {"file": "src/pkg/views.py", "qualified_name": "pkg.views.View.post"}) is None
    assert not step03c_lockfiles.vf_present(members, {"file": "pkg/other.py", "qualified_name": "pkg.other.get"})
    assert step03c_lockfiles.compiled(members, LOCKFILES_CONFIG) == ["pkg-1.0/setup.py"]
    assert step03c_lockfiles.compiled({"a/b.pyx": b""}, LOCKFILES_CONFIG) == ["a/b.pyx"]
    suffixes = (".c", ".pyx", ".so")
    release = {"aio-3.8/aio/http_parser.py": b"", "aio-3.8/aio/_http_parser.pyx": b"", "aio-3.8/aio/web.py": b"", "aio-3.8/aio/_fast.cpython-312-x86_64-linux-gnu.so": b""}
    assert step03c_lockfiles.vf_source(release, {"file": "aio/http_parser.py"}, suffixes) == {"python": True, "twin": True}
    assert step03c_lockfiles.vf_source(release, {"file": "aio/web.py"}, suffixes) == {"python": True, "twin": False}
    assert step03c_lockfiles.vf_source(release, {"file": "aio/fast.py"}, suffixes) == {"python": False, "twin": True}
    assert step03c_lockfiles.vf_source(release, {"file": "aio/parser.c"}, suffixes) == {"python": False, "twin": False}
    graph, runtime, dev = step03c_lockfiles.lock_graph(
        "uv.lock",
        '[[package]]\nname = "app"\nsource = { editable = "." }\ndependencies = [{ name = "django" }]\n'
        '[package.dev-dependencies]\ndev = [{ name = "pytest" }]\n\n'
        '[[package]]\nname = "django"\nversion = "5.0"\nsource = { registry = "x" }\ndependencies = [{ name = "sqlparse" }]\n',
    )
    assert (runtime, dev) == ({"django"}, {"pytest"})
    assert step03c_lockfiles.depth(graph, runtime, "sqlparse") == 2
    assert step03c_lockfiles.depth(graph, runtime, "pytest") is None
    tree = ["pyproject.toml", "uv.lock", "api/pyproject.toml", "api/poetry.lock", "requirements/base.txt", "docs/requirements.txt", "app.py"]
    assert step03c_lockfiles.choose_paths(tree, {"api/pyproject.toml"}, 20) == ["pyproject.toml", "uv.lock", "api/poetry.lock", "api/pyproject.toml", "requirements/base.txt"]
    assert step03c_lockfiles.choose_paths(None, {"api/poetry.lock"}, 20) == ["api/poetry.lock", "pyproject.toml"]
    assert step03c_lockfiles.choose_paths(tree, set(), 2) == ["pyproject.toml", "uv.lock"]
    node = {"t0": {"entries": [{"path": "uv.lock", "type": "blob", "object": {}}, {"path": "requirements", "type": "tree", "object": {"entries": [{"path": "requirements/base.txt", "type": "blob"}]}}]}, "t1": None}
    assert step03c_lockfiles.blob_paths(node, [".", "api"]) == ["requirements/base.txt", "uv.lock"]
    assert step03c_lockfiles.blob_paths({"t0": None}, ["."]) is None
    dev_reqs = step03c_lockfiles.parse("requirements-dev.txt", "pytest==8.0\n")
    assert dev_reqs["pytest"][0]["section"] == "dev"


PINS_CONFIG = {
    "default_python": "3.12",
    "python_versions": ["3.10", "3.11", "3.12"],
    "platform": {"sys_platform": "linux", "platform_system": "Linux", "platform_machine": "x86_64", "os_name": "posix"},
}

UV_LOCK = b"""version = 1
requires-python = ">=3.10"

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [
    { name = "flask" },
    { name = "pywin32", marker = "sys_platform == 'win32'" },
    { name = "urllib3" },
]

[[package]]
name = "flask"
version = "3.0.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [{ name = "werkzeug" }]
wheels = [{ url = "https://files/flask.whl", hash = "sha256:aa" }]

[[package]]
name = "werkzeug"
version = "3.0.1"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pywin32"
version = "306"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "urllib3"
version = "1.26.20"
source = { registry = "https://pypi.org/simple" }
resolution-markers = ["python_full_version < '3.11'"]

[[package]]
name = "urllib3"
version = "2.2.0"
source = { registry = "https://pypi.org/simple" }
resolution-markers = ["python_full_version >= '3.11'"]
"""


def test_pins_labels_pairs_the_target_does_not_install():
    project = {"repo_id": "1", "repo": "acme/web", "commit_sha": HEAD, "cohort": "cve_discovery"}
    pairs = [
        {"cve_id": "CVE-W", "distribution": "Werkzeug", "version": "3.0.1", "file": "uv.lock"},
        {"cve_id": "CVE-P", "distribution": "pywin32", "version": "306", "file": "uv.lock"},
        {"cve_id": "CVE-F", "distribution": "flask", "version": "2.0", "file": "requirements-old.txt"},
        {"cve_id": "CVE-U", "distribution": "urllib3", "version": "1.26.20", "file": "uv.lock"},
    ]
    row = step04b_pins.pin_project(project, {"uv.lock": UV_LOCK, "requirements-old.txt": b"flask==2.0\n"}, pairs, PINS_CONFIG)
    assert row["status"] == "LOCKED" and row["source"]["path"] == "uv.lock"
    # Only Python 3.10 installs the vulnerable urllib3 1.26.20, so it wins over the 3.12 default.
    assert row["python"]["version"] == "3.10" and row["python"]["source"] == "cohort_pairs"
    assert {package["distribution"] for package in row["packages"]} == {"flask", "werkzeug", "urllib3"}
    checks = {check["cve_id"]: (check["status"], check["installed_on_target"]) for check in row["pair_checks"]}
    assert checks == {
        "CVE-W": ("ACTIVE", True),
        "CVE-P": ("NOT_ACTIVE", False),
        "CVE-F": ("VERSION_DIFFERS", False),
        "CVE-U": ("ACTIVE", True),
    }


def test_pins_keep_requirement_pins_for_resolution():
    project = {"repo_id": "2", "repo": "acme/api", "commit_sha": HEAD, "cohort": "cve_discovery"}
    pairs = [
        {"cve_id": "CVE-D", "distribution": "django", "version": "4.2.1", "file": "requirements.txt"},
        {"cve_id": "CVE-R", "distribution": "requests", "version": "2.0", "file": "requirements.txt"},
    ]
    files = {"requirements.txt": b"django==4.2.1\nrequests>=2\n-e git+https://x/y#egg=y\n"}
    row = step04b_pins.pin_project(project, files, pairs, PINS_CONFIG)
    assert row["status"] == "RESOLVE_AT_CUTOFF"
    checks = {check["cve_id"]: (check["status"], check["installed_on_target"]) for check in row["pair_checks"]}
    assert checks == {"CVE-D": ("PINNED_FOR_RESOLUTION", True), "CVE-R": ("NOT_PINNED", False)}
    assert row["unsupported"]


def _index_file(name, version, filename, sha, uploaded="2026-01-01T00:00:00Z", yanked=False):
    return {
        "filename": filename,
        "url": f"https://files.pythonhosted.org/packages/{filename}",
        "hashes": {"sha256": sha},
        "upload-time": uploaded,
        "yanked": yanked,
        "size": 10,
    }


def test_install_chooses_best_compatible_wheel():
    cutoff = common.utc("2026-12-01T00:00:00Z")
    priority = step04c_install.target_tags("3.11", [2, 36])
    files = [
        _index_file("demo", "1.0", "demo-1.0-py3-none-any.whl", "a" * 64),
        _index_file("demo", "1.0", "demo-1.0-cp311-cp311-manylinux_2_17_x86_64.manylinux2014_x86_64.whl", "b" * 64),
        _index_file("demo", "1.0", "demo-1.0-cp311-cp311-win_amd64.whl", "c" * 64),
        _index_file("demo", "1.0", "demo-1.0-cp311-cp311-manylinux_2_39_x86_64.whl", "d" * 64),
        _index_file("demo", "1.0", "demo-1.0.tar.gz", "e" * 64),
        _index_file("demo", "1.0", "demo-1.0-cp311-cp311-manylinux_2_28_x86_64.whl", "f" * 64, uploaded="2026-12-02T00:00:00Z"),
    ]
    choice = step04c_install.choose_artifact(files, "demo", "1.0", priority, cutoff, [])
    assert choice["status"] == "WHEEL" and choice["artifact"]["artifact_sha256"] == "b" * 64
    assert choice["sdist"]["artifact_sha256"] == "e" * 64
    locked = step04c_install.choose_artifact(files, "demo", "1.0", priority, cutoff, ["a" * 64])
    assert locked["artifact"]["artifact_sha256"] == "a" * 64
    assert step04c_install.choose_artifact(files, "demo", "1.0", priority, cutoff, ["c" * 64])["status"] == "HASH_NOT_IN_LOCK"
    assert step04c_install.choose_artifact(files[2:4], "demo", "1.0", priority, cutoff, [])["status"] == "NO_COMPATIBLE_WHEEL"
    assert step04c_install.choose_artifact(files[4:5], "demo", "1.0", priority, cutoff, [])["status"] == "SDIST_ONLY"
    assert step04c_install.choose_artifact(files, "demo", "2.0", priority, cutoff, [])["status"] == "NO_RELEASE_FILES"


def test_install_reads_resolution_and_exact_pins():
    resolved = (
        "django==4.2.1  # via -r requirements.in, djangorestframework\n"
        "djangorestframework==3.15.0  # via -r requirements.in\n"
        "Pillow[extra]==10.0.0 ; python_version >= '3'  # via -r requirements.in\n"
        "--index-url x\n"
    )
    assert step04c_install.parse_resolved(resolved) == [
        {"distribution": "django", "version": "4.2.1", "hashes": [], "requires": []},
        {"distribution": "djangorestframework", "version": "3.15.0", "hashes": [], "requires": ["django"]},
        {"distribution": "pillow", "version": "10.0.0", "hashes": [], "requires": []},
    ]
    platform = {"sys_platform": "linux", "platform_system": "Linux", "platform_machine": "x86_64", "os_name": "posix"}
    lines = ["Django==4.2.1", "pillow>=9", "pywin32==306; sys_platform == 'win32'", "foo==1.*", "Bar===2.0"]
    assert step04c_install.exact_pins(lines, "3.12", platform) == [
        {"distribution": "bar", "version": "2.0", "hashes": []},
        {"distribution": "django", "version": "4.2.1", "hashes": []},
    ]


def test_install_marks_pairs_whose_release_is_missing(work):
    config = {"glibc": [2, 36]}
    row = {
        "repo_id": "1", "repo": "acme/web", "cohort": "cve_discovery", "status": "LOCKED", "unsupported": [{"distribution": "local", "reason": "NOT_FROM_INDEX"}],
        "pair_checks": [
            {"cve_id": "CVE-1", "distribution": "django", "version": "4.2.1", "status": "ACTIVE", "installed_on_target": True},
            {"cve_id": "CVE-2", "distribution": "pyyaml", "version": "5.3", "status": "ACTIVE", "installed_on_target": True},
            {"cve_id": "CVE-3", "distribution": "jinja2", "version": "2.0", "status": "NOT_ACTIVE", "installed_on_target": False},
        ],
    }
    folder = work.path("install/envs/1")
    folder.mkdir(parents=True)
    (folder / "result.json").write_text("{}", encoding="utf-8")
    result = {
        "python": "3.12",
        "image": {"image": "img:3.12", "digest": "sha256:" + "0" * 64},
        "scope": "SLICE",
        "environment_packages": 9,
        "slice": ["django", "local", "pyyaml"],
        "resolution": None,
        "inventory": {"python_full_version": "3.12.12", "cache_tag": "cpython-312", "sys_platform": "linux", "platform_machine": "x86_64"},
        "packages": [
            {"distribution": "django", "version": "4.2.1", "status": "WHEEL", "installed": True, "artifact_sha256": "a" * 64},
            {"distribution": "pyyaml", "version": "5.3", "status": "SDIST_ONLY", "installed": False},
        ],
        "cost": {},
    }
    out = step04c_install.summarize(work, row, result, config)
    assert out["status"] == "INSTALLED_PARTIAL"
    assert [check["environment"] for check in out["pair_checks"]] == ["COMPLETE", "ENV_INCOMPLETE", None]
    assert [item["reason"] for item in out["missing"]] == ["SDIST_ONLY", "NOT_FROM_INDEX"]
    installed = read_json(work.checked(out["installed"]))
    assert installed["environment"]["image_digest"].startswith("sha256:") and [item["distribution"] for item in installed["packages"]] == ["django"]


def test_install_full_scope_takes_every_package_and_builds_every_sdist(work, monkeypatch):
    names = {"django": "4.2.1", "gunicorn": "20.0", "oldlib": "1.0"}
    row = {
        "repo_id": "7", "repo": "acme/web", "status": "LOCKED", "dependency_edges": True, "python": {"version": "3.12"},
        "packages": [{"distribution": name, "version": version, "hashes": [], "requires": []} for name, version in names.items()],
        "pair_checks": [{"distribution": "django", "installed_on_target": True}],
    }
    index = work.path("index.json")
    index.write_text('{"files": []}', encoding="utf-8")
    sdist = {"filename": "x-1.0.tar.gz", "artifact_sha256": "d" * 64, "url": "https://files.example/x", "upload_time": "2021-01-01T00:00:00Z"}
    built = []
    monkeypatch.setattr(step04c_install, "image_digest", lambda *a, **k: {"image": "img", "digest": "sha256:0", "python": "3.12"})
    monkeypatch.setattr(step04c_install, "capture_index", lambda raw, name: (index, {"status": 200}))
    monkeypatch.setattr(step04c_install, "choose_artifact", lambda *a: {"status": "SDIST_ONLY", "artifact": None, "sdist": sdist})
    monkeypatch.setattr(step04c_install, "build_sdist", lambda *a, **k: built.append(1) or {"status": "BUILD_FAILED"})

    def install(work, wheels, image, config, folder):
        (folder / "install.log").write_text("", encoding="utf-8")
        return {"inventory": None, "failed_wheels": [], "docker_returncode": 0, "install_status": "empty", "install_seconds": 0}

    monkeypatch.setattr(step04c_install, "docker_install", install)
    config = {"scope": "full", "build_sdists": "all", "glibc": [2, 36]}
    result = step04c_install.install_repo(work, None, row, config, run=True)
    assert result["scope"] == "FULL" and result["slice"] == ["django"]
    assert [item["distribution"] for item in result["packages"]] == sorted(names) and len(built) == 3
    sliced = step04c_install.install_repo(work, None, row | {"repo_id": "8"}, config | {"scope": "slice", "build_sdists": "slice"}, run=True)
    assert sliced["scope"] == "SLICE" and [item["distribution"] for item in sliced["packages"]] == ["django"] and len(built) == 4


def test_pins_prefer_python_with_wheels_for_vulnerable_releases():
    project = {"repo_id": "1", "repo": "acme/web", "commit_sha": HEAD, "cohort": "cve_discovery"}
    pairs = [{"cve_id": "CVE-W", "distribution": "Werkzeug", "version": "3.0.1", "file": "uv.lock"}]
    asked = []

    def wheel_ok(python, name, version, hashes):
        asked.append((python, name, version))
        return python == "3.11"

    plain = step04b_pins.pin_project(project, {"uv.lock": UV_LOCK}, pairs, PINS_CONFIG)
    assert plain["python"]["version"] == "3.12"
    row = step04b_pins.pin_project(project, {"uv.lock": UV_LOCK}, pairs, PINS_CONFIG, wheel_ok)
    # Every admitted version installs the pair; only 3.11 has a wheel for it.
    assert row["python"] == {"version": "3.11", "source": "wheels", "declared": ">=3.10"}
    assert ("3.11", "werkzeug", "3.0.1") in asked

    requirements = {"requirements.txt": b"aiohttp==3.7.3\n"}
    pairs = [{"cve_id": "CVE-A", "distribution": "aiohttp", "version": "3.7.3", "file": "requirements.txt"}]
    row = step04b_pins.pin_project(project, requirements, pairs, PINS_CONFIG, lambda python, *rest: python == "3.10")
    assert row["status"] == "RESOLVE_AT_CUTOFF" and row["python"]["version"] == "3.10" and row["python"]["source"] == "wheels"
    assert row["markers"]["python_version"] == "3.10"
    # The pair count still decides first: a version where the pin is inactive never wins on wheels.
    marked = {"requirements.txt": b"aiohttp==3.7.3; python_version >= '3.12'\n"}
    row = step04b_pins.pin_project(project, marked, pairs, PINS_CONFIG, lambda python, *rest: python == "3.10")
    assert row["python"]["version"] == "3.12" and row["pair_checks"][0]["status"] == "PINNED_FOR_RESOLUTION"


def test_install_builds_sdist_once_inside_the_image(work, monkeypatch, tmp_path):
    sdist_bytes = b"sdist"
    sha = hashlib.sha256(sdist_bytes).hexdigest()
    stored = tmp_path / "raw" / "demo-1.0.tar.gz"
    stored.parent.mkdir()
    stored.write_bytes(sdist_bytes)

    class Raw:
        def get(self, name, url):
            assert name == f"sdists/{sha}/demo-1.0.tar.gz"
            return stored, {"status": 200, "artifact": {"sha256": sha}}

    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        out = Path(next(item for item in command if item.endswith(":/out")).rsplit(":/out", 1)[0])
        (out / "dist").mkdir()
        (out / "dist" / "demo-1.0-py3-none-any.whl").write_bytes(b"wheel")
        return subprocess.CompletedProcess(command, 0, "built", "")

    monkeypatch.setattr(step04c_install.subprocess, "run", fake_run)
    work.path("install").mkdir(parents=True, exist_ok=True)
    sdist = {"filename": "demo-1.0.tar.gz", "artifact_sha256": sha, "url": "https://files.example/demo-1.0.tar.gz"}
    image = {"python": "3.12", "image": "img:3.12", "digest": "sha256:" + "0" * 64}
    config = {"docker_platform": "linux/amd64", "exclude_newer": "2026-12-01T00:00:00Z", "index_url": "https://pypi.org/simple"}
    priority = step04c_install.target_tags("3.12", [2, 36])
    built = step04c_install.build_sdist(work, Raw(), sdist, image, config, priority, run=True)
    assert built["status"] == "BUILT" and built["pure"] and built["artifact_sha256"] == hashlib.sha256(b"wheel").hexdigest()
    assert "--network" not in calls[0] and f"UV_EXCLUDE_NEWER={config['exclude_newer']}" in calls[0]
    again = step04c_install.build_sdist(work, Raw(), sdist, image, config, priority, run=False)
    assert again["replayed"] and len(calls) == 1

    def no_wheel(command, **kwargs):
        return subprocess.CompletedProcess(command, 1, "", "error: gcc not found")

    monkeypatch.setattr(step04c_install.subprocess, "run", no_wheel)
    failed = step04c_install.build_sdist(work, Raw(), sdist, image | {"python": "3.11"}, config, priority, run=True)
    assert failed["status"] == "BUILD_FAILED"


def test_install_retries_failed_build_with_era_requirements(work, monkeypatch, tmp_path):
    sdist_bytes = b"old sdist"
    sha = hashlib.sha256(sdist_bytes).hexdigest()
    stored = tmp_path / "raw" / "old-0.4.tar.gz"
    stored.parent.mkdir()
    stored.write_bytes(sdist_bytes)

    class Raw:
        def get(self, name, url):
            return stored, {"status": 200, "artifact": {"sha256": sha}}

    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        if "UV_EXCLUDE_NEWER=2026-12-01T00:00:00Z" in command:
            return subprocess.CompletedProcess(command, 2, "", "ImportError: cannot import name 'convert_path'")
        out = Path(next(item for item in command if item.endswith(":/out")).rsplit(":/out", 1)[0])
        (out / "dist").mkdir()
        (out / "dist" / "old-0.4-cp312-cp312-linux_x86_64.whl").write_bytes(b"wheel")
        return subprocess.CompletedProcess(command, 0, "built", "")

    monkeypatch.setattr(step04c_install.subprocess, "run", fake_run)
    work.path("install").mkdir(parents=True, exist_ok=True)
    sdist = {"filename": "old-0.4.tar.gz", "artifact_sha256": sha, "url": "https://files.example/old-0.4.tar.gz", "upload_time": "2021-07-12T10:00:00.5Z"}
    image = {"python": "3.12", "image": "img:3.12", "digest": "sha256:" + "0" * 64}
    config = {
        "docker_platform": "linux/amd64", "exclude_newer": "2026-12-01T00:00:00Z", "index_url": "https://pypi.org/simple",
        "build_retry": "era", "python_released": {"3.12": "2023-10-02T00:00:00Z"},
    }
    priority = step04c_install.target_tags("3.12", [2, 36])
    built = step04c_install.build_sdist(work, Raw(), sdist, image, config, priority, run=True)
    # The second attempt uses the later of the sdist upload and the Python release; linux_x86_64 from the image fits.
    assert "UV_EXCLUDE_NEWER=2023-10-02T00:00:00Z" in calls[1]
    assert built["status"] == "BUILT" and not built["pure"] and len(built["attempts"]) == 2
    assert built["attempts"][0]["returncode"] == 2 and built["exclude_newer"] == "2023-10-02T00:00:00Z"
    # Without the retry rule a failure is final; an sdist newer than the Python uses its own upload date.
    assert step04c_install.build_dates(sdist, "3.12", config | {"build_retry": None}) == ["2026-12-01T00:00:00Z"]
    assert step04c_install.build_dates(sdist, "3.8", config | {"python_released": {"3.8": "2019-10-14T00:00:00Z"}})[1] == "2021-07-12T10:00:00Z"
    # A built wheel for another interpreter does not fit.
    assert not step04c_install.built_wheel_fits("old-0.4-cp311-cp311-linux_x86_64.whl", priority)
    assert not step04c_install.built_wheel_fits("old-0.4-cp312-cp312-linux_aarch64.whl", priority)


def test_choose_artifact_accepts_tar_bz2_sdists():
    cutoff = step04c_install.utc("2026-12-01T00:00:00Z")
    entry = {
        "filename": "Twisted-20.3.0.tar.bz2", "hashes": {"sha256": "a" * 64}, "upload-time": "2020-03-13T00:00:00Z",
        "url": "https://files.example/Twisted-20.3.0.tar.bz2",
    }
    wheel = entry | {"filename": "Twisted-20.3.0-cp37-cp37m-manylinux1_x86_64.whl", "hashes": {"sha256": "b" * 64}}
    choice = step04c_install.choose_artifact([entry, wheel], "twisted", "20.3.0", step04c_install.target_tags("3.12", [2, 36]), cutoff, [])
    assert choice["status"] == "NO_COMPATIBLE_WHEEL" and choice["sdist"]["filename"] == "Twisted-20.3.0.tar.bz2"


def _wheel_bytes(name, version, module, code):
    data = io.BytesIO()
    with ZipFile(data, "w") as archive:
        archive.writestr(f"{module}.py", code)
        archive.writestr(f"{module}-{version}.dist-info/METADATA", f"Name: {name}\nVersion: {version}\n")
    return data.getvalue()


def test_profiles_from_installation_scan_entry_points_and_verify_wheels(work, monkeypatch):
    monkeypatch.setitem(work.config, "entrypoints", {"policy_revision": "2026-12-10", "types": ["main", "cli", "web", "mcp"]})
    monkeypatch.setitem(work.config, "install", {"glibc": [2, 36]})
    files = {
        "acme-app-abc/app.py": b"from flask import Flask\nfrom fixture_lib import api\napp = Flask(__name__)\n\n@app.route('/')\ndef index():\n    return api()\n",
        "acme-app-abc/tests/test_app.py": b"def test_index():\n    assert True\n",
        "acme-app-abc/README.md": b"acme",
    }
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        for name, body in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    archive = work.path("raw/github/screen/archives/7/c.tar.gz")
    archive.parent.mkdir(parents=True)
    archive.write_bytes(data.getvalue())
    wheel = _wheel_bytes("fixture-lib", "1.0", "fixture_lib", b"def api():\n    return 1\n")
    wheel_sha = hashlib.sha256(wheel).hexdigest()
    url = f"https://files.pythonhosted.org/packages/fixture_lib-1.0-py3-none-any.whl"
    stored(work, f"wheels/{wheel_sha}.whl", url, wheel)
    entry = {"filename": "fixture_lib-1.0-py3-none-any.whl", "hashes": {"sha256": wheel_sha}, "upload-time": "2025-01-01T00:00:00Z", "url": url}
    stored(work, "pypi/fixture-lib.json", "https://pypi.org/simple/fixture-lib/", {"files": [entry]}, accept=SIMPLE_ACCEPT)
    sdist_sha = "d" * 64
    built = _wheel_bytes("demo", "2.0", "demo", b"def run():\n    return 2\n")
    built_path = work.path(f"install/builds/{sdist_sha}-py3.12/demo-2.0-py3-none-any.whl")
    built_path.parent.mkdir(parents=True)
    built_path.write_bytes(built)
    built_sha = hashlib.sha256(built).hexdigest()
    sdist = {"filename": "demo-2.0.tar.gz", "hashes": {"sha256": sdist_sha}, "upload-time": "2024-01-01T00:00:00Z", "url": "https://files.pythonhosted.org/packages/demo-2.0.tar.gz"}
    stored(work, "pypi/demo.json", "https://pypi.org/simple/demo/", {"files": [sdist]}, accept=SIMPLE_ACCEPT)
    environment = {"image_digest": "sha256:" + "0" * 64, "python_version": "3.12.12", "python_abi": "cpython-312", "resolver": "lockfile", "sys_platform": "linux", "platform_machine": "x86_64", "wheel_tags": "cp312-manylinux_2_36_x86_64 (900 tags)"}
    installed = work.path("install/envs/7/installed.json")
    installed.parent.mkdir(parents=True)
    write_once(installed, json_bytes({
        "capture_method": "fixture",
        "environment": environment,
        "packages": [
            {"distribution": "fixture-lib", "version": "1.0", "artifact_sha256": wheel_sha},
            {"distribution": "demo", "version": "2.0", "artifact_sha256": built_sha, "built_from_sdist": sdist_sha, "wheel": work.ref(built_path)},
        ],
    }))
    project = {"repo_id": "7", "repo": "acme/app", "commit_sha": "c", "tree_sha": "t", "source_archive": work.ref(archive)}
    install = {"installed": work.ref(installed), "environment": environment, "scope": "SLICE", "status": "INSTALLED", "pair_checks": [{"cve_id": "CVE-1"}], "missing": []}
    raw = common.RawCapture(work, fetch=False)
    scope, packages = step04_profiles._install_scope(work, raw, project, install)
    assert scope["scope_status"] == "SCOPE_VERIFIED" and scope["application_prefix"] == "acme-app-abc"
    # Test functions are scanned but are not entry points.
    assert scope["entry_points"] == ["app.index"] and scope["root_files"] == {"app.index": ["app.py"]}
    assert [row["type"] for row in scope["entry_point_scan"]] == ["web"]
    rows = {row["distribution"]: row for row in scope["packages"]}
    assert rows["fixture-lib"]["status"] == "VERIFIED" and rows["fixture-lib"]["wheel"]["sha256"] == wheel_sha
    # A wheel built from an sdist keeps the sdist as its PyPI origin and the built wheel as its source.
    assert rows["demo"]["status"] == "VERIFIED" and rows["demo"]["artifact_sha256"] == sdist_sha
    assert rows["demo"]["wheel"]["sha256"] == built_sha and packages["demo"]["built_wheel_sha256"] == built_sha
    assert scope["pair_checks"] == [{"cve_id": "CVE-1"}] and scope["install_scope"] == "SLICE"
    # A platform the target does not accept is refused.
    musl = entry | {"filename": "fixture_lib-1.0-cp312-cp312-musllinux_1_1_x86_64.whl"}
    work.path("raw/pypi/fixture-lib.json").unlink()
    work.path("raw/pypi/fixture-lib.json.receipt.json").unlink()
    stored(work, "pypi/fixture-lib.json", "https://pypi.org/simple/fixture-lib/", {"files": [musl]}, accept=SIMPLE_ACCEPT)
    scope, _ = step04_profiles._install_scope(work, raw, project, install)
    assert {row["distribution"]: row["status"] for row in scope["packages"]}["fixture-lib"] == "ARTIFACT_PLATFORM_MISMATCH"


def test_install_counts_wheels_built_from_sdists(work):
    config = {"glibc": [2, 36]}
    row = {
        "repo_id": "7", "repo": "acme/auth", "cohort": "cve_discovery", "status": "LOCKED", "unsupported": [],
        "pair_checks": [
            {"cve_id": "CVE-1", "distribution": "django-allauth", "version": "65.0", "status": "ACTIVE", "installed_on_target": True},
            {"cve_id": "CVE-2", "distribution": "twisted", "version": "20.3.0", "status": "ACTIVE", "installed_on_target": True},
        ],
    }
    folder = work.path("install/envs/7")
    folder.mkdir(parents=True)
    (folder / "result.json").write_text("{}", encoding="utf-8")
    wheel_ref = {"path": "install/builds/x/django_allauth-65.0-py3-none-any.whl", "sha256": "b" * 64}
    result = {
        "python": "3.12",
        "image": {"image": "img:3.12", "digest": "sha256:" + "0" * 64},
        "scope": "SLICE",
        "environment_packages": 4,
        "slice": ["django-allauth", "twisted"],
        "resolution": None,
        "inventory": {},
        "packages": [
            {"distribution": "django-allauth", "version": "65.0", "status": "BUILT_FROM_SDIST", "build": "BUILT", "installed": True, "artifact_sha256": "b" * 64, "sdist": {"artifact_sha256": "c" * 64}, "wheel": wheel_ref},
            {"distribution": "twisted", "version": "20.3.0", "status": "NO_COMPATIBLE_WHEEL", "build": "BUILD_FAILED", "installed": False},
        ],
        "cost": {},
    }
    out = step04c_install.summarize(work, row, result, config)
    assert [check["environment"] for check in out["pair_checks"]] == ["COMPLETE", "ENV_INCOMPLETE"]
    assert out["missing"] == [{"distribution": "twisted", "version": "20.3.0", "reason": "NO_COMPATIBLE_WHEEL", "build": "BUILD_FAILED"}]
    installed = read_json(work.checked(out["installed"]))
    assert installed["packages"] == [{"distribution": "django-allauth", "version": "65.0", "artifact_sha256": "b" * 64, "built_from_sdist": "c" * 64, "wheel": wheel_ref}]


def _refused(status, headers=None):
    import requests

    response = requests.Response()
    response.status_code = status
    response.headers.update(headers or {})
    return requests.HTTPError(response=response)


def test_download_progress_prints_only_slow_downloads():
    import io

    ticks = iter([0, 5, 12, 20, 31])
    out = io.StringIO()
    progress = common.DownloadProgress(
        "https://files.example/p/torch-2.0-cp312-none-any.whl", str(40 * 1048576), clock=lambda: next(ticks), out=out
    )
    progress.update(1048576)
    progress.update(1048576)
    progress.update(1048576)
    progress.finish()
    lines = out.getvalue().splitlines()
    assert lines == [
        "Download torch-2.0-cp312-none-any.whl   2.0/40.0 MiB, 171 KiB/s, 12 s",
        "Download torch-2.0-cp312-none-any.whl   3.0/40.0 MiB, 99 KiB/s, 31 s, done",
    ]

    quick, out = iter([0, 1, 2]), io.StringIO()
    progress = common.DownloadProgress("https://x/a.whl", None, clock=lambda: next(quick), out=out)
    progress.update(10)
    progress.finish()
    assert out.getvalue() == ""


def test_github_retry_stops_without_token(monkeypatch):
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(common, "sleep", lambda seconds: pytest.fail("must not wait"))

    def call():
        raise _refused(403)

    with pytest.raises(EvidenceError, match="--env-file .env"):
        common.github_retry(call, "github/graphql/commit/x.json")


def test_github_retry_announces_waits(monkeypatch, capsys):
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    waits = []
    monkeypatch.setattr(common, "sleep", waits.append)
    answers = iter([_refused(429, {"Retry-After": "7"}), None])

    def call():
        error = next(answers)
        if error:
            raise error
        return "ok"

    assert common.github_retry(call, "github/graphql/commit/x.json") == "ok"
    assert waits == [7]
    assert "rate limited (HTTP 429) on github/graphql/commit/x.json; waiting 7 s, retry 1/5" in capsys.readouterr().err


def test_install_slice_keeps_paths_to_vulnerable_releases():
    packages = [
        {"distribution": "app-sdk", "version": "1", "requires": ["fastmcp", "numpy"]},
        {"distribution": "fastmcp", "version": "1", "requires": ["authlib", "httpx"]},
        {"distribution": "authlib", "version": "1", "requires": ["cryptography"]},
        {"distribution": "cryptography", "version": "1", "requires": []},
        {"distribution": "httpx", "version": "1", "requires": []},
        {"distribution": "numpy", "version": "1", "requires": []},
        {"distribution": "torch", "version": "1", "requires": ["numpy"]},
    ]
    assert step04c_install.dependency_slice(packages, {"authlib"}) == {"authlib", "fastmcp", "app-sdk"}
    assert step04c_install.dependency_slice(packages, {"absent"}) == set()


def test_install_full_sample_takes_dev_and_seeded_repos(work):
    rows = [{"repo_id": str(number), "cohort": "dev" if number < 2 else "cve_discovery"} for number in range(10)]
    chosen = step04c_install.full_sample(work, rows, {"full_sample_repos": 3})
    assert {"0", "1"} <= chosen and len(chosen) == 5
    assert chosen == step04c_install.full_sample(work, list(reversed(rows)), {"full_sample_repos": 3})


def test_pins_record_lock_dependency_edges():
    lock = {
        "package": [
            {"name": "app", "version": "0", "source": {"editable": "."}, "dependencies": [{"name": "fastmcp"}]},
            {"name": "fastmcp", "version": "1", "source": {"registry": "x"}, "dependencies": [{"name": "authlib"}, {"name": "pywin32", "marker": "sys_platform == 'win32'"}]},
            {"name": "authlib", "version": "2", "source": {"registry": "x"}},
        ]
    }
    env = step04b_pins.marker_environment("3.12", {"sys_platform": "linux", "platform_system": "Linux", "platform_machine": "x86_64", "os_name": "posix"})
    active, _, _ = step04b_pins.uv_active(lock, env)
    assert active["fastmcp"]["requires"] == ["authlib"] and active["authlib"]["requires"] == []


def test_pins_range_admits_any_patch_of_a_minor_version():
    assert step04b_pins.admits(">=3.13.2, <3.14", "3.13") is True
    assert step04b_pins.admits("==3.12.11", "3.12") is True
    assert step04b_pins.admits(">=3.14", "3.13") is False
    config = {"python_versions": ["3.12", "3.13", "3.14"], "default_python": "3.12"}
    assert step04b_pins.choose_python(None, ">=3.14.5, <3.15", config)["version"] == "3.14"


def test_source_metrics_defines_nested_functions_as_the_analyzers_name_them():
    source = (
        b"def create_app():\n"
        b"    if True:\n"
        b"        def index():\n"
        b"            def helper():\n"
        b"                pass\n"
        b"    class Local:\n"
        b"        def hidden(self):\n"
        b"            pass\n"
        b"class Factory:\n"
        b"    def build(self):\n"
        b"        def lookup():\n"
        b"            pass\n"
        b"if Factory:\n"
        b"    def callback():\n"
        b"        pass\n"
    )

    _, definitions = step04_profiles.source_metrics({"pkg/server.py": source}, 0)

    assert definitions["pkg/server.py"] == {
        "pkg.server.create_app", "pkg.server.create_app.index",
        "pkg.server.create_app.index.helper", "pkg.server.Factory",
        "pkg.server.Factory.build", "pkg.server.Factory.build.lookup",
        "pkg.server.callback",
    }


def test_unparsable_files_are_skipped_rather_than_failing_the_scope():
    size = {"ast_nodes": 10, "parse_failures": ["pkg/py2_only.py"]}
    scope = {
        "repo_id": "1", "scope_id": "s", "scope_status": "SCOPE_VERIFIED",
        "app_size": {"ast_nodes": 5, "parse_failures": ["scripts/old.py"]},
        "packages": [{"distribution": "pkg", "status": "VERIFIED", "size": size}],
    }
    assert [row["dimension"] for row in step05_calibrate.units(scope)] == ["app", "package", "environment"]
    status, data = step06_queries.eligibility(scope, {"app": 100, "package": 100, "environment": 100})
    assert status == "SCOPE_ELIGIBLE"
    assert data["parse_failures"] == {"app": 1, "package": {"pkg": 1}}


def test_size_caps_label_scopes_instead_of_excluding_them():
    size = {"ast_nodes": 500, "parse_failures": []}
    scope = {
        "repo_id": "1", "scope_id": "s", "scope_status": "SCOPE_VERIFIED",
        "app_size": {"ast_nodes": 5, "parse_failures": []},
        "packages": [{"distribution": "pkg", "status": "VERIFIED", "size": size}],
    }
    caps = {"app": 100, "package": 100, "environment": 100}
    status, data = step06_queries.eligibility(scope, caps)
    assert status == "SIZE_OUT_OF_SCOPE"
    assert data["size_class"] == "OVER_CALIBRATION"
    status, data = step06_queries.eligibility(scope, caps, "label")
    assert status == "SCOPE_ELIGIBLE"
    assert data["size_class"] == "OVER_CALIBRATION"
    assert data["exceeded"] == ["environment", "package:pkg"]
    status, data = step06_queries.eligibility(scope, caps | {"app": None}, "label")
    assert (status, data["size_class"]) == ("SCOPE_ELIGIBLE", "UNCALIBRATED")
    scope["scope_status"] = "NO_ENTRY_POINT"
    assert step06_queries.eligibility(scope, caps, "label")[0] == "NO_ENTRY_POINT"


def test_scanner_skips_entry_points_below_policy_excluded_directories(tmp_path):
    route = b"from flask import Flask\napp = Flask(__name__)\n\n@app.route('/')\ndef index():\n    return ''\n"
    files = {
        "acme-app-abc/app.py": route,
        "acme-app-abc/tests/integration/fake_server.py": route,
        "acme-app-abc/pkg/docs/demo.py": route,
        "acme-app-abc/scripts/tool.py": b"def main():\n    pass\n\nif __name__ == '__main__':\n    main()\n",
    }
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as archive:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            archive.addfile(info, io.BytesIO(content))
    path = tmp_path / "source.tar.gz"
    path.write_bytes(data.getvalue())
    types = ["main", "cli", "web", "mcp"]

    _, everything = step04_profiles.scan_entry_points(path, types)
    _, kept = step04_profiles.scan_entry_points(path, types, ["tests", "docs"])

    assert {row["file"] for row in everything} == {
        "app.py", "tests/integration/fake_server.py", "pkg/docs/demo.py", "scripts/tool.py",
    }
    assert {row["file"] for row in kept} == {"app.py", "scripts/tool.py"}


def test_vf_map_drops_upstream_layout_folders_and_skips_overload_stubs():
    code = (
        "from typing import overload\n"
        "class Git:\n"
        "    @overload\n    def execute(self, a: int) -> int: ...\n"
        "    @overload\n    def execute(self, a: str) -> str: ...\n"
        "    def execute(self, a):\n        return a\n"
        "    @property\n    def cookies(self):\n        return 1\n"
        "    @cookies.setter\n    def cookies(self, value):\n        pass\n"
    )
    wheel = _wheel_bytes("pkg", "1.0", "pkg", code)
    assert step06_vf_map.candidate_paths(
        {"file": "src/pkg.py", "qualified_name": "src.pkg.Git.execute"}, {"pkg.py"}
    ) == [("pkg.py", "pkg.Git.execute")]
    release = step06_vf_map.InstalledRelease(
        distribution="pkg", version="1.0", artifact_sha256="0" * 64, dependency_type="unknown"
    )
    mapped = step06_vf_map.map_release(wheel, release, [
        {"file": "src/pkg.py", "qualified_name": "src.pkg.Git.execute"},
        {"file": "pkg.py", "qualified_name": "pkg.Git.cookies"},
        {"file": "pkg.py", "qualified_name": "pkg.Git.missing"},
    ])
    assert mapped["found"] == [{"file": "pkg.py", "qualified_name": "pkg.Git.execute"}]
    assert [row["qualified_name"] for row in mapped["missing"]] == ["pkg.Git.cookies", "pkg.Git.missing"]
    assert mapped["outcome"] == "PARTIAL"


def test_study_pairs_and_per_repo_cap_in_query_sampling():
    profile = {"pair_checks": [
        {"cve_id": "CVE-1", "distribution": "Pkg_A", "status": "ACTIVE"},
        {"cve_id": "CVE-2", "distribution": "pkg-b", "status": "PINNED_FOR_RESOLUTION"},
        {"cve_id": "CVE-3", "distribution": "pkg-c", "status": "VERSION_DIFFERS"},
    ]}
    assert step06_queries.study_pairs(profile) == {("CVE-1", "pkg-a"), ("CVE-2", "pkg-b")}
    rows = [
        {"query_id": f"{index:064x}", "repo_id": repo, "dependency_type": "direct", "vf_anchors": [{}]}
        for index, repo in enumerate(["r1", "r1", "r1", "r2"])
    ]
    class Settings:
        seed = "seed"
        config = {"query_limit": 4, "queries": {"max_per_repo": 1}}
    sampled, quotas = step06_queries.stratified(Settings, rows)
    assert sorted(row["query_id"] for row in sampled) and len(sampled) == 2
    assert {rows[int(row["query_id"], 16)]["repo_id"] for row in sampled} == {"r1", "r2"}
    assert quotas == [{"stratum": ["direct", "single"], "population": 4, "sample": 2}]
    Settings.config = {"query_limit": 4}
    assert len(step06_queries.stratified(Settings, rows)[0]) == 4



def test_vf_review_sheet_rechecks_agent_targets_and_final_needs_a_reviewer(tmp_path):
    import csv

    wheel = tmp_path / "pkg-1.0-py3-none-any.whl"
    wheel.write_bytes(_wheel_bytes("pkg", "1.0", "pkg", "def vuln():\n    return 1\n"))
    rows = [
        {"cve_id": "CVE-1", "distribution": "pkg", "version": "1.0", "artifact_sha256": sha, "auto_outcome": "ALL"}
        for sha in ("a" * 64, "b" * 64)
    ]
    (tmp_path / "vf-bindings-draft.jsonl").write_text(
        "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
    )
    case = tmp_path / "cases" / "CVE-1__pkg"
    case.mkdir(parents=True)
    (case / "case.json").write_text(json.dumps({"distribution": "pkg", "releases": [
        {"version": "1.0", "artifact_sha256": row["artifact_sha256"], "wheel_path": str(wheel)} for row in rows
    ]}), encoding="utf-8")
    good = [{"file": "pkg.py", "qualified_name": "pkg.vuln"}]
    (case / "decisions.jsonl").write_text(
        json.dumps(rows[0] | {"decision": "CONFIRMED", "targets": good, "note": "n"}) + "\n"
        + json.dumps(rows[1] | {"decision": "REMAPPED", "targets": [{"file": "pkg.py", "qualified_name": "pkg.gone"}]}) + "\n",
        encoding="utf-8",
    )
    assert step06_vf_map.check_target(case, "1.0", "pkg.py", "pkg.vuln")["ok"] is False
    assert step06_vf_map.check_target(case, "1.0", "pkg.py", "pkg.vuln", "bbbb")["ok"] is True
    sheet = tmp_path / "sheet.csv"
    result = step06_vf_map.sheet(tmp_path, sheet)
    assert result["check_errors"] == 1
    table = list(csv.DictReader(sheet.open(encoding="utf-8")))
    assert [row["decision"] for row in table] == ["CONFIRMED", ""]
    with pytest.raises(ValueError, match="unreviewed"):
        step06_vf_map.final(tmp_path, sheet, tmp_path / "vf-bindings.jsonl")
    table[0]["reviewer"] = table[1]["reviewer"] = "r"
    table[1]["decision"], table[1]["targets"] = "ABSENT", "[]"
    with sheet.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=step06_vf_map.SHEET_FIELDS)
        writer.writeheader()
        writer.writerows(table)
    out = step06_vf_map.final(tmp_path, sheet, tmp_path / "vf-bindings.jsonl")
    assert out["decisions"] == {"CONFIRMED": 1, "ABSENT": 1}


def test_pyshare_walks_package_roots_as_used_apis(tmp_path):
    from experiments.reachability_pipeline import source_worker

    files = {
        "app/main.py": "def main():\n    return 1\n",
        "deps/pkg/__init__.py": "",
        "deps/pkg/views.py": "from pkg.core import parse\n\ndef handler(request):\n    return parse(request)\n",
        "deps/pkg/core.py": "def parse(data):\n    return data\n\ndef unused():\n    pass\n",
    }
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    options = {"max_depth": 25}
    without = source_worker.pyshare(tmp_path, {"main.main"}, {"pkg.core.parse"}, options)
    assert without["vf_hits"] == []
    result = source_worker.pyshare(
        tmp_path, {"main.main", "pkg.views.handler", "pkg.views.missing"}, {"pkg.core.parse"}, options,
        package_roots={"pkg.views.handler", "pkg.views.missing"},
    )
    assert result["vf_hits"] == ["pkg.core.parse"]
    assert set(result["matched_entry_points"]) == {"main.main", "pkg.views.handler"}
    assert result["paths"][0]["chain"][0] == "pkg.views.handler"


def test_agent_scope_reads_wheels_and_searches_whole_environment(tmp_path):
    def wheel(name, files):
        path = tmp_path / f"{name}.whl"
        with ZipFile(path, "w") as archive:
            for member, text in files.items():
                archive.writestr(member, text)
        return {"sha256": name, "path": path}

    server = wheel("a" * 64, {"server/run.py": "def run(app):\n    app.handle()\n", "tests/__init__.py": ""})
    plugin = wheel("b" * 64, {"plug-1.data/purelib/plug/core.py": "class Plug:\n    def handle(self):\n        return vf()\n\ndef vf():\n    # vf in a comment\n    return 'vf'\n", "tests/__init__.py": "x = 1\n", "plug/old.py": "print 'vf', vf\n"})
    folder = tmp_path / "out" / "scopes" / "s1"
    (folder / "app").mkdir(parents=True)
    (folder / "app" / "main.py").write_text("from server.run import run\nfrom plug.core import Plug\n\ndef main():\n    run(Plug())\n", encoding="utf-8")
    step07_agent._index_wheels([server, plugin], tmp_path / "out" / "store", folder, lambda ref: ref["path"])
    query = tmp_path / "out" / "queries" / "q1"
    query.mkdir(parents=True)
    (query / "query.json").write_text(json.dumps({
        "query_id": "q1", "scope_folder": "scopes/s1", "entry_points": [{"qualified_name": "main.main"}],
        "vfs": [{"vf_id": "v", "qualified_name": "plug.core.vf"}],
    }), encoding="utf-8")
    found = step07_agent.refs(query, "plug.core.vf")
    assert [(hit["file"], hit["line"], hit["in"]) for hit in found["references"]][0] == ("site/plug/core.py", 3, "plug.core.Plug.handle")
    assert step07_agent.refs(query, "main.run", "site/")["packages"] == {}
    assert step07_agent.show(query, "site/plug/core.py:2-3") == "2\t    def handle(self):\n3\t        return vf()"
    assert step07_agent.show(query, "site/tests/__init__.py") == ""  # the first wheel keeps a shared path
    assert step07_agent.grep(query, r"^\s+app\.\w+\(", "site/") == "site/server/run.py:2: app.handle()\n1 lines"
    decision = {
        "query_id": "q1", "decision": "REACHABLE", "target_vf_id": "v", "reason": "r",
        "path": ["main.main", "server.run.run", "plug.core.Plug.handle", "plug.core.vf"],
        "edges": [{"file": "app/main.py", "line": 5, "kind": "call"}, {"file": "site/server/run.py", "line": 2, "kind": "call"}, {"file": "site/plug/core.py", "line": 3, "kind": "call"}],
    }
    assert step07_agent.check_path(query, decision)["ok"]
    decision["edges"][1]["line"] = 1
    assert not step07_agent.check_path(query, decision)["ok"]
