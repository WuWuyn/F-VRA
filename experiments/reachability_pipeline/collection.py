"""Run either CVE collection or downstream collection in one workspace."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from . import step01_cves, step02_downstream
from .common import (
    RawCapture,
    Workspace,
    checked,
    json_bytes,
    jsonl,
    read_json,
    utc,
    write_once,
)

REPO = Path(__file__).resolve().parents[2]
OUTPUT_ROOT = REPO / "artifacts" / "pipeline_runs"
DEFAULT_WORK = OUTPUT_ROOT / "reachability"
PILOT = OUTPUT_ROOT / "cve-downstream-live-pilot-2026-12-07"
DEFAULT_PROTOCOL = Path(__file__).with_name("collection_protocol.json")
CUTOFF = "2026-12-01T00:00:00Z"
ADVISORY_REVISION = "83a1ca29507ef72e55ee5737b30ee5e177e02229"
CVE_REVISION = "cb2a395e06599a302b0e577d6916e470578cf2f8"
REVIEWED_ARCHIVE = "raw/seed/reviewed.zip"
CVE_ARCHIVE = "raw/upstream/cve-list-full.zip"


def download_archive(
    work: Workspace, relative_path: str, repository: str, revision: str, fetch: bool
) -> tuple:
    raw = RawCapture(work, fetch)
    url = f"https://codeload.github.com/{repository}/zip/{revision}"
    path, receipt = raw.get(relative_path.removeprefix("raw/"), url)
    if receipt["status"] != 200:
        raise ValueError(
            f"could not obtain {repository} ZIP at {revision} (HTTP {receipt['status']})"
        )
    return path, raw.evidence(path)


def reviewed_archive(work: Workspace, supplied: Path | None, fetch: bool) -> dict:
    if supplied:
        return work.import_file(supplied, REVIEWED_ARCHIVE)
    cached = work.path(REVIEWED_ARCHIVE)
    if cached.is_file():
        return work.ref(cached)

    snapshots = PILOT / "inputs/source-snapshots.json"
    if snapshots.is_file():
        frozen = read_json(snapshots)["advisory_database"]
        if (
            frozen["commit"] == ADVISORY_REVISION
            and (PILOT / frozen["snapshot"]["path"]).is_file()
        ):
            archive = checked(PILOT, frozen["snapshot"])
            return work.import_file(
                archive, REVIEWED_ARCHIVE, frozen["snapshot"]["sha256"]
            )

    archive, _ = download_archive(
        work,
        "raw/upstream/advisory-database.zip",
        "github/advisory-database",
        ADVISORY_REVISION,
        fetch,
    )
    return work.ref(archive)


def check_full_cve_archive(path: Path) -> None:
    """Require the pinned codeload layout so a pilot CVE subset cannot stand in for it."""
    expected_root = f"cvelistV5-{CVE_REVISION}/cves/"
    try:
        with ZipFile(path) as archive:
            if (
                archive.comment != CVE_REVISION.encode("ascii")
                or expected_root not in archive.namelist()
            ):
                raise ValueError(
                    f"expected the complete CVE List codeload ZIP for {CVE_REVISION}: {path}"
                )
    except BadZipFile as error:
        raise ValueError(f"CVE List ZIP is incomplete or unreadable: {path}") from error


def full_cve_archive(work: Workspace, supplied: Path | None, fetch: bool) -> tuple:
    cached = work.path(CVE_ARCHIVE)
    if supplied:
        check_full_cve_archive(supplied)
        work.import_file(supplied, CVE_ARCHIVE)
    if (
        not cached.is_file()
        or cached.with_name(cached.name + ".receipt.json").is_file()
    ):
        if not cached.is_file() and fetch:
            print("Step 1   Downloading the pinned full CVE List ZIP", flush=True)
        cached, receipt = download_archive(
            work, CVE_ARCHIVE, "CVEProject/cvelistV5", CVE_REVISION, fetch
        )
    else:
        receipt = None
    check_full_cve_archive(cached)
    return work.ref(cached), receipt


def reuse_pilot_downstream(work: Workspace) -> None:
    """Reuse already captured public responses for the same observation file."""
    expected_hour = (
        "opendigger/2026-11-30-23.json.gz",
        "https://gharchive.open-digger.cn/2026-11-30-23.json.gz",
    )
    if list(step02_downstream.archives(work)) != [expected_hour]:
        return

    pilot = PILOT / "opendigger-nov-window"
    if pilot.resolve() == work.root:
        return
    for subdirectory in ("opendigger", "github"):
        for source in sorted((pilot / "raw" / subdirectory).rglob("*.receipt.json")):
            evidence = read_json(source)["artifact"]
            relative_path = evidence["path"]
            receipt_path = source.relative_to(pilot).as_posix()
            if work.path(receipt_path).exists():
                continue
            body = checked(pilot, evidence)
            work.import_file(body, relative_path, evidence["sha256"])
            work.import_file(source, receipt_path)


def pypi_progress(done: int, total: int, package: str) -> None:
    if done == 1 or done % 25 == 0 or done == total:
        print(f"Step 1   PyPI index {done}/{total}   {package}", flush=True)


def run_step1(work: Workspace, args: argparse.Namespace) -> dict:
    if work.cutoff != utc(CUTOFF):
        raise ValueError(f"the bundled advisory and CVE pins use the {CUTOFF} cutoff")
    print(f"Step 1   Full CVE-to-VF seed   Workspace {work.root}", flush=True)
    advisory = reviewed_archive(work, args.advisory_archive, not args.offline)
    cve, receipt = full_cve_archive(work, args.cve_archive, not args.offline)
    seed = work.import_file(
        REPO / "data/pyshare_cve_vf_benchmark.jsonl", "raw/seed/cve-to-vf.jsonl"
    )
    print(
        "Step 1   Matching reviewed advisories and recording the PyPI indexes",
        flush=True,
    )
    result = step01_cves.collect(
        work,
        seed_ref=seed,
        advisory_ref=advisory,
        advisory_revision=ADVISORY_REVISION,
        cve_ref=cve,
        fetch=not args.offline,
        cve_provenance={
            "revision": CVE_REVISION,
            "url": f"https://codeload.github.com/CVEProject/cvelistV5/zip/{CVE_REVISION}",
            "receipt": receipt,
        },
        index_progress=pypi_progress,
    )
    scope = work.rows("cves", "cve_scope.jsonl")
    return {
        "stage": "cves",
        "seed_rows": sum(1 for _ in jsonl(work.checked(seed))),
        "pairs_after_cve_filter": result["cve_package_pairs"],
        "pairs_with_reviewed_pypi_claim": sum(bool(row["claims"]) for row in scope),
        "pairs_with_supported_ranges": sum(
            any(claim["status"] == "SUPPORTED" for claim in row["claims"])
            for row in scope
        ),
        "affected_pypi_file_rows": result["affected_files"],
    }


def run_step2(work: Workspace, args: argparse.Namespace) -> dict:
    if work.path("downstream/selection_plan.json").is_file():
        raise ValueError("use a separate workspace for an activity cohort")
    completed = work.path("downstream/manifest.json")
    if completed.is_file():
        previous = work.manifest("downstream")
        if previous["screen_limit"] != args.screen_limit or previous["dev_limit"]:
            raise ValueError(
                "the downstream screen limit is already frozen; choose a new WorkDir to change it"
            )
    print(
        f"Step 2   Downstream frame from public push events   Workspace {work.root}",
        flush=True,
    )
    reuse_pilot_downstream(work)
    result = step02_downstream.collect(
        work, fetch=not args.offline, screen_limit=args.screen_limit, dev_limit=0
    )
    return {
        "stage": "downstream",
        "candidate_repos": result["repo_frame_size"],
        "screened_repos": len(work.rows("downstream", "repo_screening.jsonl")),
        "selected_repos": result["activity_selected"],
        "source_archives": sum(
            bool(row["source_archive"])
            for row in work.rows("downstream", "projects.jsonl")
        ),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--step", required=True, type=int, choices=(1, 2))
    parser.add_argument("--work", type=Path, default=DEFAULT_WORK)
    parser.add_argument("--protocol", type=Path)
    parser.add_argument("--advisory-archive", type=Path)
    parser.add_argument("--cve-archive", type=Path)
    parser.add_argument("--screen-limit", type=int, default=15)
    parser.add_argument("--offline", action="store_true")
    args = parser.parse_args()
    protocol = args.protocol
    if protocol is None and not (args.work / "protocol.json").is_file():
        protocol = DEFAULT_PROTOCOL
    work = Workspace(args.work, protocol)
    summary = run_step1(work, args) if args.step == 1 else run_step2(work, args)
    manifest = work.path(f"{summary['stage']}/manifest.json")
    sha256 = work.ref(manifest)["sha256"]
    write_once(
        manifest.with_suffix(".sha256"), f"{sha256}  manifest.json\n".encode("ascii")
    )
    report = summary | {
        "manifest": manifest.relative_to(work.root).as_posix(),
        "sha256": sha256,
    }
    write_once(manifest.with_name("collection-summary.json"), json_bytes(report))
    print(json.dumps(report | {"workspace": str(work.root)}, indent=2))


if __name__ == "__main__":
    main()
