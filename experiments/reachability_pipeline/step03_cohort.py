"""Freeze the benchmark cohorts from the completed GitHub Search EDA."""

from __future__ import annotations

from . import step02_eda
from .common import (
    EvidenceError,
    RawCapture,
    Workspace,
    json_bytes,
    parser,
    print_result,
    rank,
    read_json,
    write_once,
)
from .step01_cves import REVISION
from .step02_downstream import REPO_NAME, capture_source

COHORT = "github_search_eda"


def collect(work: Workspace, *, repo_limit: int, dev_limit: int, fetch: bool) -> dict:
    if repo_limit < 1 or dev_limit < 0:
        raise ValueError("main quota must be positive and development quota nonnegative")
    if work.path("downstream/manifest.json").is_file():
        if work.manifest("downstream").get("primary_cohort") != COHORT:
            raise EvidenceError("an activity cohort is already frozen in this workspace")
    if not work.path(f"{step02_eda.STAGE}/manifest.json").is_file():
        raise EvidenceError(
            "complete filtered GitHub Search screening before freezing a cohort"
        )

    screening = work.manifest(step02_eda.STAGE)
    discovery = work.stage_ref(step02_eda.DISCOVERY)
    eda_inputs = screening["inputs"]
    eda_plan = read_json(work.checked(eda_inputs["eda_protocol"]))
    if (
        eda_inputs["discovery"] != discovery
        or eda_inputs["cves"] != work.stage_ref("cves")
        or eda_plan["seed"] != work.seed
    ):
        raise EvidenceError("EDA screening does not match the frozen inputs or seed")
    work.checked(screening["outputs"]["report.json"])
    inputs = {"discovery": discovery, "screening": work.stage_ref(step02_eda.STAGE)}

    eligible = [
        row
        for row in work.rows(step02_eda.STAGE, "repo_screening.jsonl")
        if row["status"] == "ELIGIBLE_PROJECT"
    ]
    if len({row["repo_id"] for row in eligible}) != len(eligible):
        raise EvidenceError("duplicate repository ID in EDA screening")
    for row in eligible:
        if (
            not row["repo_id"].isdecimal()
            or not REPO_NAME.fullmatch(row["repo"])
            or not REVISION.fullmatch(row["commit_sha"])
            or not REVISION.fullmatch(row["tree_sha"])
        ):
            raise EvidenceError(
                f"invalid repository or SHA in EDA screening: {row['repo_id']}"
            )

    ordered = sorted(eligible, key=lambda row: rank(work.seed, "repo", row["repo_id"]))
    main = ordered[:repo_limit]
    development = sorted(
        ordered[repo_limit:], key=lambda row: rank(work.seed, "dev", row["repo_id"])
    )[:dev_limit]
    groups = ((COHORT, "repo", main), ("dev", "dev", development))
    selected = [
        row
        | {
            "cohort": cohort,
            "sample_rank": position,
            "rank_hash": rank(work.seed, namespace, row["repo_id"])[0],
        }
        for cohort, namespace, group in groups
        for position, row in enumerate(group, start=1)
    ]
    project_fields = (
        "repo_id",
        "repo",
        "commit_sha",
        "tree_sha",
        "cohort",
        "sample_rank",
        "rank_hash",
    )
    plan = {
        "seed": work.seed,
        "primary_cohort": COHORT,
        "repo_limit": repo_limit,
        "dev_limit": dev_limit,
        "eligible_repos": len(eligible),
        "inputs": inputs,
        "projects": [{key: row[key] for key in project_fields} for row in selected],
    }
    # Pin the membership and SHAs before fetching any source for a retryable capture.
    plan_path = work.path("downstream/selection_plan.json")
    write_once(plan_path, json_bytes(plan))

    raw = RawCapture(work, fetch)
    projects = [capture_source(raw, row, cache=step02_eda.CACHE) for row in selected]
    manifest = work.seal(
        "downstream",
        {"projects.jsonl": projects},
        inputs=inputs | {"selection_plan": work.ref(plan_path)},
        primary_cohort=COHORT,
        seed=work.seed,
        repo_limit=repo_limit,
        dev_limit=dev_limit,
        eligible_repos=len(eligible),
        main_selected=len(main),
        development_selected=len(development),
        source_archives=sum(row["source_archive"] is not None for row in projects),
    )
    step02_eda.stage_digest(work, "downstream")
    return manifest


def main() -> None:
    arg = parser(__doc__, network=True)
    arg.add_argument("--repo-limit", type=int, required=True, help="Main cohort quota")
    arg.add_argument(
        "--dev-limit", type=int, required=True, help="Development cohort quota"
    )
    args = arg.parse_args()
    if not (args.work / "protocol.json").is_file():
        arg.error("workspace has no locked protocol")
    try:
        manifest = collect(
            Workspace(args.work, args.protocol),
            repo_limit=args.repo_limit,
            dev_limit=args.dev_limit,
            fetch=args.fetch,
        )
    except (ValueError, FileNotFoundError) as error:
        arg.error(str(error))
    print_result(manifest)


if __name__ == "__main__":
    main()
