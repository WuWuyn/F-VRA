"""Step 6: join verified exposures, bind release VFs, and sample frozen queries."""

from __future__ import annotations

from collections import Counter, defaultdict
from fractions import Fraction
from itertools import combinations
from pathlib import Path
from urllib.parse import urlsplit
from zipfile import BadZipFile

from packaging.utils import canonicalize_name
from packaging.version import Version

from pyshare.evaluation.reachability_dataset import (
    InstalledRelease,
    Target,
    _release_anchors,
)

from .common import Workspace, digest, jsonl, parser, print_result, rank, read_json
from .step01_cves import assess_version
from .step04_profiles import freeze_ref
from .step05_calibrate import DIMENSIONS, scope_descriptor


INCOMPATIBLE_ARTIFACT = {"ARTIFACT_PYTHON_MISMATCH", "ARTIFACT_PLATFORM_MISMATCH"}
# Pair checks of Step 4.2 that count toward RQ1: the target installs the locked affected release.
STUDY_PAIR_CHECKS = {"ACTIVE", "PINNED_FOR_RESOLUTION"}
BINDING_DECISIONS = {"CONFIRMED", "REMAPPED", "ABSENT"}


def study_pairs(profile: dict) -> set[tuple[str, str]]:
    """(CVE, distribution) pairs that Step 3c confirmed and the target installs."""
    return {
        (check["cve_id"], canonicalize_name(check["distribution"]))
        for check in profile.get("pair_checks", [])
        if check["status"] in STUDY_PAIR_CHECKS
    }


def pair_dependencies(work: Workspace) -> dict:
    """Direct or transitive, per (CVE, repo), from the Step 3c lockfile graph."""
    return {
        (row["cve_id"], str(row["repo_id"])): row["dependency"]
        for row in work.rows("lockfiles", "pairs.jsonl")
        if row["status"] == "PASS"
    }


def exposure_levels(confirmed: int, audit: list[dict]) -> dict:
    """Nested exposure denominators: every confirmed row is also an artifact
    and a lock match, so each level counts the stricter ones as well."""
    counts = Counter(row["status"] for row in audit)
    artifact = confirmed + counts["ARTIFACT_MATCH"]
    return {
        "EXPOSURE_CONFIRMED": confirmed,
        "ARTIFACT_MATCH": artifact,
        "LOCK_MATCH": artifact
        + counts["LOCK_MATCH"]
        + counts["ARTIFACT_ORIGIN_UNVERIFIED"],
    }


def _key(row: dict) -> tuple:
    return (
        row["cve_id"],
        canonicalize_name(row["distribution"], validate=True),
        Version(row["version"]),
        row["artifact_sha256"],
    )


def _bindings(
    work: Workspace, source: Path | None, releases: dict
) -> tuple[dict, dict | None]:
    bindings = {}
    if source is None:
        return bindings, None
    original = work.import_file(source, "raw/seed/vf-bindings.jsonl")
    for row in jsonl(work.checked(original)):
        key = _key(row)
        if key in bindings or key not in releases or not row["reviewer"]:
            raise ValueError("VF binding must identify one reviewed affected artifact")
        evidence = freeze_ref(work, source.resolve().parent, row["evidence"])
        targets = tuple(
            Target(
                file=target["file"],
                qualified_name=target["qualified_name"],
                provenance=f"{row['reviewer']}:{evidence['sha256']}",
            )
            for target in row["targets"]
        )
        # A reviewer can record that no VF of the CVE exists in this release (not renamed,
        # absent): the question has no answer there, so the pair leaves the query set.
        decision = row.get("decision", "CONFIRMED")
        if decision not in BINDING_DECISIONS:
            raise ValueError(f"unknown VF binding decision: {decision}")
        absent = decision == "ABSENT"
        if len({target.qualified_name for target in targets}) != len(targets) or (
            row["complete"] and not targets and not absent
        ) or (absent and (targets or not row["complete"])):
            raise ValueError("expected a distinct set of verified VF symbols")
        bindings[key] = {
            "targets": targets,
            "complete": row["complete"],
            "decision": decision,
            "evidence": evidence,
        }
    return bindings, original


def eligibility(
    scope: dict, thresholds: dict, size_caps: str = "exclude"
) -> tuple[str, dict]:
    """Scope status and sizes. ``size_caps`` is ``exclude`` (workspaces up to v14) or ``label``.

    Under ``label`` the calibrated caps only set ``size_class``: a scope above them stays
    eligible, because a reviewer can still label it and a backend that runs out of budget
    abstains. Only scopes that cannot be measured at all are dropped.
    """
    packages = scope["packages"]
    ast = {
        "app": scope["app_size"]["ast_nodes"],
        "package": {
            row["distribution"]: row["size"]["ast_nodes"]
            for row in packages
            if row.get("size")
        },
    }
    ast["environment"] = ast["app"] + sum(ast["package"].values())
    exceeded = [
        name
        for name in ("app", "environment")
        if thresholds[name] is not None and ast[name] > thresholds[name]
    ]
    if thresholds["package"] is not None:
        exceeded.extend(
            f"package:{name}"
            for name, count in ast["package"].items()
            if count > thresholds["package"]
        )
    # Unparsable files are skipped rather than failing the scope: Python cannot import them, so
    # they lie on no call path. A VF inside one fails its binding as VF_VERIFICATION_FAILED.
    parse_failures = {
        "app": len(scope["app_size"]["parse_failures"]),
        "package": {
            row["distribution"]: len(row["size"]["parse_failures"])
            for row in packages
            if row.get("size") and row["size"]["parse_failures"]
        },
    }
    if any(thresholds[dimension] is None for dimension in DIMENSIONS):
        size_class = "UNCALIBRATED"
    else:
        size_class = "OVER_CALIBRATION" if exceeded else "WITHIN_CALIBRATION"
    data = ast | {
        "exceeded": exceeded,
        "size_class": size_class,
        "parse_failures": parse_failures,
    }
    if scope["scope_status"] != "SCOPE_VERIFIED":
        return scope["scope_status"], data
    if len(ast["package"]) != len(packages):
        return "DEPENDENCY_SOURCE_INCOMPLETE", data
    if size_caps == "label":
        return "SCOPE_ELIGIBLE", data
    if size_class == "UNCALIBRATED":
        return "SIZE_UNCALIBRATED", data
    if exceeded:
        return "SIZE_OUT_OF_SCOPE", data
    return "SCOPE_ELIGIBLE", data


def stratified(work: Workspace, rows: list[dict]) -> tuple[list, list]:
    groups = defaultdict(list)
    for row in rows:
        stratum = (
            row["dependency_type"],
            "single" if len(row["vf_anchors"]) == 1 else "multiple",
        )
        groups[stratum].append(row)
    budget = min(work.config["query_limit"], len(rows))
    counts = {key: len(group) for key, group in groups.items()}
    quota = {key: 0 for key in counts}
    for _ in range(2):
        for key in sorted(counts):
            if sum(quota.values()) < budget and quota[key] < counts[key]:
                quota[key] += 1
    remaining = budget - sum(quota.values())
    available = {key: counts[key] - quota[key] for key in quota}
    if remaining:
        shares = {
            key: Fraction(remaining * count, sum(available.values()))
            for key, count in available.items()
        }
        whole = {key: int(value) for key, value in shares.items()}
        extra = remaining - sum(whole.values())
        winners = sorted(available, key=lambda key: (-(shares[key] - whole[key]), key))[
            :extra
        ]
        quota = {key: quota[key] + whole[key] + (key in winners) for key in quota}
    # queries.max_per_repo (decision D3, after the pilot) caps queries from one repository
    # across strata; a stratum then takes the next query by rank, and may fall short.
    cap = work.config.get("queries", {}).get("max_per_repo")
    per_repo = Counter()
    selected, quotas = [], []
    for key in sorted(counts):
        ordered = sorted(
            groups[key], key=lambda row: rank(work.seed, "query", row["query_id"])
        )
        taken = []
        for row in ordered:
            if len(taken) == quota[key]:
                break
            if cap is not None and per_repo[row["repo_id"]] >= cap:
                continue
            per_repo[row["repo_id"]] += 1
            taken.append(row)
        quotas.append(
            {"stratum": list(key), "population": counts[key], "sample": len(taken)}
        )
        for index, row in enumerate(taken, start=1):
            selected.append(
                {
                    "query_id": row["query_id"],
                    "stratum": list(key),
                    "rank": index,
                    "weight_numerator": counts[key],
                    "weight_denominator": len(taken),
                    "rank_hash": rank(work.seed, "query", row["query_id"])[0],
                }
            )
    return sorted(selected, key=lambda row: (row["rank_hash"], row["query_id"])), quotas


def share_keys(scope: dict, analysis: dict, engine: dict) -> dict:
    environment = scope["environment"]
    return {
        package["distribution"]: digest(
            (
                package["distribution"],
                package["version"],
                package["artifact_sha256"],
                package["wheel"]["sha256"],
                environment["python_abi"],
                environment["sys_platform"],
                environment["platform_machine"],
                environment["wheel_tags"],
                analysis,
                engine["pyshare_sha256"],
                engine["python"],
            )
        )
        for package in scope["packages"]
        if package["status"] == "VERIFIED"
    }


def sharing(
    work: Workspace,
    scopes: list,
    scope_statuses: dict,
    queries: list,
    sample: list,
    engine: dict,
) -> tuple:
    artifacts = {}
    packages = defaultdict(lambda: defaultdict(set))
    capture_names = defaultdict(set)
    keys_by_scope = {}
    sample_ids = {row["query_id"] for row in sample}
    sampled_scopes = {
        row["scope_id"] for row in queries if row["query_id"] in sample_ids
    }
    for scope in scopes:
        scope_id, repo_id = scope["scope_id"], scope["repo_id"]
        keys_by_scope[scope_id] = keys = share_keys(
            scope, work.config["analysis"], engine
        )
        for package in scope["packages"]:
            name = package["distribution"]
            capture_names[name].add(repo_id)
            if key := keys.get(name):
                artifacts[key] = {
                    "distribution": name,
                    "version": package["version"],
                    "artifact_sha256": package["artifact_sha256"],
                }
                packages[key]["captured"].add(repo_id)
                if scope_statuses[scope_id] == "SCOPE_ELIGIBLE":
                    packages[key]["eligible"].add(repo_id)
                if scope_id in sampled_scopes:
                    packages[key]["sampled"].add(repo_id)
    inventory = []
    for key, scopes_by_stage in sorted(packages.items()):
        inventory.append(
            artifacts[key]
            | {
                "analysis_key": key,
                "repo_counts": {
                    stage: len(scopes_by_stage[stage])
                    for stage in ("captured", "eligible", "sampled")
                },
                "captured_repos": sorted(scopes_by_stage["captured"]),
                "potential_duplicate_builds": max(
                    0, len(scopes_by_stage["eligible"]) - 1
                ),
            }
        )
    names = [
        {"distribution": name, "captured_repo_count": len(repos)}
        for name, repos in sorted(capture_names.items())
    ]
    possible = defaultdict(lambda: defaultdict(list))
    for query in queries:
        if query["status"] == "READY_FOR_REVIEW":
            for key in keys_by_scope[query["scope_id"]].values():
                possible[key][query["repo_id"]].append(query["query_id"])
    reuse = []
    for key, repos in sorted(possible.items()):
        if len(repos) >= 2:
            selected = sorted(
                repos, key=lambda repo: rank(work.seed, "reuse-repo", repo)
            )[:2]
            reuse.append(
                {
                    "analysis_key": key,
                    "repo_ids": selected,
                    "query_ids": [
                        min(
                            repos[repo],
                            key=lambda query: rank(work.seed, "query", query),
                        )
                        for repo in selected
                    ],
                }
            )
    return names, inventory, reuse, keys_by_scope


def _upstream(repo: str, source: str | None) -> bool:
    if not source:
        return False
    url = urlsplit(source)
    return (
        url.hostname == "github.com"
        and url.path.strip("/").removesuffix(".git").lower() == repo.lower()
    )


def collect(
    work: Workspace, bindings_file: Path | None, *, preview: bool = False
) -> dict:
    profiles_manifest = work.manifest("profiles")
    downstream = work.manifest("downstream")
    if profiles_manifest["inputs"]["downstream"] != work.stage_ref("downstream"):
        raise ValueError("runtime profiles belong to a different downstream cohort")
    primary_cohort = downstream.get("primary_cohort", "activity")
    releases = {_key(row): row for row in work.rows("cves", "affected_releases.jsonl")}
    scope = work.rows("cves", "cve_scope.jsonl")
    profiles = [
        row
        for row in work.rows("profiles", "runtime_profiles.jsonl")
        if "dev" not in row["cohorts"]
    ]
    by_name = defaultdict(list)
    for row in scope:
        by_name[row["distribution"]].append(row)
    upstreams = defaultdict(set)
    suggestions = defaultdict(list)
    for row in work.rows("cves", "vf_candidates.jsonl"):
        pair = row["cve_id"], row["distribution"]
        if row["upstream_repo"]:
            upstreams[pair].add(row["upstream_repo"])
        suggestions[pair].append(row)
    calibration = work.manifest("calibration")
    if calibration["inputs"]["profiles"] != work.stage_ref("profiles"):
        raise ValueError("calibration belongs to a different profile capture")
    limits = read_json(work.checked(calibration["outputs"]["limits.json"]))
    settings = work.config.get("queries", {})
    size_caps = settings.get("size_caps", "exclude")
    if size_caps not in {"exclude", "label"}:
        raise ValueError(f"unknown queries.size_caps: {size_caps}")
    # exposures (workspaces up to v15): every frozen CVE whose affected release a scope
    # installs. study_pairs: only the (CVE, repo) pairs of Step 3c; other exposures are
    # audited as OUTSIDE_STUDY_PAIRS, and the stratum takes direct or transitive from 3c.
    universe = settings.get("universe", "exposures")
    if universe not in {"exposures", "study_pairs"}:
        raise ValueError(f"unknown queries.universe: {universe}")
    dependencies = pair_dependencies(work) if universe == "study_pairs" else {}
    bindings, original = _bindings(work, bindings_file, releases)
    exposures, queries, binding_queue, audit, size_rows = [], [], {}, [], []
    measured = {}
    scope_states = {}
    captured = {(profile["repo_id"], profile["commit_sha"]) for profile in profiles}
    for lock in work.rows("profiles", "active_locks.jsonl"):
        if (
            "dev" in lock["cohorts"]
            or (lock["repo_id"], lock["commit_sha"]) in captured
        ):
            continue
        context = {name: value for name, value in lock.items() if name != "packages"}
        for package in lock["packages"]:
            for claim in by_name[package["distribution"]]:
                row = context | package | {"cve_id": claim["cve_id"]}
                if _key(row) in releases:
                    audit.append(row | {"status": "LOCK_MATCH"})
    for profile in profiles:
        scope_id = profile["scope_id"]
        scope_status, sizes = eligibility(profile, limits["ast"], size_caps)
        studied = study_pairs(profile)
        scope_states[scope_id] = scope_status
        size_rows.append(
            {
                "scope_id": scope_id,
                "repo_id": profile["repo_id"],
                "status": scope_status,
                **sizes,
            }
        )
        for package in profile["packages"]:
            name, version = package["distribution"], package["version"]
            for claim in by_name[name]:
                cve = claim["cve_id"]
                row = {
                    "cve_id": cve,
                    "distribution": name,
                    "version": version,
                    "repo_id": profile["repo_id"],
                    "repo": profile["repo"],
                    "commit_sha": profile["commit_sha"],
                    "env_id": profile["env_id"],
                    "scope_id": scope_id,
                    "cohorts": profile["cohorts"],
                    "size_class": sizes["size_class"],
                    "artifact_sha256": package["artifact_sha256"],
                    "dependency_type": package["dependency_type"],
                }
                key = _key(row)
                if any(
                    _upstream(profile["repo"], source)
                    for source in upstreams[cve, name]
                ):
                    audit.append(row | {"status": "UPSTREAM_SELF_MATCH"})
                    continue
                if universe == "study_pairs":
                    if (cve, canonicalize_name(name)) not in studied:
                        # Only an installed affected release is an exposure worth counting.
                        if key in releases:
                            audit.append(row | {"status": "OUTSIDE_STUDY_PAIRS"})
                        continue
                    row["dependency_type"] = dependencies.get(
                        (cve, str(profile["repo_id"])), "unknown"
                    )
                if key in releases and package["status"] in INCOMPATIBLE_ARTIFACT:
                    audit.append(
                        row | {"status": "ARTIFACT_MATCH", "reason": package["status"]}
                    )
                    continue
                if key not in releases or "artifact" not in package:
                    status, _ = assess_version(claim["claims"], Version(version))
                    audit.append(
                        row
                        | {
                            "status": "ARTIFACT_ORIGIN_UNVERIFIED"
                            if status == "AFFECTED"
                            else status
                        }
                    )
                    continue
                anchors = []
                status = "VF_BINDING_MISSING"
                if package.get("wheel"):
                    binding = bindings.get(key)
                    if binding and binding["decision"] == "ABSENT":
                        status = "VF_ABSENT_IN_RELEASE"
                    elif binding and binding["complete"]:
                        cache_key = key, package["wheel"]["sha256"]
                        if cache_key not in measured:
                            installed = InstalledRelease(
                                distribution=name,
                                version=version,
                                artifact_sha256=package["artifact_sha256"],
                                dependency_type=package["dependency_type"],
                            )
                            wheel = work.checked(package["wheel"])
                            try:
                                measured[cache_key] = (
                                    _release_anchors(
                                        wheel.read_bytes(),
                                        installed,
                                        binding["targets"],
                                    ),
                                    "VF_BOUND",
                                )
                            except (
                                BadZipFile,
                                LookupError,
                                SyntaxError,
                                UnicodeError,
                                ValueError,
                            ):
                                measured[cache_key] = ([], "VF_VERIFICATION_FAILED")
                        anchors, status = measured[cache_key]
                    elif binding:
                        status = "VF_SET_PARTIAL"
                    if status not in {"VF_BOUND", "VF_ABSENT_IN_RELEASE"}:
                        binding_queue.setdefault(
                            key,
                            {
                                "cve_id": cve,
                                "distribution": name,
                                "version": version,
                                "artifact_sha256": package["artifact_sha256"],
                                "wheel": package["wheel"],
                                "candidate_vfs": suggestions[cve, name],
                                "status": status,
                            },
                        )
                else:
                    status = "RELEASE_SOURCE_MISSING"
                package_id = digest(
                    (name, str(Version(version)), package["artifact_sha256"])
                )
                query_id = digest(
                    (
                        profile["project_snapshot_id"],
                        profile["env_id"],
                        scope_id,
                        cve,
                        package_id,
                    )
                )
                exposures.append(
                    row
                    | {
                        "query_id": query_id,
                        "status": "EXPOSURE_CONFIRMED",
                        "claim_ids": releases[key]["claim_ids"],
                    }
                )
                if status == "VF_BOUND":
                    status = (
                        "READY_FOR_REVIEW"
                        if scope_status == "SCOPE_ELIGIBLE"
                        else scope_status
                    )
                queries.append(
                    row
                    | {
                        "query_id": query_id,
                        "project_snapshot_id": profile["project_snapshot_id"],
                        "affected_package_id": package_id,
                        "entry_points": profile["entry_points"],
                        "vf_anchors": anchors,
                        "status": status,
                    }
                )
    input_refs = {
        "cves": work.stage_ref("cves"),
        "profiles": work.stage_ref("profiles"),
        "calibration": work.stage_ref("calibration"),
        "vf_bindings": original,
    }
    vf_queue = [binding_queue[key] for key in sorted(binding_queue)]
    if preview:
        return work.seal(
            "vf_preview",
            {"vf_review_queue.jsonl": vf_queue},
            inputs=input_refs,
            confirmed_exposures=len(exposures),
        )
    queries.sort(key=lambda row: row["query_id"])
    exposures.sort(key=lambda row: row["query_id"])
    sampled, quotas = stratified(
        work,
        [
            row
            for row in queries
            if primary_cohort in row["cohorts"] and row["status"] == "READY_FOR_REVIEW"
        ],
    )
    names, inventory, reuse, shares = sharing(
        work, profiles, scope_states, queries, sampled, calibration["runtime"]
    )
    sample_by_id = {row["query_id"]: row for row in sampled}
    comparison = {}
    cohort_queries = {}
    selection = work.rows("downstream", "projects.jsonl")
    if work.path("comparison/manifest.json").exists():
        selection.extend(work.rows("comparison", "projects.jsonl"))
    for cohort in sorted({row["cohort"] for row in selection} - {"dev"}):
        selected = {row["repo_id"] for row in selection if row["cohort"] == cohort}
        eligible = [row for row in queries if cohort in row["cohorts"]]
        cohort_queries[cohort] = {row["query_id"] for row in eligible}
        comparison[cohort] = {
            "selected_repos": sorted(selected),
            "environments_captured": sum(cohort in row["cohorts"] for row in profiles),
            "exposures": len(eligible),
            "distinct_cves": len({row["cve_id"] for row in eligible}),
            "status_counts": dict(Counter(row["status"] for row in eligible)),
        }
    overlaps = []
    for left, right in combinations(comparison, 2):
        a, b = (set(comparison[key]["selected_repos"]) for key in (left, right))
        x, y = cohort_queries[left], cohort_queries[right]
        overlaps.append(
            {
                "cohorts": [left, right],
                "repo_intersection": len(a & b),
                "repo_union": len(a | b),
                "exposure_intersection": len(x & y),
                "exposure_union": len(x | y),
            }
        )
    return work.seal(
        "queries",
        {
            "exposures.jsonl": exposures,
            "exposure_audit.jsonl": audit,
            "queries.jsonl": queries,
            "scope_sizes.jsonl": size_rows,
            "sample.jsonl": sampled,
            "sample_quotas.jsonl": quotas,
            "vf_review_queue.jsonl": vf_queue,
            "review_queue.jsonl": [
                query | {"sampling": sample_by_id[query["query_id"]]}
                for query in queries
                if query["query_id"] in sample_by_id
            ],
            "source_scopes.jsonl": [
                scope_descriptor(row)
                | {
                    "root_files": row["root_files"],
                    "package_roots": row.get("package_roots", {}),
                    "missing": row.get("missing", []),
                    "share_keys": shares[row["scope_id"]],
                    "package_wheels": {
                        item["distribution"]: item["wheel"]
                        for item in row["packages"]
                        if item.get("wheel")
                    },
                }
                for row in profiles
            ],
            "distribution_overlap.jsonl": names,
            "share_inventory.jsonl": inventory,
            "reuse_workload.jsonl": reuse,
            "cohort_comparison.json": {"cohorts": comparison, "overlaps": overlaps},
        },
        inputs=input_refs,
        confirmed_exposures=len(exposures),
        exposure_levels=exposure_levels(len(exposures), audit),
        sampled_queries=len(sampled),
        possible_reused_builds=sum(
            row["potential_duplicate_builds"] for row in inventory
        ),
    )


def main() -> None:
    arg = parser(__doc__)
    arg.add_argument(
        "--vf-bindings",
        type=Path,
        help="JSONL of reviewed, release-specific VF bindings",
    )
    arg.add_argument(
        "--preview",
        action="store_true",
        help="Make a VF review queue before freezing the queries",
    )
    args = arg.parse_args()
    print_result(
        collect(
            Workspace(args.work, args.protocol), args.vf_bindings, preview=args.preview
        )
    )


if __name__ == "__main__":
    main()
