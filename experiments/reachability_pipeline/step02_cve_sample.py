"""Draw the CVE sample from the frozen Step 1 scope before any downstream search.

The sampling unit is a (CVE, distribution) pair. A pair enters the frame when its
CVE was published before the cutoff, it has a supported reviewed PyPI claim, at
least one hashed affected file, and a VF candidate with an upstream reference.

Each distribution is assigned to one group by a fixed rule over the PyPI Trove
classifiers of its newest affected release. The rule, the sample size and the
caps come from the `cve_sample` block of the locked protocol. Quotas are
proportional to group frame sizes with a floor per group. Within a group pairs
are drawn in `rank(seed, "cve-sample", "<CVE>|<distribution>")` order, skipping
pairs that would exceed the per-CVE or per-distribution cap.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from fractions import Fraction
from urllib.parse import quote

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from .common import (
    EvidenceError,
    RawCapture,
    Workspace,
    parser,
    print_result,
    rank,
    read_json,
    utc,
)

STAGE = "cve_sample"
SETTING_KEYS = (
    "size",
    "min_per_group",
    "max_per_cve",
    "max_per_distribution",
    "groups",
    "fallback_group",
    "unclassified_group",
)
PYPI_JSON = "https://pypi.org/pypi/{name}/{version}/json"


def settings(work: Workspace) -> dict:
    config = work.config.get("cve_sample")
    missing = [key for key in SETTING_KEYS if key not in (config or {})]
    if missing:
        raise EvidenceError("protocol.json lacks cve_sample settings: " + ", ".join(missing))
    names = [group["name"] for group in config["groups"]]
    names += [config["fallback_group"], config["unclassified_group"]]
    if len(set(names)) != len(names):
        raise ValueError("cve_sample group names must be distinct")
    for key in ("size", "max_per_cve", "max_per_distribution"):
        if not isinstance(config[key], int) or config[key] < 1:
            raise ValueError(f"cve_sample.{key} must be a positive integer")
    if not isinstance(config["min_per_group"], int) or config["min_per_group"] < 0:
        raise ValueError("cve_sample.min_per_group must be a nonnegative integer")
    return config


def classify(classifiers: list[str], config: dict) -> tuple[str, str | None]:
    """Return the first group whose prefix matches a classifier on a `::` boundary."""
    for group in config["groups"]:
        for prefix in group["classifier_prefixes"]:
            for classifier in classifiers:
                if classifier == prefix or classifier.startswith(prefix + " ::"):
                    return group["name"], classifier
    return config["fallback_group"], None


def frame_status(scope: dict, has_files: bool, has_vf: bool, cutoff) -> str:
    if scope["status"] != "MATCHED_CLAIM" or not any(
        claim["status"] == "SUPPORTED" for claim in scope["claims"]
    ):
        return "NO_SUPPORTED_CLAIM"
    published = scope["cve_record"]["metadata"].get("datePublished")
    if not published or utc(published.replace("Z", "+00:00")) >= cutoff:
        return "PUBLISHED_AFTER_CUTOFF"
    if not has_files:
        return "NO_AFFECTED_FILE"
    if not has_vf:
        return "NO_VF_CANDIDATE"
    return "ELIGIBLE"


def newest_versions(work: Workspace, eligible: set[tuple[str, str]]) -> dict:
    """Newest affected, non-yanked version per distribution over eligible pairs."""
    newest, yanked_only = {}, {}
    for row in work.iter_rows("cves", "affected_releases.jsonl"):
        if (row["cve_id"], row["distribution"]) not in eligible:
            continue
        try:
            version = Version(row["version"])
        except InvalidVersion:
            continue
        target = yanked_only if row.get("yanked") else newest
        name = row["distribution"]
        if name not in target or version > target[name][0]:
            target[name] = (version, row["version"])
    return {name: newest.get(name, yanked_only.get(name))[1] for name in newest | yanked_only}


def classify_distributions(
    raw: RawCapture, versions: dict, config: dict
) -> list[dict]:
    rows = []
    for name in sorted(versions):
        version = versions[name]
        url = PYPI_JSON.format(name=quote(name, safe=""), version=quote(version, safe=""))
        path, receipt = raw.get(
            f"pypi-json/{name}/{version}.json",
            url,
            accept="application/json",
            min_interval=0.2,
        )
        row = {
            "distribution": name,
            "version": version,
            "metadata_capture": raw.evidence(path),
            "http_status": receipt["status"],
        }
        if receipt["status"] != 200:
            rows.append(row | {"group": config["unclassified_group"], "rule": "METADATA_UNAVAILABLE", "classifiers": []})
            continue
        info = read_json(path)["info"]
        if canonicalize_name(info["name"]) != name:
            raise EvidenceError(f"PyPI metadata name mismatch for {name}")
        classifiers = sorted(info.get("classifiers") or [])
        if not classifiers:
            rows.append(row | {"group": config["unclassified_group"], "rule": "NO_CLASSIFIERS", "classifiers": []})
            continue
        group, matched = classify(classifiers, config)
        rows.append(
            row
            | {
                "group": group,
                "rule": "CLASSIFIER_PREFIX" if matched else "FALLBACK",
                "matched_classifier": matched,
                "classifiers": classifiers,
            }
        )
    return rows


def quotas(sizes: dict[str, int], size: int, floor: int) -> dict[str, int]:
    """Floor per non-empty group, then largest-remainder shares of the rest."""
    groups = sorted(name for name, count in sizes.items() if count)
    quota = {name: min(floor, sizes[name]) for name in groups}
    if sum(quota.values()) > size:
        raise ValueError(
            f"sample size {size} cannot give {floor} pairs to each of {len(groups)} groups"
        )
    while sum(quota.values()) < size:
        room = {name: sizes[name] - quota[name] for name in groups if sizes[name] > quota[name]}
        if not room:
            break
        remaining = size - sum(quota.values())
        total = sum(room.values())
        shares = {name: Fraction(remaining * room[name], total) for name in room}
        whole = {name: min(int(shares[name]), room[name]) for name in room}
        extra = remaining - sum(whole.values())
        order = sorted(room, key=lambda name: (-(shares[name] - whole[name]), name))
        for name in order:
            if extra and whole[name] < room[name]:
                whole[name] += 1
                extra -= 1
        if not any(whole.values()):
            break
        for name in room:
            quota[name] += whole[name]
    return quota


def draw(candidates: dict[str, list[dict]], quota: dict[str, int], config: dict) -> tuple[list, dict]:
    """Round-robin over groups so the cross-group CVE cap treats groups alike."""
    queues = {name: list(candidates[name]) for name in quota}
    taken = {name: 0 for name in quota}
    per_cve, per_dist = Counter(), Counter()
    selected, skipped = [], Counter()
    active = sorted(name for name in quota if quota[name])
    while active:
        for name in list(active):
            pick = None
            while queues[name]:
                row = queues[name].pop(0)
                if per_cve[row["cve_id"]] >= config["max_per_cve"]:
                    skipped[name, "CVE_CAP"] += 1
                elif per_dist[row["distribution"]] >= config["max_per_distribution"]:
                    skipped[name, "DISTRIBUTION_CAP"] += 1
                else:
                    pick = row
                    break
            if pick is None:
                active.remove(name)
                continue
            per_cve[pick["cve_id"]] += 1
            per_dist[pick["distribution"]] += 1
            taken[name] += 1
            selected.append(pick | {"sample_order": len(selected) + 1})
            if taken[name] >= quota[name]:
                active.remove(name)
    return selected, {f"{group}:{reason}": count for (group, reason), count in sorted(skipped.items())}


def collect(work: Workspace, *, fetch: bool) -> dict:
    config = settings(work)
    if work.path(f"{STAGE}/manifest.json").is_file():
        frozen = work.manifest(STAGE)
        if frozen["inputs"]["cves"] != work.stage_ref("cves"):
            raise EvidenceError("the CVE sample belongs to a different Step 1 snapshot")
    inputs = {"cves": work.stage_ref("cves")}
    with_files = {
        (row["cve_id"], row["distribution"])
        for row in work.iter_rows("cves", "affected_releases.jsonl")
    }
    vf_counts = Counter(
        (row["cve_id"], row["distribution"])
        for row in work.iter_rows("cves", "vf_candidates.jsonl")
        if row["status"] == "VF_CANDIDATE" and row.get("upstream_ref")
    )
    frame = []
    for scope in work.iter_rows("cves", "cve_scope.jsonl"):
        key = scope["cve_id"], scope["distribution"]
        frame.append(
            {
                "cve_id": key[0],
                "distribution": key[1],
                "published": scope["cve_record"]["metadata"].get("datePublished"),
                "vf_candidates": vf_counts[key],
                "status": frame_status(scope, key in with_files, bool(vf_counts[key]), work.cutoff),
                "rank_hash": rank(work.seed, "cve-sample", f"{key[0]}|{key[1]}")[0],
            }
        )
    eligible = {(row["cve_id"], row["distribution"]) for row in frame if row["status"] == "ELIGIBLE"}
    raw = RawCapture(work, fetch)
    classes = classify_distributions(raw, newest_versions(work, eligible), config)
    group_of = {row["distribution"]: row["group"] for row in classes}
    for row in frame:
        if row["status"] == "ELIGIBLE":
            row["group"] = group_of[row["distribution"]]
    candidates = defaultdict(list)
    for row in sorted(frame, key=lambda item: (item["rank_hash"], item["cve_id"], item["distribution"])):
        if row["status"] == "ELIGIBLE":
            candidates[row["group"]].append(row)
    sizes = {name: len(rows) for name, rows in candidates.items()}
    quota = quotas(sizes, config["size"], config["min_per_group"])
    selected, skipped = draw(candidates, quota, config)
    counts = Counter(row["group"] for row in selected)
    groups = {
        name: {
            "frame_pairs": sizes.get(name, 0),
            "frame_distributions": len({row["distribution"] for row in candidates.get(name, [])}),
            "quota": quota.get(name, 0),
            "selected": counts[name],
            "shortfall": quota.get(name, 0) - counts[name],
        }
        for name in sorted(set(sizes) | {group["name"] for group in config["groups"]})
    }
    report = {
        "settings": config,
        "frame_status_counts": dict(Counter(row["status"] for row in frame)),
        "eligible_pairs": len(eligible),
        "distributions_classified": len(classes),
        "classification_rules": dict(Counter(row["rule"] for row in classes)),
        "groups": groups,
        "skipped_by_cap": skipped,
        "sample_size": len(selected),
        "requested_size": config["size"],
    }
    manifest = work.seal(
        STAGE,
        {
            "frame.jsonl": frame,
            "classification.jsonl": classes,
            "sample.jsonl": selected,
            "report.json": report,
        },
        inputs=inputs,
        sample_size=len(selected),
    )
    return manifest


def main() -> None:
    arg = parser(__doc__, network=True)
    args = arg.parse_args()
    if not (args.work / "cves/manifest.json").is_file():
        arg.error(f"complete Step 1 in {args.work} before drawing the CVE sample")
    work = Workspace(args.work, args.protocol)
    try:
        manifest = collect(work, fetch=args.fetch)
    except (ValueError, FileNotFoundError) as error:
        arg.error(str(error))
    report = read_json(work.checked(manifest["outputs"]["report.json"]))
    print(json.dumps({key: report[key] for key in ("eligible_pairs", "groups", "sample_size")}, indent=2))
    print_result(manifest)


if __name__ == "__main__":
    main()
