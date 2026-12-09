"""Freeze the CVE set from the Step 1 scope before any downstream search.

The unit is a (CVE, distribution) pair. A pair enters when its CVE was
published before the cutoff, it has a supported reviewed PyPI claim, at least
one hashed affected file, and a VF candidate with an upstream reference. Every
eligible pair is kept: there is no sampling, so the set is fixed by the seed
records and the cutoff alone.

Each pair is labelled, for reporting only:

- weakness group: the first protocol group whose anchor is one of the pair's
  CWE IDs or an ancestor in the pinned MITRE CWE catalog (Research Concepts
  view, CWE-1000), from the reviewed GitHub advisories behind the pair; pairs
  without a CWE form their own group;
- severity: the highest GitHub-reviewed severity among those advisories;
- package type: from the PyPI Trove classifiers of the distribution's newest
  affected release.

Popularity (downstream repositories per CVE) is measured later, in Steps 3
and 4.
"""

from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path
from urllib.parse import quote
from zipfile import ZipFile

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from .common import (
    EvidenceError,
    RawCapture,
    Workspace,
    parser,
    print_result,
    read_json,
    utc,
)

STAGE = "cve_sample"
SETTING_KEYS = (
    "cwe_catalog",
    "groups",
    "fallback_group",
    "unclassified_group",
    "package_types",
)
CATALOG_KEYS = ("url", "member", "version", "view")
PACKAGE_TYPE_KEYS = ("groups", "fallback", "unclassified")
CWE_ID = re.compile(r"CWE-[1-9][0-9]*")
SEVERITY = ("LOW", "MODERATE", "HIGH", "CRITICAL")
UNRATED = "UNRATED"
PYPI_JSON = "https://pypi.org/pypi/{name}/{version}/json"


def settings(work: Workspace) -> dict:
    config = work.config.get("cve_sample")
    missing = [key for key in SETTING_KEYS if key not in (config or {})]
    if missing:
        raise EvidenceError("protocol.json lacks cve_sample settings: " + ", ".join(missing))
    for key, keys in (("cwe_catalog", CATALOG_KEYS), ("package_types", PACKAGE_TYPE_KEYS)):
        absent = [name for name in keys if name not in config[key]]
        if absent:
            raise EvidenceError(f"cve_sample.{key} lacks: " + ", ".join(absent))
    names = [group["name"] for group in config["groups"]]
    names += [config["fallback_group"], config["unclassified_group"]]
    if len(set(names)) != len(names):
        raise ValueError("cve_sample group names must be distinct")
    for group in config["groups"]:
        if not group.get("cwe_anchors") or not all(
            CWE_ID.fullmatch(anchor) for anchor in group["cwe_anchors"]
        ):
            raise ValueError(f"cve_sample group {group['name']} needs CWE-<n> anchors")
    return config


def classify(classifiers: list[str], types: dict) -> tuple[str, str | None]:
    """Return the first package type whose prefix matches on a `::` boundary."""
    for group in types["groups"]:
        for prefix in group["classifier_prefixes"]:
            for classifier in classifiers:
                if classifier == prefix or classifier.startswith(prefix + " ::"):
                    return group["name"], classifier
    return types["fallback"], None


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def load_catalog(path: Path, spec: dict) -> dict:
    """Parents of every weakness in one CWE view, from a pinned catalog ZIP."""
    with ZipFile(path) as archive:
        if archive.namelist() != [spec["member"]]:
            raise EvidenceError("CWE catalog ZIP must hold exactly the pinned XML member")
        root = ET.fromstring(archive.read(spec["member"]))
    if _local(root.tag) != "Weakness_Catalog" or root.get("Version") != spec["version"]:
        raise EvidenceError(f"CWE catalog is not version {spec['version']}")
    parents, status, pillars = {}, {}, set()
    for node in root.iter():
        kind = _local(node.tag)
        if kind not in {"Weakness", "Category", "View"} or not node.get("ID"):
            continue
        cwe = f"CWE-{node.get('ID')}"
        status[cwe] = node.get("Status") if kind == "Weakness" else kind.upper()
        if kind == "Weakness" and node.get("Abstraction") == "Pillar":
            pillars.add(cwe)
        if kind == "Weakness":
            parents[cwe] = sorted(
                f"CWE-{link.get('CWE_ID')}"
                for link in node.iter()
                if _local(link.tag) == "Related_Weakness"
                and link.get("Nature") == "ChildOf"
                and link.get("View_ID") == spec["view"]
            )
    return {"version": spec["version"], "parents": parents, "status": status, "pillars": pillars}


def ancestors(cwe: str, parents: dict) -> set[str]:
    found, stack = set(), list(parents.get(cwe, ()))
    while stack:
        node = stack.pop()
        if node not in found:
            found.add(node)
            stack.extend(parents.get(node, ()))
    return found


def _cwe_key(cwe: str) -> int:
    return int(cwe.split("-", 1)[1])


def classify_cwes(cwes: list[str], catalog: dict, config: dict) -> dict:
    """First group, in protocol order, with an anchor at or above one of the CWEs."""
    ordered = sorted(set(cwes), key=_cwe_key)
    unmapped = [
        cwe
        for cwe in ordered
        if catalog["status"].get(cwe) not in {"Draft", "Incomplete", "Stable", "Usable"}
    ]
    lineage = {cwe: ancestors(cwe, catalog["parents"]) | {cwe} for cwe in ordered}
    pillars = sorted(
        {node for nodes in lineage.values() for node in nodes} & catalog["pillars"], key=_cwe_key
    )
    row = {"cwes": ordered, "unmapped_cwes": unmapped, "pillars": pillars}
    if not ordered:
        return row | {"group": config["unclassified_group"], "rule": "NO_CWE"}
    for group in config["groups"]:
        for anchor in group["cwe_anchors"]:
            for cwe in ordered:
                if anchor in lineage[cwe]:
                    return row | {
                        "group": group["name"],
                        "rule": "CWE_ANCHOR",
                        "matched_cwe": cwe,
                        "anchor": anchor,
                    }
    return row | {"group": config["fallback_group"], "rule": "FALLBACK"}


def pair_advisories(archive: ZipFile, scope: dict) -> tuple[list[str], str, list[dict]]:
    """CWE IDs and highest severity from the reviewed advisories behind a pair."""
    cwes, severities, sources = set(), set(), []
    for claim in scope["claims"]:
        if claim["status"] != "SUPPORTED":
            continue
        data = archive.read(claim["osv_path"])
        if hashlib.sha256(data).hexdigest() != claim["osv_sha256"]:
            raise EvidenceError(f"advisory changed since Step 1: {claim['osv_path']}")
        specific = json.loads(data).get("database_specific") or {}
        found = specific.get("cwe_ids") or []
        bad = [cwe for cwe in found if not CWE_ID.fullmatch(cwe)]
        if bad:
            raise EvidenceError(f"malformed CWE IDs in {claim['ghsa']}: {bad}")
        severity = specific.get("severity")
        if severity in SEVERITY:
            severities.add(severity)
        cwes.update(found)
        sources.append(
            {"ghsa": claim["ghsa"], "cwe_ids": sorted(set(found), key=_cwe_key), "severity": severity}
        )
    highest = max(severities, key=SEVERITY.index) if severities else UNRATED
    return sorted(cwes, key=_cwe_key), highest, sources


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
    raw: RawCapture, versions: dict, types: dict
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
            rows.append(row | {"package_type": types["unclassified"], "rule": "METADATA_UNAVAILABLE", "classifiers": []})
            continue
        info = read_json(path)["info"]
        if canonicalize_name(info["name"]) != name:
            raise EvidenceError(f"PyPI metadata name mismatch for {name}")
        classifiers = sorted(info.get("classifiers") or [])
        if not classifiers:
            rows.append(row | {"package_type": types["unclassified"], "rule": "NO_CLASSIFIERS", "classifiers": []})
            continue
        package_type, matched = classify(classifiers, types)
        rows.append(
            row
            | {
                "package_type": package_type,
                "rule": "CLASSIFIER_PREFIX" if matched else "FALLBACK",
                "matched_classifier": matched,
                "classifiers": classifiers,
            }
        )
    return rows


def collect(work: Workspace, *, fetch: bool) -> dict:
    config = settings(work)
    if work.path(f"{STAGE}/manifest.json").is_file():
        frozen = work.manifest(STAGE)
        if frozen["inputs"]["cves"] != work.stage_ref("cves"):
            raise EvidenceError("the CVE sample belongs to a different Step 1 snapshot")
    step1 = work.manifest("cves")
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
    raw = RawCapture(work, fetch)
    spec = config["cwe_catalog"]
    catalog_path, receipt = raw.get(
        f"cwe/{spec['member']}.zip", spec["url"], accept="application/zip"
    )
    if receipt["status"] != 200:
        raise EvidenceError(f"CWE catalog unavailable: HTTP {receipt['status']}")
    catalog = load_catalog(catalog_path, spec)
    frame, weaknesses = [], []
    with ZipFile(work.checked(step1["inputs"]["reviewed_archive"])) as advisories:
        for scope in work.iter_rows("cves", "cve_scope.jsonl"):
            key = scope["cve_id"], scope["distribution"]
            row = {
                "cve_id": key[0],
                "distribution": key[1],
                "published": scope["cve_record"]["metadata"].get("datePublished"),
                "vf_candidates": vf_counts[key],
                "status": frame_status(scope, key in with_files, bool(vf_counts[key]), work.cutoff),
                "seed_groups": sorted({row["group_id"] for row in scope.get("seed_rows", [])}),
            }
            if row["status"] == "ELIGIBLE":
                cwes, severity, sources = pair_advisories(advisories, scope)
                weakness = classify_cwes(cwes, catalog, config)
                weaknesses.append(
                    {"cve_id": key[0], "distribution": key[1]}
                    | weakness
                    | {"severity": severity, "advisories": sources}
                )
                row.update(group=weakness["group"], severity=severity)
            frame.append(row)
    eligible = {(row["cve_id"], row["distribution"]) for row in frame if row["status"] == "ELIGIBLE"}
    types = classify_distributions(raw, newest_versions(work, eligible), config["package_types"])
    type_of = {row["distribution"]: row["package_type"] for row in types}
    for row in frame:
        if row["status"] == "ELIGIBLE":
            row["package_type"] = type_of[row["distribution"]]
    selected = sorted(
        (row for row in frame if row["status"] == "ELIGIBLE"),
        key=lambda item: (item["cve_id"], item["distribution"]),
    )
    names = [group["name"] for group in config["groups"]]
    names += [config["fallback_group"], config["unclassified_group"]]

    def tally(rows: list[dict]) -> dict:
        return {
            "pairs": len(rows),
            "cves": len({row["cve_id"] for row in rows}),
            "distributions": len({row["distribution"] for row in rows}),
            "severity": dict(sorted(Counter(row["severity"] for row in rows).items())),
            "package_types": dict(sorted(Counter(row["package_type"] for row in rows).items())),
        }

    per_distribution = Counter(row["distribution"] for row in selected)
    report = {
        "settings": config,
        "cwe_catalog": {"version": catalog["version"], "capture": raw.evidence(catalog_path)},
        "frame_status_counts": dict(Counter(row["status"] for row in frame)),
        "eligible_pairs": len(selected),
        "all": tally(selected),
        "groups": {name: tally([row for row in selected if row["group"] == name]) for name in names},
        "cwe_rules": dict(Counter(row["rule"] for row in weaknesses)),
        "pairs_with_several_cwes": sum(len(row["cwes"]) > 1 for row in weaknesses),
        "pillar_pairs": dict(sorted(Counter(p for row in weaknesses for p in row["pillars"] or ["NONE"]).items())),
        "unmapped_cwes": dict(sorted(Counter(cwe for row in weaknesses for cwe in row["unmapped_cwes"]).items())),
        "distributions_typed": len(types),
        "package_type_rules": dict(Counter(row["rule"] for row in types)),
        "pairs_per_distribution": {
            "max": max(per_distribution.values(), default=0),
            "top": dict(per_distribution.most_common(10)),
        },
        "seed_groups_with_several_pairs": sorted(
            group
            for group, count in Counter(g for row in selected for g in row["seed_groups"]).items()
            if count > 1
        ),
    }
    manifest = work.seal(
        STAGE,
        {
            "frame.jsonl": frame,
            "weakness.jsonl": weaknesses,
            "package_types.jsonl": types,
            "sample.jsonl": selected,
            "report.json": report,
        },
        inputs=inputs,
        eligible_pairs=len(selected),
    )
    return manifest


def main() -> None:
    arg = parser(__doc__, network=True)
    args = arg.parse_args()
    if not (args.work / "cves/manifest.json").is_file():
        arg.error(f"complete Step 1 in {args.work} before freezing the CVE set")
    work = Workspace(args.work, args.protocol)
    try:
        manifest = collect(work, fetch=args.fetch)
    except (ValueError, FileNotFoundError) as error:
        arg.error(str(error))
    report = read_json(work.checked(manifest["outputs"]["report.json"]))
    print(json.dumps({key: report[key] for key in ("eligible_pairs", "all", "groups")}, indent=2))
    print_result(manifest)


if __name__ == "__main__":
    main()
