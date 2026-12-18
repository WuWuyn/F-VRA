"""Draft release-specific VF bindings for review (Step 6, before the queries are frozen).

For every installed affected release that Step 6 will query, map the Step 1 VF candidates of
the CVE onto the exact wheel the target installs and verify each one with the same check the
query builder applies (`_release_anchors`: a unique wheel member, an exact lexical qualified
name, a function). Candidate paths come from the upstream repository, so leading layout folders
(`src/`, `python3/`) that are not part of the import path are dropped together with the same
leading module names until a wheel member matches.

Writes, into `--out`:

- `vf-bindings-draft.jsonl`: one row per release in the binding format `step06_queries`
  reads, with `reviewer` empty. A release whose every candidate verifies is drafted as
  `decision: CONFIRMED`, `complete: true`; the others are left for the reviewer.
- `vf-map-evidence.jsonl`: per release, the candidates, which verified, and why the rest did
  not (file not in the wheel, symbol absent or ambiguous, a class).

`--packets` also writes one folder per (CVE, distribution) under `cases/`: `case.json`
(advisory text, fix commits and annotated functions from the CVE-to-VF seed, the draft, why
each candidate failed, and the distinct function bodies across releases) and source under
`src/<version>/`: all Python files of an open release, the target files of a verified one.
An agent works through these folders (`vf_review/AGENT.md`) and records, per release, a
proposed decision (CONFIRMED, REMAPPED, ABSENT or UNSURE) with its targets and evidence in
`decisions.jsonl`; `--check` verifies one proposed target against the installed wheel with the
same rule as the query builder.

`--sheet SHEET.csv` gathers every case's `decisions.jsonl`, re-verifies each proposed target,
and writes the review sheet: the agent's decision, targets and note, check errors, and the
`decision`, `targets`, `reviewer` and `review_note` columns for the person, prefilled with the
agent's proposal (left empty where the agent was UNSURE or a target failed). `--final SHEET.csv`
turns the reviewed sheet into `vf-bindings.jsonl` for `step06_queries --vf-bindings`: every row
needs a reviewer and CONFIRMED, REMAPPED or ABSENT (no VF of the CVE in this release,
`targets` empty). Only ABSENT drops a pair.
"""

from __future__ import annotations

import csv
import io
import json
from collections import Counter, defaultdict
from pathlib import Path
from zipfile import ZipFile

from packaging.utils import canonicalize_name
from pyshare.evaluation.reachability_dataset import (
    InstalledRelease,
    Target,
    _release_anchors,
)

from .common import Workspace, json_bytes, jsonl, parser, print_result
from .step06_queries import INCOMPATIBLE_ARTIFACT, _key, _upstream, study_pairs

EVIDENCE = "vf-map-evidence.jsonl"


def candidate_paths(candidate: dict, members: set[str]) -> list[tuple[str, str]]:
    """(wheel member, qualified name) options for one upstream VF candidate."""
    parts = candidate["file"].split("/")
    names = candidate["qualified_name"].split(".")
    options = []
    for drop in range(len(parts)):
        if drop and names[:drop] != parts[:drop]:
            break
        member = "/".join(parts[drop:])
        if member in members:
            options.append((member, ".".join(names[drop:])))
    return options


def map_release(wheel: bytes, release: InstalledRelease, candidates: list[dict]) -> dict:
    members = set(ZipFile(io.BytesIO(wheel)).namelist())
    found, missing, bound = [], [], set()
    for candidate in candidates:
        if candidate["qualified_name"] in bound:
            continue
        reason = "file not in wheel"
        match = None
        for member, name in candidate_paths(candidate, members):
            if name in bound:
                match = "duplicate"
                break
            try:
                _release_anchors(
                    wheel,
                    release,
                    (Target(file=member, qualified_name=name, provenance="vf-map"),),
                )
            except (LookupError, SyntaxError, UnicodeError, ValueError) as error:
                reason = str(error)
                continue
            match = member, name
            break
        if match == "duplicate":
            continue
        if match:
            bound.add(match[1])
            found.append({"file": match[0], "qualified_name": match[1]})
        else:
            missing.append(
                {
                    "file": candidate["file"],
                    "qualified_name": candidate["qualified_name"],
                    "reason": reason,
                }
            )
    # A candidate that failed under one layout but verified under another is not missing.
    missing = [row for row in missing if row["qualified_name"] not in bound]
    outcome = "ALL" if found and not missing else "PARTIAL" if found else "NONE"
    return {"found": found, "missing": missing, "outcome": outcome}


def releases_to_bind(work: Workspace) -> dict:
    """The affected wheels Step 6 queries under `queries.universe: study_pairs`."""
    releases = {_key(row): row for row in work.rows("cves", "affected_releases.jsonl")}
    claims = defaultdict(list)
    for row in work.rows("cves", "cve_scope.jsonl"):
        claims[row["distribution"]].append(row["cve_id"])
    upstreams = defaultdict(set)
    for row in work.rows("cves", "vf_candidates.jsonl"):
        if row["upstream_repo"]:
            upstreams[row["cve_id"], row["distribution"]].add(row["upstream_repo"])
    wanted = {}
    for profile in work.rows("profiles", "runtime_profiles.jsonl"):
        if "dev" in profile["cohorts"]:
            continue
        studied = study_pairs(profile)
        for package in profile["packages"]:
            name = package["distribution"]
            if (
                not package.get("wheel")
                or "artifact" not in package
                or package["status"] in INCOMPATIBLE_ARTIFACT
            ):
                continue
            for cve in claims[name]:
                row = {
                    "cve_id": cve,
                    "distribution": name,
                    "version": package["version"],
                    "artifact_sha256": package["artifact_sha256"],
                }
                if (
                    _key(row) not in releases
                    or (cve, canonicalize_name(name)) not in studied
                    or any(_upstream(profile["repo"], url) for url in upstreams[cve, name])
                ):
                    continue
                entry = wanted.setdefault(
                    _key(row), {"row": row, "wheel": package["wheel"], "repos": set()}
                )
                entry["repos"].add(profile["repo_id"])
    return wanted


def check_target(
    case: Path, version: str, file: str, qualified_name: str, artifact_sha256: str | None = None
) -> dict:
    """Verify one proposed VF target in the installed wheel of a case release.

    A version installed as several builds needs `artifact_sha256` (a prefix is enough).
    """
    record = json.loads((case / "case.json").read_text(encoding="utf-8"))
    matches = [
        row for row in record["releases"]
        if row["version"] == version
        and (artifact_sha256 is None or row["artifact_sha256"].startswith(artifact_sha256))
    ]
    if len(matches) != 1:
        return {"ok": False, "file": file, "qualified_name": qualified_name,
                "error": f"{len(matches)} builds of {version} match; pass the artifact sha256"}
    [release] = matches
    installed = InstalledRelease(
        distribution=record["distribution"],
        version=version,
        artifact_sha256=release["artifact_sha256"],
        dependency_type="unknown",
    )
    try:
        [anchor] = _release_anchors(
            Path(release["wheel_path"]).read_bytes(),
            installed,
            (Target(file=file, qualified_name=qualified_name, provenance="check"),),
        )
    except (LookupError, SyntaxError, UnicodeError, ValueError) as error:
        return {"ok": False, "file": file, "qualified_name": qualified_name, "error": str(error)}
    return {"ok": True} | {key: anchor[key] for key in ("file", "qualified_name", "start_line", "end_line")}


def packets(work: Workspace, out: Path) -> dict:
    """One agent folder per (CVE, distribution), covering every release to bind.

    An open release (not every candidate verified) comes with all its Python source, to look
    for renamed or moved functions. A verified release comes with the files of its targets and,
    per target, the line range and hash of the function body, so identical bodies across
    releases are read once.
    """
    seed = {}
    for row in jsonl(work.path("raw/seed/cve-to-vf.jsonl")):
        seed.setdefault(
            (row["advisory_id"], canonicalize_name(row["package_name"])), []
        ).append(row)
    evidence = [json.loads(line) for line in (out / EVIDENCE).read_text(encoding="utf-8").splitlines()]
    wheels = {key: entry["wheel"] for key, entry in releases_to_bind(work).items()}
    groups = defaultdict(list)
    for row in evidence:
        groups[row["cve_id"], row["distribution"]].append(row)
    for (cve, name), rows in sorted(groups.items()):
        case = out / "cases" / f"{cve}__{canonicalize_name(name)}"
        releases, bodies = [], defaultdict(lambda: defaultdict(list))
        for row in sorted(rows, key=lambda item: item["version"]):
            wheel = work.checked(wheels[_key(row)])
            data = wheel.read_bytes()
            target = case / "src" / row["version"]
            keep = {item["file"] for item in row["found"]}
            with ZipFile(io.BytesIO(data)) as archive:
                for member in archive.namelist():
                    if member.endswith(".py") and (row["outcome"] != "ALL" or member in keep):
                        path = target.joinpath(*member.split("/"))
                        path.parent.mkdir(parents=True, exist_ok=True)
                        path.write_bytes(archive.read(member))
            installed = InstalledRelease(
                distribution=name, version=row["version"],
                artifact_sha256=row["artifact_sha256"], dependency_type="unknown",
            )
            anchors = _release_anchors(
                data, installed,
                tuple(Target(file=item["file"], qualified_name=item["qualified_name"], provenance="vf-map")
                      for item in row["found"]),
            ) if row["found"] else []
            for anchor in anchors:
                bodies[anchor["qualified_name"]][anchor["function_hash"]].append(row["version"])
            releases.append(
                {key: row[key] for key in ("version", "artifact_sha256", "outcome", "missing", "repos")}
                | {
                    "found": [
                        {key: anchor[key] for key in ("file", "qualified_name", "start_line", "end_line", "function_hash")}
                        for anchor in anchors
                    ],
                    "wheel_path": str(wheel.resolve()),
                    "source": f"src/{row['version']}",
                    "source_scope": "all Python files" if row["outcome"] != "ALL" else "target files only",
                }
            )
        annotations = seed.get((cve, canonicalize_name(name)), [])
        record = {
            "cve_id": cve,
            "distribution": name,
            "candidates": rows[0]["candidates"],
            "mapping_types": rows[0]["mapping_types"],
            "distinct_bodies": {
                qualified: {digest: versions for digest, versions in by_hash.items()}
                for qualified, by_hash in sorted(bodies.items())
            },
            "advisory": [
                {key: item.get(key) for key in (
                    "group_id", "description", "references", "repo_url", "vulnerable_ref",
                    "patches", "affected_versions", "fixed_versions", "root_cause_functions",
                )}
                for item in annotations
            ],
            "releases": releases,
        }
        case.mkdir(parents=True, exist_ok=True)
        (case / "case.json").write_text(
            json.dumps(record, ensure_ascii=False, indent=2, sort_keys=True), encoding="utf-8"
        )
    return {"cases": len(groups), "folder": str(out / "cases")}


SHEET_FIELDS = (
    "cve_id", "distribution", "version", "artifact_sha256", "case", "auto_outcome",
    "agent_decision", "agent_targets", "agent_note", "annotation_concern", "sources",
    "check_errors", "decision", "targets", "reviewer", "review_note",
)


def _verify(case: Path, version: str, targets: list[dict], artifact_sha256: str) -> list[str]:
    errors = []
    for target in targets:
        result = check_target(case, version, target["file"], target["qualified_name"], artifact_sha256)
        if not result["ok"]:
            errors.append(f"{target['qualified_name']}: {result['error']}")
    return errors


def sheet(out: Path, path: Path) -> dict:
    """Gather the agent decisions, re-verify their targets and write the review sheet."""
    drafts = {
        (row["cve_id"], row["distribution"], row["version"], row["artifact_sha256"]): row
        for row in map(json.loads, (out / "vf-bindings-draft.jsonl").read_text(encoding="utf-8").splitlines())
    }
    proposals, problems = {}, Counter()
    for case in sorted((out / "cases").iterdir()):
        decisions = case / "decisions.jsonl"
        if not decisions.exists():
            continue
        for line in decisions.read_text(encoding="utf-8-sig").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            key = (row["cve_id"], row["distribution"], row["version"], row["artifact_sha256"])
            if key not in drafts or key in proposals:
                problems["unknown or duplicate release"] += 1
                continue
            proposals[key] = row | {"case": case.name}
    rows = []
    for key, base in sorted(drafts.items()):
        proposal = proposals.get(key)
        case = out / "cases" / f"{key[0]}__{canonicalize_name(key[1])}"
        if proposal is None:
            problems["no agent decision"] += 1
            proposal = {"decision": "", "targets": [], "note": "", "sources": []}
        decision = proposal.get("decision", "")
        targets = proposal.get("targets") or []
        errors = _verify(case, key[2], targets, key[3]) if targets else []
        if decision not in {"CONFIRMED", "REMAPPED", "ABSENT", "UNSURE"}:
            errors.append(f"unknown decision {decision!r}")
        if decision == "ABSENT" and targets:
            errors.append("ABSENT with targets")
        if decision in {"CONFIRMED", "REMAPPED"} and not targets:
            errors.append(f"{decision} without targets")
        settled = decision in {"CONFIRMED", "REMAPPED", "ABSENT"} and not errors
        rows.append({
            "cve_id": key[0], "distribution": key[1], "version": key[2], "artifact_sha256": key[3],
            "case": case.name, "auto_outcome": base["auto_outcome"],
            "agent_decision": decision, "agent_targets": json.dumps(targets),
            "agent_note": proposal.get("note", ""),
            "annotation_concern": proposal.get("annotation_concern", ""),
            "sources": " ".join(proposal.get("sources") or []),
            "check_errors": "; ".join(errors),
            "decision": decision if settled else "",
            "targets": json.dumps(targets) if settled else "",
            "reviewer": "", "review_note": "",
        })
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=SHEET_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    return {
        "releases": len(rows),
        "agent_decisions": dict(sorted(Counter(row["agent_decision"] or "MISSING" for row in rows).items())),
        "check_errors": sum(bool(row["check_errors"]) for row in rows),
        "annotation_concerns": sum(bool(row["annotation_concern"]) for row in rows),
        "problems": dict(problems),
        "sheet": str(path),
    }


def final(out: Path, path: Path, target: Path) -> dict:
    """Turn the reviewed sheet into the binding file step06_queries reads."""
    rows = list(csv.DictReader(path.open(encoding="utf-8-sig")))
    bindings = []
    for row in rows:
        decision = row["decision"].strip()
        if decision not in {"CONFIRMED", "REMAPPED", "ABSENT"} or not row["reviewer"].strip():
            raise ValueError(f"unreviewed row: {row['cve_id']} {row['distribution']} {row['version']}")
        targets = json.loads(row["targets"] or "[]")
        if (decision == "ABSENT") != (not targets):
            raise ValueError(f"targets do not fit {decision}: {row['cve_id']} {row['version']}")
        if errors := _verify(out / "cases" / row["case"], row["version"], targets, row["artifact_sha256"]):
            raise ValueError(f"target check failed: {row['cve_id']} {row['version']}: {errors}")
        bindings.append({
            "cve_id": row["cve_id"], "distribution": row["distribution"],
            "version": row["version"], "artifact_sha256": row["artifact_sha256"],
            "reviewer": row["reviewer"].strip(), "decision": decision, "complete": True,
            "targets": targets, "evidence": path.name,
        })
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(b"".join(json_bytes(row) for row in bindings))
    return {"bindings": len(bindings), "decisions": dict(Counter(row["decision"] for row in bindings)), "file": str(target)}


def draft(work: Workspace, out: Path) -> dict:
    candidates = defaultdict(list)
    for row in work.rows("cves", "vf_candidates.jsonl"):
        candidates[row["cve_id"], canonicalize_name(row["distribution"])].append(row)
    bindings, evidence = [], []
    for key, entry in sorted(
        releases_to_bind(work).items(), key=lambda item: (item[0][0], item[0][1], item[0][2])
    ):
        row = entry["row"]
        pool = sorted(
            candidates[row["cve_id"], canonicalize_name(row["distribution"])],
            key=lambda item: (item["qualified_name"], item["file"]),
        )
        release = InstalledRelease(
            distribution=row["distribution"],
            version=row["version"],
            artifact_sha256=row["artifact_sha256"],
            dependency_type="unknown",
        )
        mapped = map_release(work.checked(entry["wheel"]).read_bytes(), release, pool)
        complete = mapped["outcome"] == "ALL"
        bindings.append(
            row
            | {
                "reviewer": "",
                "decision": "CONFIRMED" if complete else "",
                "complete": complete,
                "targets": mapped["found"],
                "evidence": EVIDENCE,
                "auto_outcome": mapped["outcome"],
            }
        )
        evidence.append(
            row
            | {
                "repos": len(entry["repos"]),
                "mapping_types": sorted({item["mapping_type"] for item in pool}),
                "candidates": [
                    {"file": item["file"], "qualified_name": item["qualified_name"]}
                    for item in pool
                ],
            }
            | mapped
        )
    out.mkdir(parents=True, exist_ok=True)
    for name, rows in (("vf-bindings-draft.jsonl", bindings), (EVIDENCE, evidence)):
        (out / name).write_bytes(b"".join(json_bytes(item) for item in rows))
    outcomes = Counter(row["auto_outcome"] for row in bindings)
    return {
        "releases": len(bindings),
        "cve_distributions": len({(row["cve_id"], row["distribution"]) for row in bindings}),
        "outcomes": dict(sorted(outcomes.items())),
        "out": str(out),
    }


def main() -> None:
    arg = parser(__doc__)
    arg.add_argument("--out", type=Path, help="Folder for the draft and its evidence")
    arg.add_argument("--packets", action="store_true", help="Also write agent case folders for open releases")
    arg.add_argument(
        "--check", nargs="+", metavar="ARG",
        help="CASE VERSION FILE QUALIFIED_NAME [ARTIFACT_SHA256]: verify one proposed target and exit",
    )
    arg.add_argument("--sheet", type=Path, help="Gather agent decisions into this review sheet (CSV) and exit")
    arg.add_argument("--final", type=Path, help="Reviewed sheet to turn into vf-bindings.jsonl beside it")
    args = arg.parse_args()
    if args.sheet or args.final:
        if args.out is None:
            arg.error("--out is required with --sheet or --final")
        if args.sheet:
            print_result(sheet(args.out, args.sheet))
        else:
            print_result(final(args.out, args.final, args.final.with_name("vf-bindings.jsonl")))
        return
    if args.check:
        if len(args.check) not in {4, 5}:
            arg.error("--check takes CASE VERSION FILE QUALIFIED_NAME [ARTIFACT_SHA256]")
        case, version, file, name, *sha = args.check
        print_result(check_target(Path(case), version, file, name, *sha))
        return
    if args.out is None:
        arg.error("--out is required unless --check is given")
    work = Workspace(args.work, args.protocol)
    result = draft(work, args.out)
    if args.packets:
        result |= packets(work, args.out)
    print_result(result)


if __name__ == "__main__":
    main()
