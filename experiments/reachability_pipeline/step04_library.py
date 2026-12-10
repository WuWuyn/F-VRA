"""Step 4.1b: two reviewers classify the repositories flagged as possible libraries.

Step 4 flags a repository that passes the application check but may be a
library (`library_flag` in `screen/repo_screening.jsonl`). This step does not
decide anything automatically; it records a manual classification made before
any reachability result, following experiments/protocol/library-codebook.md:

1. `--export SHEET.csv` writes one blank sheet with every flagged repository.
   Each reviewer fills the `label` column (APPLICATION or LIBRARY) and may add a
   `note`, without seeing the other reviewer's sheet.
2. `--review NAME=SHEET.csv` (twice) seals both sheets. Repositories the two
   labels disagree on must be settled by discussion and listed in
   `--final FINAL.csv` with the agreed label and a note giving the reason.

The stage keeps both pre-discussion labels, the final label and its source
(AGREED or DISCUSSED), and reports raw agreement and Cohen's kappa computed on
the pre-discussion labels. `step04_screen --freeze` then removes LIBRARY
repositories from the cohort as `OUT_OF_SCOPE_LIBRARY`.
"""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from pathlib import Path

from .common import EvidenceError, Workspace, parser, print_result, read_json
from .step04_screen import PASSING
from .step04_screen import STAGE as SCREEN

STAGE = "library"
LABELS = ("APPLICATION", "LIBRARY")
COLUMNS = ("repo_id", "repo", "greedy_rank", "source_url", "pypi_name", "pypi_summary", "reasons", "label", "note")


def flagged(work: Workspace) -> list[dict]:
    rows = [
        row
        for row in work.rows(SCREEN, "repo_screening.jsonl")
        if row["status"] == PASSING and row["library_flag"]["flagged"]
    ]
    return sorted(rows, key=lambda row: row["greedy_rank"])


def sheet(rows: list[dict]) -> str:
    """The blank review sheet, identical for both reviewers."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=COLUMNS, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        flag = row["library_flag"]
        writer.writerow(
            {
                "repo_id": row["repo_id"],
                "repo": row["repo"],
                "greedy_rank": row["greedy_rank"],
                "source_url": f"https://github.com/{row['repo']}/tree/{row['commit_sha']}",
                "pypi_name": flag["pypi_name"] or "",
                "pypi_summary": (flag["pypi"] or {}).get("summary", ""),
                "reasons": " ".join(flag["reasons"]),
                "label": "",
                "note": "",
            }
        )
    return buffer.getvalue()


def read_sheet(path: Path, expected: set[str], *, need_note: bool = False) -> dict[str, dict]:
    with path.open(encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    found = {}
    for row in rows:
        repo_id = (row.get("repo_id") or "").strip()
        label = (row.get("label") or "").strip().upper()
        if label not in LABELS:
            raise ValueError(f"{path.name}: label of {repo_id or 'a row'} must be one of {', '.join(LABELS)}")
        if need_note and not (row.get("note") or "").strip():
            raise ValueError(f"{path.name}: discussed label of {repo_id} needs a note giving the reason")
        if repo_id in found:
            raise ValueError(f"{path.name}: {repo_id} appears twice")
        found[repo_id] = {"label": label, "note": (row.get("note") or "").strip()}
    if set(found) != expected:
        missing, extra = sorted(expected - set(found)), sorted(set(found) - expected)
        raise ValueError(f"{path.name}: expected exactly the listed repositories (missing {missing[:5]}, unexpected {extra[:5]})")
    return found


def cohen_kappa(first: list[str], second: list[str]) -> float | None:
    """Cohen's kappa of two label sequences; None when chance agreement is 1."""
    total = len(first)
    if not total:
        return None
    observed = sum(a == b for a, b in zip(first, second, strict=True)) / total
    left, right = Counter(first), Counter(second)
    chance = sum(left[label] * right[label] for label in set(left) | set(right)) / total**2
    return None if chance == 1 else round((observed - chance) / (1 - chance), 4)


def collect(work: Workspace, reviews: dict[str, Path], final: Path | None) -> dict:
    if len(reviews) != 2:
        raise ValueError("expected exactly two independent reviewers (--review NAME=SHEET.csv twice)")
    rows = flagged(work)
    expected = {row["repo_id"] for row in rows}
    names = sorted(reviews)
    labels = {name: read_sheet(reviews[name], expected) for name in names}
    disagreements = {repo_id for repo_id in expected if labels[names[0]][repo_id]["label"] != labels[names[1]][repo_id]["label"]}
    if disagreements and final is None:
        raise ValueError(f"{len(disagreements)} repositories need a discussed label in --final")
    discussed = read_sheet(final, disagreements, need_note=True) if final else {}
    refs = {name: work.import_file(reviews[name], f"raw/seed/library-review/{name}.csv") for name in names}
    if final is not None:
        refs["final"] = work.import_file(final, "raw/seed/library-review/final.csv")
    out = []
    for row in rows:
        repo_id = row["repo_id"]
        before = {name: labels[name][repo_id] for name in names}
        if repo_id in disagreements:
            label, status, note = discussed[repo_id]["label"], "DISCUSSED", discussed[repo_id]["note"]
        else:
            label, status, note = before[names[0]]["label"], "AGREED", ""
        out.append(
            {
                "repo_id": repo_id,
                "repo": row["repo"],
                "reasons": row["library_flag"]["reasons"],
                "reviews": before,
                "label": label,
                "status": status,
                "note": note,
            }
        )
    first = [labels[names[0]][row["repo_id"]]["label"] for row in rows]
    second = [labels[names[1]][row["repo_id"]]["label"] for row in rows]
    report = {
        "flagged": len(rows),
        "reviewers": names,
        "raw_agreement": round(sum(a == b for a, b in zip(first, second)) / len(rows), 4) if rows else None,
        "cohen_kappa": cohen_kappa(first, second),
        "confusion": dict(sorted(Counter(f"{a}|{b}" for a, b in zip(first, second)).items())),
        "discussed": len(disagreements),
        "final": dict(Counter(row["label"] for row in out)),
        "final_by_reason": {
            reasons: dict(Counter(row["label"] for row in out if " + ".join(row["reasons"]) == reasons))
            for reasons in sorted({" + ".join(row["reasons"]) for row in out})
        },
    }
    return work.seal(
        STAGE,
        {"labels.jsonl": out, "report.json": report},
        inputs={"screen": work.stage_ref(SCREEN), **{f"sheet_{name}": ref for name, ref in refs.items()}},
        flagged=len(rows),
        libraries=report["final"].get("LIBRARY", 0),
    )


def main() -> None:
    arg = parser(__doc__)
    arg.add_argument("--export", type=Path, metavar="SHEET.csv", help="Write the blank review sheet and stop")
    arg.add_argument("--review", action="append", default=[], metavar="NAME=SHEET.csv", help="A reviewer's filled sheet (twice)")
    arg.add_argument("--final", type=Path, metavar="FINAL.csv", help="Discussed labels of the disagreements")
    args = arg.parse_args()
    if not (args.work / f"{SCREEN}/manifest.json").is_file():
        arg.error(f"complete Step 4 screening in {args.work} first")
    work = Workspace(args.work, args.protocol)
    try:
        if args.export:
            if args.export.exists():
                raise ValueError(f"{args.export} exists; choose a new file")
            rows = flagged(work)
            args.export.write_text(sheet(rows), encoding="utf-8")
            print(json.dumps({"sheet": str(args.export), "flagged": len(rows)}))
            return
        reviews = {}
        for item in args.review:
            name, _, path = item.partition("=")
            if not name.isidentifier() or not path or name in reviews or name == "final":
                raise ValueError("--review takes NAME=SHEET.csv with a distinct identifier name")
            reviews[name] = Path(path)
        manifest = collect(work, reviews, args.final)
    except (ValueError, FileNotFoundError, EvidenceError) as error:
        arg.error(str(error))
    print(json.dumps(read_json(work.checked(manifest["outputs"]["report.json"])), indent=2))
    print_result(manifest)


if __name__ == "__main__":
    main()
