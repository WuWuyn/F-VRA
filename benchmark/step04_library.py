"""Step 4.1b: classify the repositories flagged as possible libraries.

Step 4 flags a repository that passes the application check but may not be an
application (`library_flag` in `screen/repo_screening.jsonl`). The labels
follow benchmark/protocol/library-codebook.md and are recorded before any
environment or reachability result:

- APPLICATION: a deployable service (web application, HTTP API, MCP server,
  long-running server or bot). It stays in the cohort.
- LIBRARY: code other projects import (framework extension, SDK, framework).
  It leaves the cohort as `OUT_OF_SCOPE_LIBRARY`.
- OTHER: runnable, but not a service (command-line tool, scaffolder, data
  pipeline, collection of examples). It leaves the cohort as
  `OUT_OF_SCOPE_APP_TYPE`.

The labels of v16 are in data/benchmark/library_labels/labels.csv, one row per
flagged repository with a note giving its evidence (repo_id, label, note):

  python -m benchmark.step04_library --work data/benchmark/workspace \
      --labels data/benchmark/library_labels/labels.csv
"""

from __future__ import annotations

import csv
import json
from collections import Counter
from pathlib import Path

from .common import EvidenceError, Workspace, parser, print_result, read_json
from .step04_screen import PASSING
from .step04_screen import STAGE as SCREEN

STAGE = "library"
LABELS = ("APPLICATION", "LIBRARY", "OTHER")


def flagged(work: Workspace) -> list[dict]:
    rows = [
        row
        for row in work.rows(SCREEN, "repo_screening.jsonl")
        if row["status"] == PASSING and row["library_flag"]["flagged"]
    ]
    return sorted(rows, key=lambda row: row["greedy_rank"])


def read_labels(path: Path) -> dict[str, dict]:
    """repo_id -> {label, note}; every label must be one of LABELS."""
    with path.open(encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    found = {}
    for row in rows:
        repo_id = (row.get("repo_id") or "").strip()
        label = (row.get("label") or "").strip().upper()
        if label not in LABELS:
            raise ValueError(f"{path.name}: label of {repo_id or 'a row'} must be one of {', '.join(LABELS)}")
        if repo_id in found:
            raise ValueError(f"{path.name}: {repo_id} appears twice")
        found[repo_id] = {"label": label, "note": (row.get("note") or "").strip()}
    return found


def collect(work: Workspace, labels_path: Path) -> dict:
    rows = flagged(work)
    expected = {row["repo_id"] for row in rows}
    labels = read_labels(labels_path)
    if set(labels) != expected:
        missing = sorted(expected - set(labels))
        raise ValueError(f"the labels must list exactly the flagged repositories; missing: {missing[:5]}")
    for repo_id in expected:
        if not labels[repo_id]["note"]:
            raise ValueError(f"the label of {repo_id} needs a note giving its evidence")
    out = [
        {
            "repo_id": row["repo_id"],
            "repo": row["repo"],
            "reasons": row["library_flag"]["reasons"],
            "label": labels[row["repo_id"]]["label"],
            "note": labels[row["repo_id"]]["note"],
        }
        for row in rows
    ]
    report = {
        "flagged": len(out),
        "labels": dict(Counter(row["label"] for row in out)),
        "labels_by_reason": {
            reasons: dict(Counter(row["label"] for row in out if " + ".join(row["reasons"]) == reasons))
            for reasons in sorted({" + ".join(row["reasons"]) for row in out})
        },
    }
    return work.seal(
        STAGE,
        {"labels.jsonl": out, "report.json": report},
        inputs={"screen": work.stage_ref(SCREEN), "labels": work.import_file(labels_path, "raw/seed/library/labels.csv")},
        flagged=len(out),
        excluded=sum(row["label"] != "APPLICATION" for row in out),
    )


def main() -> None:
    arg = parser(__doc__)
    arg.add_argument("--labels", type=Path, required=True, metavar="LABELS.csv", help="Labels (repo_id, label, note)")
    args = arg.parse_args()
    if not (args.work / f"{SCREEN}/manifest.json").is_file():
        arg.error(f"complete Step 4 screening in {args.work} first")
    work = Workspace(args.work, args.protocol)
    try:
        manifest = collect(work, args.labels)
    except (ValueError, FileNotFoundError, EvidenceError) as error:
        arg.error(str(error))
    print(json.dumps(read_json(work.checked(manifest["outputs"]["report.json"])), indent=2))
    print_result(manifest)


if __name__ == "__main__":
    main()
