"""Step 4.1b: classify the repositories flagged as possible libraries; an agent labels, a person reviews.

Step 4 flags a repository that passes the application check but may not be an
application (`library_flag` in `screen/repo_screening.jsonl`). The labels
follow experiments/protocol/library-codebook.md and are recorded before any
environment or reachability result:

- APPLICATION: a deployable service (web application, HTTP API, MCP server,
  long-running server or bot). It stays in the cohort.
- LIBRARY: code other projects import (framework extension, SDK, framework).
  It leaves the cohort as `OUT_OF_SCOPE_LIBRARY`.
- OTHER: runnable, but not a service (command-line tool, scaffolder, data
  pipeline, collection of examples). It leaves the cohort as
  `OUT_OF_SCOPE_APP_TYPE`.

Procedure (decided 2026-12-10):

1. An agent labels every flagged repository with a short note giving its
   evidence (`--agent AGENT.csv`, columns repo_id, label, note).
2. `--export SHEET.csv --agent AGENT.csv` writes the review sheet: the agent's
   label and note, and a `label` column prefilled with the agent's label. A
   flagged repository the agent file does not cover is listed with an empty
   label and must be labelled by the agent before the review.
3. A person reviews every row, keeps or changes `label`, and writes a `note`
   for every change.
4. `--agent AGENT.csv --review SHEET.csv` seals the stage: the agent's label,
   the reviewed label, whether it was CONFIRMED or CHANGED, and the reasons.
   The report gives the agreement between the agent and the reviewer, with
   Cohen's kappa. The reviewer saw the agent's label, so the agreement is a
   measure of how often the review changed it, not of independent agreement.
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
LABELS = ("APPLICATION", "LIBRARY", "OTHER")
COLUMNS = (
    "repo_id", "repo", "greedy_rank", "source_url", "pypi_name", "pypi_summary",
    "reasons", "agent_label", "agent_note", "label", "note",
)


def flagged(work: Workspace) -> list[dict]:
    rows = [
        row
        for row in work.rows(SCREEN, "repo_screening.jsonl")
        if row["status"] == PASSING and row["library_flag"]["flagged"]
    ]
    return sorted(rows, key=lambda row: row["greedy_rank"])


def read_labels(path: Path, *, column: str = "label") -> dict[str, dict]:
    """repo_id -> {label, note}; every label must be one of LABELS."""
    with path.open(encoding="utf-8-sig", newline="") as handle:
        rows = list(csv.DictReader(handle))
    found = {}
    for row in rows:
        repo_id = (row.get("repo_id") or "").strip()
        label = (row.get(column) or "").strip().upper()
        if label not in LABELS:
            raise ValueError(f"{path.name}: {column} of {repo_id or 'a row'} must be one of {', '.join(LABELS)}")
        if repo_id in found:
            raise ValueError(f"{path.name}: {repo_id} appears twice")
        found[repo_id] = {"label": label, "note": (row.get("note") or "").strip()}
    return found


def sheet(rows: list[dict], agent: dict[str, dict]) -> str:
    """The review sheet, with the agent's label prefilled in `label`."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=COLUMNS, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        flag = row["library_flag"]
        given = agent.get(row["repo_id"], {})
        writer.writerow(
            {
                "repo_id": row["repo_id"],
                "repo": row["repo"],
                "greedy_rank": row["greedy_rank"],
                "source_url": f"https://github.com/{row['repo']}/tree/{row['commit_sha']}",
                "pypi_name": flag["pypi_name"] or "",
                "pypi_summary": (flag["pypi"] or {}).get("summary", ""),
                "reasons": " ".join(flag["reasons"]),
                "agent_label": given.get("label", ""),
                "agent_note": given.get("note", ""),
                "label": given.get("label", ""),
                "note": "",
            }
        )
    return buffer.getvalue()


def cohen_kappa(first: list[str], second: list[str]) -> float | None:
    """Cohen's kappa of two label sequences; None when chance agreement is 1."""
    total = len(first)
    if not total:
        return None
    observed = sum(a == b for a, b in zip(first, second, strict=True)) / total
    left, right = Counter(first), Counter(second)
    chance = sum(left[label] * right[label] for label in set(left) | set(right)) / total**2
    return None if chance == 1 else round((observed - chance) / (1 - chance), 4)


def collect(work: Workspace, agent_path: Path, review_path: Path) -> dict:
    rows = flagged(work)
    expected = {row["repo_id"] for row in rows}
    agent = read_labels(agent_path)
    missing = sorted(expected - set(agent))
    if missing:
        raise ValueError(f"the agent labels do not cover {len(missing)} flagged repositories: {missing[:5]}")
    for repo_id in expected:
        if not agent[repo_id]["note"]:
            raise ValueError(f"the agent label of {repo_id} needs a note giving its evidence")
    review = read_labels(review_path)
    if set(review) != expected:
        raise ValueError("the review sheet must list exactly the flagged repositories")
    for repo_id in expected:
        if review[repo_id]["label"] != agent[repo_id]["label"] and not review[repo_id]["note"]:
            raise ValueError(f"changed label of {repo_id} needs a note giving the reason")
    refs = {
        "agent_labels": work.import_file(agent_path, "raw/seed/library-review/agent.csv"),
        "review_sheet": work.import_file(review_path, "raw/seed/library-review/review.csv"),
    }
    out = []
    for row in rows:
        repo_id = row["repo_id"]
        given, final = agent[repo_id], review[repo_id]
        out.append(
            {
                "repo_id": repo_id,
                "repo": row["repo"],
                "reasons": row["library_flag"]["reasons"],
                "agent_label": given["label"],
                "agent_note": given["note"],
                "label": final["label"],
                "status": "CONFIRMED" if final["label"] == given["label"] else "CHANGED",
                "note": final["note"],
            }
        )
    first = [row["agent_label"] for row in out]
    second = [row["label"] for row in out]
    report = {
        "flagged": len(out),
        "agent": dict(Counter(first)),
        "final": dict(Counter(second)),
        "confirmed": sum(row["status"] == "CONFIRMED" for row in out),
        "changed": sum(row["status"] == "CHANGED" for row in out),
        "agreement": round(sum(a == b for a, b in zip(first, second)) / len(out), 4) if out else None,
        "cohen_kappa_agent_vs_review": cohen_kappa(first, second),
        "confusion_agent_to_final": dict(sorted(Counter(f"{a}->{b}" for a, b in zip(first, second)).items())),
        "final_by_reason": {
            reasons: dict(Counter(row["label"] for row in out if " + ".join(row["reasons"]) == reasons))
            for reasons in sorted({" + ".join(row["reasons"]) for row in out})
        },
        "note": "The reviewer saw the agent's label; agreement measures how often the review changed it.",
    }
    return work.seal(
        STAGE,
        {"labels.jsonl": out, "report.json": report},
        inputs={"screen": work.stage_ref(SCREEN), **refs},
        flagged=len(out),
        excluded=sum(label != "APPLICATION" for label in second),
    )


def main() -> None:
    arg = parser(__doc__)
    arg.add_argument("--agent", type=Path, required=True, metavar="AGENT.csv", help="The agent's labels (repo_id, label, note)")
    arg.add_argument("--export", type=Path, metavar="SHEET.csv", help="Write the review sheet and stop")
    arg.add_argument("--review", type=Path, metavar="SHEET.csv", help="The reviewed sheet")
    args = arg.parse_args()
    if not (args.work / f"{SCREEN}/manifest.json").is_file():
        arg.error(f"complete Step 4 screening in {args.work} first")
    if bool(args.export) == bool(args.review):
        arg.error("give either --export or --review")
    work = Workspace(args.work, args.protocol)
    try:
        if args.export:
            if args.export.exists():
                raise ValueError(f"{args.export} exists; choose a new file")
            rows = flagged(work)
            agent = read_labels(args.agent)
            args.export.write_text(sheet(rows, agent), encoding="utf-8")
            unlabelled = [row["repo"] for row in rows if row["repo_id"] not in agent]
            print(json.dumps({"sheet": str(args.export), "flagged": len(rows), "agent_labels_missing": unlabelled}, indent=2))
            return
        manifest = collect(work, args.agent, args.review)
    except (ValueError, FileNotFoundError, EvidenceError) as error:
        arg.error(str(error))
    print(json.dumps(read_json(work.checked(manifest["outputs"]["report.json"])), indent=2))
    print_result(manifest)


if __name__ == "__main__":
    main()
