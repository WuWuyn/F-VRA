"""Step 7: freeze independent source reviews and adjudicate disagreements."""

from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path

from .common import Workspace, jsonl, parser, print_result
from .step04_profiles import freeze_ref

DECISIONS = {"REACHABLE", "UNREACHABLE_IN_SCOPE", "UNKNOWN"}


def _review(work: Workspace, row: dict, query: dict, folder: Path) -> dict:
    decision = row["decision"]
    if decision not in DECISIONS or not row["reviewer"] or not row["reason"]:
        raise ValueError("review requires an identity, decision and rationale")
    if row.get("role", "reviewer") not in {"reviewer", "adjudicator"}:
        raise ValueError("unknown reviewer role")
    verified = {vf["vf_id"]: vf["qualified_name"] for vf in query["vf_anchors"]}
    if decision == "REACHABLE":
        graph_path = row.get("path", [])
        if (
            not graph_path
            or graph_path[0] not in query["entry_points"]
            or graph_path[-1] != verified.get(row.get("target_vf_id"))
        ):
            raise ValueError(
                "positive review must start at a frozen root and end at an exact VF"
            )
    if decision == "UNREACHABLE_IN_SCOPE" and (
        row.get("frontier_complete") is not True
        or set(row.get("covered_vf_ids", [])) != verified.keys()
    ):
        raise ValueError(
            "negative review requires a closed frontier for every frozen VF"
        )
    return row | {"evidence": freeze_ref(work, folder, row["evidence"])}


def collect(work: Workspace, reviews: Path, name: str = "reviews") -> dict:
    if name != "reviews" and not (
        name.startswith("reviews-") and name.removeprefix("reviews-").isalnum()
    ):
        raise ValueError(
            "review name must be reviews or reviews-<alphanumeric version>"
        )
    queries_stage = work.manifest("queries")
    queries = {row["query_id"]: row for row in work.rows("queries", "queries.jsonl")}
    frozen = work.import_file(reviews, f"raw/seed/{name}.jsonl")
    by_query = defaultdict(list)
    roles = set()
    for row in jsonl(work.checked(frozen)):
        query = queries.get(row["query_id"])
        if (
            row["query_stage_id"] != queries_stage["stage_id"]
            or not query
            or query["status"] != "READY_FOR_REVIEW"
        ):
            raise ValueError(
                "review does not refer to a ready query in this frozen release"
            )
        identity = row["query_id"], row["reviewer"]
        if identity in roles:
            raise ValueError("each reader may submit only one review per query")
        roles.add(identity)
        by_query[row["query_id"]].append(
            _review(work, row, query, reviews.resolve().parent)
        )
    labels, ledger = [], []
    for identifier, query in sorted(queries.items()):
        group = sorted(by_query[identifier], key=lambda row: row["reviewer"])
        readers = [row for row in group if row.get("role", "reviewer") == "reviewer"]
        adjudicators = [row for row in group if row.get("role") == "adjudicator"]
        if len(readers) > 2 or len(adjudicators) > 1:
            raise ValueError(
                "expected two independent readers and at most one adjudicator"
            )
        agreeing = len({row["decision"] for row in readers}) == 1
        if adjudicators and (len(readers) != 2 or agreeing):
            raise ValueError(
                "adjudication requires two independent, disagreeing readers"
            )
        representative = None
        status = query["status"]
        if len(readers) == 2:
            if agreeing or adjudicators:
                representative = readers[0] if agreeing else adjudicators[0]
                status = "AGREED" if agreeing else "ADJUDICATED"
            else:
                status = "DISAGREEMENT"
        elif status == "READY_FOR_REVIEW":
            status = "PENDING_REVIEW"
        label = {
            "query_id": identifier,
            "decision": "UNKNOWN",
            "status": status,
            "reviewed": representative is not None,
            "readers": [row["reviewer"] for row in readers],
        }
        if representative:
            label.update(
                decision=representative["decision"], final_review=representative
            )
        labels.append(label)
        ledger.extend(group)
    return work.seal(
        name,
        {"labels.jsonl": labels, "review_ledger.jsonl": ledger},
        inputs={
            "queries": work.stage_ref("queries"),
            "review_log": frozen,
        },
        labels=dict(Counter(row["status"] for row in labels)),
    )


def main() -> None:
    arg = parser(__doc__)
    arg.add_argument("--reviews", type=Path, required=True)
    arg.add_argument("--name", default="reviews")
    args = arg.parse_args()
    print_result(collect(Workspace(args.work, args.protocol), args.reviews, args.name))


if __name__ == "__main__":
    main()
