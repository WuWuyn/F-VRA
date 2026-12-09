"""Step 3a: search GitHub for dependency files that name a distribution of the CVE set.

For every distribution in the frozen CVE set, GitHub Code Search is asked once
per file kind in `code_search.files` and per spelling of the name (canonical,
and with underscores when it has hyphens), for page 1 of up to `per_page`
results. Hits whose file name does not fully match the kind's `name_pattern`
are dropped; GitHub's `filename:` qualifier matches substrings.

No file is downloaded here. The stage records every hit with its repository ID
and GraphQL node ID, so Step 3b can screen repositories by metadata before any
dependency file is read. Search pages are kept with receipts under
`raw/github/code-search/`, the same names Step 3 used, so earlier captures are
reused.
"""

from __future__ import annotations

import json
import re
from collections import Counter

from .common import RawCapture, Workspace, digest, parser, print_result, rank, read_json
from .step03_discovery import SEARCH_URL, get, search_terms, settings

STAGE = "search"


def collect(work: Workspace, *, fetch: bool) -> dict:
    config = settings(work)
    sample_ref = work.stage_ref("cve_sample")
    if work.path(f"{STAGE}/manifest.json").is_file():
        if work.manifest(STAGE)["inputs"]["cve_sample"] != sample_ref:
            raise ValueError("search belongs to a different CVE set")
    names = sorted({row["distribution"] for row in work.rows("cve_sample", "sample.jsonl")})
    upstream: dict[str, set] = {}
    for row in work.iter_rows("cves", "vf_candidates.jsonl"):
        if row.get("upstream_repo") and row["distribution"] in names:
            upstream.setdefault(row["distribution"], set()).add(
                row["upstream_repo"].rstrip("/").lower().removeprefix("https://github.com/")
            )
    raw = RawCapture(work, fetch)
    queries, hits = [], []
    for number, name in enumerate(names, start=1):
        print(f"Step 3a   {number}/{len(names)}   {name}", flush=True)
        seen = set()
        for spec in config["files"]:
            pattern = re.compile(spec["name_pattern"])
            for term in search_terms(name):
                query = f'"{term}" {spec["query"]}'
                for page in range(1, config["pages"] + 1):
                    params = {"q": query, "per_page": config["per_page"], "page": page}
                    path, receipt = get(
                        raw,
                        f"github/code-search/{digest(params)}.json",
                        SEARCH_URL,
                        params=params,
                        accept="application/vnd.github+json",
                        min_interval=config["search_interval_seconds"],
                    )
                    record = {
                        "distribution": name,
                        "filename": spec["kind"],
                        "query": query,
                        "page": page,
                        "http_status": receipt["status"],
                        "receipt": raw.evidence(path),
                    }
                    if receipt["status"] != 200:
                        queries.append(record | {"status": "SEARCH_UNAVAILABLE"})
                        break
                    data = read_json(path)
                    items = data.get("items") or []
                    kept = 0
                    for item in items:
                        repo = item["repository"]
                        key = (repo["id"], item["path"])
                        if key in seen or not pattern.fullmatch(item["name"]):
                            continue
                        seen.add(key)
                        kept += 1
                        hits.append(
                            {
                                "distribution": name,
                                "filename": spec["kind"],
                                "repo_id": repo["id"],
                                "node_id": repo["node_id"],
                                "full_name": repo["full_name"],
                                "fork": bool(repo.get("fork")),
                                "upstream": repo["full_name"].lower() in upstream.get(name, set()),
                                "path": item["path"],
                                "blob_sha": item["sha"],
                                "rank_hash": rank(work.seed, "discovery", f"{name}|{repo['id']}|{item['path']}")[0],
                            }
                        )
                    queries.append(
                        record
                        | {
                            "status": "CAPTURED",
                            "total_count": data["total_count"],
                            "incomplete_results": data["incomplete_results"],
                            "returned": len(items),
                            "kept": kept,
                            "truncated": data["total_count"] > config["per_page"] * config["pages"],
                        }
                    )
                    if page * config["per_page"] >= min(data["total_count"], 1000):
                        break
    repos = {row["repo_id"] for row in hits}
    report = {
        "distributions": len(names),
        "search_requests": len(queries),
        "query_status": dict(Counter(row["status"] for row in queries)),
        "truncated_queries": sum(1 for row in queries if row.get("truncated")),
        "hits": len(hits),
        "hits_by_kind": dict(sorted(Counter(row["filename"] for row in hits).items())),
        "distinct_files": len({(row["repo_id"], row["blob_sha"]) for row in hits}),
        "repositories": len(repos),
        "fork_hits": sum(row["fork"] for row in hits),
        "upstream_hits": sum(row["upstream"] for row in hits),
        "distributions_without_hits": sorted(set(names) - {row["distribution"] for row in hits}),
    }
    return work.seal(
        STAGE,
        {"queries.jsonl": queries, "hits.jsonl": hits, "report.json": report},
        inputs={"cve_sample": sample_ref, "cves": work.stage_ref("cves")},
        repositories=len(repos),
    )


def main() -> None:
    arg = parser(__doc__, network=True)
    args = arg.parse_args()
    if not (args.work / "cve_sample/manifest.json").is_file():
        arg.error(f"freeze the CVE set in {args.work} before searching")
    work = Workspace(args.work, args.protocol)
    try:
        manifest = collect(work, fetch=args.fetch)
    except (ValueError, FileNotFoundError) as error:
        arg.error(str(error))
    report = read_json(work.checked(manifest["outputs"]["report.json"]))
    print(json.dumps({key: value for key, value in report.items() if key != "distributions_without_hits"}, indent=2))
    print_result(manifest)


if __name__ == "__main__":
    main()
