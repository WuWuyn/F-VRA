"""Step 3b: repository metadata for every Step 3a hit, before any dependency file is read.

Repositories are looked up through the GitHub GraphQL API by node ID,
`repo_metadata.batch_size` per request, in sorted node-ID order. Batches run
in parallel threads (`--workers`); results are assembled in batch order, so
the output does not depend on the thread count. A request that
the server times out is recorded and split in half until it succeeds or holds
one repository, so a replay takes the same splits. For each repository the
stage records, as of the cutoff where GitHub allows it:

- flags: archived, mirror, template, fork, private; creation date;
- size and language: disk usage, primary language, bytes per language
  (Python bytes stand in for lines of code);
- popularity: stars and forks (recorded, not used to select);
- activity: the last default-branch commit before the cutoff (OID and date),
  the commits before the cutoff, and the commits in
  `[cutoff - screen.activity_window_days, cutoff)`;
- text: description and topics, with the protocol's web-application and
  non-application terms that match them.

Nothing is filtered here. The report gives the funnel each candidate rule would
produce, so thresholds can be fixed in the protocol before Step 3c reads any
dependency file. History counts use the current default branch, filtered by
commit date; committer dates can be set freely, which is reported as a limit.
"""

from __future__ import annotations

import json
import re
import statistics
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from time import sleep, time

from requests import ConnectionError as RequestsConnectionError
from requests import HTTPError, Timeout

from .common import EvidenceError, RawCapture, Workspace, digest, parser, print_result, read_json

STAGE = "repos"
GRAPHQL_URL = "https://api.github.com/graphql"
SETTING_KEYS = ("batch_size", "request_interval_seconds", "language_limit", "topic_limit", "web_terms", "nonapp_terms")
QUERY = """
query($ids: [ID!]!, $since: GitTimestamp!, $until: GitTimestamp!, $languages: Int!, $topics: Int!) {
  rateLimit { cost remaining resetAt }
  nodes(ids: $ids) {
    ... on Repository {
      id databaseId nameWithOwner isArchived isMirror isTemplate isFork isPrivate
      createdAt pushedAt diskUsage stargazerCount forkCount description
      primaryLanguage { name }
      languages(first: $languages, orderBy: {field: SIZE, direction: DESC}) {
        totalSize edges { size node { name } }
      }
      repositoryTopics(first: $topics) { nodes { topic { name } } }
      licenseInfo { spdxId }
      defaultBranchRef {
        name
        target {
          ... on Commit {
            before: history(first: 1, until: $until) { totalCount nodes { oid committedDate } }
            window: history(since: $since, until: $until) { totalCount }
          }
        }
      }
    }
  }
}
""".strip()


def settings(work: Workspace) -> dict:
    config = work.config.get("repo_metadata")
    missing = [key for key in SETTING_KEYS if key not in (config or {})]
    if missing:
        raise EvidenceError("protocol.json lacks repo_metadata settings: " + ", ".join(missing))
    if "screen" not in work.config or "activity_window_days" not in work.config["screen"]:
        raise EvidenceError("protocol.json lacks screen.activity_window_days")
    if not 1 <= config["batch_size"] <= 100:
        raise ValueError("repo_metadata.batch_size must be between 1 and 100")
    return config


def term_pattern(terms: list[str]) -> re.Pattern:
    """Whole-word, case-insensitive match; hyphens, spaces and underscores are interchangeable."""
    parts = [re.escape(term.lower()).replace(r"\-", "[-_ ]").replace(r"\ ", "[-_ ]") for term in terms]
    return re.compile(r"(?<![a-z0-9])(" + "|".join(sorted(parts, key=len, reverse=True)) + r")(?![a-z0-9])")


def matched(pattern: re.Pattern, terms: list[str], text: str, topics: list[str]) -> list[str]:
    found = {item.group(1) for item in pattern.finditer((text or "").lower())}
    for topic in topics:
        found |= {item.group(1) for item in pattern.finditer(topic.lower())}
    normal = {re.sub(r"[-_ ]", "-", term.lower()): term for term in terms}
    return sorted({normal.get(re.sub(r"[-_ ]", "-", item), item) for item in found})


def post(raw: RawCapture, name: str, body: dict, interval: float):
    """RawCapture.post with waits for GitHub rate limits and dropped connections."""
    for attempt in range(6):
        try:
            return raw.post(name, GRAPHQL_URL, body, min_interval=interval)
        except (RequestsConnectionError, Timeout):
            if attempt == 5:
                raise
            sleep(10 * 2**attempt)
        except HTTPError as error:
            response = error.response
            if response is None or response.status_code not in {403, 429} or attempt == 5:
                raise
            reset = response.headers.get("Retry-After") or response.headers.get("X-RateLimit-Reset")
            wait = 60.0
            if reset and reset.isdigit():
                value = int(reset)
                wait = value if value < 10**6 else max(0, value - time()) + 1
            sleep(min(wait, 900))
    raise AssertionError("unreachable")


def fetch_batch(raw: RawCapture, ids: list[str], variables: dict, interval: float, calls: list) -> dict:
    """Node data by ID; a timed-out request is split in half, recursively."""
    body = {"query": QUERY, "variables": variables | {"ids": ids}}
    path, receipt = post(raw, f"github/graphql/repos/{digest(body)}.json", body, interval)
    data = read_json(path) if receipt["status"] == 200 else {}
    nodes = (data.get("data") or {}).get("nodes")
    calls.append({"ids": len(ids), "http_status": receipt["status"], "receipt": raw.evidence(path), "errors": [error.get("type") for error in data.get("errors") or []], "cost": ((data.get("data") or {}).get("rateLimit") or {}).get("cost")})
    if nodes is not None and len(nodes) == len(ids):
        return {node_id: node for node_id, node in zip(ids, nodes)}
    if len(ids) == 1:
        return {ids[0]: {"_failed": receipt["status"]}}
    middle = len(ids) // 2
    return fetch_batch(raw, ids[:middle], variables, interval, calls) | fetch_batch(raw, ids[middle:], variables, interval, calls)


def describe(node_id: str, node: dict | None, web: tuple, nonapp: tuple) -> dict:
    if not node or "_failed" in node:
        return {"node_id": node_id, "status": "QUERY_FAILED" if node else "REPO_UNAVAILABLE"}
    languages = {edge["node"]["name"]: edge["size"] for edge in node["languages"]["edges"]}
    topics = [item["topic"]["name"] for item in node["repositoryTopics"]["nodes"]]
    branch = node.get("defaultBranchRef") or {}
    target = branch.get("target") or {}
    before = (target.get("before") or {})
    last = (before.get("nodes") or [None])[0]
    total = node["languages"]["totalSize"]
    python = languages.get("Python", 0)
    return {
        "node_id": node_id,
        "status": "OK",
        "repo_id": node["databaseId"],
        "full_name": node["nameWithOwner"],
        "archived": node["isArchived"],
        "mirror": node["isMirror"],
        "template": node["isTemplate"],
        "fork": node["isFork"],
        "private": node["isPrivate"],
        "created_at": node["createdAt"],
        "pushed_at": node["pushedAt"],
        "disk_kb": node["diskUsage"],
        "stars": node["stargazerCount"],
        "forks": node["forkCount"],
        "license": (node.get("licenseInfo") or {}).get("spdxId"),
        "primary_language": (node.get("primaryLanguage") or {}).get("name"),
        "languages": languages,
        "language_bytes": total,
        "python_bytes": python,
        "python_share": round(python / total, 4) if total else 0.0,
        "default_branch": branch.get("name"),
        "head_before_cutoff": last["oid"] if last else None,
        "head_committed_at": last["committedDate"] if last else None,
        "commits_before_cutoff": before.get("totalCount", 0),
        "commits_in_window": (target.get("window") or {}).get("totalCount", 0),
        "description": node.get("description"),
        "topics": topics,
        "web_terms": matched(web[0], web[1], node.get("description"), topics),
        "nonapp_terms": matched(nonapp[0], nonapp[1], node.get("description"), topics),
    }


def quantiles(values: list[float]) -> dict:
    if len(values) < 2:
        return {}
    cuts = statistics.quantiles(values, n=20, method="inclusive")
    return {"p5": cuts[0], "p25": cuts[4], "p50": cuts[9], "p75": cuts[14], "p95": cuts[18], "max": max(values)}


def funnel(rows: list[dict], cutoff) -> list[dict]:
    """Survivors after each cumulative candidate rule, in a cheap-to-strict order."""
    before = cutoff.isoformat().replace("+00:00", "Z")
    rules = [
        ("metadata available", lambda row: row["status"] == "OK"),
        ("public, not fork, mirror or template", lambda row: not (row["private"] or row["fork"] or row["mirror"] or row["template"])),
        ("not archived", lambda row: not row["archived"]),
        ("created before cutoff", lambda row: row["created_at"] < before),
        ("default-branch commit before cutoff", lambda row: row["head_before_cutoff"] is not None),
        ("commit in activity window", lambda row: row["commits_in_window"] > 0),
        ("primary language Python", lambda row: row["primary_language"] == "Python"),
        ("web term in description or topics", lambda row: bool(row["web_terms"])),
        ("no non-application term", lambda row: not row["nonapp_terms"]),
    ]
    out, kept = [], rows
    for label, rule in rules:
        kept = [row for row in kept if rule(row)]
        out.append({"rule": label, "repositories": len(kept)})
    return out


def collect(work: Workspace, *, fetch: bool, workers: int = 4) -> dict:
    config = settings(work)
    search_ref = work.stage_ref("search")
    if work.path(f"{STAGE}/manifest.json").is_file():
        if work.manifest(STAGE)["inputs"]["search"] != search_ref:
            raise EvidenceError("repository metadata belongs to a different search")
    hits = work.rows("search", "hits.jsonl")
    ids = sorted({row["node_id"] for row in hits if not row["fork"] and not row["upstream"]})
    cutoff = work.cutoff
    variables = {
        "since": (cutoff - timedelta(days=work.config["screen"]["activity_window_days"])).isoformat().replace("+00:00", "Z"),
        "until": cutoff.isoformat().replace("+00:00", "Z"),
        "languages": config["language_limit"],
        "topics": config["topic_limit"],
    }
    web = (term_pattern(config["web_terms"]), config["web_terms"])
    nonapp = (term_pattern(config["nonapp_terms"]), config["nonapp_terms"])
    size = config["batch_size"]
    chunks = [ids[start : start + size] for start in range(0, len(ids), size)]
    local = threading.local()
    done = [0]
    guard = threading.Lock()

    def run(chunk: list[str]) -> tuple[dict, list]:
        if not hasattr(local, "raw"):
            local.raw = RawCapture(work, fetch)
        chunk_calls: list = []
        found = fetch_batch(local.raw, chunk, variables, config["request_interval_seconds"], chunk_calls)
        with guard:
            done[0] += 1
            if done[0] % 50 == 0:
                print(f"Step 3b   {done[0]}/{len(chunks)} batches", flush=True)
        return found, chunk_calls

    calls, rows = [], []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for chunk, (found, chunk_calls) in zip(chunks, pool.map(run, chunks)):
            calls.extend(chunk_calls)
            rows.extend(describe(node_id, found.get(node_id), web, nonapp) for node_id in chunk)
    ok = [row for row in rows if row["status"] == "OK"]
    hits_per_repo = Counter(row["node_id"] for row in hits)
    report = {
        "settings": config,
        "variables": {key: variables[key] for key in ("since", "until")},
        "repositories": len(rows),
        "status": dict(Counter(row["status"] for row in rows)),
        "graphql_requests": len(calls),
        "graphql_cost": sum(call["cost"] or 0 for call in calls),
        "split_requests": sum(1 for call in calls if call["http_status"] != 200 or call["errors"]),
        "funnel": funnel(rows, cutoff),
        "primary_language": dict(Counter(row["primary_language"] for row in ok).most_common(15)),
        "distributions": {
            "python_bytes": quantiles([row["python_bytes"] for row in ok]),
            "commits_before_cutoff": quantiles([row["commits_before_cutoff"] for row in ok]),
            "commits_in_window": quantiles([row["commits_in_window"] for row in ok]),
            "stars": quantiles([row["stars"] for row in ok]),
            "hits_per_repository": quantiles(list(hits_per_repo.values())),
        },
        "web_terms": dict(Counter(term for row in ok for term in row["web_terms"]).most_common()),
        "nonapp_terms": dict(Counter(term for row in ok for term in row["nonapp_terms"]).most_common()),
    }
    return work.seal(
        STAGE,
        {"repositories.jsonl": rows, "graphql_calls.jsonl": calls, "report.json": report},
        inputs={"search": search_ref},
        repositories=len(rows),
    )


def main() -> None:
    arg = parser(__doc__, network=True)
    arg.add_argument("--workers", type=int, default=4, help="parallel GraphQL requests; output does not depend on it")
    args = arg.parse_args()
    if not (args.work / "search/manifest.json").is_file():
        arg.error(f"run Step 3a search in {args.work} first")
    work = Workspace(args.work, args.protocol)
    try:
        manifest = collect(work, fetch=args.fetch, workers=args.workers)
    except (ValueError, FileNotFoundError) as error:
        arg.error(str(error))
    report = read_json(work.checked(manifest["outputs"]["report.json"]))
    print(json.dumps({key: value for key, value in report.items() if key != "settings"}, indent=2))
    print_result(manifest)


if __name__ == "__main__":
    main()
