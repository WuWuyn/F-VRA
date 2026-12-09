"""Step 3b: screen every Step 3a repository by GitHub metadata, before any file is read.

Repositories are looked up through the GitHub GraphQL API by node ID, in sorted
node-ID order, in two passes. Batches run in parallel threads (`--workers`) and
are assembled in batch order, so the output does not depend on the thread
count. A request the server times out is split in half until it succeeds or
holds one repository; every attempt is kept with its request body and receipt
under `raw/github/graphql/`, so a replay takes the same splits.

1. Light pass, `repo_screen.light_batch_size` IDs per request, for every
   non-fork, non-upstream repository of Step 3a: flags, creation date, disk
   usage, stars, primary language and bytes per language, description and
   topics.
2. History pass, `repo_screen.history_batch_size` IDs per request, only for
   repositories that pass every light rule: the last default-branch commit
   before the cutoff (OID and date), the commits before the cutoff and the
   commits in `[cutoff - screen.activity_window_days, cutoff)`.

Rules are applied in a fixed order and each repository keeps the first rule it
fails as its status (`PASS` otherwise):

- `NO_METADATA`: the node no longer resolves to a repository;
- `NO_DESCRIPTION`: empty description;
- `NOT_SOURCE_REPOSITORY`: private, fork, mirror or template;
- `ARCHIVED`;
- `CREATED_AFTER_CUTOFF`;
- `NO_WEB_TERM`: no `web_terms` entry in the description or topics;
- `NONAPP_TERM`: a `nonapp_terms` entry in the description or topics;
- `PYTHON_TOO_SMALL`, `PYTHON_TOO_LARGE`: Python bytes outside
  `[python_bytes_min, python_bytes_max]` (bytes stand in for lines of code);
- `PYTHON_SHARE_LOW`: Python below `python_share_min` of language bytes;
- `REPO_TOO_LARGE`: disk usage above `max_disk_kib`;
- `NO_COMMIT_BEFORE_CUTOFF`: no default-branch commit before the cutoff;
- `TOO_FEW_COMMITS`: fewer than `min_commits_before_cutoff`;
- `INACTIVE`: fewer than `min_commits_in_window` commits in the window.

Terms match whole words, case ignored, with `-`, `_` and space equivalent; no
stemming. Flags, languages, size, description and topics are GitHub's current
values; commit history is read as of the cutoff from the current default
branch, filtered by commit date, which a committer can set freely.

The report gives a cumulative funnel in rule order and, for each rule, how many
repositories fail it alone among those it is evaluated on.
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
SETTING_KEYS = (
    "light_batch_size",
    "history_batch_size",
    "request_interval_seconds",
    "language_limit",
    "topic_limit",
    "web_terms",
    "nonapp_terms",
    "python_bytes_min",
    "python_bytes_max",
    "python_share_min",
    "max_disk_kib",
    "min_commits_before_cutoff",
    "min_commits_in_window",
)
LIGHT_QUERY = """
query($ids: [ID!]!, $languages: Int!, $topics: Int!) {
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
    }
  }
}
""".strip()
HISTORY_QUERY = """
query($ids: [ID!]!, $since: GitTimestamp!, $until: GitTimestamp!) {
  rateLimit { cost remaining resetAt }
  nodes(ids: $ids) {
    ... on Repository {
      id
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
LIGHT_RULES = (
    "NO_METADATA",
    "NO_DESCRIPTION",
    "NOT_SOURCE_REPOSITORY",
    "ARCHIVED",
    "CREATED_AFTER_CUTOFF",
    "NO_WEB_TERM",
    "NONAPP_TERM",
    "PYTHON_TOO_SMALL",
    "PYTHON_TOO_LARGE",
    "PYTHON_SHARE_LOW",
    "REPO_TOO_LARGE",
)
HISTORY_RULES = ("NO_COMMIT_BEFORE_CUTOFF", "TOO_FEW_COMMITS", "INACTIVE")
RULES = LIGHT_RULES + HISTORY_RULES


def settings(work: Workspace) -> dict:
    config = work.config.get("repo_screen")
    missing = [key for key in SETTING_KEYS if key not in (config or {})]
    if missing:
        raise EvidenceError("protocol.json lacks repo_screen settings: " + ", ".join(missing))
    if "screen" not in work.config or "activity_window_days" not in work.config["screen"]:
        raise EvidenceError("protocol.json lacks screen.activity_window_days")
    for key in ("light_batch_size", "history_batch_size"):
        if not 1 <= config[key] <= 100:
            raise ValueError(f"repo_screen.{key} must be between 1 and 100")
    return config


def term_pattern(terms: list[str]) -> re.Pattern:
    """Whole-word, case-insensitive match; hyphens, spaces and underscores are interchangeable."""
    parts = [re.escape(term.lower()).replace(r"\-", "[-_ ]").replace(r"\ ", "[-_ ]") for term in terms]
    return re.compile(r"(?<![a-z0-9])(" + "|".join(sorted(parts, key=len, reverse=True)) + r")(?![a-z0-9])")


def matched(pattern: re.Pattern, terms: list[str], text: str | None, topics: list[str]) -> list[str]:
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


def fetch_batch(raw: RawCapture, kind: str, query: str, ids: list[str], variables: dict, interval: float, calls: list) -> dict:
    """Node data by ID; a timed-out request is split in half, recursively."""
    body = {"query": query, "variables": variables | {"ids": ids}}
    path, receipt = post(raw, f"github/graphql/{kind}/{digest(body)}.json", body, interval)
    data = {}
    if receipt["status"] == 200:
        try:
            data = read_json(path)
        except ValueError:
            # GitHub occasionally answers 200 with an empty or truncated body;
            # it is kept as recorded and handled like a timeout.
            data = {}
    nodes = (data.get("data") or {}).get("nodes")
    calls.append(
        {
            "pass": kind,
            "ids": len(ids),
            "http_status": receipt["status"],
            "receipt": raw.evidence(path),
            "errors": [error.get("type") for error in data.get("errors") or []],
            "cost": ((data.get("data") or {}).get("rateLimit") or {}).get("cost"),
            "resolved": nodes is not None and len(nodes) == len(ids),
        }
    )
    if nodes is not None and len(nodes) == len(ids):
        return dict(zip(ids, nodes))
    if len(ids) == 1:
        return {ids[0]: {"_failed": receipt["status"]}}
    middle = len(ids) // 2
    return fetch_batch(raw, kind, query, ids[:middle], variables, interval, calls) | fetch_batch(
        raw, kind, query, ids[middle:], variables, interval, calls
    )


def run_pass(work, fetch, workers, kind, query, ids, size, variables, interval) -> tuple[dict, list]:
    chunks = [ids[start : start + size] for start in range(0, len(ids), size)]
    local = threading.local()
    done = [0]
    guard = threading.Lock()

    def run(chunk: list[str]) -> tuple[dict, list]:
        if not hasattr(local, "raw"):
            local.raw = RawCapture(work, fetch)
        chunk_calls: list = []
        found = fetch_batch(local.raw, kind, query, chunk, variables, interval, chunk_calls)
        with guard:
            done[0] += 1
            if done[0] % 50 == 0 or done[0] == len(chunks):
                print(f"Step 3b   {kind}   {done[0]}/{len(chunks)} batches", flush=True)
        return found, chunk_calls

    found, calls = {}, []
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        for chunk_found, chunk_calls in pool.map(run, chunks):
            found |= chunk_found
            calls.extend(chunk_calls)
    return found, calls


def describe(node_id: str, node: dict | None, web: tuple, nonapp: tuple) -> dict:
    if not node or "_failed" in node:
        return {"node_id": node_id, "metadata": "QUERY_FAILED" if node else "REPO_UNAVAILABLE"}
    languages = {edge["node"]["name"]: edge["size"] for edge in node["languages"]["edges"]}
    topics = [item["topic"]["name"] for item in node["repositoryTopics"]["nodes"]]
    total = node["languages"]["totalSize"]
    python = languages.get("Python", 0)
    return {
        "node_id": node_id,
        "metadata": "OK",
        "repo_id": node["databaseId"],
        "full_name": node["nameWithOwner"],
        "archived": node["isArchived"],
        "mirror": node["isMirror"],
        "template": node["isTemplate"],
        "fork": node["isFork"],
        "private": node["isPrivate"],
        "created_at": node["createdAt"],
        "pushed_at": node["pushedAt"],
        "disk_kib": node["diskUsage"],
        "stars": node["stargazerCount"],
        "forks": node["forkCount"],
        "license": (node.get("licenseInfo") or {}).get("spdxId"),
        "primary_language": (node.get("primaryLanguage") or {}).get("name"),
        "languages": languages,
        "language_bytes": total,
        "python_bytes": python,
        "python_share": round(python / total, 4) if total else 0.0,
        "description": node.get("description"),
        "topics": topics,
        "web_terms": matched(web[0], web[1], node.get("description"), topics),
        "nonapp_terms": matched(nonapp[0], nonapp[1], node.get("description"), topics),
    }


def history(node: dict | None) -> dict:
    if not node or "_failed" in node:
        return {"history": "QUERY_FAILED" if node else "REPO_UNAVAILABLE"}
    branch = node.get("defaultBranchRef") or {}
    target = branch.get("target") or {}
    before = target.get("before") or {}
    last = (before.get("nodes") or [None])[0]
    return {
        "history": "OK",
        "default_branch": branch.get("name"),
        "head_before_cutoff": last["oid"] if last else None,
        "head_committed_at": last["committedDate"] if last else None,
        "commits_before_cutoff": before.get("totalCount", 0),
        "commits_in_window": (target.get("window") or {}).get("totalCount", 0),
    }


def light_failures(row: dict, config: dict, cutoff: str) -> list[str]:
    """Every light rule the repository fails, in rule order."""
    if row["metadata"] != "OK":
        return ["NO_METADATA"]
    failed = []
    if not (row["description"] or "").strip():
        failed.append("NO_DESCRIPTION")
    if row["private"] or row["fork"] or row["mirror"] or row["template"]:
        failed.append("NOT_SOURCE_REPOSITORY")
    if row["archived"]:
        failed.append("ARCHIVED")
    if row["created_at"] >= cutoff:
        failed.append("CREATED_AFTER_CUTOFF")
    if not row["web_terms"]:
        failed.append("NO_WEB_TERM")
    if row["nonapp_terms"]:
        failed.append("NONAPP_TERM")
    if row["python_bytes"] < config["python_bytes_min"]:
        failed.append("PYTHON_TOO_SMALL")
    if row["python_bytes"] > config["python_bytes_max"]:
        failed.append("PYTHON_TOO_LARGE")
    if row["python_share"] < config["python_share_min"]:
        failed.append("PYTHON_SHARE_LOW")
    if row["disk_kib"] > config["max_disk_kib"]:
        failed.append("REPO_TOO_LARGE")
    return failed


def history_failures(row: dict, config: dict) -> list[str]:
    if row["history"] != "OK" or not row["head_before_cutoff"]:
        return ["NO_COMMIT_BEFORE_CUTOFF"]
    failed = []
    if row["commits_before_cutoff"] < config["min_commits_before_cutoff"]:
        failed.append("TOO_FEW_COMMITS")
    if row["commits_in_window"] < config["min_commits_in_window"]:
        failed.append("INACTIVE")
    return failed


def quantiles(values: list[float]) -> dict:
    if len(values) < 2:
        return {}
    cuts = statistics.quantiles(values, n=20, method="inclusive")
    return {"p5": cuts[0], "p25": cuts[4], "p50": cuts[9], "p75": cuts[14], "p95": cuts[18], "max": max(values)}


def collect(work: Workspace, *, fetch: bool, workers: int = 4) -> dict:
    config = settings(work)
    search_ref = work.stage_ref("search")
    if work.path(f"{STAGE}/manifest.json").is_file():
        if work.manifest(STAGE)["inputs"]["search"] != search_ref:
            raise EvidenceError("repository screening belongs to a different search")
    hits = work.rows("search", "hits.jsonl")
    ids = sorted({row["node_id"] for row in hits if not row["fork"] and not row["upstream"]})
    cutoff = work.cutoff.isoformat().replace("+00:00", "Z")
    since = (work.cutoff - timedelta(days=work.config["screen"]["activity_window_days"])).isoformat().replace("+00:00", "Z")
    web = (term_pattern(config["web_terms"]), config["web_terms"])
    nonapp = (term_pattern(config["nonapp_terms"]), config["nonapp_terms"])
    interval = config["request_interval_seconds"]

    found, calls = run_pass(
        work, fetch, workers, "light", LIGHT_QUERY, ids, config["light_batch_size"],
        {"languages": config["language_limit"], "topics": config["topic_limit"]}, interval,
    )
    rows = []
    for node_id in ids:
        row = describe(node_id, found.get(node_id), web, nonapp)
        row["light_failures"] = light_failures(row, config, cutoff)
        rows.append(row)
    survivors = [row["node_id"] for row in rows if not row["light_failures"]]
    found, history_calls = run_pass(
        work, fetch, workers, "history", HISTORY_QUERY, survivors, config["history_batch_size"],
        {"since": since, "until": cutoff}, interval,
    )
    calls.extend(history_calls)
    for row in rows:
        if row["light_failures"]:
            row["history_failures"] = []
        else:
            row |= history(found.get(row["node_id"]))
            row["history_failures"] = history_failures(row, config)
        failures = row["light_failures"] + row["history_failures"]
        row["status"] = failures[0] if failures else "PASS"

    position = {rule: index for index, rule in enumerate(RULES)}
    funnel, remaining = [], len(rows)
    for rule in RULES:
        remaining -= sum(1 for row in rows if row["status"] == rule)
        funnel.append({"after": rule, "repositories": remaining})
    evaluated = {rule: [row for row in rows if row["metadata"] == "OK"] for rule in LIGHT_RULES[1:]}
    alone = {
        rule: sum(rule in row["light_failures"] for row in evaluated[rule]) for rule in LIGHT_RULES[1:]
    }
    history_rows = [row for row in rows if not row["light_failures"]]
    alone |= {rule: sum(rule in row["history_failures"] for row in history_rows) for rule in HISTORY_RULES}
    ok = [row for row in rows if row["metadata"] == "OK"]
    passed = [row for row in rows if row["status"] == "PASS"]
    hits_per_repo = Counter(row["node_id"] for row in hits if not row["fork"] and not row["upstream"])
    report = {
        "settings": config,
        "cutoff": cutoff,
        "activity_since": since,
        "repositories": len(rows),
        "passed": len(passed),
        "status": {rule: count for rule, count in sorted(Counter(row["status"] for row in rows).items(), key=lambda item: position.get(item[0], -1))},
        "funnel": funnel,
        "fails_rule_alone": alone,
        "fails_rule_alone_base": {"light": len(ok), "history": len(history_rows)},
        "graphql_requests": {kind: sum(1 for call in calls if call["pass"] == kind) for kind in ("light", "history")},
        "graphql_cost": sum(call["cost"] or 0 for call in calls),
        "split_requests": sum(1 for call in calls if not call["resolved"]),
        "distributions_with_metadata": {
            "python_bytes": quantiles([row["python_bytes"] for row in ok]),
            "python_share": quantiles([row["python_share"] for row in ok]),
            "disk_kib": quantiles([row["disk_kib"] for row in ok]),
            "stars": quantiles([row["stars"] for row in ok]),
        },
        "distributions_passed": {
            "python_bytes": quantiles([row["python_bytes"] for row in passed]),
            "commits_before_cutoff": quantiles([row["commits_before_cutoff"] for row in passed]),
            "commits_in_window": quantiles([row["commits_in_window"] for row in passed]),
            "stars": quantiles([row["stars"] for row in passed]),
            "hits_per_repository": quantiles([hits_per_repo[row["node_id"]] for row in passed]),
        },
        "with_topics": sum(1 for row in ok if row["topics"]),
        "web_terms": dict(Counter(term for row in ok for term in row["web_terms"]).most_common()),
        "nonapp_terms": dict(Counter(term for row in ok for term in row["nonapp_terms"]).most_common()),
    }
    return work.seal(
        STAGE,
        {"repositories.jsonl": rows, "graphql_calls.jsonl": calls, "report.json": report},
        inputs={"search": search_ref},
        repositories=len(rows),
        passed=len(passed),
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
    print(json.dumps({key: report[key] for key in ("repositories", "passed", "status", "funnel", "fails_rule_alone", "graphql_requests", "split_requests")}, indent=2))
    print_result(manifest)


if __name__ == "__main__":
    main()
