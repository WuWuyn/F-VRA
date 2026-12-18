"""Step 2: build and sample a downstream frame from frozen public push events."""

from __future__ import annotations

import gzip
import json
import re
import sqlite3
import tarfile
from contextlib import closing
from datetime import timedelta
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory

from .common import (
    RawCapture,
    Workspace,
    digest,
    parser,
    print_result,
    rank,
    read_json,
    utc,
)
from .step01_cves import REVISION

REPO_NAME = re.compile(r"[\w.-]+/[\w.-]+", re.ASCII)
MANIFEST = re.compile(
    r"(?:pyproject\.toml|uv\.lock|poetry\.lock|pylock(?:\.[\w.-]+)?\.toml|Pipfile(?:\.lock)?"
    r"|setup\.(?:cfg|py)|requirements[^/]*\.(?:txt|in))",
    re.IGNORECASE,
)
NON_RUNTIME = {
    "test",
    "tests",
    "doc",
    "docs",
    "example",
    "examples",
    "vendor",
    "vendored",
}
ACTIVITY_ARCHIVES = {
    "gharchive": "https://data.gharchive.org",
    "opendigger": "https://gharchive.open-digger.cn",
}


def archives(work: Workspace):
    config = work.config
    provider = config.get("activity_archive_source", "gharchive")
    if provider not in ACTIVITY_ARCHIVES:
        raise ValueError(f"unknown activity archive source: {provider}")
    host = ACTIVITY_ARCHIVES[provider]
    hour = utc(config.get("activity_archive_start", config["activity_start"]))
    end = utc(config.get("activity_archive_end", config["cutoff"]))
    if hour >= end or any(
        at.minute or at.second or at.microsecond for at in (hour, end)
    ):
        raise ValueError(
            "activity archive window must have ordered UTC hour boundaries"
        )
    while hour < end:
        key = f"{hour:%Y-%m-%d}-{hour.hour}"
        yield f"{provider}/{key}.json.gz", f"{host}/{key}.json.gz"
        hour += timedelta(hours=1)


def push(work: Workspace, event: dict) -> tuple | None:
    if event.get("type") != "PushEvent" or event.get("public") is not True:
        return None
    stamp = utc(event["created_at"])
    repo_id = str(event["repo"]["id"])
    name = event["repo"]["name"]
    event_id = str(event["id"])
    branch = event["payload"].get("ref", "")
    head = event["payload"].get("head", "")
    if not (
        work.start <= stamp < work.cutoff
        and isinstance(branch, str)
        and branch.startswith("refs/heads/")
        and isinstance(head, str)
        and REVISION.fullmatch(head)
        and any(character != "0" for character in head)
        and repo_id.isdecimal()
        and event_id.isdecimal()
        and REPO_NAME.fullmatch(name)
    ):
        return None
    return repo_id, stamp.isoformat(), int(event_id), name, branch, head


def _materialize(
    work: Workspace, raw: RawCapture, database: sqlite3.Connection
) -> tuple[list, int]:
    database.executescript("""
        CREATE TABLE branches (
            repo_id TEXT, at TEXT, event_id INTEGER, name TEXT, branch TEXT, head TEXT,
            PRIMARY KEY(repo_id, branch)
        );
        CREATE TABLE candidate (
            repo_id TEXT PRIMARY KEY, at TEXT, event_id INTEGER, name TEXT, hash TEXT, dev_hash TEXT
        );
    """)
    sources = []
    rejected = 0
    for name, url in archives(work):
        path, receipt = raw.get(name, url)
        evidence = {"receipt": raw.evidence(path), "status": receipt["status"]}
        sources.append(evidence)
        if receipt["status"] != 200:
            continue
        if name.startswith("opendigger/"):
            provider_path, provider_receipt = raw.get(
                name.removesuffix(".json.gz") + ".manifest.json",
                url.removesuffix(".json.gz") + ".manifest.json",
            )
            if provider_receipt["status"] != 200:
                raise ValueError(f"OpenDigger manifest unavailable for {name}")
            provider_manifest = read_json(provider_path)
            if (
                provider_manifest["sha256"] != receipt["artifact"]["sha256"]
                or provider_manifest["compressed_bytes"] != path.stat().st_size
            ):
                raise ValueError(
                    f"OpenDigger archive disagrees with its published manifest: {name}"
                )
            evidence["provider_manifest"] = raw.evidence(provider_path)
        with gzip.open(path, "rt", encoding="utf-8") as stream, database:
            for line in stream:
                try:
                    item = push(work, json.loads(line))
                except (KeyError, TypeError, ValueError):
                    rejected += 1
                    continue
                if item is None:
                    continue
                repo_id, at, event_id, repo_name, _, _ = item
                database.execute(
                    """
                    INSERT INTO branches VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(repo_id, branch) DO UPDATE SET
                      at=excluded.at, event_id=excluded.event_id, name=excluded.name, head=excluded.head
                    WHERE (excluded.at, excluded.event_id) > (branches.at, branches.event_id)
                """,
                    item,
                )
                database.execute(
                    """
                    INSERT INTO candidate VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(repo_id) DO UPDATE SET at=excluded.at, event_id=excluded.event_id, name=excluded.name
                    WHERE (excluded.at, excluded.event_id) > (candidate.at, candidate.event_id)
                """,
                    (
                        repo_id,
                        at,
                        event_id,
                        repo_name,
                        rank(work.seed, "repo", repo_id)[0],
                        rank(work.seed, "dev", repo_id)[0],
                    ),
                )
    return sources, rejected


def repository(
    raw: RawCapture, name: str, *, cache: str = "github"
) -> tuple[dict | None, dict]:
    if not REPO_NAME.fullmatch(name) or any(
        part in {".", ".."} for part in name.split("/")
    ):
        raise ValueError("invalid GitHub repository name")
    path, receipt = raw.get(
        f"{cache}/repos/{digest(name.lower())}.json",
        f"https://api.github.com/repos/{name}",
    )
    evidence = raw.evidence(path)
    return (read_json(path) if receipt["status"] == 200 else None), evidence


def _python_manifest(paths: list[str]) -> tuple[list[str], list[str]]:
    files = [PurePosixPath(path) for path in paths]
    source = [
        path
        for path in files
        if path.suffix == ".py"
        and path.name != "setup.py"
        and not NON_RUNTIME.intersection(part.lower() for part in path.parts[:-1])
    ]
    manifests = [
        path
        for path in files
        if MANIFEST.fullmatch(path.name)
        and not NON_RUNTIME.intersection(part.lower() for part in path.parts[:-1])
    ]
    source_parents = {parent for file in source for parent in file.parents}
    relevant = [manifest for manifest in manifests if manifest.parent in source_parents]
    return sorted(map(str, source)), sorted(map(str, relevant))


def _archive_paths(path: Path, wrapper: str) -> list[str]:
    prefix = wrapper + "/" if wrapper else ""
    with tarfile.open(path, "r:*") as archive:
        return [
            item.name.removeprefix(prefix)
            for item in archive
            if item.isfile() and item.name.startswith(prefix)
        ]


def repository_api(
    raw: RawCapture,
    name: str,
    key: str,
    route: str,
    params: dict | None = None,
    *,
    cache: str = "github",
) -> tuple:
    path, receipt = raw.get(
        f"{cache}/{key}", f"https://api.github.com/repos/{name}/{route}", params=params
    )
    return path, receipt["status"], raw.evidence(path)


def screen_metadata(repo_id: str, metadata: dict | None, meta_ref: dict) -> dict:
    result = {"repo_id": repo_id, "metadata_capture": meta_ref}
    if metadata is None:
        return result | {"status": "REPO_UNAVAILABLE"}
    name = metadata["full_name"]
    if not REPO_NAME.fullmatch(name):
        raise ValueError("non-portable canonical repo name")
    result.update(
        repo=name,
        archived=bool(metadata.get("archived")),
        default_branch=metadata.get("default_branch"),
    )
    if str(metadata["id"]) != repo_id:
        return result | {"status": "REPO_ID_MISMATCH"}
    if (
        metadata.get("private")
        or metadata.get("visibility", "public") != "public"
        or metadata.get("fork")
    ):
        return result | {"status": "REPO_OUTSIDE_FRAME"}
    return result


def screen(
    raw: RawCapture,
    repo_id: str,
    metadata: dict | None,
    meta_ref: dict,
    head: dict | None,
) -> dict:
    result = screen_metadata(repo_id, metadata, meta_ref)
    if "status" in result:
        return result
    if head is None:
        return result | {"status": "NO_OBSERVED_DEFAULT_BRANCH_HEAD"}
    name = result["repo"]
    commit = head["head"]
    key = f"{repo_id}/{commit}"
    result.update(commit_sha=commit, push_event=head)
    path, status, evidence = repository_api(
        raw, name, f"commits/{key}.json", f"git/commits/{commit}"
    )
    result.update(commit_capture=evidence)
    if status != 200:
        return result | {"status": "COMMIT_UNAVAILABLE"}
    doc = read_json(path)
    tree = doc["tree"]["sha"]
    if doc["sha"] != commit or not REVISION.fullmatch(tree):
        raise ValueError(f"commit identity mismatch: {name}")
    return screen_tree(raw, result, tree)


def screen_tree(
    raw: RawCapture, result: dict, tree: str, *, cache: str = "github"
) -> dict:
    name, repo_id, commit = result["repo"], result["repo_id"], result["commit_sha"]
    key = f"{repo_id}/{commit}"
    path, status, evidence = repository_api(
        raw,
        name,
        f"trees/{key}.json",
        f"git/trees/{tree}",
        {"recursive": 1},
        cache=cache,
    )
    result.update(tree_sha=tree, tree_capture=evidence)
    if status != 200:
        return result | {"status": "TREE_UNAVAILABLE"}
    tree_data = read_json(path)
    if tree_data["sha"] != tree:
        raise ValueError(f"tree identity mismatch: {name}")
    if tree_data.get("truncated"):
        archive, status, evidence = repository_api(
            raw, name, f"archives/{key}.tar.gz", f"tarball/{commit}", cache=cache
        )
        result.update(source_capture=evidence)
        if status == 200:
            with tarfile.open(archive, "r:*") as bundle:
                first = bundle.next()
                wrapper = PurePosixPath(first.name).parts[0] if first else ""
            files = _archive_paths(archive, wrapper)
        else:
            return result | {"status": "TREE_INCOMPLETE"}
    else:
        files = [
            entry["path"]
            for entry in tree_data["tree"]
            if entry["type"] == "blob" and entry["mode"] != "120000"
        ]
    source, manifests = _python_manifest(files)
    if not manifests:
        return result | {"status": "NO_PYTHON_MANIFEST"}
    return result | {
        "status": "ELIGIBLE_PROJECT",
        "python_files_detected": len(source),
        "manifests": manifests,
    }


def capture_source(raw: RawCapture, row: dict, *, cache: str = "github") -> dict:
    name, commit, repo_id = row["repo"], row["commit_sha"], row["repo_id"]
    path, status, evidence = repository_api(
        raw, name, f"archives/{repo_id}/{commit}.tar.gz", f"tarball/{commit}", cache=cache
    )
    return row | {
        "source_capture": evidence,
        "source_archive": raw.workspace.ref(path) if status == 200 else None,
        "status": "SELECTED" if status == 200 else "SOURCE_UNAVAILABLE",
    }


def branch_head(
    database: sqlite3.Connection, repo_id: str, branch: str | None
) -> dict | None:
    if branch is None:
        return None
    found = database.execute(
        "SELECT * FROM branches WHERE repo_id=? AND branch=?",
        (repo_id, f"refs/heads/{branch}"),
    ).fetchone()
    return dict(found) if found else None


def frame_outputs(database: sqlite3.Connection) -> dict:
    return {
        "repo_activity.jsonl": (
            dict(row)
            for row in database.execute(
                "SELECT repo_id, name, at, event_id, hash FROM candidate ORDER BY hash, repo_id"
            )
        ),
        "branch_heads.jsonl": (
            dict(row)
            for row in database.execute(
                "SELECT * FROM branches ORDER BY repo_id, branch"
            )
        ),
    }


def collect(work: Workspace, *, fetch: bool, screen_limit: int, dev_limit: int) -> dict:
    if screen_limit < 1 or dev_limit < 0:
        raise ValueError("screening budget must be positive and dev quota nonnegative")
    if work.path("downstream/selection_plan.json").is_file():
        raise ValueError("use a separate workspace for an activity cohort")
    raw = RawCapture(work, fetch)
    with (
        TemporaryDirectory() as temporary,
        closing(sqlite3.connect(Path(temporary) / "activity.sqlite")) as database,
    ):
        database.row_factory = sqlite3.Row
        inputs, rejected = _materialize(work, raw, database)
        audit, selection = [], []
        previous = set()
        for cohort, column, quota in (
            ("activity", "hash", work.config["repo_limit"]),
            ("dev", "dev_hash", dev_limit),
        ):
            selected = screened = 0
            for item in database.execute(
                f"SELECT * FROM candidate ORDER BY {column}, repo_id"
            ):
                if selected == quota or screened == screen_limit:
                    break
                repo_id = item["repo_id"]
                if repo_id in previous:
                    continue
                screened += 1
                metadata, meta_ref = repository(raw, item["name"])
                head = branch_head(
                    database,
                    repo_id,
                    metadata.get("default_branch") if metadata else None,
                )
                row = screen(raw, repo_id, metadata, meta_ref, head) | {
                    "cohort": cohort,
                    "screen_rank": screened,
                    "rank_hash": item[column],
                }
                if row["status"] == "ELIGIBLE_PROJECT":
                    selected += 1
                    previous.add(repo_id)
                    row = capture_source(raw, row) | {"sample_rank": selected}
                    selection.append(row)
                audit.append(row)
        count = database.execute("SELECT count(*) FROM candidate").fetchone()[0]
        return work.seal(
            "downstream",
            {
                **frame_outputs(database),
                "repo_screening.jsonl": audit,
                "projects.jsonl": selection,
            },
            inputs={"hourly_captures": inputs},
            repo_frame_size=count,
            malformed_events=rejected,
            expected_hours=len(inputs),
            missing_hours=sum(item["status"] != 200 for item in inputs),
            screen_limit=screen_limit,
            dev_limit=dev_limit,
            activity_selected=sum(row["cohort"] == "activity" for row in selection),
        )


def main() -> None:
    arg = parser(__doc__, network=True)
    arg.add_argument(
        "--screen-limit",
        required=True,
        type=int,
        help="Maximum ranked repo lookups per cohort",
    )
    arg.add_argument(
        "--dev-limit",
        type=int,
        default=0,
        help="Size of the disjoint development capture",
    )
    args = arg.parse_args()
    print_result(
        collect(
            Workspace(args.work, args.protocol),
            fetch=args.fetch,
            screen_limit=args.screen_limit,
            dev_limit=args.dev_limit,
        )
    )


if __name__ == "__main__":
    main()
