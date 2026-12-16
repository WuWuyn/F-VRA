"""How much package facts are reused beyond the 350 evaluated applications.

  python experiments/pyshare_evaluation/final_report/reuse_scale.py

Level 1. The locked environments of the 1,623 repositories screened for v16 (uv.lock, poetry.lock,
Pipfile.lock read during screening; nothing is fetched). A release is a (distribution, version).
Applications are added in random order; for each count we record how many releases were already
seen (their facts would be read from the store) and the extraction time still to spend. Times come
from facts_seconds.json where the release was timed, else the median of other timed versions of
the distribution, else the median of all timed releases. Keying by content can only merge more
than keying by version, so these are lower bounds on sharing.

Level 2. Every wheel of the v15 and v16 evaluations is split into import roots as in
build_reachability.root_groups and keyed as in group_key. For each distribution with several
versions we count roots whose key is the same in another version: there content keys share
what version keys cannot.

Writes data/reuse_scale.json.
"""
from __future__ import annotations

from collections import Counter, defaultdict
import json
import os
from pathlib import Path
import random
import statistics
import subprocess
import sys
import tomllib

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(REPO / "src"))
import build_reachability as build  # noqa: E402
from packaging.utils import canonicalize_name, parse_wheel_filename  # noqa: E402
from packaging.version import InvalidVersion, Version  # noqa: E402

SCREEN = build.RUNS / "reachability-v16"
LOCKS = {"uv.lock", "poetry.lock", "Pipfile.lock"}
ORDERS = 200
RELEASES: dict[str, tuple[str, str] | None] = {}


def wheels() -> dict[str, str]:
    """sha256 -> wheel path, of every wheel the v15 and v16 evaluations installed."""
    found = {}
    for dataset in ("v15", "v16"):
        environment = os.environ | {"PYSHARE_DATASET": dataset, "PYTHONUTF8": "1"}
        done = subprocess.run([sys.executable, str(REPO / "tools/pyshare_facts_cost.py"), "_list"], env=environment,
                              capture_output=True, encoding="utf-8", cwd=REPO / "tools")
        if done.returncode:
            raise SystemExit(done.stderr)
        found |= json.loads(next(line[7:] for line in done.stdout.splitlines() if line.startswith("RESULT ")))["wheels"]
    return found


def release_of(path: str) -> tuple[str, str] | None:
    """(distribution, version) from the wheel's METADATA; stored wheels are named by their hash."""
    import zipfile
    try:
        with zipfile.ZipFile(path) as archive:
            meta = next(n for n in archive.namelist() if n.count("/") == 1 and n.endswith(".dist-info/METADATA"))
            name = version = None
            for line in archive.read(meta).decode("utf-8", "replace").splitlines():
                if line.startswith("Name:") and name is None:
                    name = line[5:].strip()
                elif line.startswith("Version:") and version is None:
                    version = line[8:].strip()
                elif not line.strip():
                    break
        return (str(canonicalize_name(name)), version) if name and version else None
    except Exception:
        return None


def locked(kind: str, text: str) -> set[tuple[str, str]]:
    """Runtime releases of one lock file: poetry main group, Pipfile default, every uv package."""
    found = set()
    if kind == "Pipfile.lock":
        for name, value in (json.loads(text).get("default") or {}).items():
            spec = value.get("version", "") if isinstance(value, dict) else ""
            if spec.startswith("=="):
                found.add((canonicalize_name(name), spec[2:]))
        return found
    data = tomllib.loads(text)
    for package in data.get("package") or []:
        source = package.get("source") or {}
        if kind == "uv.lock" and ("editable" in source or "virtual" in source):
            continue
        if kind == "poetry.lock":
            groups = package.get("groups") or [package.get("category") or "main"]
            if "main" not in groups:
                continue
        if package.get("name") and isinstance(package.get("version"), str):
            found.add((canonicalize_name(package["name"]), package["version"]))
    return found


def environments() -> tuple[dict[str, set], Counter]:
    apps, notes = {}, Counter()
    blobs = {}
    for line in (SCREEN / "lockfiles/repo_screening.jsonl").open(encoding="utf-8"):
        row = json.loads(line)
        releases = set()
        for item in row["files"]:
            if item["kind"] not in LOCKS:
                continue
            if item.get("status") != "OK" or not item.get("parsed"):
                notes["lock not read"] += 1
                continue
            path = SCREEN / item["receipt"]["path"].removesuffix(".receipt.json")
            if path not in blobs:
                blobs[path] = json.loads(path.read_text(encoding="utf-8"))["data"]
            node = (blobs[path].get(item["alias"]) or {}).get("object") or {}
            if node.get("isTruncated") or not node.get("text"):
                notes["lock truncated or empty"] += 1
                continue
            try:
                releases |= locked(item["kind"], node["text"])
            except Exception:
                notes["lock not parsed"] += 1
        if releases:
            apps[row["full_name"]] = releases
        else:
            notes["repository without a usable lock"] += 1
    return apps, notes


def level_one(timed: dict[tuple[str, str], float]) -> dict:
    apps, notes = environments()
    uses = Counter(release for releases in apps.values() for release in releases)
    by_name = defaultdict(list)
    for (name, _version), seconds in timed.items():
        by_name[name].append(seconds)
    overall = statistics.median(timed.values())
    seconds, source = {}, Counter()
    for release in uses:
        if release in timed:
            seconds[release], kind = timed[release], "timed"
        elif release[0] in by_name:
            seconds[release], kind = statistics.median(by_name[release[0]]), "other version timed"
        else:
            seconds[release], kind = overall, "overall median"
        source[kind] += uses[release]
    names = sorted(apps)
    count = len(names)
    hit = [[] for _ in range(count)]
    reused = [[] for _ in range(count)]
    hours_shared = [[] for _ in range(count)]
    hours_alone = [[] for _ in range(count)]
    for seed in range(ORDERS):
        order = names[:]
        random.Random(seed).shuffle(order)
        seen, references, shared, alone = set(), 0, 0.0, 0.0
        for index, repo in enumerate(order):
            releases = apps[repo]
            new = releases - seen
            hit[index].append(1 - len(new) / len(releases))
            references += len(releases)
            seen |= releases
            reused[index].append(1 - len(seen) / references)
            shared += sum(seconds[r] for r in new)
            alone += sum(seconds[r] for r in releases)
            hours_shared[index].append(shared / 3600)
            hours_alone[index].append(alone / 3600)

    def band(values):
        values = sorted(values)
        return [statistics.mean(values), values[int(.025 * len(values))], values[int(.975 * len(values)) - 1]]

    return {
        "applications": count, "notes": dict(notes),
        "releases_per_app": {"median": statistics.median(map(len, apps.values())),
                             "p25": sorted(map(len, apps.values()))[count // 4],
                             "p75": sorted(map(len, apps.values()))[3 * count // 4]},
        "references": sum(uses.values()), "distinct_releases": len(uses),
        "used_by_two_or_more": sum(value > 1 for value in uses.values()),
        "most_used": [[f"{name}=={version}", value] for (name, version), value in uses.most_common(10)],
        "time_source_of_references": dict(source),
        "hit_rate_of_nth_app": [band(values) for values in hit],
        "reused_share_of_references": [band(values) for values in reused],
        "hours_shared": [band(values) for values in hours_shared],
        "hours_alone": [band(values) for values in hours_alone],
    }


def level_two(paths: dict[str, str]) -> dict:
    from pyshare.evaluation.reachability_run import _archive_sources

    releases = defaultdict(dict)  # name -> version -> {top: key}
    platform_twins = 0
    for sha, path in sorted(paths.items()):
        found = RELEASES.get(sha)
        if found is None:
            continue
        name, version = found
        if version in releases[name]:
            platform_twins += 1
            continue
        files = _archive_sources(Path(path).read_bytes(), wheel=True)[0]
        releases[name][version] = {top: build.group_key(top, held) for top, held in build.root_groups(files).items()}
    pairs, roots_versions, keys = [], 0, set()
    per_distribution = []
    for name, versions in releases.items():
        for groups in versions.values():
            roots_versions += len(groups)
            keys |= set(groups.values())
        if len(versions) < 2:
            continue
        try:
            ordered = sorted(versions, key=Version)
        except InvalidVersion:
            ordered = sorted(versions)
        same = total = 0
        for older, newer in zip(ordered, ordered[1:]):
            for top, key in versions[newer].items():
                total += 1
                same += versions[older].get(top) == key
        per_distribution.append([name, len(versions), same, total])
        pairs.append((same, total))
    return {
        "distributions": len(releases), "with_several_versions": len(per_distribution),
        "releases": sum(map(len, releases.values())), "platform_twins_skipped": platform_twins,
        "root_versions": roots_versions, "distinct_keys": len(keys),
        "adjacent_versions_root_same": [sum(s for s, _t in pairs), sum(t for _s, t in pairs)],
        "per_distribution": sorted(per_distribution, key=lambda row: -row[1]),
    }


def main() -> None:
    store = build.RUNS / "pyshare-build" / build.engine_id()
    facts = json.loads((store / "facts_seconds.json").read_text(encoding="utf-8"))
    paths = wheels()
    timed = defaultdict(float)
    RELEASES.update({sha: release_of(path) for sha, path in paths.items()})
    print(len(paths), "wheels,", sum(v is None for v in RELEASES.values()), "without metadata", flush=True)
    for sha, path in paths.items():
        release = RELEASES[sha]
        if release and "seconds" in facts.get(sha, {}):
            timed[release] = max(timed[release], facts[sha]["seconds"])  # one wheel per release is extracted
    result = {"level_one": level_one(dict(timed)), "level_two": level_two(paths)}
    (HERE / "data/reuse_scale.json").write_text(json.dumps(result), encoding="utf-8")
    one, two = result["level_one"], result["level_two"]
    print({k: v for k, v in one.items() if not isinstance(v, list)})
    print("most used", one["most_used"])
    for n in (10, 50, 100, 350, 500, 1000, one["applications"]):
        if n <= one["applications"]:
            i = n - 1
            print(n, "hit", [round(x, 3) for x in one["hit_rate_of_nth_app"][i]],
                  "reused", [round(x, 3) for x in one["reused_share_of_references"][i]],
                  "h shared", round(one["hours_shared"][i][0], 2), "h alone", round(one["hours_alone"][i][0], 2))
    print({k: v for k, v in two.items() if k != "per_distribution"})
    print(two["per_distribution"][:15])


if __name__ == "__main__":
    main()
