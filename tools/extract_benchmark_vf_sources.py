"""Extract exact installed source for the 873 VF-bearing benchmark.

The in-image helper reads distribution files from each pinned Docker image;
this controller never substitutes host or network package source.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
BENCHMARK = ROOT / "data/benchmarks/pyshare_project_cve_eval_with_vf.jsonl"
CANDIDATES = ROOT / "data/benchmarks/evidence/benchmark_873_with_vf_20261123/vf_candidates_873.jsonl"
MANIFEST = ROOT / "data/benchmarks/pyshare_project_cve_eval.manifest.json"
ENVIRONMENTS = ROOT / "artifacts/dependency_build/current/environments.json"
SOURCE_OLD = ROOT / "data/raw/reachability/installed_sources_395"
SOURCE_NEW = ROOT / "data/raw/reachability/installed_sources_873"
OUTPUT = ROOT / "artifacts/research/reachability/vf_binding_873_20261123"
SOURCES_LEDGER = OUTPUT / "sources.jsonl"
SOURCES_SUMMARY = OUTPUT / "sources_summary.json"
BENCHMARK_SHA = "487a7cc449e3bdaefda74e4101dd865dc7165c5d47f0907c573a769abe1f1cea"
CANDIDATES_SHA = "cad43e589caa3c292891f710782209ccb67e7419a5bef861d96cb2c4a581189d"
CANONICAL_SHA = "0db4808667c52ab0599f93acbfcaf2b0b3a2ee07839c74946d3028c5536fd5f5"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha(path: Path) -> str:
    return sha(path.read_bytes())


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()]


def subdir(project: str, name: str, version: str, root: Path) -> Path:
    return root / project / name.replace("-", "_").replace(".", "_") / version


def inputs() -> tuple[dict, dict, dict, dict]:
    if file_sha(BENCHMARK) != BENCHMARK_SHA or file_sha(CANDIDATES) != CANDIDATES_SHA:
        raise ValueError("VF_BENCHMARK_INPUT_DRIFT")
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    if manifest["benchmark_sha256"] != CANONICAL_SHA:
        raise ValueError("CANONICAL_BENCHMARK_DRIFT")
    rows = jsonl(BENCHMARK)
    candidate_rows = jsonl(CANDIDATES)
    if len(rows) != 873 or [r["record_id"] for r in rows] != [
            r["record_id"] for r in candidate_rows]:
        raise ValueError("VF_CANDIDATE_ORDER_DRIFT")
    environments = {r["project_id"]: r for r in json.loads(
        ENVIRONMENTS.read_text(encoding="utf-8"))}
    if set(environments) != set(manifest["docker_images"]):
        raise ValueError("ENVIRONMENT_PROJECT_SET_DRIFT")
    pairs: dict[tuple[str, str, str], list[str]] = defaultdict(list)
    for row in rows:
        project = row["record_id"].split("::", 1)[0]
        package = norm(row["cve_vf_group_id"].rsplit("::", 1)[-1])
        pairs[(project, package, str(row["cve_package_version"]))].append(row["record_id"])
    if len(pairs) != 250 or len({project for project, _, _ in pairs}) != 28:
        raise ValueError("AFFECTED_PACKAGE_POPULATION_DRIFT")
    for project, package, version in pairs:
        image = manifest["docker_images"][project]
        environment = environments[project]
        if (image["live_image_id"] != environment["docker_image_digest"]
                or image["environment_image_digest"] != environment["docker_image_digest"]
                or file_sha(ROOT / image["installed_manifest"])
                != image["installed_manifest_sha256"]):
            raise ValueError(f"IMAGE_OR_INSTALLED_MANIFEST_DRIFT:{project}")
        installed = json.loads((ROOT / image["installed_manifest"]).read_text(
            encoding="utf-8"))
        if not any(norm(p["name"]) == package and str(p["version"]) == version
                   for p in installed["packages"]):
            raise ValueError(f"INSTALLED_PACKAGE_MISSING:{project}:{package}:{version}")
    return manifest, environments, pairs, {r["record_id"]: r for r in candidate_rows}


def verify_source(folder: Path, *, project: str, package: str,
                  version: str, image_id: str) -> dict:
    path = folder / "manifest.json"
    if not path.is_file():
        raise ValueError(f"SOURCE_MANIFEST_MISSING:{folder}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if (data.get("schema") != "pyshare.reachability.installed_source.1"
            or data.get("project_id") != project
            or norm(str(data.get("distribution", ""))) != package
            or str(data.get("version")) != version
            or data.get("image_id") != image_id):
        raise ValueError(f"SOURCE_MANIFEST_IDENTITY_DRIFT:{folder}")
    files = data.get("files")
    if not isinstance(files, dict) or not files or data.get("file_count") != len(files):
        raise ValueError(f"SOURCE_FILE_LIST_INVALID:{folder}")
    tree = (folder / "tree").resolve()
    if sys.platform == "win32" and not str(tree).startswith("\\\\?\\"):
        tree = Path("\\\\?\\" + str(tree))
    observed = set()
    for relative, expected_hash in files.items():
        name = Path(relative)
        target = (tree / name).resolve()
        if (name.is_absolute() or ".." in name.parts or not target.is_relative_to(tree)
                or not target.is_file() or target.is_symlink()
                or file_sha(target) != expected_hash):
            raise ValueError(f"SOURCE_FILE_DRIFT:{folder}:{relative}")
        observed.add(name.as_posix())
    actual = {path.relative_to(tree).as_posix() for path in tree.rglob("*.py")}
    if actual != observed:
        raise ValueError(f"SOURCE_FILE_SET_DRIFT:{folder}")
    return data


def extract_project(project: str, packages: list[tuple[str, str]],
                    manifest: dict, environments: dict) -> tuple[str, dict]:
    image = manifest["docker_images"][project]["live_image_id"]
    if image != environments[project]["docker_image_digest"]:
        raise ValueError(f"ENVIRONMENT_IMAGE_DRIFT:{project}")
    inspected = subprocess.run(["docker", "image", "inspect", image,
                                "--format", "{{json .Config.Env}}"],
                               cwd=ROOT, capture_output=True, text=True,
                               timeout=45, check=False)
    if inspected.returncode:
        return project, {pair: "IMAGE_INSPECT_FAILED" for pair in packages}
    try:
        variables = dict(value.split("=", 1) for value in json.loads(inspected.stdout)
                         if "=" in value)
        python = variables["PYSHARE_TARGET_PYTHON"]
    except (ValueError, KeyError, TypeError):
        return project, {pair: "TARGET_PYTHON_UNAVAILABLE" for pair in packages}
    command = ["docker", "run", "--rm", "--network", "none",
               "--mount", f"type=bind,source={ROOT / 'tools'},target=/tools,readonly",
               "--mount", f"type=bind,source={SOURCE_NEW},target=/output",
               "--entrypoint", python, image,
               "/tools/reachability_extract_packages_in_image.py",
               project, image, json.dumps([{"name": name, "version": version}
                                           for name, version in packages],
                                          separators=(",", ":"))]
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True,
                            timeout=1800, check=False)
    if result.returncode:
        return project, {pair: f"DOCKER_EXIT_{result.returncode}:{result.stderr[-800:]}"
                         for pair in packages}
    try:
        payload = json.loads(result.stdout.strip().splitlines()[-1])
        found = {(norm(row["package"]), str(row["version"])): row
                 for row in payload["packages"]}
        return project, {pair: ("" if found[pair]["status"] in
                                {"EXTRACTED", "OUTPUT_EXISTS"} else
                                str(found[pair].get("reason", found[pair]["status"])))
                         for pair in packages}
    except (ValueError, KeyError, IndexError) as exc:
        return project, {pair: f"EXTRACT_OUTPUT_INVALID:{type(exc).__name__}:{exc}"
                         for pair in packages}


def make_ledger(manifest: dict, pairs: dict, failures: dict) -> list[dict]:
    ledger = []
    for (project, package, version), record_ids in sorted(pairs.items()):
        image = manifest["docker_images"][project]
        folder = subdir(project, package, version, SOURCE_NEW)
        base = {"project_id": project, "distribution": package,
                "version": version, "record_ids": record_ids,
                "image_id": image["live_image_id"],
                "installed_manifest_sha256": image["installed_manifest_sha256"]}
        if (folder / "manifest.json").is_file():
            try:
                source = verify_source(folder, project=project, package=package,
                                       version=version, image_id=image["live_image_id"])
            except ValueError as exc:
                ledger.append({**base, "status": "SOURCE_DRIFT", "reason": str(exc)})
            else:
                ledger.append({**base, "status": "SOURCE_AVAILABLE",
                               "source_path": folder.relative_to(ROOT).as_posix(),
                               "source_manifest_sha256": file_sha(folder / "manifest.json"),
                               "file_count": source["file_count"]})
        else:
            ledger.append({**base, "status": "SOURCE_UNAVAILABLE",
                           "reason": failures.get((project, package, version),
                                                  "NOT_EXTRACTED")})
    return ledger


def write_ledger(ledger: list[dict], *, manifest: dict) -> dict:
    OUTPUT.mkdir(parents=True, exist_ok=True)
    content = "".join(json.dumps(row, sort_keys=True) + "\n" for row in ledger)
    SOURCES_LEDGER.write_text(content, encoding="utf-8", newline="\n")
    counts = Counter(row["status"] for row in ledger)
    summary = {"schema": "pyshare.vf_source_extraction.1",
               "benchmark_sha256": BENCHMARK_SHA,
               "vf_candidate_sha256": CANDIDATES_SHA,
               "benchmark_manifest_sha256": file_sha(MANIFEST),
               "source_ledger_sha256": file_sha(SOURCES_LEDGER),
               "pairs": len(ledger), "counts": dict(sorted(counts.items()))}
    SOURCES_SUMMARY.write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n",
                               encoding="utf-8", newline="\n")
    return summary


def run_extract(*, projects: set[str] | None, workers: int) -> dict:
    manifest, environments, pairs, _ = inputs()
    SOURCE_NEW.mkdir(parents=True, exist_ok=True)
    failures = {}
    missing: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for project, package, version in sorted(pairs):
        if projects is not None and project not in projects:
            continue
        folder = subdir(project, package, version, SOURCE_NEW)
        image_id = manifest["docker_images"][project]["live_image_id"]
        if (folder / "manifest.json").is_file():
            verify_source(folder, project=project, package=package,
                          version=version, image_id=image_id)
            continue
        old = subdir(project, package, version, SOURCE_OLD)
        if (old / "manifest.json").is_file():
            try:
                verify_source(old, project=project, package=package,
                              version=version, image_id=image_id)
            except ValueError:
                pass
            else:
                if folder.exists():
                    raise ValueError(f"PARTIAL_DESTINATION_EXISTS:{folder}")
                folder.parent.mkdir(parents=True, exist_ok=True)
                shutil.copytree(old, folder)
                verify_source(folder, project=project, package=package,
                              version=version, image_id=image_id)
                continue
        if folder.exists():
            raise ValueError(f"PARTIAL_DESTINATION_EXISTS:{folder}")
        missing[project].append((package, version))
    with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
        futures = [executor.submit(extract_project, project, packages,
                                   manifest, environments)
                   for project, packages in sorted(missing.items())]
        for future in as_completed(futures):
            project, result = future.result()
            for (package, version), reason in result.items():
                if reason:
                    failures[(project, package, version)] = reason
    ledger = make_ledger(manifest, pairs, failures)
    return write_ledger(ledger, manifest=manifest)


def verify() -> dict:
    manifest, _, pairs, _ = inputs()
    saved = jsonl(SOURCES_LEDGER)
    if (len(saved) != len(pairs) or len({(r["project_id"], r["distribution"],
                                           r["version"]) for r in saved}) != len(pairs)):
        raise ValueError("SOURCE_LEDGER_POPULATION_DRIFT")
    for row in saved:
        key = (row["project_id"], row["distribution"], row["version"])
        if key not in pairs or row["record_ids"] != pairs[key]:
            raise ValueError(f"SOURCE_LEDGER_ID_DRIFT:{key}")
        image = manifest["docker_images"][key[0]]
        if (row["image_id"] != image["live_image_id"]
                or row["installed_manifest_sha256"] != image["installed_manifest_sha256"]):
            raise ValueError(f"SOURCE_LEDGER_IMAGE_DRIFT:{key}")
        if row["status"] == "SOURCE_AVAILABLE":
            folder = ROOT / row["source_path"]
            verify_source(folder, project=key[0], package=key[1], version=key[2],
                          image_id=row["image_id"])
            if file_sha(folder / "manifest.json") != row["source_manifest_sha256"]:
                raise ValueError(f"SOURCE_MANIFEST_SHA_DRIFT:{key}")
    summary = json.loads(SOURCES_SUMMARY.read_text(encoding="utf-8"))
    expected = {"schema": "pyshare.vf_source_extraction.1",
                "benchmark_sha256": BENCHMARK_SHA,
                "vf_candidate_sha256": CANDIDATES_SHA,
                "benchmark_manifest_sha256": file_sha(MANIFEST),
                "source_ledger_sha256": file_sha(SOURCES_LEDGER),
                "pairs": len(pairs),
                "counts": dict(sorted(Counter(row["status"] for row in saved).items()))}
    if summary != expected:
        raise ValueError("SOURCE_SUMMARY_DRIFT")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    extract = actions.add_parser("extract")
    extract.add_argument("--project", action="append")
    extract.add_argument("--workers", type=int, default=2)
    actions.add_parser("verify")
    args = parser.parse_args()
    result = (run_extract(projects=set(args.project) if args.project else None,
                          workers=args.workers) if args.action == "extract" else verify())
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
