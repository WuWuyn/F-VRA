"""Verify the single selected PyFlow fact-producer source for PyShare research.

Source verification does not accept an RQ1/RQ2 experiment or environment.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.machinery
import json
import os
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / "vendor/pyflow"
CHANGE = ROOT / "openspec/changes/select-paper-reachability-method"
LEDGER = CHANGE / "selection-ledger.json"
CONTEXT_LEDGER = ROOT / "openspec/changes/refresh-780-research-context/retirement-ledger.json"
BASE_COMMIT = "b454f8d88e10251107beebcb3414fca129727710"
SOURCE_IDENTITY = "67deab0e059fd2fa77e23e935292bc41a409e39289b98d23c070f2be94e1c84e"
CHANGED_FILES = {
    "pyflow/analysis/callgraph/constraint_based/model.py": "c98641cffac5a160cda22ffb34beacec5dc3377369e915bd4b415722016825cd",
    "pyflow/analysis/callgraph/constraint_based/_solver.py": "1e8fee4fae034f4358bdf89e0afbb7a0ef20f3b92b67446304b45df1c2875e83",
    "pyflow/analysis/callgraph/constraint_based/_semi_naive.py": "5331669441a603e9d557737af11a81752735d5ccc90fb9d9ff9e5f94a5c78ca9",
}
IGNORED_DIRS = {"__pycache__", ".pytest_cache", "build", "dist"}
IGNORED_SUFFIXES = {".pyc", ".pyo"}


def file_sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def files(base: Path) -> dict[str, str]:
    if not base.is_dir():
        raise ValueError(f"SOURCE_MISSING:{base}")
    found: dict[str, str] = {}
    for directory, dirs, names in os.walk(base, followlinks=False):
        dirs[:] = sorted(name for name in dirs if name not in IGNORED_DIRS)
        for name in sorted(names):
            path = Path(directory) / name
            if path.suffix in IGNORED_SUFFIXES:
                continue
            if path.is_symlink() or not path.is_file():
                raise ValueError(f"UNSUPPORTED_SOURCE:{path}")
            found[path.relative_to(base).as_posix()] = file_sha(path)
    return found


def source_identity(src: Path) -> tuple[int, str]:
    source_files = sorted(path.relative_to(src).as_posix() for path in src.rglob("*.py")
                          if "__pycache__" not in path.parts)
    rows = [{"path": name, "sha256": file_sha(src / name)} for name in source_files]
    encoded = (json.dumps(rows, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    return len(rows), hashlib.sha256(encoded).hexdigest()


def verify(destination: Path = VENDOR) -> dict:
    destination = destination.resolve()
    manifest = json.loads((destination / "SOURCES.json").read_text(encoding="utf-8"))
    if manifest.get("schema") != "pyshare.pyflow_vendor.2":
        raise ValueError("VENDOR_SCHEMA_INVALID")
    lineage = manifest["source_lineage"]
    if (manifest["selected_engine_path"] != "engine/src/pyflow"
            or lineage["base_commit"] != BASE_COMMIT
            or lineage["source_identity"] != SOURCE_IDENTITY
            or lineage["python_files"] != 931
            or lineage["changed_files"] != CHANGED_FILES):
        raise ValueError("SELECTED_SOURCE_IDENTITY_INVALID")
    if (destination / "paper").exists() or (destination / "p3j").exists():
        raise ValueError("MULTIPLE_ACTIVE_PYFLOW_TREES")
    if file_sha(destination / "requirements.txt") != manifest["requirements_sha256"]:
        raise ValueError("VENDOR_REQUIREMENTS_INVALID")
    actual = {f"engine/{name}": digest for name, digest in files(destination / "engine").items()}
    expected = manifest["files"]
    if actual != expected:
        missing = set(expected) - set(actual)
        extra = set(actual) - set(expected)
        changed = {name for name in set(actual) & set(expected) if actual[name] != expected[name]}
        raise ValueError(f"VENDOR_FILE_DRIFT:{len(missing)}:{len(extra)}:{sorted(changed)[:5]}")
    source = destination / "engine/src"
    spec = importlib.machinery.PathFinder.find_spec("pyflow", [str(source)])
    if spec is None or spec.origin is None or not Path(spec.origin).resolve().is_relative_to(source):
        raise ValueError("PACKAGE_NOT_RESOLVED")
    if not (destination / "engine/LICENSE.txt").is_file():
        raise ValueError("LICENSE_MISSING")
    count, identity = source_identity(source)
    if (count, identity) != (931, SOURCE_IDENTITY):
        raise ValueError(f"SOURCE_IDENTITY_DRIFT:{count}:{identity}")
    for rel, digest in CHANGED_FILES.items():
        if file_sha(source / rel) != digest:
            raise ValueError(f"CHANGED_FILE_DRIFT:{rel}")
    return {"status": "selected_source_verified_research_pending",
            "source_files": len(expected), "python_files": count,
            "source_identity": identity, "engine_path": str(source)}


def verify_archive() -> dict:
    ledger = json.loads(LEDGER.read_text(encoding="utf-8"))
    context = json.loads(CONTEXT_LEDGER.read_text(encoding="utf-8"))
    context_archive = Path(context["archive_root"]).resolve()
    if context_archive.is_relative_to(ROOT.resolve()) or not context_archive.is_dir():
        raise ValueError("CONTEXT_ARCHIVE_PATH_INVALID")
    context_inventory_path = context_archive / "inventory.json"
    if file_sha(context_inventory_path) != context["archive_inventory_sha256"]:
        raise ValueError("CONTEXT_ARCHIVE_INVENTORY_DRIFT")
    context_inventory = json.loads(context_inventory_path.read_text(encoding="utf-8"))
    if context_inventory["files"] != context["archived_files"]:
        raise ValueError("CONTEXT_ARCHIVE_POPULATION_DRIFT")
    for rel, digest in context["archived_files"].items():
        source = (context_archive / "repo" / rel).resolve()
        if (not source.is_relative_to(context_archive) or not source.is_file()
                or file_sha(source) != digest):
            raise ValueError(f"CONTEXT_ARCHIVE_FILE_DRIFT:{rel}")
    for rel in context["removed_files"]:
        if (ROOT / rel).exists():
            raise ValueError(f"CONTEXT_RETIRED_SOURCE_ACTIVE:{rel}")
    for rel, row in context["rewritten_files"].items():
        if (context["archived_files"].get(rel) != row["old_sha256"]
                or file_sha(ROOT / rel) != row["new_sha256"]):
            raise ValueError(f"CONTEXT_REWRITE_DRIFT:{rel}")
    engine_ledger_path = ROOT / "openspec/changes/organize-pyshare-engine-packages/engine-layout-ledger.json"
    engine_rewrites: dict[str, dict] = {}
    if engine_ledger_path.is_file():
        engine = json.loads(engine_ledger_path.read_text(encoding="utf-8"))
        engine_rewrites = {item["path"]: item for item in engine["rewritten_files"]}
    retirement_ledger_path = ROOT / "openspec/changes/retire-legacy-reachability-service/retirement-ledger.json"
    retirement_rewrites: dict[str, dict] = {}
    if retirement_ledger_path.is_file():
        retirement = json.loads(retirement_ledger_path.read_text(encoding="utf-8"))
        retirement_rewrites = {item["path"]: item for item in retirement["rewritten_files"]}
    archive = Path(ledger["archive"]).resolve()
    if archive.is_relative_to(ROOT.resolve()) or not archive.is_dir():
        raise ValueError("ARCHIVE_PATH_INVALID")
    inventory_file = archive / "inventory.json"
    if file_sha(inventory_file) != ledger["inventory_sha256"]:
        raise ValueError("ARCHIVE_INVENTORY_DRIFT")
    inventory = json.loads(inventory_file.read_text(encoding="utf-8"))
    for rel, digest in inventory["files"].items():
        source = (archive / "repo" / rel).resolve()
        if not source.is_relative_to(archive) or not source.is_file() or file_sha(source) != digest:
            raise ValueError(f"ARCHIVE_FILE_DRIFT:{rel}")
    for rel, digest in ledger["archived_files"].items():
        if inventory["files"].get(rel) != digest or (ROOT / rel).exists():
            raise ValueError(f"HISTORICAL_SOURCE_STILL_ACTIVE:{rel}")
    for row in ledger["rewritten_files"]:
        rel = row["path"]
        expected = row["new_sha256"]
        for successor in (engine_rewrites, retirement_rewrites):
            successor_row = successor.get(rel)
            if successor_row is not None:
                if successor_row["old_sha256"] != expected:
                    raise ValueError(f"REWRITE_CHAIN_INVALID:{rel}")
                expected = successor_row["new_sha256"]
        context_row = context["rewritten_files"].get(rel)
        if context_row is not None:
            if context_row["old_sha256"] != expected:
                raise ValueError(f"CONTEXT_REWRITE_CHAIN_INVALID:{rel}")
            expected = context_row["new_sha256"]
        if (inventory["files"].get(rel) != row["old_sha256"]
                or file_sha(ROOT / rel) != expected):
            raise ValueError(f"SELECTED_METHOD_REWRITE_DRIFT:{rel}")
    previous = json.loads((archive / "repo/vendor/pyflow/SOURCES.json").read_text(encoding="utf-8"))
    selected = json.loads((VENDOR / "SOURCES.json").read_text(encoding="utf-8"))
    relocated = {name.replace("p3j/", "engine/", 1): digest
                 for name, digest in previous["files"].items() if name.startswith("p3j/")}
    move = ledger["selected_move"]
    if (selected["files"] != relocated or move["files"] != len(relocated)
            or move["source_identity"] != selected["source_lineage"]["source_identity"]
            or previous["p3j_variant_source_identity"] != move["source_identity"]):
        raise ValueError("SELECTED_SOURCE_MOVE_DRIFT")
    if file_sha(VENDOR / "SOURCES.json") != ledger["new_manifest_sha256"]:
        raise ValueError("SELECTED_MANIFEST_DRIFT")
    verify()
    return {"status": "paper_source_archived", "archived_files": len(ledger["archived_files"]),
            "rewritten_files": len(ledger["rewritten_files"])}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("verify", "verify-archive"))
    args = parser.parse_args()
    result = verify() if args.command == "verify" else verify_archive()
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
