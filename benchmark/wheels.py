"""Wheel choice shared by Step 4.2 (Python version) and Step 4.3 (install): tag priority and the file to install."""

from __future__ import annotations

from packaging.tags import Tag, compatible_tags, cpython_tags
from packaging.utils import parse_wheel_filename
from packaging.version import InvalidVersion, Version

from .step01_cves import index_artifact


def target_tags(python: str, glibc: list[int]) -> dict[Tag, int]:
    """Priority of every wheel tag CPython `python` on manylinux x86_64 accepts (lower is better)."""
    major, minor = (int(part) for part in python.split(".")[:2])
    platforms = []
    for glibc_minor in range(glibc[1], 4, -1):
        platforms.append(f"manylinux_2_{glibc_minor}_x86_64")
        legacy = {17: "manylinux2014_x86_64", 12: "manylinux2010_x86_64", 5: "manylinux1_x86_64"}.get(glibc_minor)
        if legacy:
            platforms.append(legacy)
    interpreter = f"cp{major}{minor}"
    ordered = list(cpython_tags((major, minor), platforms=platforms))
    ordered += list(compatible_tags((major, minor), interpreter, platforms=platforms))
    priority = {}
    for position, tag in enumerate(ordered):
        priority.setdefault(tag, position)
    return priority


def index_file(name: str, entry: dict, cutoff) -> dict:
    """index_artifact, also for the legacy .tar.bz2 sdists (Twisted 20.3.0) that the sdist name parser refuses."""
    filename = entry["filename"]
    if filename.endswith(".tar.bz2"):
        return index_artifact(name, entry | {"filename": filename[: -len(".tar.bz2")] + ".tar.gz"}, cutoff) | {"filename": filename}
    return index_artifact(name, entry, cutoff)


def built_wheel_fits(filename: str, priority: dict) -> bool:
    """A wheel built inside the target image fits it when a tag is in the priority, or when it is the image's own
    plain `linux_x86_64` platform for an interpreter and ABI the target accepts (setuptools never tags manylinux)."""
    tags = parse_wheel_filename(filename)[3]
    pairs = {(tag.interpreter, tag.abi) for tag in priority}
    return any(tag in priority or (tag.platform == "linux_x86_64" and (tag.interpreter, tag.abi) in pairs) for tag in tags)


def choose_artifact(entries: list[dict], name: str, version: str, priority: dict, cutoff, lock_hashes: list[str]) -> dict:
    """The wheel to install for one pinned package, or the reason there is none."""
    files = []
    for entry in entries:
        try:
            indexed = index_file(name, entry, cutoff)
        except (KeyError, TypeError, ValueError):
            continue
        try:
            same = Version(indexed["version"]) == Version(version)
        except InvalidVersion:
            same = False
        if same and not indexed["yanked"]:
            files.append(indexed | {"size": entry.get("size")})
    wheels = [item for item in files if item["kind"] == "wheel"]
    compatible = []
    for item in wheels:
        scores = [priority[tag] for tag in parse_wheel_filename(item["filename"])[3] if tag in priority]
        if scores:
            compatible.append((min(scores), item["filename"], item))
    ranked = [entry for entry in compatible if not lock_hashes or entry[2]["artifact_sha256"] in lock_hashes]
    sdist = next((item for item in files if item["kind"] == "sdist"), None)
    if ranked:
        return {"status": "WHEEL", "artifact": min(ranked, key=lambda row: row[:2])[2], "sdist": sdist}
    if not files:
        reason = "NO_RELEASE_FILES"
    elif compatible:
        reason = "HASH_NOT_IN_LOCK"
    elif wheels:
        reason = "NO_COMPATIBLE_WHEEL"
    else:
        reason = "SDIST_ONLY"
    return {"status": reason, "artifact": None, "sdist": sdist}
