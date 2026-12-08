"""Build resolver-neutral evidence from an active lock export and a prepared installation."""

from __future__ import annotations

import argparse
import hashlib
import re
from email.parser import BytesParser
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version

from .common import checksum, json_bytes, path_in, read_json, relative, write_once

HASH = re.compile(r"\s+--hash=sha256:([0-9a-f]{64})(?=\s|$)")
GENERATED = {
    "RECORD",
    "RECORD.jws",
    "RECORD.p7s",
    "INSTALLER",
    "REQUESTED",
    "direct_url.json",
}


def locked_requirements(export: Path, markers: dict, extras: list) -> dict:
    if set(default_environment()) - markers.keys():
        raise ValueError(
            "supply a complete PEP 508 marker environment for the target interpreter"
        )
    pinned = {}
    text = (
        export.read_text(encoding="utf-8-sig")
        .replace("\\\r\n", " ")
        .replace("\\\n", " ")
    )
    for line in text.splitlines():
        line = line.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        hashes = frozenset(HASH.findall(line))
        requirement = Requirement(HASH.sub("", line))
        if requirement.marker and not any(
            requirement.marker.evaluate(markers | {"extra": extra})
            for extra in ["", *extras]
        ):
            continue
        specifiers = tuple(requirement.specifier)
        if (
            requirement.url
            or len(specifiers) != 1
            or specifiers[0].operator != "=="
            or "*" in specifiers[0].version
            or not hashes
        ):
            raise ValueError(
                f"expected an active name==version with wheel hashes: {requirement.name}"
            )
        name = canonicalize_name(requirement.name, validate=True)
        record = Version(specifiers[0].version), hashes
        if name in pinned and pinned[name] != record:
            raise ValueError(f"ambiguous active locked artifact for {name}")
        pinned[name] = record
    return pinned


def _installed_metadata(site_packages: Path) -> dict:
    found = {}
    for path in sorted(site_packages.glob("*.dist-info/METADATA")):
        if not path.resolve().is_relative_to(site_packages):
            raise ValueError("installed METADATA leaves site-packages")
        metadata = BytesParser().parsebytes(path.read_bytes(), headersonly=True)
        name = canonicalize_name(metadata["Name"], validate=True)
        if name in found:
            raise ValueError(f"duplicate installed metadata for {name}")
        found[name] = Version(metadata["Version"]), path.parent.name
    return found


def _matches_install(wheel: Path, site_packages: Path, dist_info: str) -> bool:
    metadata_matched = False
    with ZipFile(wheel) as archive:
        for item in archive.infolist():
            if item.is_dir():
                continue
            parts = relative(item.filename).parts
            if parts[0].endswith(".dist-info"):
                if parts[0] != dist_info:
                    return False
                if parts[-1] in GENERATED:
                    continue
                if parts[1:] == ("METADATA",):
                    metadata_matched = True
            elif parts[0].endswith(".data"):
                if len(parts) < 3 or parts[1] not in {"purelib", "platlib"}:
                    continue
                parts = parts[2:]
            target = path_in(site_packages, PurePosixPath(*parts).as_posix())
            if not target.is_file():
                return False
            with archive.open(item) as source:
                if hashlib.file_digest(source, "sha256").hexdigest() != checksum(
                    target
                ):
                    return False
    return metadata_matched


def capture(
    export: Path,
    lockfile: Path,
    environment: dict,
    site_packages: Path,
    wheelhouse: Path,
    output: Path,
) -> dict:
    installed = _installed_metadata(site_packages.resolve())
    pinned = locked_requirements(
        export, environment["markers"], environment.get("extras", [])
    )
    if (
        set(installed) - set(pinned) != set(environment.get("bootstrap_packages", []))
        or pinned.keys() - installed.keys()
    ):
        raise ValueError("installed distributions disagree with the active lock export")
    direct = environment.get("direct_dependencies")
    direct = (
        {canonicalize_name(name, validate=True) for name in direct}
        if direct is not None
        else None
    )
    if direct is not None and direct - pinned.keys():
        raise ValueError("a declared direct dependency is absent from the active lock")
    available = {}
    for path in sorted(wheelhouse.glob("*.whl")):
        name, version, _, tags = parse_wheel_filename(path.name)
        if (
            name in pinned
            and version == pinned[name][0]
            and set(map(str, tags)).intersection(environment["wheel_tags"])
        ):
            sha256 = checksum(path)
            if sha256 in pinned[name][1] and _matches_install(
                path, site_packages.resolve(), installed[name][1]
            ):
                available.setdefault(name, {})[sha256] = path
    packages = []
    for name, (version, _) in sorted(pinned.items()):
        if installed[name][0] != version or len(available.get(name, {})) != 1:
            raise ValueError(
                f"could not verify a unique locked wheel for installed distribution {name}"
            )
        sha256, file = next(iter(available[name].items()))
        packages.append(
            {
                "distribution": name,
                "version": str(version),
                "artifact_sha256": sha256,
                "dependency_type": "unknown"
                if direct is None
                else ("direct" if name in direct else "transitive"),
            }
        )
        write_once(output / "wheels" / file.name, file.read_bytes())
    state = {"environment": environment, "packages": packages}
    write_once(
        output / "active-lock.json",
        json_bytes(
            state
            | {
                "lockfile_sha256": checksum(lockfile),
                "export_sha256": checksum(export),
            }
        ),
    )
    write_once(
        output / "installed.json",
        json_bytes(
            state
            | {
                "capture_method": "installed-wheel-file-verification",
            }
        ),
    )
    return {
        "packages": len(packages),
        "active_lock": str(output / "active-lock.json"),
        "installed": str(output / "installed.json"),
    }


def main() -> None:
    arg = argparse.ArgumentParser(description=__doc__)
    for name in (
        "export",
        "lockfile",
        "environment",
        "site-packages",
        "wheelhouse",
        "output",
    ):
        arg.add_argument(f"--{name}", required=True, type=Path)
    args = arg.parse_args()
    print(
        json_bytes(
            capture(
                args.export,
                args.lockfile,
                read_json(args.environment),
                args.site_packages,
                args.wheelhouse,
                args.output,
            )
        ).decode(),
        end="",
    )


if __name__ == "__main__":
    main()
