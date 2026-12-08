"""Read PyPI exposure metadata for selected CVEs from a reviewed OSV archive."""

from __future__ import annotations

import hashlib
import io
import json
from collections import defaultdict
from dataclasses import dataclass
from zipfile import ZipFile

from packaging.utils import canonicalize_name
from packaging.version import Version


@dataclass(frozen=True)
class OsvRange:
    events: tuple[tuple[str, Version | None], ...]
    limits: tuple[Version | None, ...]

    def contains(self, version: Version) -> bool:
        if self.limits and not any(limit is None or version < limit for limit in self.limits):
            return False
        affected = False
        for kind, bound in self.events:
            if kind == "introduced" and (bound is None or version >= bound):
                affected = True
            elif kind == "fixed" and version >= bound:
                affected = False
            elif kind == "last_affected" and version > bound:
                affected = False
        return affected


@dataclass(frozen=True)
class OsvClaim:
    record: str
    versions: frozenset[Version]
    ranges: tuple[OsvRange, ...]

    def contains(self, version: Version) -> bool:
        return version in self.versions or any(interval.contains(version) for interval in self.ranges)


def _range(raw: dict) -> OsvRange:
    if raw["type"] != "ECOSYSTEM":
        raise ValueError("unsupported PyPI range type")
    events = []
    limits = []
    for event in raw["events"]:
        if len(event) != 1:
            raise ValueError("invalid OSV event")
        (kind, value), = event.items()
        if kind == "limit":
            limits.append(None if value == "*" else Version(value))
        elif kind in {"introduced", "fixed", "last_affected"}:
            events.append((kind, None if kind == "introduced" and value == "0" else Version(value)))
        else:
            raise ValueError("unknown OSV event")
    kinds = {kind for kind, _ in events}
    if "introduced" not in kinds or {"fixed", "last_affected"} <= kinds:
        raise ValueError("invalid OSV range bounds")
    if (raw.get("database_specific", {}).get("last_known_affected_version_range")
            and not limits and kinds == {"introduced"}):
        raise ValueError("range boundary requires advisory review")
    events.sort(key=lambda event: (event[1] is not None, event[1], event[0] != "introduced"))
    return OsvRange(tuple(events), tuple(limits))


def reviewed_osv(archive: bytes, revision: str, cve_ids: tuple[str, ...]) -> tuple[dict, list[dict]]:
    """Return affected claims and retained exclusions from a pinned Git archive."""
    wanted = set(cve_ids)
    claims: dict[tuple[str, str], list[OsvClaim]] = defaultdict(list)
    audit = []
    seen = set()
    with ZipFile(io.BytesIO(archive)) as snapshot:
        if snapshot.comment != revision.encode("ascii"):
            raise ValueError("advisory archive comment must match the Git revision")
        entries = sorted(path for path in snapshot.namelist()
                         if path.startswith("advisories/github-reviewed/") and path.endswith(".json"))
        if not entries or len(entries) != len(set(entries)):
            raise ValueError("expected unique reviewed advisories in Git archive")
        for path in entries:
            data = snapshot.read(path)
            raw = json.loads(data)
            cves = wanted.intersection([raw["id"], *raw.get("aliases", [])])
            if not cves:
                continue
            seen.update(cves)
            checksum = hashlib.sha256(data).hexdigest()
            for cve_id in sorted(cves):
                evidence = {"cve_id": cve_id, "record": raw["id"], "archive_path": path, "record_sha256": checksum}
                if raw.get("withdrawn"):
                    audit.append(evidence | {"status": "WITHDRAWN"})
                    continue
                pypi = [row for row in raw.get("affected", []) if row.get("package", {}).get("ecosystem") == "PyPI"]
                if not pypi:
                    audit.append(evidence | {"status": "NO_PYPI_AFFECTED_PACKAGE"})
                for affected in pypi:
                    name = canonicalize_name(affected["package"]["name"], validate=True)
                    intervals = []
                    issues = set()
                    versions = set()
                    for value in affected.get("versions", []):
                        try:
                            versions.add(Version(value))
                        except ValueError:
                            issues.add("INVALID_VERSION")
                    for candidate in affected.get("ranges", []):
                        try:
                            intervals.append(_range(candidate))
                        except (KeyError, ValueError):
                            issues.add("UNSUPPORTED_RANGE")
                    if versions or intervals:
                        claims[cve_id, name].append(OsvClaim(raw["id"], frozenset(versions), tuple(intervals)))
                    audit.append(evidence | {"distribution": name, "issues": sorted(issues),
                                              "status": "IMPORTED" if versions or intervals else "NO_USABLE_VERSION_EVIDENCE"})
    audit.extend({"cve_id": cve_id, "status": "NOT_IN_REVIEWED_SNAPSHOT"} for cve_id in sorted(wanted - seen))
    return claims, audit
