"""Read PyPI exposure metadata for selected CVEs from a reviewed OSV archive."""

from __future__ import annotations

from dataclasses import dataclass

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


