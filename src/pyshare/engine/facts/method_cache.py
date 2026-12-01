"""Content-addressed, independently checked reuse of PyFlow and package facts."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from pyshare.engine.facts.method_query import MethodQuery, MethodSource
from pyshare.engine.facts.source_inventory import digest


SCHEMA = "pyshare.reachability.fact_cache.2"


def root_work_key(query: MethodQuery) -> str:
    """Only query target and record ID are excluded from reusable B work."""
    return digest({"schema": SCHEMA, "kind": "root_facts",
                   "sources": [source.__dict__ for source in query.sources],
                   "roots": query.root_symbols, "model": query.model_id,
                   "pyflow": query.pyflow_identity,
                   "pyshare": query.pyshare_identity,
                   "context_policy": query.context_policy,
                   "import_policy": query.import_policy,
                   "limits": query.limits})


def package_work_key(query: MethodQuery, source: MethodSource) -> str:
    # Package projection uses source-relative files and the declared import
    # prefix. Identical installed package bytes can therefore be shared across
    # project checkouts even when their extraction paths differ.
    return digest({"schema": SCHEMA, "kind": "package_projection",
                   "source": {"name": source.name, "role": source.role,
                              "import_prefix": source.import_prefix,
                              "source_identity": source.source_identity},
                   "model": query.model_id,
                   "pyflow": query.pyflow_identity,
                   "pyshare": query.pyshare_identity,
                   "context_policy": query.context_policy,
                   "import_policy": query.import_policy,
                   "limits": query.limits})


def composition_work_key(query: MethodQuery) -> str:
    """A contextual graph belongs to a source/root/model snapshot, not a CVE."""
    return digest({"schema": SCHEMA, "kind": "contextual_graph",
                   "root_work_key": root_work_key(query)})


class MethodCache:
    def __init__(self, directory: Path):
        self.directory = directory.resolve()
        self.directory.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        return self.directory / key[:2] / f"{key}.json"

    def read(self, key: str) -> dict | None:
        path = self._path(key)
        if not path.is_file():
            return None
        record = json.loads(path.read_text(encoding="utf-8"))
        if (record.get("schema") != SCHEMA or record.get("key") != key
                or record.get("payload_sha256") != digest(record.get("payload"))):
            raise ValueError(f"CACHE_RECORD_DRIFT:{key}")
        return copy.deepcopy(record["payload"])

    def write(self, key: str, payload: dict) -> None:
        path = self._path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        record = {"schema": SCHEMA, "key": key, "payload": payload,
                  "payload_sha256": digest(payload)}
        encoded = json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
        try:
            with path.open("x", encoding="utf-8") as handle:
                handle.write(encoded)
        except FileExistsError:
            if self.read(key) != payload:
                raise ValueError(f"CACHE_KEY_COLLISION:{key}")

    def bytes_used(self) -> int:
        return sum(path.stat().st_size for path in self.directory.rglob("*.json"))
