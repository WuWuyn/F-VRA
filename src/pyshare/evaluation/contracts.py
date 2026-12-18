"""Immutable, content-addressed contracts for the research harness."""

from __future__ import annotations

import hashlib
import json
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict


def digest(value: Any) -> str:
    """Hash a portable JSON value, never a local path or Python repr."""
    if isinstance(value, BaseModel):
        value = value.model_dump(mode="json", exclude_none=True)
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()


class FrozenModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Decision(str, Enum):
    REACHABLE = "REACHABLE"
    UNREACHABLE = "UNREACHABLE"
    UNKNOWN = "UNKNOWN"


class PackageID(FrozenModel):
    distribution: str
    version: str
    source_hash: str
    python_abi: str
    platform_tag: str
    wheel_hash: str = ""
    backend_version: str
    ast_adapter_version: str
    analysis_config_hash: str

    @property
    def package_id(self) -> str:
        return digest(self)


class VFAnchor(FrozenModel):
    package_id: str
    module: str
    qualified_name: str
    file: str = ""
    start_line: int = 0
    end_line: int = 0
    function_hash: str = ""
    provenance: str

    @property
    def vf_id(self) -> str:
        return digest(self)




