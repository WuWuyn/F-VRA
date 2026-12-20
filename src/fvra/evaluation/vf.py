"""Freeze and bind the three VF inputs used by the localization runs."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any




def _jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]








