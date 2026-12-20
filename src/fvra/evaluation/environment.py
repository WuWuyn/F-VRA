"""Build immutable Docker environments and derive actual installed identities."""

from __future__ import annotations

import subprocess
from pathlib import Path




PROBE = Path(__file__).with_name("environment_probe.py")
AST_ADAPTER_VERSION = "ast-boundary-v7-source-layout-symbol-resolution"
RESOLVER_VERSION = "docker-lock-universe-v16-normalized-wheel-metadata"
BUILD_SYSTEM_PACKAGES = (
    "build-essential", "gcc", "g++", "pkg-config", "git", "libpq-dev", "libldap2-dev",
    "libsasl2-dev", "libssl-dev", "libffi-dev", "libxml2-dev", "libxslt1-dev",
    "zlib1g-dev", "libjpeg-dev", "default-libmysqlclient-dev", "portaudio19-dev",
    "libasound2-dev", "libsndfile1-dev",
)


def _run(args: list[str], *, cwd: Path | None = None, timeout: int = 1800) -> str:
    result = subprocess.run(args, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{' '.join(args[:3])} failed: {(result.stderr or result.stdout)[-2000:]}")
    return result.stdout.strip()




















