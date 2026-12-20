"""Launch a bounded source analyzer in a fresh process."""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
import time
from pathlib import Path
from tempfile import TemporaryFile

from fvra.evaluation.reachability_run import _code_hash, _pycg_hash, _version

from .common import json_bytes, write_once

REPO = Path(__file__).resolve().parents[1]
PYFLOW = REPO / "vendor/pyflow/engine/src"


def runtime() -> dict:
    return {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpus": os.cpu_count(),
        "pyshare_sha256": _code_hash(REPO / "src/fvra"),  # field name of the sealed calibration runtime
        "pyflow_sha256": _code_hash(PYFLOW / "pyflow"),
        "protocol_source_sha256": _code_hash(Path(__file__).parent),
        "pycg_sha256": _pycg_hash(),
        "packages": {
            name: _version(name)
            for name in (
                "packaging",
                "fissix",
                "pydantic",
                "psutil",
                "numpy",
                "scipy",
                "networkx",
                "rstr",
            )
        },
    }


def call_worker(
    directory: Path, request: dict, *, timeout: float, memory_bytes: int
) -> dict:
    import psutil

    request_path = directory / "request.json"
    write_once(request_path, json_bytes(request))
    environment = os.environ | {
        "PYTHONPATH": os.pathsep.join(map(str, (REPO, REPO / "src", PYFLOW))),
        "PYTHONHASHSEED": "0",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    environment.pop("GITHUB_TOKEN", None)
    command = [
        sys.executable,
        "-m",
        "benchmark.source_worker",
        str(request_path),
    ]
    peak = 0
    stop = None
    started = time.perf_counter()
    with TemporaryFile() as stdout, TemporaryFile() as stderr:
        with subprocess.Popen(
            command, cwd=directory, env=environment, stdout=stdout, stderr=stderr
        ) as child:
            # sys.executable may be a launcher (a Windows venv or uv trampoline) that runs the real
            # interpreter as a child, so memory is the RSS of the whole process tree.
            process = psutil.Process(child.pid)
            tree = {child.pid: process}
            while True:
                try:
                    for descendant in process.children(recursive=True):
                        tree.setdefault(descendant.pid, descendant)
                except psutil.NoSuchProcess:
                    pass
                total = 0
                for member in list(tree.values()):
                    try:
                        total += member.memory_info().rss
                    except psutil.NoSuchProcess:
                        pass
                peak = max(peak, total)
                if peak > memory_bytes:
                    stop = "MEMORY_LIMIT"
                elif time.perf_counter() - started > timeout:
                    stop = "TIMEOUT"
                if stop or child.poll() is not None:
                    break
                time.sleep(0.025)
            if stop:
                for member in reversed(list(tree.values())):
                    try:
                        member.kill()
                    except psutil.NoSuchProcess:
                        pass
            code = child.wait()
        elapsed = time.perf_counter() - started
        timing = {"wall_seconds": round(elapsed, 6), "peak_rss_bytes": peak}
        if stop:
            return timing | {"status": stop, "decision": "UNKNOWN"}
        stdout.seek(0)
        samples = [
            line.removeprefix(b"RESULT ")
            for line in stdout
            if line.startswith(b"RESULT ")
        ]
        if code or len(samples) != 1:
            stderr.seek(0)
            lines = stderr.read().decode("utf-8", errors="replace").splitlines()
            return timing | {
                "status": "ERROR",
                "decision": "UNKNOWN",
                "error": lines[-1] if lines else "NO_RESULT",
            }
    return json.loads(samples[0]) | timing | {"status": "COMPLETED"}
