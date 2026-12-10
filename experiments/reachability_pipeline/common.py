"""Portable, write-once evidence and stage manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from tempfile import NamedTemporaryFile
from time import monotonic, sleep, time
from urllib.parse import urlsplit

import requests

from pyshare.evaluation.contracts import digest

DEFAULT_PROTOCOL = Path(__file__).with_name("protocol.json")
HTTP_TIMEOUT = (15, 120)
REPO_ROOT = Path(__file__).resolve().parents[2]
# Code whose bytes decide what a capture records. Markdown notes are excluded.
SOURCE_PATHS = (
    "src",
    "experiments/reachability_pipeline",
    "pyproject.toml",
    ":(exclude,glob)**/*.md",
)


class EvidenceError(ValueError):
    """Frozen input bytes or provenance disagree with their recording."""


def _git(*args: str) -> bytes:
    return subprocess.run(
        ["git", "-C", str(REPO_ROOT), *args], capture_output=True, check=True
    ).stdout


def source_state() -> dict:
    """Commit and working-tree state of the pipeline code, or unknown without git."""
    try:
        commit = _git("rev-parse", "HEAD").decode("ascii").strip()
        status = _git(
            "status", "--porcelain", "--untracked-files=all", "--", *SOURCE_PATHS
        ).decode("utf-8", "replace")
    except (OSError, subprocess.CalledProcessError):
        return {"source_commit": None, "source_dirty": None, "changes": []}
    changes = sorted(line for line in status.splitlines() if line.strip())
    return {"source_commit": commit, "source_dirty": bool(changes), "changes": changes}


def utc(value: str) -> datetime:
    result = datetime.fromisoformat(value)
    if result.tzinfo is None:
        raise ValueError(f"timestamp has no time zone: {value}")
    return result.astimezone(UTC)


def json_bytes(value: object) -> bytes:
    return (
        json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        + "\n"
    ).encode("utf-8")


def read_json(path: Path):
    return json.loads(path.read_bytes())


def jsonl(path: Path):
    with path.open(encoding="utf-8-sig") as stream:
        for line in stream:
            if line.strip():
                yield json.loads(line)


def checksum(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def relative(path: str) -> PurePosixPath:
    value = PurePosixPath(path)
    if (
        not value.parts
        or value.is_absolute()
        or value.as_posix() != path
        or ".." in value.parts
        or ":" in path
        or "\\" in path
        or any(PurePosixPath(part).name in {"", ".", ".."} for part in value.parts)
    ):
        raise ValueError(f"expected a portable relative path: {path!r}")
    return value


def path_in(root: Path, name: str) -> Path:
    path = root.joinpath(*relative(name).parts).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError(f"evidence leaves workspace: {name}")
    return path


def ref(root: Path, path: Path) -> dict:
    return {
        "path": path.resolve().relative_to(root.resolve()).as_posix(),
        "sha256": checksum(path),
    }


def checked(root: Path, artifact: dict) -> Path:
    path = path_in(root, artifact["path"])
    if checksum(path) != artifact["sha256"]:
        raise EvidenceError(f"SHA-256 mismatch: {artifact['path']}")
    return path


def _publish(staging: Path, path: Path, expected: str) -> None:
    try:
        os.link(staging, path)
    except FileExistsError:
        if checksum(path) != expected:
            raise EvidenceError(
                f"frozen artifact differs: {path}; use a new workspace"
            ) from None


def write_once(path: Path, content: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        if path.read_bytes() != content:
            raise EvidenceError(f"frozen artifact differs: {path}; use a new workspace")
        return
    with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        staging = Path(stream.name)
        stream.write(content)
    try:
        _publish(staging, path, hashlib.sha256(content).hexdigest())
    finally:
        staging.unlink(missing_ok=True)


def copy_once(source: Path, destination: Path, sha256: str | None = None) -> None:
    expected = checksum(source)
    if sha256 is not None and expected != sha256:
        raise EvidenceError(f"supplied hash does not match {source.name}")
    if destination.exists():
        if checksum(destination) != expected:
            raise EvidenceError(f"frozen artifact differs: {destination}")
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=destination.parent, delete=False) as stream:
        staging = Path(stream.name)
        with source.open("rb") as original:
            shutil.copyfileobj(original, stream)
    try:
        if checksum(staging) != expected:
            raise EvidenceError(f"source changed during capture: {source.name}")
        _publish(staging, destination, expected)
    finally:
        staging.unlink(missing_ok=True)


def write_rows(path: Path, rows) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        staging = Path(stream.name)
        try:
            for row in rows:
                stream.write(json_bytes(row))
        except BaseException:
            stream.close()
            staging.unlink(missing_ok=True)
            raise
    try:
        _publish(staging, path, checksum(staging))
    finally:
        staging.unlink(missing_ok=True)


def rank(seed: str, namespace: str, identifier: str) -> tuple[str, str]:
    return hashlib.sha256(
        f"{seed}|{namespace}|{identifier}".encode()
    ).hexdigest(), identifier


def parser(description: str, *, network: bool = False) -> argparse.ArgumentParser:
    arg = argparse.ArgumentParser(description=description)
    arg.add_argument(
        "--work",
        required=True,
        type=Path,
        help="Directory for one frozen benchmark capture",
    )
    arg.add_argument("--protocol", type=Path, help="Protocol JSON to lock on first use")
    if network:
        arg.add_argument(
            "--fetch",
            action="store_true",
            help="Allow requests for missing public source data",
        )
    return arg


class Workspace:
    def __init__(self, root: Path, protocol: Path | None = None):
        self.root = root.resolve()
        destination = self.path("protocol.json")
        if protocol is not None or not destination.exists():
            copy_once(protocol or DEFAULT_PROTOCOL, destination)
        self.protocol_ref = ref(self.root, destination)
        self.config = read_json(destination)
        self.cutoff = utc(self.config["cutoff"])
        self.start = utc(self.config["activity_start"])
        if self.start >= self.cutoff or any(
            at.minute or at.second or at.microsecond for at in (self.start, self.cutoff)
        ):
            raise ValueError("activity window must have ordered UTC hour boundaries")
        if min(self.config["repo_limit"], self.config["query_limit"]) < 1:
            raise ValueError("sample limits must be positive")
        self.seed = self.config["seed"]

    def path(self, name: str) -> Path:
        return path_in(self.root, name)

    def checked(self, artifact: dict) -> Path:
        return checked(self.root, artifact)

    def ref(self, path: Path) -> dict:
        return ref(self.root, path)

    def import_file(self, source: Path, name: str, sha256: str | None = None) -> dict:
        destination = self.path(name)
        copy_once(source, destination, sha256)
        return self.ref(destination)

    def seal(self, stage: str, outputs: dict, *, inputs: dict, **metadata) -> dict:
        artifacts = {}
        for name, content in outputs.items():
            path = self.path(f"{stage}/{name}")
            if name.endswith(".jsonl"):
                write_rows(path, content)
            else:
                write_once(path, json_bytes(content))
            artifacts[name] = self.ref(path)
        manifest = {
            "stage": stage,
            "protocol": self.protocol_ref,
            "inputs": inputs,
            "outputs": artifacts,
            **metadata,
        }
        manifest["stage_id"] = digest(manifest)
        write_once(self.path(f"{stage}/manifest.json"), json_bytes(manifest))
        return manifest

    def manifest(self, stage: str) -> dict:
        record = read_json(self.path(f"{stage}/manifest.json"))
        content = {key: value for key, value in record.items() if key != "stage_id"}
        if (
            record["stage"] != stage
            or record["stage_id"] != digest(content)
            or record["protocol"] != self.protocol_ref
        ):
            raise EvidenceError(f"stage manifest mismatch: {stage}")
        return record

    def rows(self, stage: str, name: str) -> list[dict]:
        return list(self.iter_rows(stage, name))

    def iter_rows(self, stage: str, name: str):
        return jsonl(self.checked(self.manifest(stage)["outputs"][name]))

    def stage_ref(self, stage: str) -> dict:
        self.manifest(stage)
        return self.ref(self.path(f"{stage}/manifest.json"))


class DownloadProgress:
    """Print a line to stderr every `every` seconds while a slow download runs."""

    def __init__(self, url: str, length: str | None, *, every: float = 10.0, clock=monotonic, out=None):
        self.name = urlsplit(url).path.rsplit("/", 1)[-1] or url
        self.total = int(length) if length and length.isdigit() else None
        self.every, self.clock, self.out = every, clock, out
        self.started = self.last = clock()
        self.done = 0
        self.printed = False

    def _line(self, now: float) -> str:
        mib = self.done / 1048576
        speed = self.done / 1024 / max(now - self.started, 1e-9)
        size = f"{mib:.1f}/{self.total / 1048576:.1f} MiB" if self.total else f"{mib:.1f} MiB"
        return f"Download {self.name}   {size}, {speed:.0f} KiB/s, {now - self.started:.0f} s"

    def update(self, size: int) -> None:
        self.done += size
        now = self.clock()
        if now - self.last >= self.every:
            self.last = now
            self.printed = True
            print(self._line(now), file=self.out or sys.stderr, flush=True)

    def finish(self) -> None:
        if self.printed:
            print(self._line(self.clock()) + ", done", file=self.out or sys.stderr, flush=True)


class RawCapture:
    """Read a recorded response or capture it once, including its request."""

    def __init__(self, workspace: Workspace, fetch: bool):
        self.workspace = workspace
        self.fetch = fetch
        self.session = requests.Session()
        self._next_request = 0.0
        self._source = None

    def source(self) -> dict:
        """Record, once per capture run, which pipeline code fetches new evidence.

        A protocol with `require_clean_source` refuses live requests from an
        uncommitted or unknown checkout. Otherwise a dirty checkout is recorded
        with its tracked diff and the list of changed or untracked paths.
        """
        if self._source is not None:
            return self._source
        state = source_state()
        if self.workspace.config.get("require_clean_source") and (
            state["source_dirty"] is not False
        ):
            raise EvidenceError(
                "live capture requires committed pipeline source "
                f"({', '.join(p for p in SOURCE_PATHS if not p.startswith(':'))}); "
                "commit the changes or use a pilot "
                "protocol with require_clean_source set to false"
            )
        record = {key: state[key] for key in ("source_commit", "source_dirty")}
        if state["source_dirty"]:
            patch = _git("diff", "--binary", "HEAD", "--", *SOURCE_PATHS)
            name = f"runner/source-{hashlib.sha256(patch).hexdigest()}.patch"
            write_once(self.workspace.path(name), patch)
            record |= {
                "changes": state["changes"],
                "tracked_patch": self.workspace.ref(self.workspace.path(name)),
            }
        path = self.workspace.path(f"runner/source-{digest(record)}.json")
        write_once(path, json_bytes(record))
        self._source = self.workspace.ref(path)
        return self._source

    def get(
        self,
        name: str,
        url: str,
        *,
        params: dict | None = None,
        accept: str | None = None,
        min_interval: float = 0,
    ) -> tuple[Path, dict]:
        destination = self.workspace.path(f"raw/{name}")
        receipt_path = destination.with_name(destination.name + ".receipt.json")
        request = {"url": url, "params": params or {}, "accept": accept}
        if receipt_path.exists():
            receipt = read_json(receipt_path)
            if (
                receipt["request"] != request
                or self.workspace.checked(receipt["artifact"]) != destination
            ):
                raise EvidenceError(f"capture request mismatch: {name}")
            return destination, receipt
        if not self.fetch:
            raise FileNotFoundError(f"raw response missing: {name}")
        source = self.source()
        endpoint = urlsplit(url)
        if (
            endpoint.scheme != "https"
            or endpoint.username is not None
            or endpoint.password is not None
        ):
            raise ValueError("capture URLs must be public HTTPS URLs")
        headers = {"Accept": accept} if accept else {}
        if endpoint.hostname == "api.github.com":
            headers["X-GitHub-Api-Version"] = "2022-11-28"
            if token := os.environ.get("GITHUB_TOKEN"):
                headers["Authorization"] = f"Bearer {token}"
        destination.parent.mkdir(parents=True, exist_ok=True)
        if min_interval:
            delay = self._next_request - monotonic()
            if delay > 0:
                sleep(delay)
            self._next_request = monotonic() + min_interval
        with self.session.get(
            url, params=params, headers=headers, stream=True, timeout=HTTP_TIMEOUT
        ) as response:
            if response.status_code not in {200, 404, 410, 422}:
                response.raise_for_status()
                raise ValueError(f"unexpected HTTP {response.status_code} for {name}")
            with NamedTemporaryFile(dir=destination.parent, delete=False) as stream:
                staging = Path(stream.name)
                progress = DownloadProgress(url, response.headers.get("Content-Length"))
                try:
                    for chunk in response.iter_content(chunk_size=1024 * 1024):
                        stream.write(chunk)
                        progress.update(len(chunk))
                    progress.finish()
                except BaseException:
                    stream.close()
                    staging.unlink(missing_ok=True)
                    raise
            try:
                copy_once(staging, destination)
            finally:
                staging.unlink(missing_ok=True)
            receipt = {
                "request": request,
                "captured_at": datetime.now(UTC).isoformat(),
                "status": response.status_code,
                "headers": {
                    key.lower(): response.headers[key]
                    for key in ("ETag", "Last-Modified", "Link", "X-PyPI-Last-Serial")
                    if key in response.headers
                },
                "artifact": self.workspace.ref(destination),
                "source": source,
            }
            write_once(receipt_path, json_bytes(receipt))
            return destination, receipt

    def post(
        self,
        name: str,
        url: str,
        body: dict,
        *,
        keep: frozenset = frozenset({200, 502, 503, 504}),
        min_interval: float = 0,
    ) -> tuple[Path, dict]:
        """Capture one JSON POST (GitHub GraphQL) once, request body included.

        Statuses in `keep` are recorded, so a replay meets the same server
        timeout and takes the same fallback; other errors raise.
        """
        destination = self.workspace.path(f"raw/{name}")
        receipt_path = destination.with_name(destination.name + ".receipt.json")
        request = {"url": url, "method": "POST", "body": body}
        if receipt_path.exists():
            receipt = read_json(receipt_path)
            if (
                receipt["request"] != request
                or self.workspace.checked(receipt["artifact"]) != destination
            ):
                raise EvidenceError(f"capture request mismatch: {name}")
            return destination, receipt
        if not self.fetch:
            raise FileNotFoundError(f"raw response missing: {name}")
        source = self.source()
        endpoint = urlsplit(url)
        if endpoint.scheme != "https" or endpoint.hostname != "api.github.com":
            raise ValueError("POST captures are limited to the GitHub API")
        headers = {"Accept": "application/json", "X-GitHub-Api-Version": "2022-11-28"}
        if token := os.environ.get("GITHUB_TOKEN"):
            headers["Authorization"] = f"Bearer {token}"
        destination.parent.mkdir(parents=True, exist_ok=True)
        if min_interval:
            delay = self._next_request - monotonic()
            if delay > 0:
                sleep(delay)
            self._next_request = monotonic() + min_interval
        response = self.session.post(url, json=body, headers=headers, timeout=HTTP_TIMEOUT)
        if response.status_code not in keep:
            response.raise_for_status()
            raise ValueError(f"unexpected HTTP {response.status_code} for {name}")
        write_once(destination, response.content)
        receipt = {
            "request": request,
            "captured_at": datetime.now(UTC).isoformat(),
            "status": response.status_code,
            "headers": {
                key.lower(): response.headers[key]
                for key in ("X-RateLimit-Remaining", "X-RateLimit-Reset", "X-RateLimit-Used")
                if key in response.headers
            },
            "artifact": self.workspace.ref(destination),
            "source": source,
        }
        write_once(receipt_path, json_bytes(receipt))
        return destination, receipt

    def evidence(self, path: Path) -> dict:
        return self.workspace.ref(path.with_name(path.name + ".receipt.json"))


NO_TOKEN = (
    "GitHub refused the request (HTTP {status}) and GITHUB_TOKEN is not set. "
    "Put the token in .env at the repository root and run uv with --env-file .env."
)


def github_retry(call, name: str):
    """Run one GitHub capture, waiting out rate limits and dropped connections.

    A refusal without GITHUB_TOKEN stops at once instead of waiting; every wait
    is announced on stderr, so a long pause is visible.
    """
    for attempt in range(6):
        try:
            return call()
        except (requests.ConnectionError, requests.Timeout) as error:
            if attempt == 5:
                raise
            wait = 10 * 2**attempt
            reason = f"connection failed ({type(error).__name__})"
        except requests.HTTPError as error:
            response = error.response
            status = response.status_code if response is not None else None
            if status in {401, 403} and not os.environ.get("GITHUB_TOKEN"):
                raise EvidenceError(NO_TOKEN.format(status=status)) from error
            if status not in {403, 429} or attempt == 5:
                raise
            reset = response.headers.get("Retry-After") or response.headers.get("X-RateLimit-Reset")
            wait = 60.0
            if reset and reset.isdigit():
                value = int(reset)
                wait = value if value < 10**6 else max(0, value - time()) + 1
            wait = min(wait, 900)
            reason = f"rate limited (HTTP {status})"
        print(f"GitHub   {reason} on {name}; waiting {wait:.0f} s, retry {attempt + 1}/5", file=sys.stderr, flush=True)
        sleep(wait)
    raise AssertionError("unreachable")


def print_result(manifest: dict) -> None:
    print(json_bytes(manifest).decode(), end="")
