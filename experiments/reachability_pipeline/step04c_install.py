"""Step 4.3: install the environment of each cohort repository in Docker and measure the cost.

Input is the sealed `pins` stage (Step 4.2): for every cohort repository, its
target Python version and either the packages its lockfile installs on the
target (`LOCKED`) or the requirement lines to resolve at the cutoff
(`RESOLVE_AT_CUTOFF`). Repositories are processed one at a time in the greedy
order of Step 3c, so a release shared with an earlier repository comes from the
shared wheel store (decided 2026-12-10).

Scope (`install.scope`). Since v16 it is `full`: every repository installs its
whole environment. A path can pass through a package that does not depend on the
vulnerable one (a server that calls the application object, a library that calls
back into its plugin), and a label made on a slice would hide that path from
every analyzer. The slice is still recorded per repository.

Up to v15 the scope was `slice` (decided 2026-12-10). A call
path from application code to a vulnerable function can only pass through
packages that depend on the vulnerable package, directly or through others.
So a repository installs its slice: the vulnerable releases of its pairs that
its environment installs (Step 4.2) and every package that depends on one of
them. The edges come from the lockfile (Step 4.2 `requires`: uv.lock and
poetry.lock dependencies, every marker and extra included, which can only add
packages) or from the `# via` notes of the cutoff resolution. A repository
without edges (Pipfile.lock, `PINS_ONLY`) installs its whole environment
(`FULL_NO_EDGES`). To check the slice, the development cohort and
`install.full_sample_repos` repositories chosen by `rank(seed, "full",
repo_id)` install their whole environment (`FULL`); every repository records
its slice, so reachability can be computed on both sets for the sample. Paths
the slice misses (a callback through a package that does not declare the
vulnerable one, or an undeclared import) are a limitation.

For each repository:

1. Resolution (`RESOLVE_AT_CUTOFF` only). The requirement lines are resolved
   inside the target image with
   `uv pip compile --python-version X --python-platform <install.uv_python_platform>
   --exclude-newer <install.exclude_newer> --index-url <PyPI>`. Pins on the
   vulnerable releases are part of the input, so they are kept. An sdist whose
   metadata uv must build is built inside the container for its metadata only,
   never on the host, and is not installed (step 2). The input, output, log, uv
   version and command are stored once under `install/resolve/<repo_id>/`; the
   output keeps uv's `# via` notes (`--annotation-style line`). When
   the lines cannot be resolved together (the repository pins releases that
   conflict, as a frozen environment installed piece by piece can), the
   repository is labelled `PINS_ONLY` and its exact `name==version` lines whose
   marker holds on the target are installed as they are, without resolution;
   packages they need but do not pin are then missing.
2. Wheel choice. For every package, the PyPI simple index (captured once, the
   same capture Step 1 and the profile stage use) gives the files of the
   pinned version uploaded before the cutoff and not yanked. The chosen file is
   the wheel whose tags rank highest for CPython X on manylinux x86_64 up to
   glibc `install.glibc` (the image's glibc), restricted to the hashes the
   lockfile records when it records any. No compatible wheel gives a reason:
   `SDIST_ONLY`, `NO_COMPATIBLE_WHEEL`, `HASH_NOT_IN_LOCK` or
   `NO_RELEASE_FILES`. With `install.build_sdists: slice` (v11), a package of
   the slice without a compatible wheel (`SDIST_ONLY`, `NO_COMPATIBLE_WHEEL`)
   whose sdist was uploaded before the cutoff and is within the lockfile hashes
   is built once per sdist and Python version with `uv build --wheel` inside
   the target image (network on for build requirements, no newer than
   `install.exclude_newer`; no C compiler), stored under
   `install/builds/<sdist sha256>-py<X>/` and installed as `BUILT_FROM_SDIST`.
   Without edges only the vulnerable releases are built. With `all` (v16) the
   same holds for every package of the environment. A failed build keeps
   the reason and adds `build: BUILD_FAILED` (or `BUILD_INCOMPATIBLE`). Since
   v12 a `.tar.bz2` sdist counts, a wheel tagged with the image's own
   `linux_x86_64` platform fits, and with `install.build_retry: era` a failed
   build is tried once more with build requirements no newer than the later of
   the sdist upload and the Python release (`install.python_released`); every
   attempt is recorded.
3. Download. Each chosen wheel is fetched once into the shared store
   `raw/wheels/<sha256>.whl` and checked against its hash. A wheel already in
   the store is a cache hit. Bytes downloaded, bytes served from the store and
   download time are recorded per repository.
4. Install. `docker run --platform linux/amd64 --network none` on
   `install.image` for X (its digest is recorded once per version) creates a
   virtual environment and runs `uv pip install --no-deps --no-index --offline`
   on the chosen wheels. If the whole set fails, each wheel is installed alone,
   so one bad wheel does not hide the others. The environment is then
   inventoried with importlib.metadata from inside the container.

The first run of a repository writes `install/envs/<repo_id>/result.json` once,
with its timings and cache counts; later runs replay it, so the sealed stage
does not change between runs. `--run` allows network access and Docker for
repositories without a result; without it the stage is assembled from stored
results only.

Labels:
- repository `INSTALLED` (every package installed), `INSTALLED_PARTIAL` (some
  missing) or `NOTHING_TO_INSTALL`, with `resolved_at_cutoff` and `resolution`
  (`RESOLVED` or `PINS_ONLY`) for repositories without a lockfile;
- pair `ENV_INCOMPLETE` when the vulnerable release itself is not installed.
  Missing packages between the application and the vulnerable package are
  listed per repository (`missing`); whether one lies on a call path is decided
  from the installed metadata when profiles are built.

`--cold` rebuilds `install.cold_rebuild_repos` repositories, chosen by
`rank(seed, "cold", repo_id)` among installed ones, from an empty wheel store
(downloads into a temporary folder, not the shared store) and records bytes and
time, to check the no-sharing estimate (the sum of each repository's wheel
sizes from the PyPI index).
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from time import monotonic

import requests
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import InvalidVersion, Version

from .common import (
    DownloadProgress,
    EvidenceError,
    RawCapture,
    Workspace,
    json_bytes,
    parser,
    print_result,
    rank,
    read_json,
    utc,
    write_once,
)
from .step01_cves import capture_index
from .step04b_pins import holds, marker_environment
from .wheels import built_wheel_fits, choose_artifact, target_tags

STAGE = "install"
PINS = "pins"
SETTING_KEYS = ("image", "docker_platform", "glibc", "uv_python_platform", "exclude_newer", "index_url", "cold_rebuild_repos", "scope", "full_sample_repos")

INSTALL_SCRIPT = """set -u
uv venv /env --python python >/out/venv.log 2>&1
count=$(ls /plan/wheels | wc -l)
if [ "$count" -eq 0 ]; then
  echo empty >/out/install.status
elif uv pip install --python /env/bin/python --no-deps --no-index --offline --link-mode copy /plan/wheels/*.whl >/out/install.log 2>&1; then
  echo ok >/out/install.status
else
  echo batch_failed >/out/install.status
  : >/out/each.status
  for wheel in /plan/wheels/*.whl; do
    if uv pip install --python /env/bin/python --no-deps --no-index --offline --link-mode copy "$wheel" >>/out/each.log 2>&1; then
      echo "OK $(basename "$wheel")" >>/out/each.status
    else
      echo "FAIL $(basename "$wheel")" >>/out/each.status
    fi
  done
fi
/env/bin/python /plan/inventory.py >/out/inventory.json 2>/out/inventory.log
"""

INVENTORY_SCRIPT = """import json, platform, sys, sysconfig
from importlib import metadata
site = sysconfig.get_paths()["purelib"]
packages = sorted(
    {(d.metadata["Name"], d.version) for d in metadata.distributions(path=[site]) if d.metadata["Name"]},
    key=lambda item: item[0].lower(),
)
print(json.dumps({
    "python_full_version": platform.python_version(),
    "implementation": sys.implementation.name,
    "cache_tag": sys.implementation.cache_tag,
    "sys_platform": sys.platform,
    "platform_machine": platform.machine(),
    "sysconfig_platform": sysconfig.get_platform(),
    "glibc": "-".join(platform.libc_ver()),
    "packages": [{"name": n, "version": v} for n, v in packages],
}, sort_keys=True))
"""


def settings(work: Workspace) -> dict:
    config = work.config.get(STAGE)
    missing = [key for key in SETTING_KEYS if key not in (config or {})]
    if missing:
        raise EvidenceError("protocol.json lacks install settings: " + ", ".join(missing))
    return config


def parse_resolved(text: str) -> list[dict]:
    """Packages of a `uv pip compile --annotation-style line` output, with the edges its `# via` notes give."""
    packages, parents = {}, {}
    for line in text.splitlines():
        body, _, note = line.partition("#")
        body = body.strip()
        if not body or body.startswith("-"):
            continue
        name, separator, version = body.partition("==")
        if not separator:
            continue
        name = canonicalize_name(name.split("[")[0].strip())
        packages[name] = version.split(";")[0].strip()
        via = note.strip().removeprefix("via").strip()
        parents[name] = {canonicalize_name(item.strip().split("[")[0]) for item in via.split(",") if item.strip() and not item.strip().startswith("-")}
    requires = {name: set() for name in packages}
    for child, found in parents.items():
        for parent in found & set(packages):
            requires[parent].add(child)
    return [
        {"distribution": name, "version": packages[name], "hashes": [], "requires": sorted(requires[name])}
        for name in sorted(packages)
    ]


def dependency_slice(packages: list[dict], targets: set[str]) -> set[str]:
    """The targets and every package that depends on one of them, directly or through others."""
    parents: dict[str, set] = {}
    for item in packages:
        for child in item.get("requires") or []:
            parents.setdefault(child, set()).add(canonicalize_name(item["distribution"]))
    present = {canonicalize_name(item["distribution"]) for item in packages}
    keep = set(targets) & present
    stack = list(keep)
    while stack:
        for parent in parents.get(stack.pop(), ()):
            if parent not in keep:
                keep.add(parent)
                stack.append(parent)
    return keep


def full_sample(work: Workspace, rows: list[dict], config: dict) -> set[str]:
    """Repositories installed in full to check the slice: the development cohort and a seeded sample of the rest."""
    dev = {row["repo_id"] for row in rows if row["cohort"] != "cve_discovery"}
    rest = sorted((row for row in rows if row["repo_id"] not in dev), key=lambda row: rank(work.seed, "full", row["repo_id"]))
    return dev | {row["repo_id"] for row in rest[: config["full_sample_repos"]]}


def exact_pins(lines: list[str], python: str, platform: dict) -> list[dict]:
    """The `name==version` lines whose marker holds on the target: the fallback when the lines cannot be resolved together."""
    from packaging.requirements import Requirement

    env = marker_environment(python, platform)
    found = {}
    for line in lines:
        requirement = Requirement(line)
        specifiers = list(requirement.specifier)
        if len(specifiers) == 1 and specifiers[0].operator in ("==", "===") and "*" not in specifiers[0].version:
            if holds(str(requirement.marker) if requirement.marker else None, env):
                found[canonicalize_name(requirement.name)] = specifiers[0].version
    return [{"distribution": name, "version": version, "hashes": []} for name, version in sorted(found.items())]


def resolve(work: Workspace, row: dict, image: dict, config: dict, *, run: bool) -> dict:
    """Resolve a repository without a lockfile at the cutoff inside the target image, once; replay the stored result."""
    folder = work.path(f"{STAGE}/resolve/{row['repo_id']}")
    result_path = folder / "resolve.json"
    if result_path.is_file():
        return read_json(result_path)
    if not run:
        raise FileNotFoundError(f"resolution not run for {row['repo']} (use --run)")
    shutil.rmtree(folder, ignore_errors=True)  # a run interrupted before its result leaves nothing to replay
    source = "".join(f"{line}\n" for line in row["requirements"])
    write_once(folder / "requirements.in", source.encode())
    command = [
        "uv", "pip", "compile", "/in/requirements.in", "--output-file", "/out/resolved.txt",
        "--python-version", row["python"]["version"], "--python-platform", config["uv_python_platform"],
        "--exclude-newer", config["exclude_newer"], "--index-url", config["index_url"],
        "--no-header", "--annotation-style", "line", "--no-config", "--quiet",
    ]
    with tempfile.TemporaryDirectory(dir=work.path(STAGE)) as scratch:
        done = subprocess.run(
            [
                "docker", "run", "--rm", "--platform", config["docker_platform"], "-e", "UV_NO_PROGRESS=1",
                "-v", f"{_docker_path(folder)}:/in:ro", "-v", f"{_docker_path(Path(scratch))}:/out",
                _pinned(image), "sh", "-c", 'uv --version >/out/uv.txt; exec "$@"', "sh", *command,
            ],
            capture_output=True,
            text=True,
        )
        output, version_file = Path(scratch) / "resolved.txt", Path(scratch) / "uv.txt"
        resolved = output.read_text(encoding="utf-8") if done.returncode == 0 and output.is_file() else ""
        version = version_file.read_text(encoding="utf-8").strip() if version_file.is_file() else ""
    write_once(folder / "resolve.log", (done.stdout + done.stderr).encode())
    if resolved:
        write_once(folder / "resolved.txt", resolved.encode())
    result = {
        "uv": version,
        "command": command,
        "image_digest": image["digest"],
        "returncode": done.returncode,
        "packages": parse_resolved(resolved),
        "log": work.ref(folder / "resolve.log"),
    }
    write_once(result_path, json_bytes(result))
    return result


def _pinned(image: dict) -> str:
    return f"{image['image'].rsplit(':', 1)[0]}@{image['digest']}"


def image_digest(work: Workspace, python: str, config: dict, *, run: bool) -> dict:
    """The image for one Python version and its digest, pulled once."""
    path = work.path(f"{STAGE}/images/python{python}.json")
    if path.is_file():
        return read_json(path)
    if not run:
        raise FileNotFoundError(f"image for Python {python} not pulled (use --run)")
    image = config["image"].format(python=python)
    subprocess.run(["docker", "pull", "--quiet", "--platform", config["docker_platform"], image], check=True, capture_output=True)
    digests = subprocess.run(
        ["docker", "image", "inspect", image, "--format", "{{json .RepoDigests}}"], check=True, capture_output=True, text=True
    ).stdout
    digest = next(item.split("@", 1)[1] for item in json.loads(digests) if "@" in item)
    record = {"python": python, "image": image, "digest": digest, "platform": config["docker_platform"]}
    write_once(path, json_bytes(record))
    return record


def _docker_path(path: Path) -> str:
    return str(path.resolve())


BUILD_TIMEOUT = 1800


def build_dates(sdist: dict, python: str, config: dict) -> list[str]:
    """The UV_EXCLUDE_NEWER of each build attempt: the cutoff first, then, after a failure, the build requirements of the
    later of the sdist upload and the target Python release (an old setup.py that the current setuptools no longer
    runs; never older than the Python, whose setuptools must already support it)."""
    dates = [config["exclude_newer"]]
    released = config.get("python_released", {}).get(python)
    if config.get("build_retry") == "era" and sdist.get("upload_time") and released:
        era = max(utc(sdist["upload_time"]), utc(released))
        if era < utc(config["exclude_newer"]):
            dates.append(era.strftime("%Y-%m-%dT%H:%M:%SZ"))
    return dates


def build_sdist(work: Workspace, raw: RawCapture, sdist: dict, image: dict, config: dict, priority: dict, *, run: bool) -> dict:
    """Build one sdist into a wheel for one Python version, once; replay the stored result afterwards.

    The build runs in the target image with network access (build requirements come from PyPI, no newer than
    `install.exclude_newer`), never on the host. The wheel must carry a tag the target accepts.
    """
    sha, python = sdist["artifact_sha256"], image["python"]
    folder = work.path(f"{STAGE}/builds/{sha}-py{python}")
    result_path = folder / "result.json"
    if result_path.is_file():
        return read_json(result_path) | {"replayed": True}
    if not run:
        raise FileNotFoundError(f"sdist {sdist['filename']} not built for Python {python} (use --run)")
    shutil.rmtree(folder, ignore_errors=True)  # an interrupted build leaves nothing to replay
    folder.mkdir(parents=True)
    source, receipt = raw.get(f"sdists/{sha}/{sdist['filename']}", sdist["url"])
    if receipt["status"] != 200 or receipt["artifact"]["sha256"] != sha:
        result = {"status": "DOWNLOAD_FAILED", "sdist": sdist}
        write_once(result_path, json_bytes(result))
        return result
    print(f"Build    {sdist['filename']} for Python {python}", file=sys.stderr, flush=True)
    # The build unpacks beside its output folder, which is slow on a mounted host folder, so it runs in the
    # container's own file system and only the wheel is copied out.
    command = [
        "uv", "build", "--wheel", "--no-config", "--python", "python", "--out-dir", "/tmp/dist",
        f"/in/{sdist['filename']}",
    ]
    copy_out = '"$@" && mkdir -p /out/dist && cp /tmp/dist/*.whl /out/dist/'
    result = {"sdist": sdist, "python": python, "image_digest": image["digest"], "command": command, "attempts": []}
    for attempt, exclude_newer in enumerate(build_dates(sdist, python, config)):
        started = monotonic()
        with tempfile.TemporaryDirectory(dir=work.path(STAGE)) as scratch:
            out = Path(scratch)
            try:
                done = subprocess.run(
                    [
                        "docker", "run", "--rm", "--platform", config["docker_platform"],
                        "-e", "UV_NO_PROGRESS=1", "-e", f"UV_EXCLUDE_NEWER={exclude_newer}",
                        "-e", f"UV_INDEX_URL={config['index_url']}",
                        "-v", f"{_docker_path(source.parent)}:/in:ro", "-v", f"{_docker_path(out)}:/out",
                        _pinned(image), "sh", "-c", copy_out, "sh", *command,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=BUILD_TIMEOUT,
                )
                returncode, log = done.returncode, done.stdout + done.stderr
            except subprocess.TimeoutExpired as error:
                returncode, log = None, f"timed out after {BUILD_TIMEOUT} s\n{error.stdout or ''}{error.stderr or ''}"
            seconds = round(monotonic() - started, 2)
            built = sorted((out / "dist").glob("*.whl")) if (out / "dist").is_dir() else []
            log_path = folder / ("build.log" if attempt == 0 else f"build-{attempt + 1}.log")
            write_once(log_path, log.encode() if isinstance(log, str) else log)
            result["attempts"].append({"exclude_newer": exclude_newer, "returncode": returncode, "build_seconds": seconds, "log": work.ref(log_path)})
            result |= {"returncode": returncode, "exclude_newer": exclude_newer, "log": work.ref(log_path)}
            if returncode == 0 and len(built) == 1 and not built_wheel_fits(built[0].name, priority):
                result |= {"status": "BUILD_INCOMPATIBLE", "filename": built[0].name}
                break
            if returncode == 0 and len(built) == 1:
                target = folder / built[0].name
                write_once(target, built[0].read_bytes())
                result |= {
                    "status": "BUILT",
                    "filename": built[0].name,
                    "artifact_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
                    "size": target.stat().st_size,
                    "wheel": work.ref(target),
                    "pure": any(tag.abi == "none" and tag.platform == "any" for tag in parse_wheel_filename(built[0].name)[3]),
                }
                break
            result["status"] = "BUILD_FAILED"
    result["build_seconds"] = round(sum(item["build_seconds"] for item in result["attempts"]), 2)
    write_once(result_path, json_bytes(result))
    return result


def docker_install(work: Workspace, wheels: list[tuple[str, Path]], image: dict, config: dict, folder: Path) -> dict:
    """Install the wheels in a fresh container; return statuses, inventory and timing."""
    work.path(STAGE).mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work.path(STAGE)) as scratch:
        plan, out = Path(scratch) / "plan", Path(scratch) / "out"
        (plan / "wheels").mkdir(parents=True)
        out.mkdir()
        for filename, source in wheels:
            try:
                os.link(source, plan / "wheels" / filename)
            except OSError:
                shutil.copyfile(source, plan / "wheels" / filename)
        (plan / "install.sh").write_bytes(INSTALL_SCRIPT.encode())
        (plan / "inventory.py").write_bytes(INVENTORY_SCRIPT.encode())
        started = monotonic()
        done = subprocess.run(
            [
                "docker", "run", "--rm", "--platform", config["docker_platform"], "--network", "none",
                "-v", f"{_docker_path(plan)}:/plan:ro", "-v", f"{_docker_path(out)}:/out",
                _pinned(image), "sh", "/plan/install.sh",
            ],
            capture_output=True,
            text=True,
        )
        seconds = round(monotonic() - started, 2)

        def text(name: str) -> str:
            path = out / name
            return path.read_text(encoding="utf-8", errors="replace") if path.is_file() else ""

        logs = "".join(f"== {name}\n{text(name)}" for name in ("venv.log", "install.log", "each.log", "inventory.log"))
        write_once(folder / "install.log", (logs + f"== docker\n{done.stdout}{done.stderr}").encode())
        status = text("install.status").strip()
        failed = {line.split(" ", 1)[1] for line in text("each.status").splitlines() if line.startswith("FAIL ")}
        try:
            inventory = json.loads(text("inventory.json"))
        except json.JSONDecodeError:
            inventory = None
    return {"docker_returncode": done.returncode, "install_status": status or "no_status", "failed_wheels": sorted(failed), "inventory": inventory, "install_seconds": seconds}


def install_repo(work: Workspace, raw: RawCapture, row: dict, config: dict, *, run: bool, full: bool = False) -> dict:
    """Plan, download and install one repository once; replay the stored result afterwards."""
    folder = work.path(f"{STAGE}/envs/{row['repo_id']}")
    result_path = folder / "result.json"
    if result_path.is_file():
        return read_json(result_path)
    if not run:
        raise FileNotFoundError(f"environment not installed for {row['repo']} (use --run)")
    shutil.rmtree(folder, ignore_errors=True)  # a run interrupted before its result leaves nothing to replay
    folder.mkdir(parents=True)
    python = row["python"]["version"]
    image = image_digest(work, python, config, run=run)
    resolution = None
    if row["status"] == "RESOLVE_AT_CUTOFF":
        resolution = resolve(work, row, image, config, run=run)
        if resolution["returncode"] == 0:
            packages = [item | {"source": "resolved"} for item in resolution["packages"]]
        else:
            packages = [item | {"source": "pins_only"} for item in exact_pins(row["requirements"], python, work.config["pins"]["platform"])]
    else:
        packages = [item | {"source": "lock"} for item in row["packages"]]
    edges = row["status"] == "LOCKED" and row.get("dependency_edges", False) or bool(resolution and resolution["returncode"] == 0)
    targets = {canonicalize_name(check["distribution"]) for check in row.get("pair_checks", []) if check["installed_on_target"]}
    in_slice = dependency_slice(packages, targets) if edges else {canonicalize_name(item["distribution"]) for item in packages}
    if full or not edges or config["scope"] == "full":
        scope = "FULL" if full or config["scope"] == "full" else "FULL_NO_EDGES"
    else:
        scope = "SLICE"
        packages = [item for item in packages if canonicalize_name(item["distribution"]) in in_slice]
    priority = target_tags(python, config["glibc"])
    # `slice` builds the slice only; without edges the slice is unknown, so only the vulnerable releases.
    policy = config.get("build_sdists")
    if policy == "all":
        buildable = {canonicalize_name(item["distribution"]) for item in packages}
    else:
        buildable = set() if policy != "slice" else (in_slice if edges else targets)
    plan, wheels = [], []
    downloaded = from_store = total = 0
    builds = build_seconds = 0
    started = monotonic()
    for item in packages:
        name = canonicalize_name(item["distribution"])
        path, receipt = capture_index(raw, name)
        entries = read_json(path).get("files", []) if receipt["status"] == 200 else []
        choice = choose_artifact(entries, name, item["version"], priority, work.cutoff, item.get("hashes") or [])
        entry = {"distribution": name, "version": item["version"], "source": item["source"], "status": choice["status"]}
        if choice["sdist"]:
            entry["sdist"] = {key: choice["sdist"][key] for key in ("filename", "artifact_sha256", "url", "upload_time")}
        artifact = choice["artifact"]
        lock_hashes = item.get("hashes") or []
        if (
            not artifact
            and choice["status"] in ("SDIST_ONLY", "NO_COMPATIBLE_WHEEL")
            and name in buildable
            and choice["sdist"]
            and (not lock_hashes or choice["sdist"]["artifact_sha256"] in lock_hashes)
        ):
            built = build_sdist(work, raw, entry["sdist"], image, config, priority, run=run)
            entry["build"] = built["status"]
            if not built.get("replayed"):
                builds += 1
                build_seconds += built.get("build_seconds", 0)
            if built["status"] == "BUILT":
                wheel = work.checked(built["wheel"])
                total += built["size"]
                entry |= {
                    "status": "BUILT_FROM_SDIST",
                    "filename": built["filename"],
                    "artifact_sha256": built["artifact_sha256"],
                    "size": built["size"],
                    "cache_hit": bool(built.get("replayed")),
                    "wheel": built["wheel"],
                    "pure": built["pure"],
                }
                wheels.append((built["filename"], wheel))
        if artifact:
            sha = artifact["artifact_sha256"]
            store = work.path(f"raw/wheels/{sha}.whl")
            hit = store.is_file()
            wheel, wheel_receipt = raw.get(f"wheels/{sha}.whl", artifact["url"])
            if wheel_receipt["status"] != 200 or wheel_receipt["artifact"]["sha256"] != sha:
                entry["status"] = "DOWNLOAD_FAILED"
            else:
                size = wheel.stat().st_size
                total += size
                from_store += size if hit else 0
                downloaded += 0 if hit else size
                entry |= {"filename": artifact["filename"], "artifact_sha256": sha, "size": size, "cache_hit": hit}
                wheels.append((artifact["filename"], wheel))
        plan.append(entry)
    download_seconds = round(monotonic() - started - build_seconds, 2)
    installed = docker_install(work, wheels, image, config, folder)
    inventory = installed["inventory"] or {"packages": []}
    present = {(canonicalize_name(item["name"]), item["version"]) for item in inventory["packages"]}
    for entry in plan:
        if entry["status"] in ("WHEEL", "BUILT_FROM_SDIST"):
            ok = (entry["distribution"], entry["version"]) in present or any(
                name == entry["distribution"] and _same(version, entry["version"]) for name, version in present
            )
            entry["installed"] = ok and entry["filename"] not in installed["failed_wheels"]
            if not entry["installed"]:
                entry["status"] = "INSTALL_FAILED"
        else:
            entry["installed"] = False
    result = {
        "repo_id": row["repo_id"],
        "python": python,
        "image": image,
        "scope": scope,
        "environment_packages": len(row.get("packages") or []) if row["status"] == "LOCKED" else (len(resolution["packages"]) if resolution else 0),
        "slice": sorted(in_slice),
        "resolution": resolution and {key: resolution[key] for key in ("uv", "command", "image_digest", "returncode", "log")},
        "packages": plan,
        "docker_returncode": installed["docker_returncode"],
        "install_status": installed["install_status"],
        "inventory": {key: value for key, value in inventory.items() if key != "packages"},
        "inventory_packages": len(inventory["packages"]),
        "cost": {
            "wheels": len(wheels),
            "cache_hits": sum(1 for entry in plan if entry.get("cache_hit")),
            "bytes_total": total,
            "bytes_downloaded": downloaded,
            "bytes_from_store": from_store,
            "download_seconds": download_seconds,
            "install_seconds": installed["install_seconds"],
            "sdist_builds": builds,
            "build_seconds": round(build_seconds, 2),
            "built_wheels": sum(1 for entry in plan if entry["status"] == "BUILT_FROM_SDIST"),
        },
        "install_log": work.ref(folder / "install.log"),
    }
    write_once(result_path, json_bytes(result))
    return result


def _same(left: str, right: str) -> bool:
    try:
        return Version(left) == Version(right)
    except InvalidVersion:
        return left == right


def environment_of(result: dict, config: dict, priority_count: int) -> dict:
    inventory = result["inventory"]
    return {
        "image_digest": result["image"]["digest"],
        "image": result["image"]["image"],
        "resolver": "lockfile" if not result["resolution"] else result["resolution"]["uv"],
        "python_version": inventory.get("python_full_version"),
        "python_abi": inventory.get("cache_tag"),
        "sys_platform": inventory.get("sys_platform"),
        "platform_machine": inventory.get("platform_machine"),
        "wheel_tags": f"cp{result['python'].replace('.', '')}-manylinux_2_{config['glibc'][1]}_x86_64 ({priority_count} tags)",
    }


def summarize(work: Workspace, row: dict, result: dict, config: dict) -> dict:
    """The sealed row of one repository, and its installed inventory for the profile stage."""
    folder = work.path(f"{STAGE}/envs/{row['repo_id']}")
    packages = result["packages"]
    missing = [
        {"distribution": entry["distribution"], "version": entry["version"], "reason": entry["status"]}
        | ({"build": entry["build"]} if entry.get("build") else {})
        for entry in packages
        if not entry["installed"]
    ] + [
        {"distribution": item.get("distribution") or item.get("line"), "version": None, "reason": item["reason"]}
        for item in row.get("unsupported", [])
        if result["scope"] != "SLICE" or item.get("distribution") in result["slice"]
    ]
    installed = {(entry["distribution"], entry["version"]) for entry in packages if entry["installed"]}
    if not packages:
        status = "NOTHING_TO_INSTALL"
    else:
        status = "INSTALLED" if not missing else "INSTALLED_PARTIAL"
    pairs = []
    for check in row.get("pair_checks", []):
        environment = None
        if check["installed_on_target"]:
            present = any(name == check["distribution"] and _same(version, check["version"]) for name, version in installed)
            environment = "COMPLETE" if present else "ENV_INCOMPLETE"
        pairs.append(check | {"environment": environment})
    priority = target_tags(result["python"], config["glibc"])
    environment = environment_of(result, config, len(priority))
    inventory_path = folder / "installed.json"
    write_once(
        inventory_path,
        json_bytes(
            {
                "environment": environment,
                "capture_method": "docker run --network none; uv pip install --no-deps --no-index --offline; importlib.metadata inventory",
                "scope": result["scope"],
                "slice": result["slice"],
                "packages": [
                    {"distribution": entry["distribution"], "version": entry["version"], "artifact_sha256": entry["artifact_sha256"]}
                    | ({"built_from_sdist": entry["sdist"]["artifact_sha256"], "wheel": entry["wheel"]} if entry["status"] == "BUILT_FROM_SDIST" else {})
                    for entry in packages
                    if entry["installed"]
                ],
            }
        ),
    )
    return {
        "repo_id": row["repo_id"],
        "repo": row["repo"],
        "cohort": row["cohort"],
        "status": status,
        "resolved_at_cutoff": row["status"] == "RESOLVE_AT_CUTOFF",
        "resolution": None if not result["resolution"] else ("RESOLVED" if result["resolution"]["returncode"] == 0 else "PINS_ONLY"),
        "python": result["python"],
        "environment": environment,
        "scope": result["scope"],
        "environment_packages": result["environment_packages"],
        "slice_packages": len(result["slice"]),
        "packages": len(packages),
        "installed_packages": len(installed),
        "missing": missing,
        "pair_checks": pairs,
        "cost": result["cost"],
        "result": work.ref(folder / "result.json"),
        "installed": work.ref(inventory_path),
    }


def cold_rebuild(work: Workspace, rows: list[dict], results: dict, config: dict, *, run: bool) -> list[dict]:
    """Rebuild a seeded sample from an empty wheel store; record bytes and time once per repository."""
    eligible = [row for row in rows if results[row["repo_id"]]["cost"]["wheels"]]
    chosen = sorted(eligible, key=lambda row: rank(work.seed, "cold", row["repo_id"]))[: config["cold_rebuild_repos"]]
    out = []
    for row in chosen:
        path = work.path(f"{STAGE}/cold/{row['repo_id']}.json")
        if not path.is_file():
            if not run:
                raise FileNotFoundError(f"cold rebuild not run for {row['repo']} (use --run --cold)")
            result = results[row["repo_id"]]
            session = requests.Session()
            with tempfile.TemporaryDirectory() as scratch:
                started = monotonic()
                fetched, wheels = 0, []
                for entry in result["packages"]:
                    if entry["status"] != "WHEEL" or not entry.get("artifact_sha256"):
                        continue  # a wheel built from an sdist has no index file to fetch
                    store = work.path(f"raw/wheels/{entry['artifact_sha256']}.whl")
                    receipt = read_json(store.with_name(store.name + ".receipt.json"))
                    target = Path(scratch) / entry["filename"]
                    with session.get(receipt["request"]["url"], stream=True, timeout=120) as response:
                        response.raise_for_status()
                        digest = hashlib.sha256()
                        progress = DownloadProgress(receipt["request"]["url"], response.headers.get("Content-Length"))
                        with target.open("wb") as handle:
                            for chunk in response.iter_content(1 << 20):
                                handle.write(chunk)
                                digest.update(chunk)
                                progress.update(len(chunk))
                        progress.finish()
                    if digest.hexdigest() != entry["artifact_sha256"]:
                        raise EvidenceError(f"cold download of {entry['filename']} disagrees with its hash")
                    fetched += target.stat().st_size
                    wheels.append((entry["filename"], target))
                download_seconds = round(monotonic() - started, 2)
                installed = docker_install(work, wheels, result["image"], config, work.path(f"{STAGE}/cold/{row['repo_id']}"))
            write_once(
                path,
                json_bytes(
                    {
                        "repo_id": row["repo_id"],
                        "bytes_downloaded": fetched,
                        "download_seconds": download_seconds,
                        "install_seconds": installed["install_seconds"],
                        "install_status": installed["install_status"],
                    }
                ),
            )
        record = read_json(path)
        shared = results[row["repo_id"]]["cost"]
        out.append(record | {"repo": row["repo"], "estimate_bytes": shared["bytes_total"], "shared_run_bytes_downloaded": shared["bytes_downloaded"]})
    return out


def collect(work: Workspace, *, run: bool, cold: bool = False, limit: int | None = None) -> dict:
    config = settings(work)
    refs = {PINS: work.stage_ref(PINS)}
    pins = [row for row in work.rows(PINS, "projects.jsonl") if row["status"] in ("LOCKED", "RESOLVE_AT_CUTOFF")]
    order = {row["repo_id"]: row["greedy_rank"] for row in work.rows("downstream", "projects.jsonl")}
    pins.sort(key=lambda row: order[row["repo_id"]])
    raw = RawCapture(work, run)
    results, rows = {}, []
    selected = pins[:limit] if limit else pins
    full = full_sample(work, pins, config)
    for number, row in enumerate(selected, start=1):
        results[row["repo_id"]] = install_repo(work, raw, row, config, run=run, full=row["repo_id"] in full)
        cost = results[row["repo_id"]]["cost"]
        print(
            f"Step 4.3   {number}/{len(selected)}   {row['repo']}   {results[row['repo_id']]['scope']}, wheels {cost['wheels']}, hits {cost['cache_hits']}, "
            f"{cost['bytes_downloaded'] / 2**20:.1f} MiB new, {cost['install_seconds']} s install"
            + (f", built {cost['built_wheels']}" if cost.get("built_wheels") else ""),
            flush=True,
        )
        rows.append(summarize(work, row, results[row["repo_id"]], config))
    if limit:
        return {"probe": True, "repositories": [{key: row[key] for key in ("repo", "status", "scope", "environment_packages", "slice_packages", "packages", "installed_packages", "cost")} | {"missing": row["missing"][:10]} for row in rows]}
    cold_rows = cold_rebuild(work, selected, results, config, run=run) if cold or work.path(f"{STAGE}/cold").is_dir() else []
    costs = [row["cost"] for row in rows]
    pairs = [check for row in rows for check in row["pair_checks"] if check["installed_on_target"]]
    report = {
        "settings": config,
        "repositories": len(rows),
        "status": dict(Counter(row["status"] for row in rows)),
        "resolved_at_cutoff": sum(row["resolved_at_cutoff"] for row in rows),
        "resolution": dict(Counter(row["resolution"] for row in rows if row["resolution"])),
        "python": dict(Counter(row["python"] for row in rows)),
        "scope": dict(Counter(row["scope"] for row in rows)),
        "full_sample": sorted(row["repo"] for row in rows if row["scope"] == "FULL"),
        "environment_packages": sum(row["environment_packages"] for row in rows),
        "slice_packages": sum(row["slice_packages"] for row in rows),
        "packages": sum(row["packages"] for row in rows),
        "installed_packages": sum(row["installed_packages"] for row in rows),
        "missing_by_reason": dict(Counter(item["reason"] for row in rows for item in row["missing"])),
        "pairs_installed_on_target": len(pairs),
        "pairs_env_incomplete": sum(check["environment"] == "ENV_INCOMPLETE" for check in pairs),
        "cost": {
            "wheels": sum(cost["wheels"] for cost in costs),
            "cache_hits": sum(cost["cache_hits"] for cost in costs),
            "gib_downloaded": round(sum(cost["bytes_downloaded"] for cost in costs) / 2**30, 3),
            "gib_without_sharing": round(sum(cost["bytes_total"] for cost in costs) / 2**30, 3),
            "download_hours": round(sum(cost["download_seconds"] for cost in costs) / 3600, 2),
            "install_hours": round(sum(cost["install_seconds"] for cost in costs) / 3600, 2),
            "sdist_builds": sum(cost.get("sdist_builds", 0) for cost in costs),
            "build_hours": round(sum(cost.get("build_seconds", 0) for cost in costs) / 3600, 2),
        },
        "built_from_sdist": dict(Counter(entry["build"] for result in (results[row["repo_id"]] for row in rows) for entry in result["packages"] if entry.get("build"))),
        "pairs_built_from_sdist": sum(
            1
            for row in rows
            for check in row["pair_checks"]
            if check["environment"] == "COMPLETE"
            and any(entry["distribution"] == check["distribution"] and entry["status"] == "BUILT_FROM_SDIST" for entry in results[row["repo_id"]]["packages"])
        ),
        "cold_rebuild": cold_rows,
    }
    return work.seal(STAGE, {"projects.jsonl": rows, "report.json": report}, inputs=refs, repositories=len(rows))


def main() -> None:
    arg = parser(__doc__)
    arg.add_argument("--run", action="store_true", help="Allow network access and Docker for repositories without a stored result")
    arg.add_argument("--probe", type=int, metavar="N", help="Install the first N repositories in greedy order and seal nothing")
    arg.add_argument("--cold", action="store_true", help="Also rebuild the seeded sample from an empty wheel store")
    args = arg.parse_args()
    if not (args.work / f"{PINS}/manifest.json").is_file():
        arg.error(f"complete Step 4.2 (step04b_pins) in {args.work} first")
    work = Workspace(args.work, args.protocol)
    try:
        result = collect(work, run=args.run, cold=args.cold, limit=args.probe)
    except (ValueError, FileNotFoundError, subprocess.CalledProcessError) as error:
        arg.error(str(error))
    if result.get("probe"):
        print(json.dumps(result, indent=2))
        return
    report = read_json(work.checked(result["outputs"]["report.json"]))
    print(json.dumps({key: value for key, value in report.items() if key != "settings"}, indent=2))
    print_result(result)


if __name__ == "__main__":
    main()
