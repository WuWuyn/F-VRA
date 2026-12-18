"""Step 4b, part 1: the packages each cohort repository installs on the target platform.

Input is the frozen `downstream` stage of Step 4 (projects with their source
archive at the pinned commit), the Step 4 cohort pairs (`downstream/pairs.jsonl`)
and the dependency files Step 3c read (`lockfiles/repo_screening.jsonl`).
Every dependency file is read again from the source archive, so the bytes are
those of the pinned commit.

Dependency source. A repository with a lockfile (`uv.lock`, `poetry.lock`,
`Pipfile.lock`) uses the lockfile that pins the most of its cohort pairs, then
the shallowest path, then that kind order, then the path. Its active packages
are read from the lockfile alone (`LOCKED`). A repository without a lockfile
keeps the requirement lines of the files that pin its cohort pairs, following
`-r` and `-c` includes; the rest of its environment is resolved at the cutoff in
the next part (`RESOLVE_AT_CUTOFF`, labelled `resolved_at_cutoff`).

Target environment. `pins.platform` with one Python version per repository: an
explicit version (`.python-version` beside the lockfile or at the root, or the
Pipfile.lock `python_version`) when it is one of `pins.python_versions`;
otherwise `pins.default_python` if the declared range (uv.lock
`requires-python`, poetry.lock `python-versions`, pyproject) admits it;
otherwise the highest listed version the range admits; otherwise the default.
Without an explicit version, every listed version the range admits is tried:
the one that installs (or, without a lockfile, pins) the most cohort pairs
wins; with `pins.prefer_wheels`, a tie goes to the version for which PyPI has a
compatible wheel (Step 4.3 tag rule, uploaded before the cutoff, within the
lockfile hashes) for the most of those pairs (`source: wheels`); then the range
rule. The PyPI index is read from `raw/` (`--fetch` captures a missing one).

Active packages. A lockfile lists packages for every platform and Python. The
active set is the closure from the project's own dependencies, every extra and
every dependency group included, following only edges whose environment marker
holds on the target (`uv.lock` dependency markers and extras; `poetry.lock`
dependency `markers`, `python`, `platform`, `optional` and extras, with roots from
the pyproject; `Pipfile.lock` entry markers, `default` and `develop`). Packages
that are not from a package index (git, URL, path) are recorded as unsupported.
Each active package of a uv.lock or poetry.lock also lists the active packages
it depends on (`requires`, every marker and extra included, an
over-approximation); Step 4.3 uses these edges to install only the packages on
a path to a vulnerable release. A Pipfile.lock has no edges
(`dependency_edges: false`).

Each cohort pair is then checked: its vulnerable distribution must be active at
the version Step 3c found (`ACTIVE`), else `VERSION_DIFFERS` or `NOT_ACTIVE`; a
repository that resolves at the cutoff must pin it in its requirement lines
(`PINNED_FOR_RESOLUTION`). Any other pair is labelled NOT_INSTALLED_ON_TARGET
(`installed_on_target: false`): the repository's environment does not install
the vulnerable release, typically because only a secondary file (an old
requirements.txt, dev or docs requirements beside the lockfile) pins it. Such
pairs stay in the dataset, are reported in the Discussion, and are counted
neither reachable nor unreachable (decided 2026-12-10, before any Step 4 result).
"""

from __future__ import annotations

import hashlib
import json
import re
import tarfile
import tomllib
from collections import Counter, defaultdict, deque
from pathlib import PurePosixPath
from statistics import median

from packaging.markers import InvalidMarker, Marker, UndefinedComparison, UndefinedEnvironmentName
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from .common import EvidenceError, RawCapture, Workspace, parser, print_result, read_json
from .step01_cves import capture_index
from .step03_discovery import _poetry_spec
from .step03c_lockfiles import STAGE as LOCKFILES
from .step03c_lockfiles import kind_of

STAGE = "pins"
LOCK_KINDS = ("uv.lock", "poetry.lock", "Pipfile.lock")
SETTING_KEYS = ("default_python", "python_versions", "platform")
PLATFORM_KEYS = ("sys_platform", "platform_system", "platform_machine", "os_name")
EXACT = re.compile(r"^==\s*([^\s,;*]+)$")
PARSE_ERRORS = (ValueError, KeyError, TypeError, AttributeError, UnicodeDecodeError)


def settings(work: Workspace) -> dict:
    config = work.config.get("pins")
    missing = [key for key in SETTING_KEYS if key not in (config or {})]
    if missing:
        raise EvidenceError("protocol.json lacks pins settings: " + ", ".join(missing))
    if config["default_python"] not in config["python_versions"]:
        raise ValueError("pins.default_python must be one of pins.python_versions")
    if set(PLATFORM_KEYS) - set(config["platform"]):
        raise ValueError("pins.platform must give " + ", ".join(PLATFORM_KEYS))
    return config


def marker_environment(python: str, platform: dict) -> dict:
    """PEP 508 marker values of the target interpreter (patch level .0)."""
    return {
        "implementation_name": "cpython",
        "implementation_version": f"{python}.0",
        "os_name": platform["os_name"],
        "platform_machine": platform["platform_machine"],
        "platform_python_implementation": "CPython",
        "platform_release": "",
        "platform_system": platform["platform_system"],
        "platform_version": "",
        "python_full_version": f"{python}.0",
        "python_version": python,
        "sys_platform": platform["sys_platform"],
    }


def holds(marker: str | None, env: dict, extras=()) -> bool:
    """Whether a marker holds on the target; a marker that cannot be read is kept (and so installed)."""
    if not marker:
        return True
    try:
        parsed = Marker(marker)
        return any(parsed.evaluate(env | {"extra": extra}) for extra in ["", *extras])
    except (InvalidMarker, UndefinedComparison, UndefinedEnvironmentName):
        return True


def admits(spec: str | None, python: str) -> bool | None:
    """Whether a Python requirement (PEP 440 or Poetry syntax) admits some patch release of the minor version.

    The image runs the latest patch of each minor version, so `>=3.13.2` admits 3.13. None when unreadable.
    """
    if not spec or not spec.strip() or spec.strip() == "*":
        return None
    try:
        specifiers = SpecifierSet(_poetry_spec(spec.strip()) or "")
        return any(specifiers.contains(f"{python}.{patch}", prereleases=True) for patch in range(30))
    except (InvalidSpecifier, InvalidVersion, ValueError):
        return None


def choose_python(explicit: str | None, spec: str | None, config: dict) -> dict:
    versions, default = config["python_versions"], config["default_python"]
    if explicit and (found := re.match(r"\s*(\d+)\.(\d+)", explicit)):
        version = f"{found[1]}.{found[2]}"
        if version in versions:
            return {"version": version, "source": "explicit", "declared": explicit.strip()}
    if admits(spec, default):
        return {"version": default, "source": "range", "declared": spec}
    allowed = [version for version in versions if admits(spec, version)]
    if allowed:
        return {"version": max(allowed, key=Version), "source": "range", "declared": spec}
    return {"version": default, "source": "default", "declared": spec or explicit}


def _hashes(items) -> list[str]:
    found = set()
    for item in items:
        value = item.get("hash") if isinstance(item, dict) else item
        if isinstance(value, str) and value.startswith("sha256:"):
            found.add(value.removeprefix("sha256:"))
    return sorted(found)


def uv_active(data: dict, env: dict) -> tuple[dict, list, bool]:
    packages = data.get("package") or []
    by_name = defaultdict(list)
    for package in packages:
        by_name[canonicalize_name(package["name"])].append(package)

    def local(package):
        return bool({"editable", "virtual"} & set(package.get("source") or {}))

    def deps(package, extras):
        items = list(package.get("dependencies") or [])
        for extra in sorted(extras):
            items += (package.get("optional-dependencies") or {}).get(extra, [])
        return items

    def pick(name, version):
        found = by_name.get(name, [])
        if version is not None:
            found = [package for package in found if package.get("version") == version] or found
        if len(found) > 1:
            fitting = [package for package in found if any(holds(marker, env) for marker in package.get("resolution-markers") or [""])]
            found = fitting or found
        return found[0] if found else None

    queue = deque()
    for root in (package for package in packages if local(package)):
        queue.extend(deps(root, (root.get("optional-dependencies") or {}).keys()))
        for group in (root.get("dev-dependencies") or {}).values():
            queue.extend(group)
    complete = any(local(package) for package in packages)
    if not complete:
        # No project entry (for example a lock of a bare script): every locked package is a root.
        queue.extend({"name": package["name"], "version": package.get("version")} for package in packages)
    visited: dict[tuple, set] = {}
    active, unsupported = {}, []
    while queue:
        item = queue.popleft()
        if not holds(item.get("marker"), env):
            continue
        name = canonicalize_name(item["name"])
        package = pick(name, item.get("version"))
        if package is None:
            unsupported.append({"distribution": name, "reason": "NOT_IN_LOCK"})
            continue
        key = (name, package.get("version"))
        extras = set(item.get("extra") or [])
        first = key not in visited
        new = extras - visited.get(key, set())
        if not first and not new:
            continue
        visited[key] = visited.get(key, set()) | extras
        queue.extend(deps(package, new) if not first else deps(package, extras))
        if local(package):
            queue.extend(item for group in (package.get("dev-dependencies") or {}).values() for item in group)
            continue
        source = package.get("source") or {}
        if "registry" not in source:
            unsupported.append({"distribution": name, "reason": "NOT_FROM_INDEX", "source": sorted(source)})
            continue
        files = list(package.get("wheels") or []) + ([package["sdist"]] if package.get("sdist") else [])
        active[name] = {"distribution": name, "version": package["version"], "hashes": _hashes(files)}
    for package in packages:
        name = canonicalize_name(package["name"])
        if name in active and active[name]["version"] == package.get("version"):
            items = deps(package, (package.get("optional-dependencies") or {}).keys())
            active[name]["requires"] = _requires(name, (item["name"] for item in items), active)
    return active, unsupported, complete


def _requires(name: str, names, active: dict) -> list[str]:
    """Active packages a package depends on, any marker or extra included (an over-approximation of the edges)."""
    return sorted({canonicalize_name(other) for other in names} & set(active) - {name})


def _poetry_roots(pyproject: dict) -> list[tuple[str, object]]:
    roots = []
    project = pyproject.get("project") or {}
    strings = list(project.get("dependencies") or [])
    for items in (project.get("optional-dependencies") or {}).values():
        strings += items
    for items in (pyproject.get("dependency-groups") or {}).values():
        strings += [item for item in items if isinstance(item, str)]
    for text in strings:
        try:
            requirement = Requirement(text)
        except InvalidRequirement:
            continue
        roots.append((requirement.name, {"version": str(requirement.specifier) or None, "markers": str(requirement.marker) if requirement.marker else None, "extras": sorted(requirement.extras)}))
    poetry = (pyproject.get("tool") or {}).get("poetry") or {}
    tables = [poetry.get("dependencies") or {}, poetry.get("dev-dependencies") or {}]
    tables += [(group or {}).get("dependencies") or {} for group in (poetry.get("group") or {}).values()]
    for table in tables:
        roots += [(name, value) for name, value in table.items() if canonicalize_name(name) != "python"]
    return roots


def _poetry_edges(value) -> list[dict]:
    if isinstance(value, list):
        return [item if isinstance(item, dict) else {"version": item} for item in value]
    return [value if isinstance(value, dict) else {"version": value}]


def _poetry_edge_holds(edge: dict, env: dict, python: str) -> bool:
    if edge.get("python") and admits(edge["python"], python) is False:
        return False
    if edge.get("platform") and edge["platform"] != env["sys_platform"]:
        return False
    return holds(edge.get("markers"), env)


def poetry_active(data: dict, pyproject: dict | None, env: dict, python: str) -> tuple[dict, list, bool]:
    packages = data.get("package") or []
    by_name = defaultdict(list)
    for package in packages:
        by_name[canonicalize_name(package["name"])].append(package)
    roots = _poetry_roots(pyproject or {})
    complete = bool(roots)
    if not roots:
        roots = [(package["name"], {"version": package["version"]}) for package in packages]

    def pick(name, edge):
        found = by_name.get(name, [])
        if len(found) > 1:
            try:
                spec = SpecifierSet(_poetry_spec(edge) or "")
                found = [package for package in found if Version(package["version"]) in spec] or found
            except (InvalidSpecifier, InvalidVersion, ValueError):
                pass
        return found[0] if found else None

    queue = deque()
    for name, value in roots:
        for edge in _poetry_edges(value):
            queue.append((name, edge, True))
    visited: dict[tuple, set] = {}
    active, unsupported = {}, []
    while queue:
        raw_name, edge, from_root = queue.popleft()
        if not _poetry_edge_holds(edge, env, python):
            continue
        name = canonicalize_name(raw_name)
        package = pick(name, edge)
        if package is None:
            if from_root and not complete:
                continue
            unsupported.append({"distribution": name, "reason": "NOT_IN_LOCK"})
            continue
        key = (name, package["version"])
        extras = set(edge.get("extras") or [])
        first = key not in visited
        new = extras - visited.get(key, set())
        if not first and not new:
            continue
        visited[key] = visited.get(key, set()) | extras
        wanted = extras if first else new
        optional_names = set()
        for extra in wanted:
            for text in (package.get("extras") or {}).get(extra, []):
                optional_names.add(canonicalize_name(re.split(r"[\s(\[;<>=!~]", text.strip(), maxsplit=1)[0]))
        for dep_name, dep_value in (package.get("dependencies") or {}).items():
            for dep_edge in _poetry_edges(dep_value):
                if dep_edge.get("optional") and canonicalize_name(dep_name) not in optional_names:
                    continue
                if not first and canonicalize_name(dep_name) not in optional_names:
                    continue
                queue.append((dep_name, dep_edge, False))
        source = package.get("source") or {}
        if source.get("type") not in (None, "legacy"):
            unsupported.append({"distribution": name, "reason": "NOT_FROM_INDEX", "source": [source.get("type")]})
            continue
        active[name] = {"distribution": name, "version": package["version"], "hashes": _hashes(package.get("files") or [])}
    for package in packages:
        name = canonicalize_name(package["name"])
        if name in active and active[name]["version"] == package.get("version"):
            active[name]["requires"] = _requires(name, (package.get("dependencies") or {}).keys(), active)
    return active, unsupported, complete


def pipfile_active(data: dict, env: dict) -> tuple[dict, list]:
    active, unsupported = {}, []
    for section in ("default", "develop"):
        for raw_name, entry in sorted((data.get(section) or {}).items()):
            name = canonicalize_name(raw_name)
            if not isinstance(entry, dict) or not holds(entry.get("markers"), env) or name in active:
                continue
            exact = EXACT.match((entry.get("version") or "").strip())
            if not exact:
                unsupported.append({"distribution": name, "reason": "NOT_FROM_INDEX" if not entry.get("version") else "NOT_PINNED"})
                continue
            active[name] = {"distribution": name, "version": exact[1], "hashes": _hashes(entry.get("hashes") or [])}
    return active, unsupported


def requirement_lines(path: str, files: dict[str, bytes], seen: set | None = None) -> tuple[list[str], list[dict]]:
    """Requirement lines of a requirements file with its -r and -c includes; editable, URL and option lines are unsupported."""
    seen = seen if seen is not None else set()
    if path in seen or path not in files:
        return [], ([] if path in seen else [{"line": path, "reason": "INCLUDE_MISSING"}])
    seen.add(path)
    text = files[path].decode("utf-8-sig", "replace").replace("\\\r\n", " ").replace("\\\n", " ")
    lines, unsupported = [], []
    for line in text.splitlines():
        line = line.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if include := re.match(r"^(?:-r|--requirement|-c|--constraint)\s*=?\s*(\S+)", line):
            target = str(PurePosixPath(path).parent / include[1]).removeprefix("./")
            target = "/".join(part for part in target.split("/") if part != ".")
            more, problems = requirement_lines(target, files, seen)
            lines += more
            unsupported += problems
            continue
        if line.startswith(("-", ".", "/")) or "://" in line or line.startswith("git+"):
            unsupported.append({"line": line, "reason": "NOT_FROM_INDEX" if not line.startswith("--") else "OPTION"})
            continue
        line = re.sub(r"\s+--hash[=\s]\S+", "", line).strip()
        try:
            Requirement(line)
        except InvalidRequirement:
            unsupported.append({"line": line, "reason": "UNPARSABLE"})
            continue
        lines.append(line)
    return lines, unsupported


def manifest_lines(path: str, content: bytes) -> list[str]:
    """Requirement lines declared by a pyproject.toml or Pipfile, every extra and group included."""
    data = tomllib.loads(content.decode("utf-8-sig"))
    lines = []
    if PurePosixPath(path).name == "Pipfile":
        for table in ("packages", "dev-packages"):
            for name, value in (data.get(table) or {}).items():
                spec = value.get("version") if isinstance(value, dict) else value
                spec = "" if not isinstance(spec, str) or spec.strip() in ("", "*") else spec.strip()
                markers = value.get("markers") if isinstance(value, dict) else None
                lines.append(f"{name}{spec}" + (f"; {markers}" if markers else ""))
        return lines
    for name, value in _poetry_roots(data):
        edge = _poetry_edges(value)[0]
        try:
            spec = _poetry_spec(edge) or ""
            SpecifierSet(spec)
        except (InvalidSpecifier, InvalidVersion, ValueError):
            spec = ""
        extras = f"[{','.join(edge['extras'])}]" if edge.get("extras") else ""
        lines.append(f"{name}{extras}{spec}" + (f"; {edge['markers']}" if edge.get("markers") else ""))
    return lines


def read_members(archive_path, wanted) -> dict[str, bytes]:
    """Dependency files and .python-version files of a source archive, by path below its top folder."""
    found = {}
    with tarfile.open(archive_path, "r:*") as bundle:
        for member in bundle:
            if not member.isfile():
                continue
            path = "/".join(PurePosixPath(member.name).parts[1:])
            if wanted(path):
                handle = bundle.extractfile(member)
                found[path] = handle.read() if handle else b""
    return found


def _wanted(path: str) -> bool:
    return kind_of(path) is not None or PurePosixPath(path).name == ".python-version"


def _explicit_python(files: dict, folder: str, lock: dict | None) -> str | None:
    if lock is not None:
        requires = (lock.get("_meta") or {}).get("requires") or {}
        if requires.get("python_version") or requires.get("python_full_version"):
            return requires.get("python_version") or requires.get("python_full_version")
    for candidate in (f"{folder}/.python-version" if folder != "." else ".python-version", ".python-version"):
        if candidate in files:
            text = files[candidate].decode("utf-8-sig", "replace").strip().splitlines()
            if text:
                return text[0]
    return None


def _pyproject_python(pyproject: dict | None) -> str | None:
    if not pyproject:
        return None
    if spec := (pyproject.get("project") or {}).get("requires-python"):
        return spec
    python = (((pyproject.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}).get("python")
    return python if isinstance(python, str) else None


def pick_python(base: dict, spec: str | None, candidates: list[str], installed, with_wheel=None) -> dict:
    """The candidate that installs the most cohort pairs, then has a compatible wheel for most of them, then comes first.

    `with_wheel` is None when wheels are not checked (only the pair count decides).
    """
    by_pairs = max(candidates, key=lambda version: (installed(version), -candidates.index(version)))
    best = by_pairs
    if with_wheel is not None:
        best = max(candidates, key=lambda version: (installed(version), with_wheel(version), -candidates.index(version)))
    if best == base["version"]:
        return base
    return {"version": best, "source": "cohort_pairs" if best == by_pairs else "wheels", "declared": spec}


def pin_project(project: dict, files: dict[str, bytes], pairs: list[dict], config: dict, wheel_ok=None) -> dict:
    """`wheel_ok(python, distribution, version, hashes)` says whether PyPI has a compatible wheel; None skips the check."""
    row = {key: project[key] for key in ("repo_id", "repo", "commit_sha", "cohort")}
    locks = [path for path in files if kind_of(path) in LOCK_KINDS]
    pinned_in = Counter(pair["file"] for pair in pairs)
    if locks:
        path = min(locks, key=lambda path: (-pinned_in[path], path.count("/"), LOCK_KINDS.index(kind_of(path)), path))
        kind = kind_of(path)
        folder = str(PurePosixPath(path).parent)
        pyproject_path = "pyproject.toml" if folder == "." else f"{folder}/pyproject.toml"
        row["source"] = {"path": path, "kind": kind, "files": [path]}
        try:
            text = files[path].decode("utf-8-sig")
            pyproject = tomllib.loads(files[pyproject_path].decode("utf-8-sig")) if pyproject_path in files else None
            data = json.loads(text) if kind == "Pipfile.lock" else tomllib.loads(text)
            if kind == "uv.lock":
                spec = data.get("requires-python") or _pyproject_python(pyproject)
            elif kind == "poetry.lock":
                spec = (data.get("metadata") or {}).get("python-versions") or _pyproject_python(pyproject)
            else:
                spec = _pyproject_python(pyproject)
            base = choose_python(_explicit_python(files, folder, data if kind == "Pipfile.lock" else None), spec, config)

            def resolve(version):
                env = marker_environment(version, config["platform"])
                if kind == "uv.lock":
                    return env, *uv_active(data, env)
                if kind == "poetry.lock":
                    return env, *poetry_active(data, pyproject, env, version)
                return env, *pipfile_active(data, env), True

            # An explicit version is kept. Otherwise every listed version the declared range admits is tried,
            # and the one that installs the most cohort pairs at their Step 3c version wins (ties: the range rule).
            candidates = [base["version"]]
            if base["source"] != "explicit":
                candidates += sorted((v for v in config["python_versions"] if v != base["version"] and admits(spec, v) is not False), key=Version, reverse=True)
            results = {version: resolve(version) for version in candidates}

            def installed(version):
                active = results[version][1]
                return sum(1 for pair in pairs if (found := active.get(canonicalize_name(pair["distribution"]))) and Version(found["version"]) == Version(pair["version"]))

            def with_wheel(version):
                active = results[version][1]
                return sum(
                    1
                    for pair in pairs
                    if (found := active.get(canonicalize_name(pair["distribution"])))
                    and Version(found["version"]) == Version(pair["version"])
                    and wheel_ok(version, canonicalize_name(pair["distribution"]), found["version"], found.get("hashes") or [])
                )

            python = pick_python(base, spec, candidates, installed, with_wheel if wheel_ok else None)
            best = python["version"]
            env, active, unsupported, roots_complete = results[best]
        except PARSE_ERRORS + (tomllib.TOMLDecodeError,) as error:
            return row | {"status": "PARSE_ERROR", "error": f"{type(error).__name__}: {error}"[:300]}
        row |= {
            "status": "LOCKED",
            "python": python,
            "markers": env,
            "roots_complete": roots_complete,
            "dependency_edges": kind != "Pipfile.lock",
            "packages": [active[name] for name in sorted(active)],
            "unsupported": unsupported,
        }
        checks = []
        for pair in pairs:
            name = canonicalize_name(pair["distribution"])
            found = active.get(name)
            status = "NOT_ACTIVE" if found is None else ("ACTIVE" if Version(found["version"]) == Version(pair["version"]) else "VERSION_DIFFERS")
            checks.append({"cve_id": pair["cve_id"], "distribution": name, "version": pair["version"], "status": status, "active_version": found and found["version"], "installed_on_target": status == "ACTIVE"})
        return row | {"pair_checks": checks}

    sources = sorted({pair["file"] for pair in pairs if pair.get("file")})
    if not sources:
        return row | {"status": "NO_DEPENDENCY_FILE"}
    lines, unsupported = [], []
    seen: set = set()
    try:
        for path in sources:
            if kind_of(path) == "requirements.txt":
                more, problems = requirement_lines(path, files, seen)
            else:
                more, problems = manifest_lines(path, files[path]), []
            lines += more
            unsupported += problems
    except PARSE_ERRORS + (tomllib.TOMLDecodeError,) as error:
        return row | {"status": "PARSE_ERROR", "error": f"{type(error).__name__}: {error}"[:300]}
    folder = str(PurePosixPath(sources[0]).parent)
    pyproject_path = "pyproject.toml" if folder == "." else f"{folder}/pyproject.toml"
    try:
        pyproject = tomllib.loads(files[pyproject_path].decode("utf-8-sig")) if pyproject_path in files else None
    except PARSE_ERRORS + (tomllib.TOMLDecodeError,):
        pyproject = None
    spec = _pyproject_python(pyproject)
    base = choose_python(_explicit_python(files, folder, None), spec, config)

    def pins_on(version):
        env = marker_environment(version, config["platform"])
        found = defaultdict(set)
        for line in lines:
            requirement = Requirement(line)
            if requirement.marker is None or holds(str(requirement.marker), env):
                specifiers = list(requirement.specifier)
                if len(specifiers) == 1 and specifiers[0].operator in ("==", "==="):
                    found[canonicalize_name(requirement.name)].add(specifiers[0].version)
        return env, found

    # As for a lockfile: without an explicit version, every admitted version is tried (markers can change the pins).
    candidates = [base["version"]]
    if base["source"] != "explicit":
        candidates += sorted((v for v in config["python_versions"] if v != base["version"] and admits(spec, v) is not False), key=Version, reverse=True)
    by_version = {version: pins_on(version) for version in candidates}

    def pinned(version):
        return sum(1 for pair in pairs if pair["version"] in by_version[version][1].get(canonicalize_name(pair["distribution"]), set()))

    def pinned_with_wheel(version):
        return sum(
            1
            for pair in pairs
            if pair["version"] in by_version[version][1].get(canonicalize_name(pair["distribution"]), set())
            and wheel_ok(version, canonicalize_name(pair["distribution"]), pair["version"], [])
        )

    python = pick_python(base, spec, candidates, pinned, pinned_with_wheel if wheel_ok else None)
    env, declared = by_version[python["version"]]
    checks = []
    for pair in pairs:
        name = canonicalize_name(pair["distribution"])
        status = "PINNED_FOR_RESOLUTION" if pair["version"] in declared.get(name, set()) else "NOT_PINNED"
        checks.append({"cve_id": pair["cve_id"], "distribution": name, "version": pair["version"], "status": status, "installed_on_target": status == "PINNED_FOR_RESOLUTION"})
    return row | {
        "status": "RESOLVE_AT_CUTOFF",
        "source": {"path": sources[0], "kind": kind_of(sources[0]), "files": sources},
        "python": python,
        "markers": env,
        "requirements": lines,
        "unsupported": unsupported,
        "pair_checks": checks,
    }


def wheel_checker(work: Workspace, raw: RawCapture):
    """`wheel_ok` for pin_project: the PyPI simple index (captured once, shared with Step 4.3) has a compatible wheel."""
    from .wheels import choose_artifact, target_tags

    glibc = work.config["install"]["glibc"]
    tags: dict = {}
    seen: dict = {}

    def wheel_ok(python: str, name: str, version: str, hashes: list[str]) -> bool:
        key = (python, name, version, tuple(hashes))
        if key not in seen:
            priority = tags.setdefault(python, target_tags(python, glibc))
            path, receipt = capture_index(raw, name)
            entries = read_json(path).get("files", []) if receipt["status"] == 200 else []
            seen[key] = choose_artifact(entries, name, version, priority, work.cutoff, hashes)["status"] == "WHEEL"
        return seen[key]

    return wheel_ok


def collect(work: Workspace, *, fetch: bool = False) -> dict:
    config = settings(work)
    wheel_ok = wheel_checker(work, RawCapture(work, fetch)) if config.get("prefer_wheels") else None
    refs = {stage: work.stage_ref(stage) for stage in ("downstream", LOCKFILES)}
    if work.path(f"{STAGE}/manifest.json").is_file() and work.manifest(STAGE)["inputs"] != refs:
        raise EvidenceError("pins belong to a different Step 4 cohort")
    pairs = defaultdict(list)
    for pair in work.iter_rows("downstream", "pairs.jsonl"):
        pairs[str(pair["repo_id"])].append(pair)
    rows = []
    projects = work.rows("downstream", "projects.jsonl")
    for number, project in enumerate(projects, start=1):
        if number == 1 or number % 25 == 0 or number == len(projects):
            print(f"Step 4b pins   {number}/{len(projects)}   {project['repo']}", flush=True)
        files = read_members(work.checked(project["source_archive"]), _wanted)
        row = pin_project(project, files, pairs[str(project["repo_id"])], config, wheel_ok)
        if row.get("source"):
            row["source"]["sha256"] = {path: hashlib.sha256(files[path]).hexdigest() for path in row["source"]["files"] if path in files}
        rows.append(row)
    sizes = [len(row["packages"]) for row in rows if row.get("packages") is not None]
    report = {
        "settings": config,
        "projects": len(rows),
        "status": dict(Counter(row["status"] for row in rows)),
        "source_kinds": dict(Counter(row["source"]["kind"] for row in rows if row.get("source"))),
        "python": dict(Counter(f"{row['python']['version']} ({row['python']['source']})" for row in rows if row.get("python"))),
        "packages_median": median(sizes) if sizes else None,
        "packages_max": max(sizes) if sizes else None,
        "poetry_roots_incomplete": sum(1 for row in rows if row.get("roots_complete") is False),
        "unsupported": dict(Counter(item["reason"] for row in rows for item in row.get("unsupported", []))),
        "pair_checks": dict(Counter(check["status"] for row in rows for check in row.get("pair_checks", []))),
        "pairs_not_installed_on_target": sum(1 for row in rows for check in row.get("pair_checks", []) if not check["installed_on_target"]),
    }
    return work.seal(STAGE, {"projects.jsonl": rows, "report.json": report}, inputs=refs, projects=len(rows))


def main() -> None:
    arg = parser(__doc__, network=True)
    args = arg.parse_args()
    if not (args.work / "downstream/manifest.json").is_file():
        arg.error(f"complete Step 4 in {args.work} first")
    work = Workspace(args.work, args.protocol)
    try:
        manifest = collect(work, fetch=args.fetch)
    except (ValueError, FileNotFoundError) as error:
        arg.error(str(error))
    report = read_json(work.checked(manifest["outputs"]["report.json"]))
    print(json.dumps({key: value for key, value in report.items() if key != "settings"}, indent=2))
    print_result(manifest)


if __name__ == "__main__":
    main()
