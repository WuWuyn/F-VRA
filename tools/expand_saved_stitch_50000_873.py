"""Evaluate four additional projects with the existing 50,000-iteration facts."""

from __future__ import annotations

import argparse
import ast
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import sys
import tomllib

import compare_verified_stitch_50000_873 as pair


OUT = pair.basic.ART / "receiver_repair_expansion_50000_v1"


def checked_call_scope(app, prohibited_imports, exclude_static_mount):
    files = sorted(app.rglob("*.py"))
    for path in files:
        for item in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(item, ast.Import):
                hits = {alias.name.split(".")[0] for alias in item.names}
            elif isinstance(item, ast.ImportFrom) and item.module and not item.level:
                hits = {item.module.split(".")[0]}
            else:
                hits = set()
            if hits.intersection(prohibited_imports):
                raise ValueError(f"SCOPE_IMPORT_CONFLICT:{path}:{item.lineno}")
            if exclude_static_mount and isinstance(item, ast.Call):
                func = item.func
                member = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else ""
                if member in {"StaticFiles", "mount", "add_mount"}:
                    raise ValueError(f"STATIC_MOUNT_REVIEW_CONFLICT:{path}:{item.lineno}")
    if not files:
        raise ValueError(f"NO_SOURCE_SCOPE:{app}")
    return len(files)


def prepare(out):
    inv, prior_path, prior = pair.read_campaign()
    labels = {row["record_id"]: row for row in pair.basic.b1.rows(pair.BENCHMARK)}
    targets = {row["record_id"]: row for row in pair.basic.b1.rows(pair.basic.b1.VF)}
    installed = pair.basic.b1.installed_packages(pair.BASE)
    reviewed, case_map, packages = [], defaultdict(list), defaultdict(set)

    def include(project, advisory, dist, root, dispatch, checks, excluded_imports=(), no_mount=False, extra=()):
        rid = f"{project}::{advisory}::{dist}"
        target = targets[rid]
        frozen = pair.frozen_scope(project)
        metadata = pair.project_packages(project, frozen, installed)
        app = Path(frozen["application_source_path"])
        checkout = pair.BASE / "data/raw/projects" / project
        source_evidence = []
        for relative, needle in checks:
            path = app / relative if (app / relative).is_file() else checkout / relative
            found = next((line for line, text in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1) if needle in text), None)
            if not found:
                raise ValueError(f"REFERENCE_SOURCE_LINE_DRIFT:{rid}:{relative}:{needle}")
            source_evidence.append({"path": str(path), "line": found, "sha256": pair.sha(path), "assertion": needle})
        scanned = 0
        if not root:
            scanned = checked_call_scope(app, set(excluded_imports), no_mount)
            if not no_mount:
                project_data = tomllib.loads((checkout / "pyproject.toml").read_text(encoding="utf-8"))["project"]
                if any(name.replace("_", "-") in spec.lower() for name in excluded_imports for spec in project_data.get("dependencies", [])):
                    raise ValueError(f"UNEXPECTED_RUNTIME_DEPENDENCY:{rid}")
        production = "Reachable" if root else "Unreachable"
        if bool(root) != (labels[rid]["ground_truth"]["reachable"] == "true") or (root and root not in frozen["root_scope"]["root_symbols"]):
            raise ValueError(f"REFERENCE_DISAGREEMENT:{rid}")
        if target["target_review_status"] != "CVE_OPERATION_CONFIRMED_IN_PINNED_SOURCE" or not target["target_set"]:
            raise ValueError(f"VF_REVIEW_INCOMPLETE:{rid}")
        pkgs = {*prior["project_receipts"][project]["reachable_call_demand_packages"], dist, *extra}
        for name in pkgs:
            if inv.get((project, name, metadata[name]["version"]), {}).get("coverage") != "CONVERGED":
                raise ValueError(f"INCOMPLETE_PACKAGE_INPUT:{rid}:{name}")
        if metadata[dist]["version"] != target["installed_version"]:
            raise ValueError(f"TARGET_VERSION_DRIFT:{rid}")
        packages[project].update(pkgs)
        reviewed.append({"record_id": rid, "label": production, "root_symbol": root, "dispatch": dispatch,
                         "reference_kind": "CURRENT_SOURCE_RECHECK_OF_CANONICAL_LABEL", "source_evidence": source_evidence,
                         "production_python_files_scanned": scanned, "snapshot_commit_sha": frozen["snapshot_commit_sha"],
                         "negative_scope": "Frozen first-party production sources and their default registration; no arbitrary injected consumer code." if not root else None})
        case_map[project].append({"stream": "RQ1", "record_id": rid, "distribution": dist, "version": target["installed_version"],
                                  "arms": {"verified": [x["source_identity"] for x in target["target_set"]]}})

    include("teamhide__fastapi-boilerplate", "CVE-2026-48525", "pyjwt", "app.auth.adapter.input.api.v1.auth.verify_token",
            "dependency-injected receiver", [("app/auth/adapter/input/api/v1/auth.py", "await usecase.verify_token("),
            ("app/container.py", "jwt_service = Factory(JwtService)"), ("app/auth/application/service/jwt.py", "TokenHelper.decode(token=token)"),
            ("core/helpers/token.py", "return jwt.decode(")], extra=("dependency-injector",))
    include("teamhide__fastapi-boilerplate", "CVE-2026-48818", "starlette", None, "no static mount",
            [("app/server.py", "FastAPI("), ("app/server.py", "include_router(")], ("starlette.staticfiles",), True)
    include("iktakahiro__dddpy", "CVE-2026-48818", "starlette", None, "no static mount",
            [("main.py", "app = FastAPI("), ("main.py", "todo_route_handler.register_routes(app)")], (), True)
    include("fastapi__asyncer", "CVE-2026-25645", "requests", None, "dependency absent from library API",
            [("asyncer/_main.py", "import anyio.to_thread"), ("pyproject.toml", "dependencies")], ("requests",))
    include("fastapi__asyncer", "CVE-2026-48525", "pyjwt", None, "dependency absent from library API",
            [("asyncer/_main.py", "import anyio.from_thread"), ("pyproject.toml", "dependencies")], ("jwt", "pyjwt"))
    include("benoitc__gunicorn", "CVE-2025-71176", "pytest", None, "test dependency",
            [("pyproject.toml", '"pytest",'), ("pyproject.toml", "testing = [")], ("pytest", "_pytest"))
    include("benoitc__gunicorn", "CVE-2026-64847", "anyio", None, "no AnyIO in server-owned source",
            [("pyproject.toml", '"packaging",'), ("pyproject.toml", 'gunicorn = "gunicorn.app.wsgiapp:run"')], ("anyio",))
    for project in case_map:
        frozen = pair.frozen_scope(project)
        expected = prior["project_receipts"][project]["app_run_id"]
        path, app = pair.basic.b1.selected_app(pair.BASE, project, frozen, {project: expected})
        if app["run_id"] != expected or pair.read(path.with_name("run_spec.json"))["solver_budget"]["max_iterations"] != 50_000:
            raise ValueError(f"FROZEN_APP_BUDGET_DRIFT:{project}")
    repo_files = [Path(__file__), Path(pair.__file__), Path(pair.basic.__file__), Path(pair.contextual.__file__),
                  pair.BASE / "tools/contextual_stitch_50000.py", pair.BASE / "tools/basic_graph_stitch_873.py",
                  Path(pair.basic.b1.__file__), pair.BASE / "tools/b1_raw_projection_873.py"]
    plan = {"project_cases": dict(case_map), "required_packages": {key: sorted(value) for key, value in packages.items()},
            "code_sha256": {p.relative_to(pair.BASE).as_posix(): pair.sha(p) for p in repo_files},
            "prior_receipt": str(prior_path), "prior_receipt_sha256": pair.sha(prior_path),
            "reference_rows_sha256": pair.basic.campaign.digest(reviewed), "max_iterations": 50_000, "pyflow_invoked": False}
    pair.basic.b1.write_once(out / "reference_labels.json", pair.basic.campaign.encoded(reviewed).decode())
    pair.basic.b1.write_once(out / "plan.json", pair.basic.campaign.encoded(plan).decode())
    return plan


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=OUT)
    parser.add_argument("--workers", type=int, default=3)
    options = parser.parse_args()
    out = options.out.resolve()
    for mode in ("baseline", "contextual"):
        (out / mode / "projects").mkdir(parents=True, exist_ok=True)
    plan = prepare(out)
    pair.basic.progress(phase="EXPANDED_PREFLIGHT_PASS", n=sum(map(len, plan["project_cases"].values())))

    def run(project):
        path = out / "contextual" / "projects" / f"{project}.json"
        if path.is_file():
            return project, 0
        return project, subprocess.run([sys.executable, str(Path(pair.__file__)), "--out", str(out), "--project", project], check=False).returncode

    with ThreadPoolExecutor(max_workers=options.workers) as pool:
        failed = [name for name, code in pool.map(run, plan["project_cases"]) if code]
    if failed:
        raise ValueError(f"EXPANSION_FAILURES:{failed}")
    pair.publish(out, plan)


if __name__ == "__main__":
    main()
