"""Retry original Python manifests and record a distinct, wheel-backed uv export."""
import concurrent.futures
import gzip
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name, canonicalize_version
from snyk_test import cli_env, cohort, dest, out, profiles, python_view, stage_manifests

results = out/"snyk-retry"
results.mkdir(exist_ok=True)


def reported_targets(rid):
    try:
        with gzip.open(dest/(rid+".json.gz")) as f:
            raw = json.load(f)
    except (OSError, ValueError):
        return set()
    return {r.get("displayTargetFile") or r.get("targetFile") for r in (raw if isinstance(raw,list) else [raw])
            if not r.get("error") and "vulnerabilities" in r}


def scan_file(path, args, folder, interpreter, output):
    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        proc = subprocess.Popen(["snyk","test","--dev","--json","--file="+path.name,*args,
                                 "--command="+interpreter,"--","--allow-missing"],cwd=path.parent,
                                env=cli_env(folder,interpreter),stdout=stdout,stderr=stderr,start_new_session=True)
        try:
            rc = proc.wait(600)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
            rc = 124
        stdout.seek(0)
        if rc == 2:
            error = stdout.read(100000).lower()
            if b"snyk auth" in error or b"authentication failed" in error:
                raise RuntimeError("Snyk login required for retry")
            stdout.seek(0)
        with gzip.open(output,"wb",compresslevel=1) as gz:
            shutil.copyfileobj(stdout,gz)
        return rc


def export_uv(lock, profile, target):
    # Scanner sees only named versions pinned by the lock and present in the
    # captured wheels. Package code and local paths are unnecessary inputs.
    export = subprocess.run(["uv","export","--frozen","--offline","--all-groups","--all-extras",
                             "--no-hashes","--no-header","--no-annotate","--no-emit-local",
                             "--no-emit-workspace","--no-emit-project"],cwd=lock.parent,
                            capture_output=True,timeout=120)
    if export.returncode:
        return {"state":"uv_export_error"}
    installed = {(canonicalize_name(p["distribution"]),canonicalize_version(p["version"]))
                 for p in profile["packages"] if p.get("wheel")}
    declared, kept = set(), set()
    for line in export.stdout.decode("utf-8","replace").splitlines():
        try:
            req = Requirement(line)
        except InvalidRequirement:
            continue
        pins = list(req.specifier)
        if len(pins)!=1 or pins[0].operator!="==" or "*" in pins[0].version:
            continue
        name = canonicalize_name(req.name)
        declared.add((name,canonicalize_version(pins[0].version)))
        if (name,canonicalize_version(pins[0].version)) in installed:
            kept.add(f"{name}=={pins[0].version}")
    target.write_text("\n".join(sorted(kept))+"\n",encoding="utf-8")
    return dict(state="ready" if kept else "no_matching_wheels", export_pins=len(declared),
                wheel_pins=len(kept), pins=sorted(kept))


def retry(job):
    idx,repo = job
    rid = repo["repo_id"]
    status = results/(rid+".status.json")
    if status.is_file():
        return
    src = Path("/sources")/f"{idx//12:03}"/rid
    entries = []
    with tempfile.TemporaryDirectory(prefix="snyk-retry-") as tmp:
        folder = Path(tmp)
        work = folder/"project"
        work.mkdir()
        stage_manifests(src,work)
        seen = reported_targets(rid)
        todo = []
        for f in sorted(work.rglob("*")):
            if not f.is_file():
                continue
            rel = f.relative_to(work)
            if f.name=="uv.lock" and f.with_name("pyproject.toml").exists():
                todo.append(("uv_export",f,rel))
            elif rel.as_posix() not in seen and (f.name=="Pipfile" or
                  (f.suffix in (".txt",".in") and ("requirement" in f.name.lower() or "requirements" in rel.parts)
                   and "constraint" not in f.name.lower())):
                todo.append(("original",f,rel))
        if todo:
            py = python_view(profiles[rid],folder)
            wheel = next(Path("/tmp/snyk-pip-adapter").glob("pip-26.3.1-*.whl"))
            subprocess.run([py,"-m","pip","install","--no-index","--no-deps","--force-reinstall",str(wheel)],
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
        for i,(kind,f,rel) in enumerate(todo):
            e = {"kind":kind, "source":rel.as_posix()}
            entries.append(e)
            if kind == "uv_export":
                ex = folder/str(i)
                ex.mkdir()
                target = ex/"requirements.txt"
                e.update(export_uv(f,profiles[rid],target))
                if e["state"]!="ready":
                    continue
                f = target
            output = f"{rid}.{i:03}.json.gz"
            opts = ["--package-manager=pip"] if f.name!="Pipfile" else []
            e.update(exitcode=scan_file(f,opts,folder,py,results/output), output=output, state="attempted")
    tmp = status.with_suffix(".tmp")
    tmp.write_text(json.dumps(dict(repo_id=rid, commit=repo["commit_sha"], targets=entries)))
    tmp.replace(status)


if __name__=="__main__":
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        for idx,_ in enumerate(pool.map(retry,enumerate(cohort)),1):
            if idx%20==0 or idx==len(cohort):
                print("retry",idx,flush=True)
