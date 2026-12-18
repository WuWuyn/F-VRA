"""Snyk Open Source test on each snapshot's dependency files."""
import concurrent.futures
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import zipfile
from datetime import datetime, timezone

out = Path("/runfiles")
dest = out / "snyk"
dest.mkdir(exist_ok=True)
cohort = json.loads((out / "cohort.json").read_bytes())
base = Path("/capture")
ref = json.loads((base/"profiles/manifest.json").read_bytes())["outputs"]["runtime_profiles.jsonl"]
raw = (base/ref["path"]).read_bytes()
assert hashlib.sha256(raw).hexdigest() == ref["sha256"]
profiles = {r["repo_id"]:r for r in map(json.loads,raw.splitlines())}
names = {"package.json","package-lock.json","npm-shrinkwrap.json","pnpm-lock.yaml","yarn.lock",
         "pyproject.toml","uv.lock","poetry.lock","Pipfile","Pipfile.lock","pylock.toml",
         "Gemfile.lock","Cargo.lock","Cargo.toml","go.mod","go.sum","composer.json","composer.lock",
         "pubspec.lock","pubspec.yaml","packages.config","packages.lock.json","project.assets.json"}
login_lock = threading.Lock()


def cli_env(folder, interpreter):
    # Only the serial refresh command accesses the native credential store.
    with login_lock:
        store = Path("/root/.config/configstore/snyk.json")
        def credentials():
            return json.loads(json.loads(store.read_bytes())["INTERNAL_OAUTH_TOKEN_STORAGE"])
        login = credentials()
        if datetime.fromisoformat(login["expiry"]).timestamp() < time.time()+45:
            subprocess.run(["snyk","whoami"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
            login = credentials()
    return os.environ | {"VIRTUAL_ENV":str(Path(interpreter).parents[1]), "PIPENV_DONT_LOAD_ENV":"1",
                         "PIPENV_IGNORE_VIRTUALENVS":"0", "PIP_NO_INDEX":"1","PIPENV_NOSPIN":"1",
                         "HOME":str(folder),"XDG_CONFIG_HOME":str(folder/"config"),
                         "SNYK_OAUTH_TOKEN":login["access_token"],"XDG_CACHE_HOME":"/tmp/snyk-scan-cache"}


def stage_manifests(src, work):
    count = 0
    depth = 0
    for directory, dirs, files in os.walk(src):
        rel = Path(directory).relative_to(src)
        for name in files:
            if name not in names and not (name.endswith((".txt",".in")) and
                    ("requirement" in name.lower() or "requirements" in rel.parts or "constraint" in name.lower())):
                continue
            folder = work / rel
            folder.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(Path(directory)/name,folder/name)
            depth = max(depth,len(rel.parts))
            count += 1
    return count,depth


def python_view(profile, folder):
    # The Snyk pip inspector reads installed distribution metadata. Retain the
    # package metadata of the wheels from 4.3 without importing project code.
    cmd = folder / "python-env"
    subprocess.run(["python","-m","venv",str(cmd)],check=True)
    site = next((cmd/"lib").glob("python*/site-packages"))
    for p in profile["packages"]:
        ref = p.get("wheel")
        if not ref:
            continue
        with zipfile.ZipFile(base/ref["path"]) as whl:
            paths = [v for v in whl.namelist() if v.endswith(".dist-info/METADATA") and v.count("/")==1]
            if len(paths)!=1:
                continue
            target = site / Path(paths[0]).parent.name
            target.mkdir(exist_ok=True)
            (target/"METADATA").write_bytes(whl.read(paths[0]))
    return str(cmd/"bin/python")


def scan(job):
    idx,row = job
    rid = row["repo_id"]
    status_file = dest/(rid+".status.json")
    if status_file.exists():
        return
    src = Path("/sources")/f"{idx//12:03}"/rid
    while not (Path("/sources")/f"{idx//12+1:03}").exists() and not (out/"source-receipts.json").exists():
        time.sleep(2)
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="snyk-") as tmp:
        folder=Path(tmp)
        work=folder/"project"
        work.mkdir()
        count,depth=stage_manifests(src,work)
        interpreter=python_view(profiles[rid],folder)
        args=["snyk","test","--all-projects","--dev",f"--detection-depth={max(2,depth+2)}",
              "--prune-repeated-subdependencies","--skip-unresolved=true",f"--command={interpreter}","--json"]
        raw=folder/"result.json"
        log=folder/"log"
        with raw.open("wb") as output, log.open("wb") as errors:
            env = cli_env(folder, interpreter)
            proc=subprocess.Popen(args,cwd=work,env=env,stdout=output,stderr=errors,start_new_session=True)
            try:
                rc=proc.wait(600)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid,signal.SIGKILL)
                proc.wait()
                rc=124
        for path,suffix in ((raw,".json.gz"),(log,".log.gz")):
            with path.open("rb") as inp,gzip.open(dest/(rid+suffix),"wb",compresslevel=1) as gz:
                shutil.copyfileobj(inp,gz)
        if rc == 2 and raw.stat().st_size < 100000:
            error_text = raw.read_bytes().lower()
            if b"snyk auth" in error_text or b"authentication failed" in error_text:
                raise RuntimeError("Snyk login required. Resume after authentication.")
        status=dict(repo_id=rid,commit=row["commit_sha"],exitcode=rc,manifests_staged=count,
                    detection_depth=max(2,depth+2),seconds=round(time.monotonic()-start,2))
        status_file.with_suffix(".tmp").write_text(json.dumps(status))
        status_file.with_suffix(".tmp").replace(status_file)


if __name__ == "__main__":
    with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
        for idx, _ in enumerate(pool.map(scan,enumerate(cohort)),1):
            if idx%20==0 or idx==len(cohort):
                print(idx,flush=True)
