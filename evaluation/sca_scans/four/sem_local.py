"""One local Supply Chain dry-run per verified source archive."""
import concurrent.futures
import gzip
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import time

out = Path("/runfiles")
dest = out / os.environ.get("SCAN_OUTPUT", "semgrep")
dest.mkdir(exist_ok=True)
cohort = json.loads((out / "cohort.json").read_bytes())


def scan(job):
    idx, row = job
    rid = row["repo_id"]
    meta = dest / (rid + ".status.json")
    if meta.exists():
        return
    group = f"{idx//12:03}"
    src = Path("/sources") / group / rid
    while not (Path("/sources") / f"{idx//12+1:03}").exists() and not (out/"source-receipts.json").exists():
        time.sleep(2)
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="sg-") as temp:
        folder = Path(temp)
        work = folder / "project"
        shutil.copytree(src, work)
        for cmd in (["init","-q"], ["add","-f","."], ["-c","user.name=benchmark","-c",
                    "user.email=benchmark@localhost","commit","-qm","benchmark source snapshot"],
                    ["remote","add","origin",f"https://github.com/{row['repo']}"]):
            subprocess.run(["git",*cmd],cwd=work,check=True,capture_output=True)
        env = os.environ | {"SEMGREP_REPO_NAME":row["repo"], "SEMGREP_COMMIT":row["commit_sha"],
                            "SEMGREP_SEND_METRICS":"off","SEMGREP_ENABLE_VERSION_CHECK":"0"}
        raw = folder / "result.json"
        log = folder / "scan.log"
        engine_jobs = int(os.environ.get("SCAN_ENGINE_JOBS","1"))
        wall_limit = int(os.environ.get("SCAN_TIMEOUT","900"))
        args = ["semgrep","ci","--supply-chain","--dry-run","--no-suppress-errors","--metrics=off",
                f"--jobs={engine_jobs}","--max-memory=2200",f"--json-output={raw}"]
        with log.open("wb") as fh:
            proc = subprocess.Popen(args,cwd=work,env=env,stdout=fh,stderr=subprocess.STDOUT,start_new_session=True)
            try:
                code = proc.wait(wall_limit)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid,signal.SIGKILL)
                proc.wait()
                code = 124
        status = dict(repo_id=rid,commit=row["commit_sha"],exitcode=code,seconds=round(time.monotonic()-start,2),
                      engine_jobs=engine_jobs,timeout=wall_limit)
        if raw.exists():
            with raw.open("rb") as inp, gzip.open(dest/(rid+".json.gz"),"wb",compresslevel=1) as gz:
                shutil.copyfileobj(inp,gz)
        with log.open("rb") as inp, gzip.open(dest/(rid+".log.gz"),"wb",compresslevel=1) as gz:
            shutil.copyfileobj(inp,gz)
        meta.with_suffix(".tmp").write_text(json.dumps(status))
        meta.with_suffix(".tmp").replace(meta)


jobs = list(enumerate(cohort))[int(os.environ.get("SCAN_FROM", "0")):int(os.environ.get("SCAN_TO", str(len(cohort))))]
if os.environ.get("SCAN_REVERSE") == "1":
    jobs.reverse()
if os.environ.get("SCAN_RETRY_ONLY") == "1":
    def needs_retry(job):
        _, row = job
        primary = out/"semgrep"/(row["repo_id"]+".status.json")
        return primary.is_file() and json.loads(primary.read_bytes())["exitcode"] not in (0,1)
    jobs = [job for job in jobs if needs_retry(job)]
with concurrent.futures.ThreadPoolExecutor(max_workers=int(os.environ.get("SCAN_WORKERS","4"))) as pool:
    for idx,_ in enumerate(pool.map(scan,jobs),1):
        if idx % 20 == 0 or idx == len(jobs):
            print(idx,flush=True)
