"""Scan the fixed v15 component inputs and keep raw results and exit codes locally."""
import concurrent.futures
from datetime import datetime,timezone
import gzip,hashlib,json,os,shutil,subprocess,sys,tempfile,threading,time
from pathlib import Path

out=Path("/runfiles")
manifest=json.loads((out/"manifest.json").read_bytes())
tool=sys.argv[1]
dest=out/"raw"/tool
dest.mkdir(parents=True,exist_ok=True)
lock=threading.Lock()

def oauth(folder):
    store=Path("/root/.config/configstore/snyk.json")
    with lock:
        get=lambda:json.loads(json.loads(store.read_bytes())["INTERNAL_OAUTH_TOKEN_STORAGE"])
        auth=get()
        if datetime.fromisoformat(auth["expiry"]).timestamp()<time.time()+30:
            subprocess.run(["snyk","whoami"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
            auth=get()
    return os.environ|{"HOME":str(folder),"XDG_CONFIG_HOME":str(folder/"config"),
                       "SNYK_OAUTH_TOKEN":auth["access_token"],"SNYK_DISABLE_ANALYTICS":"1"}

def run(job):
    key, source=job
    done=dest/(key+".status.json")
    if done.exists() and json.loads(done.read_bytes())["exit"] in (0,1):
        return
    start=time.monotonic()
    with tempfile.TemporaryDirectory() as t:
        folder=Path(t)
        raw=folder/"result.json"
        log=folder/"stderr"
        env=os.environ.copy()
        cwd=folder
        if tool=="snyk":
            args=["snyk","sbom","test",f"--file={source}","--json"]
            env=oauth(folder)
        elif tool=="pip-audit":
            args=["pip-audit","--disable-pip","--no-deps","--progress-spinner","off","--desc","off",
                  "--aliases","on","--cache-dir","/tmp/coverage-pip-cache","--format","json","-r",str(source)]
        elif tool=="semgrep":
            cwd=folder/"project"
            shutil.copytree(source,cwd)
            for cmd in (["init","-q"],["add","-f","."],["-c","user.name=benchmark","-c",
                         "user.email=benchmark@localhost","commit","-qm","versioned component inputs"]):
                subprocess.run(["git",*cmd],cwd=cwd,check=True,capture_output=True)
            env.update(SEMGREP_REPO_NAME="benchmark/v15-python-dependencies",SEMGREP_SEND_METRICS="off",
                       SEMGREP_ENABLE_VERSION_CHECK="0")
            args=["semgrep","ci","--supply-chain","--dry-run","--metrics=off","--no-suppress-errors",
                  "--jobs=1","--max-memory=2200",f"--json-output={raw}"]
        with (folder/"stdout" if tool=="semgrep" else raw).open("wb") as stdout,log.open("wb") as stderr:
            try:rc=subprocess.run(args,cwd=cwd,env=env,stdout=stdout,stderr=stderr,timeout=900).returncode
            except subprocess.TimeoutExpired:rc=124
        for path,suffix in ((raw,".json.gz"),(log,".log.gz")):
            if path.is_file():
                with path.open("rb") as stream,gzip.open(dest/(key+suffix),"wb",compresslevel=1) as gz:
                    shutil.copyfileobj(stream,gz)
        tmp=done.with_suffix(".tmp")
        tmp.write_text(json.dumps({"exit":rc,"seconds":round(time.monotonic()-start,2)}));tmp.replace(done)

if tool=="snyk":
    jobs=[(r["repo_id"],out/"sbom"/(r["repo_id"]+".cdx.json")) for r in manifest]
elif tool=="semgrep":
    jobs=[(g.name,g) for g in sorted((out/"common").iterdir())]
elif tool=="pip-audit":
    jobs=[(p.parents[1].name+"-"+p.parent.name,p) for p in sorted((out/"common").glob("*/*/*/requirements.txt"))]
else:
    raise ValueError(tool)
workers=int(os.environ.get("SCA_WORKERS",{"snyk":4,"semgrep":2,"pip-audit":4}[tool]))
with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
    for i,_ in enumerate(pool.map(run,jobs),1):
        if i%50==0 or i==len(jobs):print(tool,i,len(jobs),flush=True)
