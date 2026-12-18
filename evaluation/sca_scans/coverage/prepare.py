"""Prepare source-backed supplemental inputs for previously uncovered Python projects."""
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
import csv, hashlib, json, tarfile, time, tomllib
from pathlib import Path
from urllib.parse import quote
from urllib.request import urlopen
from packaging.utils import canonicalize_name
from packaging.version import Version

import sys; sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src")); from pyshare.paths import SCA_COVERAGE as out  # the scan folder in data/
base = out.parent/"projects"
four = out.parent/"four"
capture = out.parent/"reachability-v15"
read = lambda p: json.loads(p.read_bytes())
cohort = {r["repo_id"]:r for r in read(four/"cohort.json")}
inputs = {r["repo_id"]:r["pins"] for r in read(base/"python-inputs.json")}
with (four/"projects.csv").open(encoding="utf-8-sig") as f:
    projects = list(csv.DictReader(f))
assert len(cohort)==len(projects)==len(inputs)==376
assert hashlib.sha256((base/"python-inputs.json").read_bytes()).hexdigest()==read(base/"receipt.json")["files"]["python-inputs.json"]
assert hashlib.sha256((four/"projects.csv").read_bytes()).hexdigest()==read(four/"receipt.json")["files"]["projects.csv"]
mirrors = defaultdict(list)
for rid, pins in inputs.items():
    if pins:
        continue
    archive = cohort[rid]["source_archive"]
    path = capture/archive["path"]
    with path.open("rb") as stream:
        assert hashlib.file_digest(stream,"sha256").hexdigest()==archive["sha256"]
    with tarfile.open(path) as tar:
        for member in tar:
            if member.isfile() and member.name.endswith("/uv.lock"):
                for pkg in tomllib.loads(tar.extractfile(member).read().decode())["package"]:
                    if not pkg.get("source",{}).get("registry"):
                        continue
                    pin=(canonicalize_name(pkg["name"],validate=True),str(Version(pkg["version"])))
                    hashes={a["hash"][7:] for a in [pkg.get("sdist",{}),*pkg.get("wheels",[])]
                            if a.get("hash","").startswith("sha256:")}
                    mirrors[pin].append((rid,hashes))

def verify(pin):
    url="https://pypi.org/pypi/"+"/".join(quote(s,safe="") for s in pin)+"/json"
    for attempt in range(3):
        try:
            with urlopen(url,timeout=15) as response: data=json.load(response)
            break
        except OSError:
            if attempt==2: raise
            time.sleep(1+attempt)
    assert canonicalize_name(data["info"]["name"])==pin[0] and Version(data["info"]["version"])==Version(pin[1])
    public={a["digests"]["sha256"] for a in data["urls"]}
    return [dict(repo_id=rid,name=pin[0],version=pin[1],match=sorted(hashes&public)[:1]) for rid,hashes in mirrors[pin]]

receipts=[]
with ThreadPoolExecutor(max_workers=12) as pool:
    for batch in pool.map(verify,mirrors):
        receipts.extend(batch)
        for r in batch:
            if r["match"]:
                inputs[r["repo_id"]].append([r["name"],r["version"]])
(out/"mirror-verification.json").write_text(json.dumps(receipts))
jobs=[]
for row in projects:
    rid=row["repo_id"]
    tools=[t for t in ("osv","pip-audit","semgrep","snyk") if row[t+"_python"]!="True" and
           not (t=="snyk" and row["snyk_uv_export_python"]=="True")]
    if not tools: continue
    byname=defaultdict(set)
    for name,version in inputs[rid]: byname[name].add(version)
    assert byname
    layers=defaultdict(list)
    for name,versions in sorted(byname.items()):
        for i,v in enumerate(sorted(versions,key=Version)):
            layers[i].append(f"{name}=={v}")
    jobs.append({**cohort[rid],"tools":tools,"pins":sum(map(len,layers.values())),"layers":len(layers)})
(out/"jobs.json").write_text(json.dumps(jobs,indent=2))
print("Repository/tool pairs",sum(len(j["tools"]) for j in jobs),"verified mirror pins",sum(bool(r["match"]) for r in receipts),"/",len(receipts))
