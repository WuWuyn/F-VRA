"""Verify per-repository scanner coverage and intersect results with the frozen queries."""
import collections,csv,gzip,hashlib,json,sys
from pathlib import Path, PurePosixPath
from packaging.utils import canonicalize_name,canonicalize_version

import sys; sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src")); from pyshare.paths import SCA_COVERAGE as out  # the scan folder in data/
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"four"))  # compare.py of the four-tool scan
import compare as old

manifest={r["repo_id"]:r for r in old.read_json(out/"manifest.json")}
tools=old.TOOLS
alerts={k:set() for k in tools}
aliases=old.study_aliases()
seen={k:collections.Counter() for k in tools}
skips=collections.Counter()
sem_files=set()
inputs={}
expected_files={}
def canonical(n,v):
    return canonicalize_name(n),canonicalize_version(v)

def add(t,r,n,v,ids):
    assert canonical(n,v) in inputs[r],(t,r,n,v)
    old.match(alerts[t],aliases,r,n,v,ids)

def raw(tool,key):
    d=out/"raw"/tool
    rc=(int((d/(key+".exit")).read_text()) if tool=="osv" else old.read_json(d/(key+".status.json"))["exit"])
    assert rc in (0,1),(tool,key,rc)
    return old.read_json(d/(key+".json.gz"))

for rid,r in manifest.items():
    path=out/"sbom"/(rid+".cdx.json")
    assert hashlib.sha256(path.read_bytes()).hexdigest()==r["sbom_sha256"]
    bom=old.read_json(path)["components"]
    inputs[rid]={canonical(c["name"],c["version"]) for c in bom}
    paths=sorted((out/"common"/r["group"]/("r"+rid)).glob("*/requirements.txt"))
    assert len(paths)==r["layers"]
    merged=set()
    for p in paths:
        expected={canonical(*line.split("==",1)) for line in p.read_text().splitlines()}
        expected_files[rid,p.parent.name]=expected
        merged|=expected
        doc=raw("pip-audit","r"+rid+"-"+p.parent.name)
        depnames={canonicalize_name(d["name"]) for d in doc["dependencies"]}
        assert depnames=={n for n,_ in expected} and len(depnames)==len(doc["dependencies"])
        for dep in doc["dependencies"]:
            if dep.get("skip_reason"):
                skips[rid]+=1
                continue
            n,v=canonical(dep["name"],dep["version"])
            assert (n,v) in expected
            seen["pip-audit"][rid]+=1
            for issue in dep.get("vulns",[]):
                add("pip-audit",rid,n,v,[issue["id"],issue.get("aliases",[])])
    assert merged==inputs[rid]
    doc=raw("snyk",rid)
    assert isinstance(doc,dict) and "vulnerabilities" in doc and "error" not in doc
    seen["snyk"][rid]=doc["dependencyCount"]
    for dep in doc["vulnerabilities"]:
        ids=dep.get("identifiers",{})
        add("snyk",rid,dep["packageName"],dep["version"],[ids.get("CVE",[]),ids.get("GHSA",[])])

osv_sets=collections.defaultdict(set)
for group in sorted({r["group"] for r in manifest.values()}):
    doc=raw("osv",group)
    for sub in doc.get("results",[]):
        path=PurePosixPath(sub["source"]["path"])
        rid=path.parts[-3].removeprefix("r")
        assert manifest[rid]["group"]==group
        for dep in sub.get("packages",[]):
            pkg=dep["package"]
            assert pkg["ecosystem"]=="PyPI"
            n,v=canonical(pkg["name"],pkg["version"])
            assert (n,v) in expected_files[rid,path.parts[-2]]
            osv_sets[rid].add((n,v))
            for issue in dep.get("vulnerabilities",[]):
                add("osv",rid,n,v,[issue["id"],issue.get("aliases",[])])
    doc=raw("semgrep",group)
    for sub in doc.get("subprojects",[]):
        stats=sub.get("resolved_stats",{})
        if not sub.get("resolved") or stats.get("ecosystem")!="pypi":continue
        paths=[PurePosixPath(p) for p in sub["dependency_sources"] if p.endswith("requirements.txt")]
        assert len(paths)==1,sub
        p=paths[0];rid=p.parts[-3].removeprefix("r");k=(rid,p.parts[-2])
        assert manifest[rid]["group"]==group and k in expected_files and k not in sem_files
        sem_files.add(k);seen["semgrep"][rid]+=stats["dependency_count"]
    for f in doc.get("results",[]):
        extra=f.get("extra",{});d=extra.get("sca_info",{}).get("dependency_match",{}).get("found_dependency",{})
        if str(d.get("ecosystem","")).lower()!="pypi":continue
        p=PurePosixPath(d.get("lockfile_path") or f["path"]);rid=p.parts[-3].removeprefix("r")
        assert manifest[rid]["group"]==group
        m=extra["metadata"]
        add("semgrep",rid,d["package"],d["version"],[m.get("cve"),m.get("ghsa"),m.get("sca-vuln-database-identifier")])
for rid,s in osv_sets.items():seen["osv"][rid]=len(s)
queries=[q for q in old.stage_rows("profiles","runtime_profiles.jsonl")]
assert {q["repo_id"]:q["commit_sha"] for q in queries}=={r:v["commit"] for r,v in manifest.items()}
qpath=out.parent/"vf-review-v15/provisional/queries/queries.jsonl"
query_keys=set()
for line in qpath.read_bytes().splitlines():
    q=json.loads(line)
    if q["status"]=="READY_FOR_REVIEW":
        rid=q["repo_id"];assert q["commit_sha"]==manifest[rid]["commit"]
        query_keys.add((rid,*canonical(q["distribution"],q["version"]),q["cve_id"]))
assert len(query_keys)==1240 and len(manifest)==376
rows=[dict(repo_id=rid,commit=r["commit"],input_pins=r["pins"],canonical_input_pins=len(inputs[rid]),pip_skipped=skips[rid],
           **{k:seen[k][rid] for k in tools}) for rid,r in manifest.items()]
for r in rows:
    assert r["pip-audit"]+r["pip_skipped"]==r["input_pins"]
    assert osv_sets[r["repo_id"]]==inputs[r["repo_id"]]
    assert r["snyk"]==r["semgrep"]==r["input_pins"]
assert sem_files==set(expected_files)
with (out/"projects.csv").open("w",encoding="utf-8-sig",newline="") as f:
    writer=csv.DictWriter(f,fieldnames=list(rows[0]));writer.writeheader();writer.writerows(rows)
summary=dict(repos=len(manifest),source_pins=sum(r["pins"] for r in manifest.values()),canonical_repo_pins=sum(map(len,inputs.values())),
    distinct_pins=len(set.union(*inputs.values())),input_files=len(expected_files),semgrep_resolved_files=len(sem_files),
    queries_with_pin=sum((n,v) in inputs[r] for r,n,v,c in query_keys),
    pip_skips=sum(skips.values()),tools={k:dict(repos=sum(v>0 for v in seen[k].values()),
    components=sum(seen[k].values()),repos_equal_input_count=sum(r[k]==r["canonical_input_pins" if k=="osv" else "input_pins"] for r in rows),
    study_alerts=len(alerts[k]),matched_queries=len(query_keys&alerts[k])) for k in tools},
    query_union=len(query_keys&set.union(*alerts.values())),
    query_intersection=len(query_keys&set.intersection(*alerts.values())),
    queries_sha256=hashlib.sha256(qpath.read_bytes()).hexdigest())
(out/"summary.json").write_text(json.dumps(summary,indent=2)+"\n")
print(json.dumps(summary,indent=2))
