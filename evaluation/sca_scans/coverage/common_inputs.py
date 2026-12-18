"""One CycloneDX inventory and a version-preserving requirements view per snapshot."""
from collections import defaultdict
import hashlib,json
from pathlib import Path
from urllib.parse import quote

import sys; sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src")); from pyshare.paths import SCA_COVERAGE as out  # the scan folder in data/
old=out.parent/"projects"
cohort=json.loads((old/"cohort.json").read_bytes())
pins={r["repo_id"]:{tuple(pin) for pin in r["pins"]} for r in json.loads((old/"python-inputs.json").read_bytes())}
for r in json.loads((out/"mirror-verification.json").read_bytes()):
    if r["match"]:
        pins[r["repo_id"]].add((r["name"],r["version"]))
manifest=[]
for index,row in enumerate(cohort):
    rid=row["repo_id"]
    packages=sorted(pins[rid])
    assert packages
    group=f"{index//12:03}"
    folder=out/"common"/group/("r"+rid)
    counts=defaultdict(int)
    layers=defaultdict(list)
    components=[]
    for name,version in packages:
        layers[counts[name]].append(f"{name}=={version}")
        counts[name]+=1
        purl="pkg:pypi/"+quote(name,safe="")+"@"+quote(version,safe="")
        components.append({"type":"library","name":name,"version":version,"purl":purl,"bom-ref":purl})
    for i,lines in layers.items():
        part=folder/f"v{i:03}"
        part.mkdir(parents=True,exist_ok=True)
        (part/"requirements.txt").write_bytes(("\n".join(lines)+"\n").encode())
    sbom=out/"sbom"/(rid+".cdx.json")
    sbom.parent.mkdir(exist_ok=True)
    sbom.write_bytes(json.dumps({"bomFormat":"CycloneDX","specVersion":"1.4","version":1,
                                "components":components},separators=(",",":")).encode())
    manifest.append(dict(repo_id=rid,commit=row["commit_sha"],group=group,pins=len(packages),layers=len(layers),
                         sbom_sha256=hashlib.sha256(sbom.read_bytes()).hexdigest()))
assert len(manifest)==376
(out/"manifest.json").write_text(json.dumps(manifest,indent=2))
print("repos",len(manifest),"versioned components",sum(r["pins"] for r in manifest),"input files",sum(r["layers"] for r in manifest))
