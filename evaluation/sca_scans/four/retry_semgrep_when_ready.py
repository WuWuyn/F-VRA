"""Re-run incomplete Semgrep scans once two parallel scan slots are available."""
import json
import os
from pathlib import Path
import subprocess
import time

import yaml

import sys; sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src")); from pyshare.paths import SCA_FOUR as out  # the scan folder in data/
cohort = json.loads((out/"cohort.json").read_bytes())
tail = {r["repo_id"] for r in cohort[285:]}
while True:
    first = {r["repo_id"]:r for r in (json.loads(p.read_bytes()) for p in (out/"semgrep").glob("*.status.json"))}
    failed = {rid for rid,r in first.items() if r["exitcode"] not in (0,1)}
    pending = [rid for rid in failed if not (out/"semgrep-retry"/(rid+".status.json")).exists()]
    if not pending and len(first)==len(cohort):
        break
    if pending and (tail <= first.keys() or len(first)==len(cohort)):
        token = yaml.safe_load((Path.home()/".semgrep/settings.yml").read_text())["api_token"]
        subprocess.run(["docker","run","--rm","--memory=5g","-e","SEMGREP_APP_TOKEN",
                        "-e","SCAN_OUTPUT=semgrep-retry","-e","SCAN_RETRY_ONLY=1","-e","SCAN_TIMEOUT=1800",
                        "-e","SCAN_ENGINE_JOBS=3","-e","SCAN_WORKERS=1",
                        "--mount",f"type=bind,source={out},target=/runfiles",
                        "--mount","type=volume,source=fvra-four-v15-src-20261213,target=/sources,readonly",
                        "--entrypoint","python","semgrep/semgrep:1.168.0","/runfiles/sem_local.py"],
                       env=os.environ|{"SEMGREP_APP_TOKEN":token},check=True)
    else:
        time.sleep(40)
