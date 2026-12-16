"""Finish the v16 runs on the sliced packages; every step resumes from its stored results."""
import os, subprocess, sys
from pathlib import Path
here = Path(__file__).parent
repo = here.parents[2]
env = os.environ | {"PYSHARE_DATASET": "v16", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}
def start(log, script, *args):
    return subprocess.Popen([sys.executable, str(repo / "tools" / script), *args], cwd=repo, env=env,
                            stdout=(here / "logs" / log).open("w"), stderr=subprocess.STDOUT)
runs = [start("eval-slice-2c.log", "pyshare_eval.py", "run", "--set", "eval", "--slice", "--tag", "slice-2", "--jobs", "3",
              "--configs", "T1,B1,S0,S1,S2:5,S3:5,N,T3:3"),
        start("pyflow-c.log", "pyshare_baselines.py", "pyflow", "--jobs", "3"),
        start("pycg-c.log", "pyshare_baselines.py", "pycg", "--jobs", "6")]
(here / "logs/slice-finished.txt").write_text(str([run.wait() for run in runs]))
