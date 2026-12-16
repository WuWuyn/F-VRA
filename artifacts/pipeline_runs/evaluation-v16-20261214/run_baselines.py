"""Finish the v16 runs on the sliced packages; every step resumes from its stored results."""
import os, subprocess, sys
from pathlib import Path
here = Path(__file__).parent
repo = here.parents[2]
env = os.environ | {"PYSHARE_DATASET": "v16", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}
def start(log, script, *args):
    return subprocess.Popen([sys.executable, str(repo / "tools" / script), *args], cwd=repo, env=env,
                            stdout=(here / "logs" / log).open("w"), stderr=subprocess.STDOUT)
runs = [start("pyflow-d.log", "pyshare_baselines.py", "pyflow", "--jobs", "3"),
        start("pycg-d.log", "pyshare_baselines.py", "pycg", "--jobs", "6")]
(here / "logs/slice-finished.txt").write_text(str([run.wait() for run in runs]))
