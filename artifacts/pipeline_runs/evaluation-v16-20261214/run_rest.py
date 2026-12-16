"""Finish v16: the last PyFlow repositories, then configurations that had only run on v15. Resumes."""
import os, subprocess, sys
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
here = Path(__file__).parent
repo = here.parents[2]
env = os.environ | {"PYSHARE_DATASET": "v16", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1"}
def finish(log, script, *args):
    """Something on this machine ends long runs without an error, so start a step again until it ends by itself."""
    for attempt in range(40):
        with (here / "logs" / log).open("a") as out:
            print(f"-- attempt {attempt + 1}", file=out, flush=True)
            code = subprocess.run([sys.executable, str(repo / "tools" / script), *args], cwd=repo, env=env,
                                  stdout=out, stderr=subprocess.STDOUT).returncode
            print(f"-- exit code {code}", file=out, flush=True)
        if not code:
            break
    return code
ev = ("pyshare_eval.py", "run", "--set", "eval", "--slice", "--jobs", "3")
def evaluate():
    return [finish(log, *ev, *args) for log, *args in (
        ("s4.log", "--tag", "slice-2", "--configs", "S4:5"),
        ("ablation.log", "--tag", "ablation", "--configs", "A-names,A-params,A-cross,A-callback,A-declared,A-framework"),
        ("context.log", "--tag", "context", "--seconds", "600", "--configs", "C1:16"))]
with ThreadPoolExecutor(2) as pool:
    flow = pool.submit(finish, "pyflow-e.log", "pyshare_baselines.py", "pyflow", "--jobs", "2")
    codes = evaluate() + [flow.result()]
(here / "logs/rest-finished.txt").write_text(str(codes))
