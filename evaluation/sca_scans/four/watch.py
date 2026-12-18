"""Write a local report as each scanner checkpoints, then seal the completed run."""
import time
from compare import ROOT, main, read_json
from report import render, receipt


def statuses(folder):
    return list((ROOT/folder).glob("*.status.json"))


last_total = -100
while True:
    snyk = statuses("snyk")
    semgrep = statuses("semgrep")
    retries = statuses("snyk-retry")
    sem_retries = {p.name for p in statuses("semgrep-retry")}
    total = len(snyk)+len(semgrep)+len(retries)+len(sem_retries)
    done = len(snyk)==len(semgrep)==len(retries)==376
    if done:
        done = all(read_json(p)["exitcode"] in (0,1) or p.name in sem_retries for p in semgrep)
    if total-last_total>=20 or done:
        main(partial=not done)
        render(read_json(ROOT/"summary.json"))
        if done:
            receipt()
            break
        last_total = total
    time.sleep(40)
