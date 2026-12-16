"""What sharing package facts between applications saves, against analysing each application on its own (v15).

  $env:PYSHARE_DATASET = "v15"; python experiments/pyshare_evaluation/final_report/sharing.py

T1 links on demand from syntax facts, so its build cost is the time to write the facts of each wheel and
application (facts_seconds.json, from tools/pyshare_facts_cost.py), not the time of the wheels step.
Linking and querying an application is taken from stats/cost_repos.csv. Writes data/sharing.json.
"""
from collections import Counter
import csv
import json
from pathlib import Path
import random
import statistics
import sys

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "tools"))
import build_reachability as build  # noqa: E402
import pyshare_eval as ev  # noqa: E402

store = build.RUNS / "pyshare-build" / build.engine_id()
facts = json.loads((store / "facts_seconds.json").read_text(encoding="utf-8"))
links = {row["repo"]: float(row["t1_link"]) for row in csv.DictReader((HERE.parent / "stats/cost_repos.csv").open(encoding="utf-8-sig"))}
others = {key: sorted(float(row[key]) for row in csv.DictReader((HERE.parent / "stats/cost_repos.csv").open(encoding="utf-8-sig")))
          for key in ("pyflow", "pycg")}


def share(values, part):
    values = sorted(values)
    return values[min(len(values) - 1, int(part * len(values)))]


result = {"facts_same": {kind: [sum(row.get("same", 0) for key, row in facts.items() if key.startswith("app:") == (kind == "app")),
                                 sum(row.get("compared", 0) for key, row in facts.items() if key.startswith("app:") == (kind == "app"))]
                          for kind in ("package", "app")},
          "facts_failed": sum("error" in row for row in facts.values())}
full = {}
for case in ev.cases("eval", store, only_slice=False, merged=False).values():
    project = build.read_json(case["project"])
    full[project["repo"]] = project
sliced = json.loads((build.RUNS / "evaluation-v15-20261214/slice.json").read_text(encoding="utf-8"))
for name in ("all installed", "slice"):
    apps = full if name == "all installed" else {repo: {**project, "wheels": sliced[repo]} for repo, project in full.items()}
    assert len(apps) == 350
    missing = {sha for project in apps.values() for sha in project["wheels"] if "seconds" not in facts.get(sha, {})}
    missing |= {project["application"] for project in apps.values() if "seconds" not in facts.get("app:" + project["application"], {})}
    uses = Counter(sha for project in apps.values() for sha in project["wheels"])
    alone = {}
    for repo, project in apps.items():
        own = facts["app:" + project["application"]]["seconds"] + links[repo]
        alone[repo] = (sum(facts[sha]["seconds"] for sha in project["wheels"]), own)
    packages_once = sum(facts[sha]["seconds"] for sha in uses)
    order = sorted(apps)
    random.Random(15).shuffle(order)
    seen, shared_curve, alone_curve, shared_sum, alone_sum = set(), [], [], 0.0, 0.0
    for repo in order:
        wheels, own = alone[repo]
        alone_sum += wheels + own
        shared_sum += own + sum(facts[sha]["seconds"] for sha in apps[repo]["wheels"] if sha not in seen)
        seen |= set(apps[repo]["wheels"])
        alone_curve.append(round(alone_sum, 1))
        shared_curve.append(round(shared_sum, 1))
    times = sorted(wheels + own for wheels, own in alone.values())
    result[name] = {
        "applications": len(apps), "references": sum(uses.values()), "distinct": len(uses),
        "used_by_two_or_more": sum(count > 1 for count in uses.values()), "most_used": uses.most_common(1)[0][1],
        "packages_per_app_median": statistics.median(len(project["wheels"]) for project in apps.values()),
        "missing_timings": len(missing),
        "hours_packages_once": packages_once / 3600, "hours_packages_per_app": sum(w for w, _o in alone.values()) / 3600,
        "hours_application_facts": sum(facts["app:" + p["application"]]["seconds"] for p in apps.values()) / 3600,
        "hours_link": sum(links[repo] for repo in apps) / 3600,
        "hours_shared": shared_sum / 3600, "hours_alone": alone_sum / 3600,
        "scratch_median": statistics.median(times), "scratch_p95": share(times, .95), "scratch_max": times[-1],
        "scratch_seconds": times, "shared_curve": shared_curve, "alone_curve": alone_curve,
    }
for key, values in others.items():
    result[key] = {"median": statistics.median(values), "p95": share(values, .95), "hours": sum(values) / 3600, "seconds": values}
(HERE / "data/sharing.json").write_text(json.dumps(result), encoding="utf-8")
for name in ("all installed", "slice"):
    print(name, {k: (round(v, 3) if isinstance(v, float) else v) for k, v in result[name].items() if not isinstance(v, list)})
print({k: result[k] for k in ("facts_same", "facts_failed")})
for key in others:
    print(key, {k: round(v, 1) for k, v in result[key].items() if k != "seconds"})
