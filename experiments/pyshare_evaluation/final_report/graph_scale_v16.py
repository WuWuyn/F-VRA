"""How large the search of one query is: the whole environment against what the query asks about.

Reads data/graph_stats_v16.csv (graph_stats_v16.py), the v16 queries and the stored per-package graphs.
Writes figures/dataset/g1-scale.png, data/graph_scale_v16.json and data/graph_table_v16.md (the one table).
"""
import csv
import gzip
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
STORE = REPO / "artifacts/pipeline_runs/pyshare-build/63fca8065776"
DATASET = REPO / "artifacts/datasets/pyshare-reachability-v16"
plt.rcParams.update({"font.family": "Times New Roman", "mathtext.fontset": "stix", "font.size": 10,
                     "axes.linewidth": .7, "xtick.major.width": .7, "ytick.major.width": .7,
                     "axes.spines.top": False, "axes.spines.right": False})

apps = {row["repo"]: row for row in csv.DictReader((HERE / "data/graph_stats_v16.csv").open(encoding="utf-8"))}
queries = list(csv.DictReader((DATASET / "queries.csv").open(encoding="utf-8")))

sizes = {}


def package_nodes(sha: str):
    """Functions of one installed wheel: the nodes of the graphs of all its import roots."""
    if sha not in sizes:
        ledger = STORE / "wheels" / f"{sha}.json"
        total = None
        if ledger.is_file():
            for root in json.loads(ledger.read_text(encoding="utf-8")).get("roots", {}).values():
                path = STORE / "graphs" / f"{root['key']}.json.gz"
                if path.is_file():
                    with gzip.open(path, "rt", encoding="utf-8") as stream:
                        total = (total or 0) + len(json.load(stream)["nodes"])
        sizes[sha] = total
    return sizes[sha]


per_query = []
for row in queries:
    app = apps[row["repo"]]
    per_query.append({
        "environment": float(app["nodes"]), "application": float(app["app_nodes"]),
        "vulnerable_package": package_nodes(row["artifact_sha256"]),
        "entry_points": float(app["entry_points"]), "targets": float(row["vf_count"]),
        "path": float(row["path_calls"]) if row["label"] == "REACHABLE" and row["path_calls"] else None,
    })
missing = sum(item["vulnerable_package"] is None for item in per_query)

LEVELS = [("Functions in the whole environment", "environment"),
          ("Functions in the vulnerable package", "vulnerable_package"),
          ("Functions in the application", "application"),
          ("Entry points", "entry_points"),
          ("Calls on a witness path (reachable)", "path"),
          ("Vulnerable functions of the query", "targets")]
stats = {}
for label, key in LEVELS:
    values = np.array([item[key] for item in per_query if item[key] is not None])
    stats[key] = {"median": float(np.median(values)), "p25": float(np.percentile(values, 25)),
                  "p75": float(np.percentile(values, 75)), "n": int(len(values))}
share = np.array([item["application"] / item["environment"] for item in per_query])
needle = np.array([item["targets"] / item["environment"] for item in per_query])
stats["application_share_median"] = float(np.median(share))
stats["target_share_median"] = float(np.median(needle))
stats["vulnerable_package_missing"] = missing
(HERE / "data/graph_scale_v16.json").write_text(json.dumps(stats, indent=1), encoding="utf-8")

figure, ax = plt.subplots(figsize=(6.2, 2.6))
for i, (label, key) in enumerate(LEVELS):
    s = stats[key]
    ax.barh(i, s["median"], color="0.75" if i < 3 else "0.45", edgecolor="black", lw=.5, height=.62)
    ax.plot([s["p25"], s["p75"]], [i, i], color="black", lw=.8)
    ax.text(max(s["p75"], s["median"]) * 1.35, i, f"{s['median']:,.0f}", va="center", fontsize=8.5)
ax.set_yticks(range(len(LEVELS)), [label for label, _ in LEVELS], fontsize=8.5)
ax.invert_yaxis()
ax.set_xscale("log")
ax.set_xlim(.8, 1e6)
ax.set_xlabel("Count per query (median; line: middle half of the queries)")
save = HERE / "figures/dataset/g1-scale.png"
figure.savefig(save, dpi=300, bbox_inches="tight", pad_inches=.03)
print("wrote", save)
print(json.dumps(stats, indent=1))

# ---------------------------------------------------------------- the one table
ROWS = list(apps.values())


def column(name):
    return np.array([float(row[name]) for row in ROWS])


def fmt(value):
    return f"{value:,.0f}" if value >= 10 else f"{value:,.1f}".rstrip("0").rstrip(".")


MEASURES = [("Installed packages", "installed_packages"), ("Entry points", "entry_points"),
            ("Functions (nodes), application", "app_nodes"), ("Calls (edges), application", "app_edges"),
            ("Functions (nodes), whole environment", "nodes"), ("Calls (edges), whole environment", "edges"),
            ("Unresolved call sites", "unresolved_calls"), ("CVEs (queries)", "cves"),
            ("Reachable queries", "reachable")]
lines = ["| Per application | Median | Mean | P90 | Max | Total |", "|---|---:|---:|---:|---:|---:|"]
for label, name in MEASURES:
    v = column(name)
    lines.append(f"| {label} | {fmt(np.median(v))} | {fmt(v.mean())} | {fmt(np.percentile(v, 90))} | "
                 f"{fmt(v.max())} | {fmt(v.sum())} |")
(HERE / "data/graph_table_v16.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print("\n".join(lines))
