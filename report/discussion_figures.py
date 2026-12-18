"""Figures of the Discussion section (v16), plain Springer style.

  .venv/Scripts/python.exe report/discussion_figures.py

D1  review effort: reachable SCA alerts found against alerts reviewed, for three review orders.
D2  cost against F1 of each analysis, per application.
D3  precision and recall of T1 against the number of localized targets.
Reads the v16 dataset, the sliced T1 run, data/sca/alerts/query_alerts.csv, results/*.csv and data/targets_stats_v16.json.
Writes figures/discussion/*.png and results/discussion.json.
"""
import csv
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.lines  # noqa: E402
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
OUT = HERE / "figures/discussion"
OUT.mkdir(parents=True, exist_ok=True)
plt.rcParams.update({"font.family": "Times New Roman", "mathtext.fontset": "stix", "font.size": 10,
                     "axes.linewidth": .7, "axes.spines.top": False, "axes.spines.right": False})
QUERIES = {r["query_id"]: r for r in csv.DictReader(open(REPO / "data/dataset/pyshare-reachability-v16/queries.csv",
                                                        encoding="utf-8"))}
ALERTS = {r["query_id"]: r for r in csv.DictReader(open(REPO / "data/sca/alerts/query_alerts.csv",
                                                        encoding="utf-8"))}
T1 = {}
for path in (REPO / "data/evaluation/eval/slice-2/T1").glob("*.json"):
    T1.update({k: v["verdict"] for k, v in json.loads(path.read_text(encoding="utf-8"))["answers"].items()})
numbers = {}


def save(figure, name):
    figure.savefig(OUT / f"{name}.png", dpi=300, bbox_inches="tight", pad_inches=.03)
    plt.close(figure)
    print("wrote", OUT / f"{name}.png")


# ---------------------------------------------------------------- D1: review effort
RANK = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "LOW": 3}
alerted = [k for k in QUERIES if any(ALERTS[k][t] == "ALERT" for t in ("osv", "pip-audit", "semgrep", "snyk"))]
real = {k: QUERIES[k]["label"] == "REACHABLE" for k in alerted}
total = sum(real.values())


def expected_curve(groups):
    """Expected reachable alerts found after each review, when the groups are reviewed in turn and in random order within."""
    found, curve = 0.0, [0.0]
    for group in groups:
        share = sum(real[k] for k in group) / len(group) if group else 0
        for _ in group:
            found += share
            curve.append(found)
    return np.array(curve)


def by_severity(keys):
    return [[k for k in keys if RANK.get(QUERIES[k]["severity"], 4) == r] for r in range(5)]


path = [k for k in alerted if T1.get(k) == "REACHABLE"]
no_path = [k for k in alerted if T1.get(k) != "REACHABLE"]
orders = {"Random order": expected_curve([alerted]),
          "Severity order": expected_curve(by_severity(alerted)),
          "F-VRA path first, then severity": expected_curve(by_severity(path) + by_severity(no_path))}
x = np.arange(len(alerted) + 1)
figure, ax = plt.subplots(figsize=(5.6, 3.0))
styles = {"Random order": ("0.6", (0, (3, 2))), "Severity order": ("0.45", "-"), "F-VRA path first, then severity": ("black", "-")}
for name, curve in orders.items():
    color, ls = styles[name]
    ax.plot(x, curve / total, color=color, ls=ls, lw=1.2, label=name)
cut = len(path)
ax.axvline(cut, color="black", lw=.5, ls=(0, (1, 2)))
ax.text(cut + 15, .05, f"{cut} alerts with a path", fontsize=8)
for name, curve in orders.items():
    numbers.setdefault("D1", {})[name] = {"found_after_path_alerts": round(float(curve[cut]), 1),
                                          "share": round(float(curve[cut] / total), 3),
                                          "alerts_for_half": int(np.argmax(curve >= total / 2))}
ax.set(xlim=(0, len(alerted)), ylim=(0, 1.02), xlabel="SCA alerts reviewed", ylabel="Reachable alerts found")
ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1, decimals=0))
ax.legend(loc="lower right", frameon=False, fontsize=8)
numbers["D1"]["alerts"], numbers["D1"]["reachable"] = len(alerted), total
save(figure, "d1-review-effort")

# ---------------------------------------------------------------- D2: cost against F1
cost = json.loads((HERE / "results/numbers.json").read_text(encoding="utf-8"))["rq2_cost"]
main = {r["key"]: r for r in csv.DictReader(open(HERE / "results/rq1_main.csv", encoding="utf-8"))}
scope = {(r["config"], r["scope"]): r for r in csv.DictReader(open(HERE / "results/rq2_scope.csv", encoding="utf-8"))}
completed = {r["tool"] + "|" + r["subset"]: r for r in csv.DictReader(open(HERE / "results/rq1_completed.csv", encoding="utf-8"))}
points = [
    ("F-VRA, facts stored", cost["t1_link"]["median"], float(main["T1"]["f1"]), "o", "black"),
    ("F-VRA, from scratch", cost["t1_scratch"]["median"], float(main["T1"]["f1"]), "o", "white"),
    ("F-VRA, whole environment", cost["t1_full_link"]["median"], float(scope[("T1", "whole environment")]["f1"]), "s", "white"),
    ("PyFlow", cost["pyflow"]["median"], float(main["pyflow"]["f1"]), "P", "black"),
    ("PyFlow, completed apps", cost["pyflow_done"]["median"], float(completed["PyFlow|PyFlow completed"]["f1"]), "P", "white"),
    ("PyCG", cost["pycg"]["median"], float(main["pycg"]["f1"]), "v", "black"),
    ("PyCG, completed apps", cost["pycg_done"]["median"], float(completed["PyCG|PyCG completed"]["f1"]), "v", "white"),
    ("JARVIS", cost["jarvis"]["median"], float(main["jarvis"]["f1"]), "D", "black"),
    ("JARVIS, completed apps", cost["jarvis_done"]["median"], float(completed["JARVIS|JARVIS completed"]["f1"]), "D", "white"),
]
figure, ax = plt.subplots(figsize=(5.6, 3.0))
offsets = {"F-VRA, facts stored": (0, 9, "center"), "F-VRA, from scratch": (0, -14, "center"),
           "F-VRA, whole environment": (9, -3, "left"), "PyFlow": (8, -3, "left"), "PyFlow, completed apps": (8, -3, "left"),
           "PyCG": (-8, -3, "right"), "PyCG, completed apps": (-8, -3, "right"),
           "JARVIS": (8, -6, "left"), "JARVIS, completed apps": (-8, 2, "right")}
for name, seconds, f1, marker, face in points:
    ax.scatter(seconds, 100 * f1, marker=marker, s=40, facecolor=face, edgecolor="black", lw=.9, zorder=3)
    dx, dy, ha = offsets[name]
    ax.annotate(name, (seconds, 100 * f1), xytext=(dx, dy), textcoords="offset points", fontsize=8, ha=ha)
ax.plot([cost["t1_link"]["median"], cost["t1_scratch"]["median"]], [100 * float(main["T1"]["f1"])] * 2, color="black", lw=.7)
ax.set_xscale("log")
ax.set(xlim=(.1, 600), ylim=(0, 80), xlabel="Median elapsed seconds per application (log scale)", ylabel="$F_1$ (%)")
numbers["D2"] = [{"name": p[0], "seconds": p[1], "f1": round(100 * p[2], 1)} for p in points]
save(figure, "d2-cost-accuracy")

# ---------------------------------------------------------------- D3: number of localized targets
targets = json.loads((HERE / "data/targets_stats_v16.json").read_text(encoding="utf-8"))
figure, axes = plt.subplots(1, 2, figsize=(6.4, 2.6), sharey=True)
reference = targets["Reference functions"]["rates"]
for ax, (mode, title) in zip(axes, (("Patch hidden", "(a) Patch hidden"), ("Patch present", "(b) Patch present"))):
    ks = [1, 3, 5]
    rates = [targets[f"{mode}, top {k}"]["rates"] for k in ks]
    for index, (label, marker, color) in enumerate((("Precision", "o", "black"), ("Recall", "s", "black"), ("$F_1$", "D", "0.5"))):
        ax.plot(ks, [100 * r[index] for r in rates], marker=marker, color=color, mfc="white" if index == 1 else color,
                mec="black", lw=1, ms=4.5, label=label)
        ax.axhline(100 * reference[index], color=color, lw=.6, ls=(0, (3, 2)))
    ax.set_xticks(ks, [f"top {k}" for k in ks])
    ax.set_title(title, fontsize=9.5)
    ax.set_xlim(.6, 5.4)
axes[0].set_ylabel("Reachability of T1 (%)")
axes[0].set_ylim(30, 100)
handles, labels = axes[0].get_legend_handles_labels()
handles.append(matplotlib.lines.Line2D([], [], color="black", lw=.6, ls=(0, (3, 2))))
labels.append("same measure, reference targets")
figure.legend(handles, labels, loc="upper center", bbox_to_anchor=(.5, -.01), ncol=4, frameon=False, fontsize=8)
numbers["D3"] = {k: targets[k]["rates"] for k in targets if isinstance(targets[k], dict) and "rates" in targets[k]}
save(figure, "d3-target-count")

(HERE / "results/discussion.json").write_text(json.dumps(numbers, indent=1), encoding="utf-8")
print(json.dumps(numbers["D1"], indent=1))
