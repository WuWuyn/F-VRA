"""Figures of the Results section (v16), plain Springer style: black and white, Times, few dashed lines.

  .venv/Scripts/python.exe report/results_figures.py

Reads results/*.csv and results/numbers.json (results_v16.py), data/targets_stats_v16.json (targets_stats.py)
and data/localization_stats.json. Writes figures/results/*.png.
"""
import csv
import json
from collections import Counter
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

HERE = Path(__file__).resolve().parent
RES = HERE / "results"
OUT = HERE / "figures/results"
OUT.mkdir(parents=True, exist_ok=True)
plt.rcParams.update({"font.family": "Times New Roman", "mathtext.fontset": "stix", "font.size": 10,
                     "axes.linewidth": .7, "xtick.major.width": .7, "ytick.major.width": .7,
                     "axes.spines.top": False, "axes.spines.right": False})
N = json.loads((RES / "numbers.json").read_text(encoding="utf-8"))
GRAYS = ["black", "0.35", "0.6", "0.82", "white"]
HATCH = ["", "", "", "////", ""]


def rows(name):
    return list(csv.DictReader(open(RES / f"{name}.csv", encoding="utf-8")))


def save(figure, name):
    figure.savefig(OUT / f"{name}.png", dpi=300, bbox_inches="tight", pad_inches=.03)
    plt.close(figure)
    print("wrote", OUT / f"{name}.png")


# ---------------------------------------------------------------- shared tables
main = {r["key"]: r for r in rows("rq1_main")}
configs = {r["key"]: r for r in rows("rq1_configs")}

# ---------------------------------------------------------------- Fig. R2: outcomes per tool
order = ["sca:osv", "sca:pip-audit", "sca:semgrep", "sca:snyk", "B1", "semgrep", "pycg", "pyflow", "jarvis", "T1"]
names = ["OSV-Scanner", "pip-audit", "Semgrep SC", "Snyk", "Import check", "Semgrep rules", "PyCG", "PyFlow", "JARVIS", "F-VRA (T1)"]
figure, axes = plt.subplots(1, 2, figsize=(6.8, 2.9), sharey=True)
for ax, (title, parts) in zip(axes, (("Reachable queries (480)", [("tp", "found"), ("fn_path", "no path"), ("unk_pos", "no answer")]),
                                    ("Unreachable queries (790)", [("tn", "no path"), ("fp", "reported"), ("unk_neg", "no answer")]))):
    left = np.zeros(len(order))
    for i, (field, label) in enumerate(parts):
        values = []
        for key in order:
            r = main[key]
            if field == "fn_path":
                values.append(int(r["fn"]) - int(r["unk_pos"]))
            elif field == "tn":
                values.append(int(r["tn"]) - int(r["unk_neg"]))
            else:
                values.append(int(r[field]))
        total = 480 if "Reach" in title and "Un" not in title else 790
        share = np.array(values) / total
        ax.barh(range(len(order)), share, left=left, color=["black", "0.6", "white"][i], hatch=["", "", "////"][i],
                edgecolor="black", lw=.5, height=.68, label=label)
        left += share
    ax.set_title(title, fontsize=10)
    ax.set_xlim(0, 1)
    ax.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1, decimals=0))
    ax.legend(loc="upper center", bbox_to_anchor=(.5, -.12), ncol=3, frameon=False, fontsize=8, handlelength=1.2)
axes[0].set_yticks(range(len(order)), names)
axes[0].invert_yaxis()
save(figure, "r2-outcomes")

# ---------------------------------------------------------------- Fig. R3: recall by path length and implicit calls
strata = rows("rq1_strata_recall")
figure, axes = plt.subplots(1, 2, figsize=(6.8, 2.6), sharey=True)
styles = {"T1": ("o", "-", "black", "F-VRA (T1)"), "S1": ("o", "-", "0.55", "S1"), "N": ("s", "-", "0.55", "N"),
          "pyflow": ("P", "-", "black", "PyFlow"), "pycg": ("v", "-", "black", "PyCG"), "B1": ("D", (0, (4, 2)), "black", "Import check")}
for ax, (stratum, xlabel) in zip(axes, (("path length (calls)", "Calls on the reference path"),
                                        ("implicit calls on path", "Implicit calls on the reference path"))):
    chosen = [r for r in strata if r["stratum"] == stratum]
    x = range(len(chosen))
    for key, (marker, ls, color, label) in styles.items():
        face = "white" if key in {"S1", "N"} else color
        ax.plot(x, [float(r[key]) for r in chosen], marker=marker, ls=ls, color=color, mfc=face, mec="black", ms=4.5, lw=.9,
                label=label)
    ax.set_xticks(list(x), [f"{r['value']}\n(n={r['positives']})" for r in chosen], fontsize=8)
    ax.set_xlabel(xlabel)
    ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1, decimals=0))
axes[0].set_ylabel("Recall")
figure.legend(*axes[0].get_legend_handles_labels(), loc="upper center", bbox_to_anchor=(.5, -.14), ncol=6,
              frameon=False, fontsize=8, handlelength=2.2)
save(figure, "r3-recall-by-path")

# ---------------------------------------------------------------- Fig. R4: SCA alerts filtered by F-VRA
triage = [r for r in rows("rq1_triage") if r["policy"] == "keep REACHABLE only" and not r["tool"].startswith("Any")]
figure, ax = plt.subplots(figsize=(6.4, 2.4))
for i, r in enumerate(triage):
    alerts, real, kept, lost = int(r["alerts"]), int(r["reachable_alerts"]), int(r["kept"]), int(r["reachable_dropped"])
    kept_real = real - lost
    parts = [(kept_real, "black", "", "kept, reachable"), (kept - kept_real, "0.6", "", "kept, unreachable"),
             (lost, "white", "////", "filtered, reachable"), (alerts - kept - lost, "white", "", "filtered, unreachable")]
    left = 0
    for value, color, hatch, label in parts:
        ax.barh(i, value, left=left, color=color, hatch=hatch, edgecolor="black", lw=.5, height=.62, label=label if i == 0 else None)
        left += value
    ax.text(alerts + 12, i, f"precision {100 * float(r['precision_before']):.0f}% $\\rightarrow$ {100 * float(r['precision_after']):.0f}%",
            va="center", fontsize=8)
ax.set_yticks(range(len(triage)), [r["tool"].replace(" (dependency)", "") for r in triage])
ax.invert_yaxis()
ax.set_xlabel("SCA alerts (queries)")
ax.set_xlim(0, 1700)
ax.legend(loc="upper center", bbox_to_anchor=(.42, -.28), ncol=4, frameon=False, fontsize=8, handlelength=1.2)
save(figure, "r4-sca-triage")

# ---------------------------------------------------------------- Fig. R5: ablation
ablation = [r for r in rows("rq1_ablation") if r["variant"] != "C1"]
names = {"A-names": "Value inference (names only)", "A-callback": "Callbacks and decorators", "A-params": "Arguments to parameters",
         "A-cross": "Arguments across packages", "A-framework": "Framework rules", "A-declared": "Declared parameter types",
         "C1": "Context sensitivity added (C1)"}
ablation.sort(key=lambda r: -float(r["gain_of_T1"]))
figure, ax = plt.subplots(figsize=(5.6, 2.5))
for i, r in enumerate(ablation):
    gain = float(r["gain_of_T1"])
    ax.barh(i, 100 * gain, height=.55, color="0.35", edgecolor="black", lw=.5)
    ax.text(max(100 * gain, 0) + .8, i, f"{100 * gain:+.1f}  (TP {-int(r['delta_tp']):+d}, FP {-int(r['delta_fp']):+d})", va="center", fontsize=8)
ax.axvline(0, color="black", lw=.6)
ax.set_yticks(range(len(ablation)), [names[r["variant"]] for r in ablation], fontsize=9)
ax.invert_yaxis()
ax.set_xlabel("$F_1$ lost when the part is removed (points)")
ax.set_xlim(-3, 58)
save(figure, "r5-ablation")

# ---------------------------------------------------------------- Fig. R6: why T1 misses reachable queries
misses = N["t1_misses"]
labels = {"reference path leaves the analysed slice": "Path leaves the analysed scope",
          "breaks in package code, implicit call": "Package code, implicit call",
          "breaks in package code, explicit call": "Package code, explicit call",
          "breaks in application code, explicit call": "Application code, explicit call",
          "breaks in application code, implicit call": "Application code, implicit call"}
figure, ax = plt.subplots(figsize=(5.2, 1.9))
for i, (name, value) in enumerate(misses):
    ax.barh(i, value, color="0.35" if "implicit" in name else ("white" if "slice" in name else "black"),
            hatch="////" if "slice" in name else "", edgecolor="black", lw=.5, height=.62)
    ax.text(value + 1.5, i, f"{value} ({100 * value / sum(v for _, v in misses):.0f}%)", va="center", fontsize=8)
ax.set_yticks(range(len(misses)), [labels.get(n, n) for n, _ in misses], fontsize=9)
ax.invert_yaxis()
ax.set_xlabel("Reachable queries T1 misses (242)")
ax.set_xlim(0, 105)
save(figure, "r6-misses")

# ---------------------------------------------------------------- Fig. R7: time per repository
cost = rows("rq2_cost_repos")
figure, ax = plt.subplots(figsize=(5.6, 2.6))
series = [("t1_link", "F-VRA linking (facts stored)", "-", "black"), ("t1_scratch", "F-VRA from scratch", (0, (4, 2)), "black"),
          ("pyflow", "PyFlow", "-", "0.55"), ("pycg", "PyCG", "-", "0.75"), ("jarvis", "JARVIS", (0, (1, 1.5)), "black")]
for key, label, ls, color in series:
    values = np.sort([float(r[key]) for r in cost if r[key] not in ("", "None")])
    ax.step(np.maximum(values, .01), np.arange(1, len(values) + 1) / len(values), where="post", ls=ls, color=color, lw=1.1, label=label)
ax.set_xscale("log")
ax.set_xlabel("Elapsed seconds per repository (log scale)")
ax.set_ylabel("Repositories")
ax.yaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1, decimals=0))
ax.legend(loc="upper left", frameon=False, fontsize=8)
save(figure, "r7-cost")

# ---------------------------------------------------------------- Fig. R8: localization and its downstream effect
loc = json.loads((HERE / "data/localization_stats.json").read_text(encoding="utf-8"))
targets = json.loads((HERE / "data/targets_stats_v16.json").read_text(encoding="utf-8"))
figure, axes = plt.subplots(1, 2, figsize=(7.2, 2.6), gridspec_kw={"width_ratios": [1, 1.25], "wspace": .55})
ax = axes[0]
modes = [("P_DUAL_PRESENT", "Patch\npresent"), ("P_DUAL_HIDDEN", "Patch\nhidden")]
parts = [("1", "rank 1", "black", ""), ("2-5", "rank 2-5", "0.35", ""), ("6-20", "rank 6-20", "0.7", ""),
         ("dropped", "in pool, below 20", "white", "////"), ("absent", "not in pool", "white", "")]
for i, (mode, label) in enumerate(modes):
    where = loc[f"where/{mode}"]
    total, left = sum(where.values()), 0
    for key, name, color, hatch in parts:
        share = where.get(key, 0) / total
        ax.barh(i, share, left=left, color=color, hatch=hatch, edgecolor="black", lw=.5, height=.6, label=name if i == 0 else None)
        left += share
ax.set_yticks(range(len(modes)), [m[1] for m in modes])
ax.invert_yaxis()
ax.xaxis.set_major_formatter(matplotlib.ticker.PercentFormatter(1, decimals=0))
ax.set_xlabel("Cases (best-ranked reference function)")
ax.legend(loc="upper center", bbox_to_anchor=(.45, -.26), ncol=3, frameon=False, fontsize=7.5, handlelength=1.1)
ax.set_title("(a) Where the vulnerable function ends", fontsize=9.5)
ax = axes[1]
choices = [("Reference functions", "Reference"), ("Changed by the fix", "Changed by fix"),
           ("Patch present, top 1", "Present@1"), ("Patch present, top 3", "Present@3"), ("Patch present, top 5", "Present@5"),
           ("Patch hidden, top 1", "Hidden@1"), ("Patch hidden, top 3", "Hidden@3"), ("Patch hidden, top 5", "Hidden@5")]
for i, (key, label) in enumerate(choices):
    p, r, f = targets[key]["rates"]
    ax.scatter(100 * f, i, color="black" if i else "white", edgecolor="black", s=24, zorder=3)
    ax.text(100 * f + 1.2, i, f"P {100 * p:.0f}  R {100 * r:.0f}", va="center", fontsize=7.5)
ax.axvline(100 * targets["Reference functions"]["rates"][2], color="black", lw=.6, ls=(0, (3, 2)))
ax.set_yticks(range(len(choices)), [c[1] for c in choices], fontsize=8.5)
ax.invert_yaxis()
ax.set_xlabel("Reachability $F_1$ of T1 (%)")
ax.set_xlim(50, 80)
ax.set_title("(b) Reachability with each choice of targets", fontsize=9.5)
save(figure, "r8-localization")


# ---------------------------------------------------------------- helpers for flow and part-of-whole figures
from matplotlib.patches import PathPatch, Rectangle  # noqa: E402
from matplotlib.path import Path as MPath  # noqa: E402


def sankey(ax, columns, flows, xs, gap=.035, width=.014, labels=None):
    """columns: lists of (node, value); flows: (source, target, value, gray). Nodes are drawn top-down in list order."""
    biggest = max(sum(v for _, v in c) for c in columns)
    most = max(len(c) for c in columns)
    scale = (1 - gap * (most - 1)) / biggest
    nodes = {}
    for x, column in zip(xs, columns):
        height = sum(v for _, v in column) * scale + gap * (len(column) - 1)
        top = 1 - (1 - height) / 2
        for name, value in column:
            nodes[name] = {"x": x, "top": top, "bottom": top - value * scale, "out": top, "in": top, "value": value}
            ax.add_patch(Rectangle((x, top - value * scale), width, value * scale, color="black", lw=0))
            top -= value * scale + gap
    for source, target, value, gray in flows:
        s, t, h = nodes[source], nodes[target], value * scale
        x0, x1 = s["x"] + width, t["x"]
        mid = (x0 + x1) / 2
        verts = [(x0, s["out"]), (mid, s["out"]), (mid, t["in"]), (x1, t["in"]), (x1, t["in"] - h),
                 (mid, t["in"] - h), (mid, s["out"] - h), (x0, s["out"] - h), (x0, s["out"])]
        codes = [MPath.MOVETO, MPath.CURVE4, MPath.CURVE4, MPath.CURVE4, MPath.LINETO,
                 MPath.CURVE4, MPath.CURVE4, MPath.CURVE4, MPath.CLOSEPOLY]
        ax.add_patch(PathPatch(MPath(verts, codes), facecolor=gray, edgecolor="white", lw=.4, zorder=1))
        s["out"] -= h
        t["in"] -= h
    for name, node in nodes.items():
        text = (labels or {}).get(name, name)
        middle = (node["top"] + node["bottom"]) / 2
        last = node["x"] == xs[-1]
        first = node["x"] == xs[0]
        ax.text(node["x"] + (width + .008 if not first else -.008), middle, f"{text} ({node['value']:,})",
                ha="left" if not first else "right", va="center", fontsize=8,
                bbox=None if last or first else {"facecolor": "white", "edgecolor": "none", "pad": .6, "alpha": .85})
    ax.set(xlim=(xs[0] - .02, xs[-1] + .02), ylim=(-.02, 1.02))
    ax.axis("off")


# ---------------------------------------------------------------- Fig. R9: every query, from SCA alert to F-VRA's decision
overlap = N["overlap"]
alerts = next(r for r in rows("rq1_triage") if r["tool"] == "Any SCA tool" and r["policy"] == "keep REACHABLE only")
t1 = main["T1"]
POS, ALL = overlap["positives"], int(t1["queries"])
NEG = ALL - POS
a_real = int(alerts["reachable_alerts"])
a_all = int(alerts["alerts"])
tp, fp = int(t1["tp"]), int(t1["fp"])
both = overlap["both_T1_pyflow"]
short = {"reference path leaves the analysed slice": "missed: path leaves scope",
         "breaks in package code, implicit call": "missed: package, implicit call",
         "breaks in application code, explicit call": "missed: application, explicit call",
         "breaks in package code, explicit call": "missed: package, explicit call",
         "breaks in application code, implicit call": "missed: application, implicit call"}
causes = [(short[k], v) for k, v in N["t1_misses"]]
assert sum(v for _, v in causes) == POS - tp
figure, ax = plt.subplots(figsize=(7.2, 4.4))
sankey(ax, [[("alert", a_all), ("no alert", ALL - a_all)],
            [("reachable", POS), ("unreachable", NEG)],
            [("path", tp + fp), ("no path", ALL - tp - fp)],
            [("also PyFlow", both), ("only F-VRA", tp - both), ("false path", fp)] + causes + [("correct no path", NEG - fp)]],
       [("alert", "reachable", a_real, "0.45"), ("alert", "unreachable", a_all - a_real, "0.82"),
        ("no alert", "reachable", POS - a_real, "0.45"), ("no alert", "unreachable", NEG - (a_all - a_real), "0.82"),
        ("reachable", "path", tp, "0.25"), ("reachable", "no path", POS - tp, "0.6"),
        ("unreachable", "path", fp, "0.25"), ("unreachable", "no path", NEG - fp, "0.85"),
        ("path", "also PyFlow", both, "0.4"), ("path", "only F-VRA", tp - both, "0.25"), ("path", "false path", fp, "0.6")]
       + [("no path", name, value, "0.5" if "implicit" in name else "0.72") for name, value in causes]
       + [("no path", "correct no path", NEG - fp, "0.88")],
       xs=[.1, .37, .62, .8], gap=.018,
       labels={"alert": "SCA alert", "no alert": "no alert", "reachable": "Reachable", "unreachable": "Unreachable",
               "path": "Path found", "no path": "No path", "also PyFlow": "true path, also PyFlow",
               "only F-VRA": "true path, not PyFlow", "false path": "false path", "correct no path": "correctly no path"})
for x, title in ((.1, "Any SCA tool"), (.37, "Label"), (.62, "F-VRA (T1)"), (.8, "Detail")):
    ax.text(x + .007, 1.06, title, ha="center", fontsize=9, style="italic")
save(figure, "r9-sankey")

# ---------------------------------------------------------------- Fig. R11: what each configuration reports
order = ["S0", "N", "S2-5", "S4-5", "S1", "S3-5", "T1", "T3-3"]
tags = {"S0": "S0  graphs", "N": "N  graphs + name tail", "S2-5": "S2-5  graphs + guess", "S4-5": "S4-5  graphs + guess (all)",
        "S1": "S1  values + graphs", "S3-5": "S3-5  values + graphs + guess", "T1": "T1  values (F-VRA)", "T3-3": "T3-3  values + guess"}
figure, ax = plt.subplots(figsize=(6.2, 2.7))
for i, key in enumerate(order):
    r = configs[key]
    tp, fp = int(r["tp"]), int(r["fp"])
    ax.barh(i, tp, color="black", height=.64, edgecolor="black", lw=.5, label="true path" if i == 0 else None)
    ax.barh(i, fp, left=tp, color="0.65", height=.64, edgecolor="black", lw=.5, label="false path" if i == 0 else None)
    ax.text(tp + fp + 6, i, f"P {100 * float(r['precision']):.0f}%  F$_1$ {100 * float(r['f1']):.1f}", va="center", fontsize=8)
ax.axvline(480, color="black", lw=.6, ls=(0, (3, 2)))
ax.text(476, -.75, "480 reachable", fontsize=7.5, ha="right", va="center")
ax.set_yticks(range(len(order)), [tags[k] for k in order], fontsize=8.5)
ax.invert_yaxis()
ax.set_xlim(0, 560)
ax.set_xlabel("Queries reported reachable")
ax.legend(loc="center right", bbox_to_anchor=(1.0, .2), frameon=False, fontsize=8)
save(figure, "r11-config-composition")

# ---------------------------------------------------------------- Fig. R12: three part-of-whole views


def donut(ax, parts, title, total_label):
    shades = ["black", "0.35", "0.6", "0.82", "white", "white"]
    hatches = ["", "", "", "", "////", ""]
    wedges, _ = ax.pie([v for _, v in parts], colors=shades[:len(parts)], startangle=90, counterclock=False,
                       wedgeprops={"width": .36, "edgecolor": "black", "linewidth": .5})
    for wedge, hatch in zip(wedges, hatches):
        wedge.set_hatch(hatch)
    total = sum(v for _, v in parts)
    ax.text(0, 0, total_label, ha="center", va="center", fontsize=8.5)
    ax.set_title(title, fontsize=9.5, pad=4)
    ax.legend(wedges, [f"{n}  {v} ({100 * v / total:.0f}%)" for n, v in parts], loc="upper center",
              bbox_to_anchor=(.5, .02), frameon=False, fontsize=7.5, handlelength=1.1)


def fold(pairs, keep):
    pairs = sorted(pairs, key=lambda p: -p[1])
    head, rest = pairs[:keep], sum(v for _, v in pairs[keep:])
    return head + ([("other", rest)] if rest else [])


steps = fold([(k, v) for k, v in N["t1_witnesses"]["edge_kinds"]], 4)
fps = fold([(k, v) for k, v in N["t1_false_positives"]["packages"]], 3)
mech = Counter()
for kind, name, value in N["t1_miss_mechanisms"]:
    if kind == "implicit":
        mech[{"middleware / ASGI app chain": "middleware chain", "registry or lookup table": "registry lookup",
              "callback, thread or scheduler": "callback / thread", "async protocol (__await__, __aenter__)": "async protocol"}
             .get(name, "other")] += value
mech = sorted(mech.items(), key=lambda p: (p[0] == "other", -p[1]))
figure, axes = plt.subplots(1, 3, figsize=(7.0, 3.1))
donut(axes[0], steps, "(a) Steps of the witness\npaths of T1", f"{sum(v for _, v in steps):,}\nsteps")
donut(axes[1], mech, "(b) Implicit calls where T1\nloses the path", f"{sum(v for _, v in mech)}\nqueries")
donut(axes[2], fps, "(c) False positives of T1\nby package", f"{sum(v for _, v in fps)}\nqueries")
figure.subplots_adjust(wspace=.35)
save(figure, "r12-donuts")

# ---------------------------------------------------------------- Fig. R13: F1 by package and by framework
extra = json.loads((RES / "extra.json").read_text(encoding="utf-8"))
tools = [("T1", "F-VRA (T1)", "o", "black"), ("B1", "Import check", "D", "white"),
         ("sca:any", "Any SCA tool", "^", "white"), ("pyflow", "PyFlow", "s", "0.55")]
panels = [("(a) By vulnerable package", extra["by_package"],
           [("authlib", "authlib"), ("aiohttp", "aiohttp"), ("django", "django"), ("pyjwt", "pyjwt"),
            ("python-multipart", "python-multipart"), ("other", "other packages")]),
          ("(b) By application framework", extra["by_framework"],
           [("flask", "Flask"), ("fastapi", "FastAPI"), ("django", "Django"), ("mcp", "MCP server"), ("other", "other")])]
figure, axes = plt.subplots(1, 2, figsize=(7.2, 2.9), sharex=True)
for ax, (title, data, groups) in zip(axes, panels):
    for i, (key, label) in enumerate(groups):
        values = [data[key][t]["f1"] for t, *_ in tools]
        ax.plot([min(values), max(values)], [i, i], color="0.8", lw=.8, zorder=1)
        for (t, name, marker, face), v in zip(tools, values):
            ax.scatter(v, i, marker=marker, s=26 if t == "T1" else 22, facecolor=face, edgecolor="black", lw=.6, zorder=3,
                       label=name if i == 0 else None)
    ax.set_yticks(range(len(groups)), [f"{label} ({data[key]['T1']['reach']})" for key, label in groups], fontsize=8.5)
    ax.invert_yaxis()
    ax.set_xlim(-2, 100)
    ax.set_xlabel("$F_1$ (%)")
    ax.set_title(title, fontsize=9.5)
    ax.grid(axis="x", color="0.9", lw=.5)
    ax.set_axisbelow(True)
axes[0].legend(loc="upper center", bbox_to_anchor=(1.12, -.2), ncol=4, frameon=False, fontsize=8.5, handletextpad=.3)
figure.subplots_adjust(wspace=.62)
save(figure, "r13-groups")
