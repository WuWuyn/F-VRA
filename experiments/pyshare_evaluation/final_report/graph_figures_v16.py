"""Structure of the v16 applications: graph size, installed packages and CVEs per application.

Reads data/graph_stats_v16.csv (graph_stats_v16.py). Writes figures/dataset/g1-graph-size.png,
figures/dataset/g2-cves.png and data/graph_tables_v16.md.
"""
import csv
from collections import defaultdict
from pathlib import Path
import statistics

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from scipy.stats import spearmanr  # noqa: E402

HERE = Path(__file__).resolve().parent
OUT = HERE / "figures/dataset"
OUT.mkdir(parents=True, exist_ok=True)
plt.rcParams.update({"font.family": "Times New Roman", "mathtext.fontset": "stix", "font.size": 10,
                     "axes.linewidth": .7, "xtick.major.width": .7, "ytick.major.width": .7,
                     "axes.spines.top": False, "axes.spines.right": False})

ROWS = [row for row in csv.DictReader((HERE / "data/graph_stats_v16.csv").open(encoding="utf-8"))
        if row["has_project"] == "True"]


def column(name):
    return np.array([float(row[name]) for row in ROWS if row[name] != ""])


def save(figure, name):
    figure.savefig(OUT / f"{name}.png", dpi=300, bbox_inches="tight", pad_inches=.03)
    plt.close(figure)
    print("wrote", OUT / f"{name}.png")


def ecdf(ax, values, **style):
    values = np.sort(values)
    ax.step(values, np.arange(1, len(values) + 1) / len(values) * 100, where="post", **style)


# ---------------------------------------------------------------- G1: graph size
figure, axes = plt.subplots(1, 3, figsize=(7.2, 2.5))
ax = axes[0]
ecdf(ax, column("app_nodes"), color="black", lw=1, ls=(0, (3, 2)), label="Application code")
ecdf(ax, column("nodes"), color="black", lw=1.2, label="Whole environment")
ax.set_xscale("log")
ax.set(xlabel="Functions (nodes)", ylabel="Applications (%)", ylim=(0, 100))
ax.set_title("(a) Nodes per application", fontsize=9.5)
ax.legend(frameon=False, fontsize=8, loc="upper center", bbox_to_anchor=(.5, -.3), ncol=1, handlelength=1.8)

ax = axes[1]
ax.scatter(column("nodes"), column("edges"), s=7, facecolor="white", edgecolor="black", lw=.5)
ax.set_xscale("log")
ax.set_yscale("log")
ax.set(xlabel="Nodes", ylabel="Call edges")
ax.set_title("(b) Edges against nodes", fontsize=9.5)

ax = axes[2]
packages = column("installed_packages")
bins = [0, 25, 50, 100, 150, 200, 300, packages.max() + 1]
counts, _ = np.histogram(packages, bins=bins)
labels = ["<25", "25–49", "50–99", "100–149", "150–199", "200–299", "≥300"]
ax.bar(range(len(counts)), counts, color="0.6", edgecolor="black", lw=.5, width=.75)
for i, count in enumerate(counts):
    ax.text(i, count + 2, str(count), ha="center", fontsize=7.5)
ax.set_xticks(range(len(counts)), labels, rotation=35, ha="right", fontsize=8)
ax.set(xlabel="Installed packages", ylabel="Applications")
ax.set_title("(c) Installed packages", fontsize=9.5)
figure.subplots_adjust(wspace=.45)
save(figure, "g1-graph-size")

# ---------------------------------------------------------------- G2: CVEs against size
figure, axes = plt.subplots(1, 2, figsize=(6.4, 2.6))
ax = axes[0]
cves = column("cves")
values, counts = np.unique(cves.astype(int), return_counts=True)
top = 10
shown = [(str(v), c) for v, c in zip(values, counts) if v < top] + [(f"≥{top}", counts[values >= top].sum())]
ax.bar(range(len(shown)), [c for _, c in shown], color="0.6", edgecolor="black", lw=.5, width=.75)
for i, (_, count) in enumerate(shown):
    ax.text(i, count + 2, str(count), ha="center", fontsize=7.5)
ax.set_xticks(range(len(shown)), [name for name, _ in shown], fontsize=8.5)
ax.set(xlabel="CVEs per application", ylabel="Applications")
ax.set_title("(a) CVEs per application", fontsize=9.5)

ax = axes[1]
nodes = column("nodes")
reach = column("reachable")
ax.scatter(nodes[reach == 0], cves[reach == 0], s=8, facecolor="white", edgecolor="black", lw=.5,
           label="no reachable query")
ax.scatter(nodes[reach > 0], cves[reach > 0], s=8, facecolor="black", edgecolor="black", lw=.5,
           label="≥1 reachable query")
ax.set_xscale("log")
ax.set(xlabel="Nodes (whole environment)", ylabel="CVEs")
ax.set_title("(b) CVEs against graph size", fontsize=9.5)
ax.legend(frameon=False, fontsize=8, loc="upper center", bbox_to_anchor=(.5, -.25), ncol=2, handletextpad=.2)
figure.subplots_adjust(wspace=.35)
save(figure, "g2-cves")

# ---------------------------------------------------------------- tables
measures = [("Installed packages", "installed_packages"), ("Entry points", "entry_points"),
            ("Application nodes", "app_nodes"), ("Application edges", "app_edges"),
            ("Nodes, whole environment", "nodes"), ("Edges, whole environment", "edges"),
            ("Statically confirmed edges", "static_edges"), ("Unresolved call sites", "unresolved_calls"),
            ("Queries", "queries"), ("CVEs", "cves"), ("Vulnerable packages", "vulnerable_packages"),
            ("Reachable queries", "reachable")]


def fmt(value):
    return f"{value:,.0f}" if value >= 10 else f"{value:,.1f}".rstrip("0").rstrip(".")


lines = [f"Applications with a whole-environment graph: {len(ROWS)}", "",
         "| Measure | Min | Median | Mean | P90 | Max | Total |", "|---|---:|---:|---:|---:|---:|---:|"]
for label, name in measures:
    v = column(name)
    lines.append(f"| {label} | {fmt(v.min())} | {fmt(np.median(v))} | {fmt(v.mean())} | "
                 f"{fmt(np.percentile(v, 90))} | {fmt(v.max())} | {fmt(v.sum())} |")

by = defaultdict(list)
for row in ROWS:
    first = (row["frameworks"].split() or ["other"])[0].lower()  # same grouping as Table 5
    by[first if first in {"django", "fastapi", "flask", "mcp"} else "other"].append(row)
lines += ["", "| Framework | Apps | Median packages | Median nodes | Median edges | Median CVEs | Queries |",
          "|---|---:|---:|---:|---:|---:|---:|"]
for name, group in sorted(by.items(), key=lambda item: -len(item[1])):
    med = lambda key: statistics.median(float(r[key]) for r in group)  # noqa: E731
    lines.append(f"| {name} | {len(group)} | {med('installed_packages'):,.0f} | {med('nodes'):,.0f} | "
                 f"{med('edges'):,.0f} | {med('cves'):,.0f} | {sum(int(r['queries']) for r in group)} |")

lines += ["", "Spearman correlation with CVEs per application:"]
for label, name in (("installed packages", "installed_packages"), ("nodes", "nodes"), ("edges", "edges"),
                    ("application nodes", "app_nodes")):
    rho = spearmanr(column(name), cves).correlation
    lines.append(f"- {label}: rho = {rho:.2f}")
ratio = column("edges") / column("nodes")
lines.append(f"\nEdges per node: median {np.median(ratio):.2f}; application share of nodes: median "
             f"{100 * np.median(column('app_nodes') / column('nodes')):.1f}%")
(HERE / "data/graph_tables_v16.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
print("\n".join(lines))
