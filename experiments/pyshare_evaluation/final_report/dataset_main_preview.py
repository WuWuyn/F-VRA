"""Preview of the main-text Dataset Characteristics: one two-panel figure and the CVE statistics for Table 2.

  .venv/Scripts/python.exe experiments/pyshare_evaluation/final_report/dataset_main_preview.py
"""
from collections import Counter
import csv
from pathlib import Path
from statistics import median

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

HERE = Path(__file__).resolve().parent
DOWN = HERE.parents[2] / "artifacts/datasets/pyshare-reachability-v16"
OUT = HERE / "figures/dataset"
OUT.mkdir(parents=True, exist_ok=True)

BLUE, ORANGE = "#257de0", "#f47230"
RAMP = ["#cce3fd", "#84b9f3", "#338ced", "#1b64be", "#0e3d7e"]
INK, MUTED, GRID, AXIS, REST = "#191919", "#666666", "#e7e7e7", "#c2c2c2", "#cfcfcf"
plt.rcParams.update({
    "font.family": "Arial", "font.size": 8.5, "text.color": INK, "axes.edgecolor": AXIS, "axes.labelcolor": MUTED,
    "xtick.color": MUTED, "ytick.color": MUTED, "axes.spines.top": False, "axes.spines.right": False,
    "axes.axisbelow": True, "axes.titlesize": 8.5, "axes.titleweight": "bold", "axes.titlelocation": "left",
    "grid.color": GRID, "grid.linewidth": .8, "legend.frameon": False, "savefig.dpi": 300})


def rows(name):
    with (DOWN / name).open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


queries, cves = rows("queries.csv"), rows("cves.csv")

# ---------------------------------------------------------------- CVE statistics for Table 2
print("CVEs:", len(cves))
print("Severity:", Counter(c["severity"] for c in cves).most_common())
cwe = Counter(w for c in cves for w in c["cwes"].split() if w.strip())
print("Top CWE:", cwe.most_common(6), "distinct:", len(cwe))
years = sorted(int(c["published"][:4]) for c in cves if c["published"])
print("Published:", years[0], years[-1], "median", median(years), "share >= 2024:",
      round(100 * sum(y >= 2024 for y in years) / len(years), 1))
per_cve = np.array([int(c["queries"]) for c in cves])
print("Queries per CVE: median", median(per_cve), "P75", np.percentile(per_cve, 75), "max", per_cve.max())
top = sorted(per_cve, reverse=True)
print("Top 10 CVEs share of queries:", round(100 * sum(top[:10]) / per_cve.sum(), 1))
pkg = Counter(q["package"] for q in queries)
print("Top 10 packages share:", round(100 * sum(v for _, v in pkg.most_common(10)) / len(queries), 1),
      pkg.most_common(3))
print("Package type:", Counter(c["package_type"] for c in cves).most_common())

# ---------------------------------------------------------------- Figure: labels by dependency type, reference paths
figure, (left, right) = plt.subplots(1, 2, figsize=(6.3, 2.5), gridspec_kw={"width_ratios": [1, 1.35], "wspace": .42})

groups = [("Direct", [q for q in queries if q["dependency_type"] == "direct"]),
          ("Transitive", [q for q in queries if q["dependency_type"] == "transitive"]),
          ("All", queries)]
for y, (name, part) in enumerate(reversed(groups)):
    n = len(part)
    r = sum(q["label"] == "REACHABLE" for q in part)
    left.barh(y, r / n * 100, color=BLUE, height=.6, edgecolor="white", linewidth=1.5)
    left.barh(y, (n - r) / n * 100, left=r / n * 100, color=REST, height=.6, edgecolor="white", linewidth=1.5)
    left.text(r / n * 100 / 2, y, f"{r}", ha="center", va="center", color="white", fontsize=7.5, fontweight="bold")
    left.text(r / n * 100 + (100 - r / n * 100) / 2, y, f"{n - r}", ha="center", va="center", fontsize=7.5)
    left.text(101.5, y, f"{100 * r / n:.1f}%", va="center", fontsize=7.5)
left.set_yticks(range(3), [f"{g}\n(n={len(p):,})" for g, p in reversed(groups)], fontsize=7.5)
left.set_xlim(0, 100)
left.set_xlabel("Share of queries (%)")
left.spines["left"].set_visible(False)
left.tick_params(axis="y", length=0)
left.legend(handles=[plt.Rectangle((0, 0), 1, 1, color=BLUE), plt.Rectangle((0, 0), 1, 1, color=REST)],
            labels=["Reachable", "Unreachable in scope"], fontsize=7, ncol=2, loc="lower left",
            bbox_to_anchor=(-.02, 1.0), handlelength=1, columnspacing=1)
left.set_title("(a) Labels by dependency type", pad=18)

paths = [q for q in queries if q["label"] == "REACHABLE"]
length = np.array([int(q["path_calls"]) for q in paths])
implicit = np.array([int(q["implicit_calls"]) for q in paths])
edges = list(range(0, 32, 2)) + [41]
bottom = np.zeros(len(edges) - 1)
for (lo, hi, name), color in zip([(0, 0, "0"), (1, 1, "1"), (2, 2, "2"), (3, 99, "≥3")], RAMP[1:]):
    counts, _ = np.histogram(length[(implicit >= lo) & (implicit <= hi)], bins=edges)
    right.bar(range(len(counts)), counts, bottom=bottom, color=color, width=.82, edgecolor="white", linewidth=.6,
              label=name)
    bottom += counts
right.set_xticks(range(len(edges) - 1), [f"{a}–{b - 1}" if b != 41 else f"≥{a}" for a, b in zip(edges, edges[1:])],
                 rotation=45, ha="right", fontsize=6.5)
right.yaxis.grid(True)
right.set(xlabel="Calls on the reference path", ylabel="Reachable queries")
right.legend(title="Implicit steps", fontsize=7, title_fontsize=7, loc="upper right")
share = 100 * (implicit > 0).mean()
right.set_title(f"(b) Reference paths (n={len(paths)})")

figure.savefig(OUT / "main-dataset.png", bbox_inches="tight", pad_inches=.06)
print("wrote", OUT / "main-dataset.png")
