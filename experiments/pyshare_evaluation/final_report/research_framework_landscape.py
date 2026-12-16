"""Fig. A (landscape): research framework with the steps inside each phase, in plain Springer style.

  .venv/Scripts/python.exe experiments/pyshare_evaluation/final_report/research_framework_landscape.py

Writes figures/framework/research-framework-landscape.png. One drawing unit is 0.1 inch.
Phases run left to right; the upper lane is CVE-to-VF, the lower lane is reachability.
Only the two ground-truth flows are dashed.
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import Rectangle  # noqa: E402

OUT = Path(__file__).resolve().parent / "figures/framework"
OUT.mkdir(parents=True, exist_ok=True)
plt.rcParams.update({"font.family": "Times New Roman", "mathtext.fontset": "stix", "font.size": 10})

W, H = 125, 56
figure = plt.figure(figsize=(W / 10, H / 10))
ax = figure.add_axes([0, 0, 1, 1])
ax.set(xlim=(0, W), ylim=(0, H))
ax.axis("off")
DASH = (0, (5, 3))
SIZE = 10


def frame(x0, y0, x1, y1, name, lw=.8, color="#555555"):
    ax.add_patch(Rectangle((x0, y0), x1 - x0, y1 - y0, fill=False, lw=lw, edgecolor=color))
    ax.text(x0 + .6, y1 - .4, name, ha="left", va="top", fontsize=SIZE + .5, fontweight="bold")


def box(x0, y0, x1, y1, text, size=SIZE, double=False):
    ax.add_patch(Rectangle((x0, y0), x1 - x0, y1 - y0, facecolor="white", edgecolor="black", lw=.9, zorder=2))
    if double:
        ax.add_patch(Rectangle((x0 + .45, y0 + .45), x1 - x0 - .9, y1 - y0 - .9, fill=False, lw=.7, zorder=3))
    ax.text((x0 + x1) / 2, (y0 + y1) / 2, text, ha="center", va="center", fontsize=size, linespacing=1.4,
            zorder=3)


def arrow(points, dashed=False):
    xs, ys = zip(*points)
    ax.plot(xs[:-1], ys[:-1], color="black", lw=.9, ls=DASH if dashed else "-", zorder=1)
    ax.annotate("", xy=points[-1], xytext=points[-2], zorder=1,
                arrowprops=dict(arrowstyle="-|>", color="black", lw=.9, shrinkA=0, shrinkB=0, mutation_scale=10,
                                linestyle=DASH if dashed else "-"))


def line(points):
    xs, ys = zip(*points)
    ax.plot(xs, ys, color="black", lw=.9, zorder=1)


def note(x, y, text, ha="center", va="bottom", italic=False, size=SIZE - .5, rotation=0):
    ax.text(x, y, text, ha=ha, va=va, fontsize=size, style="italic" if italic else "normal", zorder=4,
            rotation=rotation)


TOP = (38.5, 46.5)       # upper lane: CVE-to-VF
LOW = (20, 28)           # lower lane: reachability

# ---------------------------------------------------------------- input
frame(1, 13, 14, 52, "Input")
box(2.5, TOP[0], 12.5, TOP[1], "Advisories\n" + r"$(c,\ \Delta_c)$")
box(2.5, 24, 12.5, 31, "Applications\n" + r"$(p,\ s_p)$")
box(2.5, 14.5, 12.5, 21, "PyPI releases\n" + r"$x$")

# ---------------------------------------------------------------- phase 1
frame(17, 13, 49, 52, "Phase 1: Dataset construction")
box(19, TOP[0], 31, TOP[1], "Patch analysis\n" + r"$\Delta_c\rightarrow\mathcal{F}_{\Delta}(x)$")
box(35, TOP[0], 47, TOP[1], "VF verification\n" + r"role $\rho$, evidence")
box(19, LOW[0], 31, LOW[1], "Environment and\nentry points\n" + r"$D_p,\ E_p$")
box(35, LOW[0], 47, LOW[1], "Labelling, QA\n" + r"$(y_q,\ e_q)$")
arrow([(12.5, 42.5), (19, 42.5)])
arrow([(12.5, 27.5), (15.5, 27.5), (15.5, 25.5), (19, 25.5)])
arrow([(12.5, 17.75), (15.5, 17.75), (15.5, 22.5), (19, 22.5)])
arrow([(31, 42.5), (35, 42.5)])
arrow([(31, 24), (35, 24)])
arrow([(41, TOP[0]), (41, LOW[1])])
note(41.6, 33.3, r"$V^{*}_{g}$", ha="left", va="center")

# ---------------------------------------------------------------- datasets
box(52, TOP[0], 65.5, TOP[1], "CVE-to-VF dataset\n" + r"$\mathcal{D}_{VF}=\{(g,\ V^{*}_{g})\}$", double=True,
    size=SIZE - .3)
box(52, LOW[0], 65.5, LOW[1], "Reachability dataset\n" + r"$\mathcal{D}_{R}=\{(q,\ y_q,\ e_q)\}$", double=True,
    size=SIZE - .3)
arrow([(47, 42.5), (52, 42.5)])
arrow([(47, 24), (52, 24)])

# ---------------------------------------------------------------- phase 2
frame(69, 2, 101.5, 52, "Phase 2: Analysis")
frame(70, 12.5, 100.5, 49.6, "F-VRA", lw=1.4, color="black")
box(71.5, TOP[0], 99.5, TOP[1] - .6, "(A) CVE-to-VF localization\nretrieval, LLM pairwise ranking\n"
    + r"$\rightarrow$ top-$K$ functions", size=SIZE - .5)
box(71.5, 27, 83.5, 33.5, "(B) Project\nanalysis", size=SIZE - .5)
box(71.5, 14.5, 83.5, 21, "(C) Package\nfacts, reused", size=SIZE - .5)
box(87.5, 24.5, 97, 33.5, "(D) Linking\nin the\napplication\ncontext", size=SIZE - .5)
box(87.5, 13, 99.5, 21, "(E) Decision\nand evidence\n" + r"$(\hat{y}_q,\ \hat{W}_q)$", size=SIZE - .5)
box(71.5, 4, 83.5, 10, r"Baselines $\mathcal{B}$" + "\nSCA, call graph", size=SIZE - .5)
arrow([(83.5, 30.2), (87.5, 30.2)])
arrow([(83.5, 17.7), (85.5, 17.7), (85.5, 26.5), (87.5, 26.5)])
arrow([(92.25, 24.5), (92.25, 21)])
arrow([(98.3, TOP[0]), (98.3, 21)])
note(97.9, 35.5, r"$\hat{V}^{K}_{c}$", ha="right", va="center")
arrow([(65.5, 42.5), (71.5, 42.5)])
note(67.75, 42.9, r"$c,\ x$")
line([(65.5, 24), (67.5, 24)])
line([(67.5, 7), (67.5, 30.2)])
arrow([(67.5, 30.2), (71.5, 30.2)])
arrow([(67.5, 17.7), (71.5, 17.7)])
arrow([(67.5, 7), (71.5, 7)])
note(67.0, 12.5, r"query $q=(p,c,x)$", rotation=90, ha="right", va="center")

# ---------------------------------------------------------------- phase 3
frame(104.5, 13, 124, 52, "Phase 3: Evaluation")
box(105.5, TOP[0], 123, TOP[1], "RQ3: Localization\n" + r"Hit@$K$, MRR vs $V^{*}_{g}$" + "\n"
    + r"$\Delta F_1=F_1(\Phi|\hat{V}^{K})-F_1(\Phi|V^{*})$", size=SIZE - .5)
box(105.5, 27.5, 123, 35.5, "RQ2: Cost and sharing\n" + r"CPU time $C$, reused facts", size=SIZE - .5)
box(105.5, 16.5, 123, 24.5, "RQ1: Effectiveness\n" + r"$P,\ R,\ F_1$ of $\hat{y}_q$ vs $y_q$" + "\n"
    + r"F-VRA vs $\mathcal{B}$", size=SIZE - .5)
arrow([(99.5, 44), (105.5, 44)])
line([(99.5, 17), (102.6, 17)])
line([(102.6, 17), (102.6, 40.5)])
arrow([(102.6, 40.5), (105.5, 40.5)])
arrow([(102.6, 31.5), (105.5, 31.5)])
arrow([(102.6, 21.5), (105.5, 21.5)])
arrow([(83.5, 7), (103.7, 7), (103.7, 18.5), (105.5, 18.5)])
box(110.5, 3, 123, 9.5, "Output\nFindings RQ1–RQ3", size=SIZE - .3)
arrow([(116.5, 16.5), (116.5, 9.5)])

# ground truth, the only dashed flows: kept apart from every tool
arrow([(58.75, TOP[1]), (58.75, 54.2), (114.25, 54.2), (114.25, TOP[1])], dashed=True)
note(86, 54.6, r"ground truth $V^{*}_{g}$ (not visible to the tools)", italic=True)
arrow([(58.75, LOW[0]), (58.75, .9), (108, .9), (108, 16.5)], dashed=True)
note(86, .5, r"ground truth $y_q$ (not visible to the tools)", va="top", italic=True)

figure.savefig(OUT / "research-framework-landscape.png", dpi=300, bbox_inches="tight", pad_inches=.05)
print("wrote", OUT / "research-framework-landscape.png")
