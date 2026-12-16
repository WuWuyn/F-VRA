"""Fig. A: research framework, drawn in the plain style of Springer journal figures.

  .venv/Scripts/python.exe experiments/pyshare_evaluation/final_report/research_framework.py

Writes figures/framework/research-framework.png. One drawing unit is 0.1 inch.
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import Rectangle  # noqa: E402

OUT = Path(__file__).resolve().parent / "figures/framework"
OUT.mkdir(parents=True, exist_ok=True)
plt.rcParams.update({"font.family": "Times New Roman", "mathtext.fontset": "stix", "font.size": 9.5})

W, H = 93, 47
figure = plt.figure(figsize=(W / 10, H / 10))
ax = figure.add_axes([0, 0, 1, 1])
ax.set(xlim=(0, W), ylim=(0, H))
ax.axis("off")
DASH = (0, (5, 3))


def frame(x0, y0, x1, y1, name, corner="tl"):
    ax.add_patch(Rectangle((x0, y0), x1 - x0, y1 - y0, fill=False, lw=.9, ls=DASH))
    if corner == "tl":
        ax.text(x0 + .6, y1 - .5, name, ha="left", va="top", fontsize=9.5)
    else:
        ax.text(x1 - .6, y0 + .5, name, ha="right", va="bottom", fontsize=9.5)


def box(x0, y0, x1, y1, text, size=9.5, dashed=False):
    ax.add_patch(Rectangle((x0, y0), x1 - x0, y1 - y0, facecolor="white", edgecolor="black", lw=.9,
                           ls=DASH if dashed else "-", zorder=2))
    ax.text((x0 + x1) / 2, (y0 + y1) / 2, text, ha="center", va="center", fontsize=size, linespacing=1.5, zorder=3)


def arrow(points, dashed=False):
    xs, ys = zip(*points)
    ax.plot(xs[:-1], ys[:-1], color="black", lw=.9, ls=DASH if dashed else "-", zorder=1)
    ax.annotate("", xy=points[-1], xytext=points[-2], zorder=1,
                arrowprops=dict(arrowstyle="-|>", color="black", lw=.9, shrinkA=0, shrinkB=0, mutation_scale=10,
                                linestyle=DASH if dashed else "-"))


def note(x, y, action, step=None, ha="center"):
    """Italic action above an arrow, the step number below it, as in the reference figures."""
    ax.text(x, y + .45, action, ha=ha, va="bottom", fontsize=8.5, style="italic", linespacing=1.3)
    if step:
        ax.text(x, y - .45, step, ha=ha, va="top", fontsize=8.5)


# ---------------------------------------------------------------- frames
frame(1, 11, 13, 44, "Input")
frame(24, 3.5, 42, 44, "Phase 1: Dataset construction")
frame(50, 3.5, 68, 44, "Phase 2: F-VRA")
frame(75, 3.5, 92, 44, "Phase 3: Evaluation")

# ---------------------------------------------------------------- input
box(2.5, 32, 11.5, 39, "Advisories\n" + r"$(c,\ \Delta_c)$")
box(2.5, 22, 11.5, 29, "PyPI releases\n" + r"$(x,\ h(x))$")
box(2.5, 12.5, 11.5, 19.5, "Applications\n" + r"$(p,\ s_p)$")

# ---------------------------------------------------------------- phase 1
box(26, 31.5, 40, 39.5, "CVE-to-VF dataset\n" + r"$\mathcal{D}_{VF}=\{(g,\ V^{*}_{g})\}$")
box(26, 12, 40, 20, "Reachability dataset\n" + r"$\mathcal{D}_{R}=\{(q,\ y_q,\ e_q)\}$")
arrow([(11.5, 35.5), (26, 35.5)])
note(18.5, 35.5, "VF annotation", "Step (1)")
arrow([(11.5, 25.5), (29, 25.5), (29, 20)])
arrow([(11.5, 16), (26, 16)])
note(18.5, 16, "environment\nresolution,\nlabelling", "Step (2)")
arrow([(36.5, 31.5), (36.5, 20)])
ax.text(37.1, 25.8, r"$V^{*}_{g}$", ha="left", va="center", fontsize=9.5)

# ---------------------------------------------------------------- phase 2
box(52, 31.5, 66, 39.5, "VF localization\n" + r"$\hat{V}^{K}_{c}=L(c,\ \mathcal{F}(x))$")
box(52, 12, 66, 20, "Reachability analysis\n" + r"$\Phi(p, D_p, E_p, V)\rightarrow(\hat{y}_q, \hat{W}_q)$", size=9)
box(54, 5.5, 64, 9.5, r"Release facts $\Sigma(x)$", size=9)
arrow([(40, 35.5), (52, 35.5)])
note(46, 35.5, r"CVE $c$", "Step (3)")
arrow([(40, 16), (52, 16)])
note(46, 16, r"query $q$", "Step (4)")
arrow([(59, 31.5), (59, 20)])
ax.text(59.6, 25.8, r"$\hat{V}^{K}_{c}$ (RQ3)", ha="left", va="center", fontsize=9.5)
arrow([(59, 9.5), (59, 12)])

# ---------------------------------------------------------------- phase 3
box(77, 33.5, 90, 39.5, r"Baselines $\mathcal{B}$" + "\n(SCA, call graph)")
box(76.5, 17, 90.5, 28.5, "Comparison\n" + r"RQ1: $P,\ R,\ F_1$" + "\nRQ2: cost " + r"$C$"
    + "\nRQ3: Hit@" + r"$K$" + ", MRR, " + r"$\Delta F_1$", size=8.8)
arrow([(83.5, 33.5), (83.5, 28.5)])
arrow([(66, 35.5), (71.5, 35.5), (71.5, 25.5), (76.5, 25.5)])
arrow([(66, 16), (71.5, 16), (71.5, 21), (76.5, 21)])
note(71.2, 16, "", "Step (5)")
box(77.5, 6, 85.5, 11.5, "Findings\nRQ1\u2013RQ3", size=9)
frame(76.2, 4.6, 90.8, 13.2, "Output", corner="br")
arrow([(81.5, 17), (81.5, 11.5)])

# ground truth, kept apart from every tool
arrow([(33, 12), (33, 1.5), (73.5, 1.5), (73.5, 18.5), (76.5, 18.5)], dashed=True)
ax.text(53, 1.2, r"ground truth $V^{*}_{g},\ y_q$ (not visible to the tools)", ha="center", va="top",
        fontsize=8.5, style="italic")

figure.savefig(OUT / "research-framework.png", dpi=300, bbox_inches="tight", pad_inches=.05)
print("wrote", OUT / "research-framework.png")
