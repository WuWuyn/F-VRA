"""Fig. A (detailed): research framework with the steps inside each phase, in plain Springer style.

  .venv/Scripts/python.exe experiments/pyshare_evaluation/final_report/research_framework_detailed.py

Writes figures/framework/research-framework-detailed.png. One drawing unit is 0.1 inch.
Phases run top to bottom; the left lane is CVE-to-VF, the right lane is reachability.
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import Rectangle  # noqa: E402

OUT = Path(__file__).resolve().parent / "figures/framework"
OUT.mkdir(parents=True, exist_ok=True)
plt.rcParams.update({"font.family": "Times New Roman", "mathtext.fontset": "stix", "font.size": 9.5})

W, H = 91, 92
figure = plt.figure(figsize=(W / 10, H / 10))
ax = figure.add_axes([0, 0, 1, 1])
ax.set(xlim=(0, W), ylim=(0, H))
ax.axis("off")
DASH, DOT = (0, (5, 3)), (0, (1, 2))


def frame(x0, y0, x1, y1, name, style=DASH, corner="tl", size=10):
    ax.add_patch(Rectangle((x0, y0), x1 - x0, y1 - y0, fill=False, lw=.9, ls=style))
    if corner == "tl":
        ax.text(x0 + .6, y1 - .4, name, ha="left", va="top", fontsize=size)
    elif corner == "tr":
        ax.text(x1 - .6, y1 - .4, name, ha="right", va="top", fontsize=size)
    else:
        ax.text(x1 - .6, y0 + .4, name, ha="right", va="bottom", fontsize=size)


def box(x0, y0, x1, y1, text, size=9.5, double=False):
    ax.add_patch(Rectangle((x0, y0), x1 - x0, y1 - y0, facecolor="white", edgecolor="black", lw=.9, zorder=2))
    if double:
        ax.add_patch(Rectangle((x0 + .45, y0 + .45), x1 - x0 - .9, y1 - y0 - .9, fill=False, lw=.7, zorder=3))
    ax.text((x0 + x1) / 2, (y0 + y1) / 2, text, ha="center", va="center", fontsize=size, linespacing=1.45,
            zorder=3)


def arrow(points, dashed=False):
    xs, ys = zip(*points)
    ax.plot(xs[:-1], ys[:-1], color="black", lw=.9, ls=DASH if dashed else "-", zorder=1)
    ax.annotate("", xy=points[-1], xytext=points[-2], zorder=1,
                arrowprops=dict(arrowstyle="-|>", color="black", lw=.9, shrinkA=0, shrinkB=0, mutation_scale=10,
                                linestyle=DASH if dashed else "-"))


def line(points, dashed=False):
    xs, ys = zip(*points)
    ax.plot(xs, ys, color="black", lw=.9, ls=DASH if dashed else "-", zorder=1)


def note(x, y, text, ha="left", va="center", italic=True, size=9):
    ax.text(x, y, text, ha=ha, va=va, fontsize=size, style="italic" if italic else "normal", zorder=4)


# ---------------------------------------------------------------- input
frame(2, 80.5, 88, 90.5, "Input")
box(12, 82, 27, 88, "Advisories\n" + r"$(c,\ \Delta_c)$")
box(38, 82, 50, 88, "Applications\n" + r"$(p,\ s_p)$")
box(55, 82, 67, 88, "PyPI releases\n" + r"$(x,\ h(x))$")

# ---------------------------------------------------------------- phase 1: dataset construction
frame(2, 60, 88, 78, "Phase 1: Dataset construction (Sections 3.2–3.3)", corner="tr")
box(4, 66, 17, 74, "Patch analysis\n" + r"$\Delta_c\rightarrow\mathcal{F}_{\Delta}(x)$")
box(21, 66, 34, 74, "VF verification\n" + r"role $\rho$, evidence")
box(38, 66, 48.5, 74, "Environment\n" + r"resolution $D_p$")
box(50.5, 66, 61, 74, "Entry-point\n" + r"extraction $E_p$")
box(63, 66, 73.5, 74, "Labelling, QA\n" + r"$(y_q,\ e_q)$")
arrow([(19.5, 82), (19.5, 79.5), (10.5, 79.5), (10.5, 74)])
arrow([(44, 82), (44, 74)])
arrow([(61, 82), (61, 79.5), (46, 79.5), (46, 74)])
arrow([(17, 70), (21, 70)])
arrow([(48.5, 70), (50.5, 70)])
arrow([(61, 70), (63, 70)])
arrow([(31, 66), (31, 62.5), (66, 62.5), (66, 66)])
note(48, 62.9, r"$V^{*}_{g}$", ha="center", va="bottom", italic=False)

# datasets, between the phases
box(13, 51, 29, 57, "CVE-to-VF dataset\n" + r"$\mathcal{D}_{VF}=\{(g,\ V^{*}_{g})\}$", double=True)
box(52, 51, 72, 57, "Reachability dataset\n" + r"$\mathcal{D}_{R}=\{(q,\ y_q,\ e_q)\}$", double=True)
arrow([(25, 66), (25, 57)])
arrow([(70, 66), (70, 57)])

# ---------------------------------------------------------------- phase 2: analysis
frame(2, 25, 88, 49, "Phase 2: Analysis")
frame(3, 26, 74.5, 46.2, "F-VRA (Section 3.4)", style=DOT, size=9.5)
box(4, 34, 17, 42, "Candidate retrieval\npatch, BM25,\nembedding", size=9)
box(21, 34, 34, 42, "LLM pairwise\nranking\n" + r"$\hat{V}^{K}_{c}=L(c,\ \mathcal{F}(x))$", size=9)
box(38, 34, 48.5, 42, "Release facts\n" + r"$\Sigma(x)$, once" + "\n" + r"per $h(x)$", size=9)
box(50.5, 34, 61, 42, "Application\nusage index\n" + r"$U_p$", size=9)
box(63, 34, 73.5, 42, "Worklist linking\n" + r"from $E_p$" + "\n" + r"$\rightarrow(\hat{y}_q,\ \hat{W}_q)$", size=9)
box(77, 33.5, 87, 41.5, r"Baselines $\mathcal{B}$" + "\nSCA,\ncall graph", size=9)
arrow([(17, 38), (21, 38)])
arrow([(48.5, 38), (50.5, 38)])
arrow([(61, 38), (63, 38)])
arrow([(21, 51), (21, 46.8), (10.5, 46.8), (10.5, 42)])
note(21.6, 48.6, r"$c,\ x$", italic=False)
arrow([(52, 54), (43, 54), (43, 42)])
note(43.6, 47.5, r"$x\in D_p$", italic=False)
arrow([(68, 51), (68, 42)])
note(68.6, 47.5, r"$q=(p,c,x)$", italic=False)
arrow([(72, 54), (82, 54), (82, 41.5)])
note(81.4, 53.5, "same input", ha="right", va="top")
arrow([(30.5, 34), (30.5, 30), (66, 30), (66, 34)])
note(48, 30.3, r"$\hat{V}^{K}_{c}$ replaces $V^{*}_{g}$ (RQ3)", ha="center", va="bottom")

# ---------------------------------------------------------------- phase 3: evaluation
frame(2, 7, 88, 22.5, "Phase 3: Evaluation (Section 3.5)")
box(4, 10, 30, 18.5, "RQ3: Localization and impact\n" + r"Hit@$K$, MRR of $\hat{V}^{K}_{c}$ vs $V^{*}_{g}$"
    + "\n" + r"$\Delta F_1=F_1(\Phi\,|\,\hat{V}^{K})-F_1(\Phi\,|\,V^{*})$", size=9)
box(36, 10, 58, 18.5, "RQ2: Cost and sharing\n" + r"Elapsed time $C$, reused facts," + "\nstability of results", size=9)
box(63, 10, 87, 18.5, "RQ1: Effectiveness\n" + r"$P,\ R,\ F_1$ of $\hat{y}_q$ vs $y_q$," + "\n"
    + r"F-VRA vs $\mathcal{B}$", size=9)
arrow([(25, 34), (25, 18.5)])
arrow([(70, 34), (70, 18.5)])
line([(70, 23.6), (27.5, 23.6)])
arrow([(47, 23.6), (47, 18.5)])
arrow([(27.5, 23.6), (27.5, 18.5)])
note(70.6, 28.6, r"$\hat{y}_q,\ \hat{W}_q,\ t$", italic=False)
arrow([(82, 33.5), (82, 18.5)])

# ground truth, kept apart from every tool
arrow([(13, 54), (1, 54), (1, 14), (4, 14)], dashed=True)
arrow([(72, 55.8), (90, 55.8), (90, 14), (87, 14)], dashed=True)
ax.text(.6, 34, r"ground truth $V^{*}_{g}$", rotation=90, ha="right", va="center", fontsize=9, style="italic")
ax.text(90.4, 34, r"ground truth $y_q$ (not visible to the tools)", rotation=270, ha="left", va="center",
        fontsize=9, style="italic")

# ---------------------------------------------------------------- output
line([(17, 10), (17, 8.3), (75, 8.3), (75, 10)])
line([(47, 10), (47, 8.3)])
arrow([(47, 8.3), (47, 5.5)])
box(38, 1, 56, 5.5, "Findings for RQ1–RQ3", size=9.5)
frame(35.5, .3, 66, 6.3, "Output", corner="br")

figure.savefig(OUT / "research-framework-detailed.png", dpi=300, bbox_inches="tight", pad_inches=.05)
print("wrote", OUT / "research-framework-detailed.png")
