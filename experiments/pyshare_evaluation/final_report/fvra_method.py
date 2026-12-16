"""Fig. B: the F-VRA method in detail, in the plain style of Fig. A (landscape).

  .venv/Scripts/python.exe experiments/pyshare_evaluation/final_report/fvra_method.py

Writes figures/framework/fvra-method.png. One drawing unit is 0.1 inch.
Drawn from the code: tools/pyshare_facts.py (facts-7), tools/pyshare_link.py (T1),
src/pyshare/localization/service.py (P_DUAL). Black discs mark the contributions.
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import Circle, Rectangle  # noqa: E402

OUT = Path(__file__).resolve().parent / "figures/framework"
OUT.mkdir(parents=True, exist_ok=True)
plt.rcParams.update({"font.family": "Times New Roman", "mathtext.fontset": "stix", "font.size": 10})

W, H = 132, 64
figure = plt.figure(figsize=(W / 10, H / 10))
ax = figure.add_axes([0, 0, 1, 1])
ax.set(xlim=(0, W), ylim=(0, H))
ax.axis("off")
SIZE = 9.6


def frame(x0, y0, x1, y1, name, lw=.8, color="#555555"):
    ax.add_patch(Rectangle((x0, y0), x1 - x0, y1 - y0, fill=False, lw=lw, edgecolor=color))
    ax.text(x0 + .6, y1 - .4, name, ha="left", va="top", fontsize=SIZE + .6, fontweight="bold")


def box(x0, y0, x1, y1, text, size=SIZE, double=False, bold_first=False):
    ax.add_patch(Rectangle((x0, y0), x1 - x0, y1 - y0, facecolor="white", edgecolor="black", lw=.9, zorder=2))
    if double:
        ax.add_patch(Rectangle((x0 + .45, y0 + .45), x1 - x0 - .9, y1 - y0 - .9, fill=False, lw=.7, zorder=3))
    lines = text.split("\n")
    if bold_first:
        step = size * 1.38 / 7.2
        top = (y0 + y1) / 2 + step * (len(lines) - 1) / 2
        for i, line in enumerate(lines):
            ax.text((x0 + x1) / 2, top - i * step, line, ha="center", va="center", fontsize=size, zorder=3,
                    fontweight="bold" if i == 0 else "normal")
    else:
        ax.text((x0 + x1) / 2, (y0 + y1) / 2, text, ha="center", va="center", fontsize=size, linespacing=1.38,
                zorder=3)


def arrow(points):
    xs, ys = zip(*points)
    ax.plot(xs[:-1], ys[:-1], color="black", lw=.9, zorder=1)
    ax.annotate("", xy=points[-1], xytext=points[-2], zorder=1,
                arrowprops=dict(arrowstyle="-|>", color="black", lw=.9, shrinkA=0, shrinkB=0, mutation_scale=10))


def line(points):
    xs, ys = zip(*points)
    ax.plot(xs, ys, color="black", lw=.9, zorder=1)


def note(x, y, text, ha="center", va="bottom", size=SIZE - .6, italic=True):
    ax.text(x, y, text, ha=ha, va=va, fontsize=size, style="italic" if italic else "normal", zorder=4)


def mark(x, y, number):
    """Contribution marker: a black disc with a white number."""
    ax.add_patch(Circle((x, y), 1.25, facecolor="black", edgecolor="black", zorder=5))
    ax.text(x, y - .05, str(number), ha="center", va="center", fontsize=SIZE, color="white", fontweight="bold",
            zorder=6)


# ---------------------------------------------------------------- inputs
frame(1, 2, 15, 60, "Input")
box(2.5, 50, 13.5, 57.5, "CVE $c$\ndescription, CWE\n" + r"patch $\Delta_c$ (optional)", size=SIZE - .3)
box(2.5, 42, 13.5, 47.5, "Vulnerable release\n" + r"functions $\mathcal{F}(x)$", size=SIZE - .3)
box(2.5, 30.5, 13.5, 36.5, "Application\n" + r"snapshot $s_p$", size=SIZE - .3)
box(2.5, 20, 13.5, 27, "Installed\nenvironment\n" + r"$D_p=\{x_1,\dots,x_n\}$", size=SIZE - .3)
box(2.5, 8, 13.5, 15, "Entry points $E_p$\napplication and\npackage-activated", size=SIZE - .3)

# ---------------------------------------------------------------- (A) localization
frame(18, 43, 108, 60, r"(A) Vulnerable-function localization $L$  (Sec. 3.4.1)")
box(20, 45.5, 33, 55.5, "Context\npreparation\ndescription + CWE\n(+ LLM entities)", size=SIZE - .3)
box(37, 45.5, 61, 55.5, r"Candidate selection ($\leq 100$)" + "\nwith patch: patch tracker, BM25,\nembedding"
    + "\nwithout patch: BM25, embedding\nfused by reciprocal rank", size=SIZE - .3)
box(65, 45.5, 80, 55.5, "Pairwise LLM\nranking\nSwiss rounds, then\nexhaustive finalists", size=SIZE - .3)
box(84, 45.5, 106, 55.5, r"Targets $T_q$" + "\n" + r"top-$K$ list $\hat{V}^{K}_{c}$ (or $V^{*}_{q}$)"
    + "\nbound to the installed release\nby name, file and line", size=SIZE - .3)
arrow([(13.5, 53.75), (20, 53.75)])
arrow([(33, 50.5), (37, 50.5)])
arrow([(61, 50.5), (65, 50.5)])
arrow([(80, 50.5), (84, 50.5)])
arrow([(13.5, 44.2), (49, 44.2), (49, 45.5)])
mark(106.2, 57.6, 4)

# ---------------------------------------------------------------- (B) release facts
frame(18, 23, 108, 41.5, "(B) Release facts, shared across applications  (Sec. 3.4.2)")
box(20, 26, 33, 35.5, "Look up\n" + r"$(h(x),\ \mathrm{format})$" + "\n(application:\nalways extract)",
    size=SIZE - .3)
box(39, 24.5, 62, 36.5, "AST fact extraction\nmodules: imports, bindings\nclasses: bases, methods, attributes\n"
    "functions: parameters, types,\ndecorators, locals, returns, calls", size=SIZE - .3, bold_first=True)
box(66, 24.5, 85, 36.5, "Symbolic values\n" + r"$e::=g\,|\,p\,|\,l\,|\,c(e)\,|\,t(e)\,|\,a(e,n)$" + "\n"
    + r"$|\ e_1\!\mid\!\cdots\!\mid\!e_k\ |\ s\ |\ u$" + "\n" + r"$k\leq 6$, depth $\leq 8$" + "\nunresolved until linking",
    size=SIZE - .3, bold_first=True)
box(89, 25.5, 106, 36, "Fact store " + r"$\mathcal{K}$" + "\n" + r"$\Sigma(x)$ per $h(x)$" + "\n"
    + r"application $\Sigma(s_p)$", size=SIZE - .3, double=True)
arrow([(13.5, 33.5), (20, 33.5)])
arrow([(13.5, 23.5), (16.5, 23.5), (16.5, 28.5), (20, 28.5)])
arrow([(33, 30.75), (39, 30.75)])
note(36, 31.1, "miss")
arrow([(62, 30.75), (66, 30.75)])
arrow([(85, 30.75), (89, 30.75)])
arrow([(26.5, 35.5), (26.5, 38.0), (97.5, 38.0), (97.5, 36)])
note(80, 38.3, r"hit: reuse $\Sigma(x)$ without reading the sources again")
mark(66, 24.5, 1)
mark(89, 25.5, 2)

# ---------------------------------------------------------------- (C) linking
frame(18, 2, 108, 19, r"(C) Demand-driven linking $\Phi$  (Sec. 3.4.3)")
box(20, 6.5, 31, 15.5, "Worklist $Q$\nseeded with\n" + r"$E_p$", size=SIZE - .3)
box(35, 5.5, 60, 16.5, "Evaluate call site " + r"$e\rightarrow$" + " values\nimports, receivers, arguments,\n"
    "declared types (" + r"$\leq 8$" + " subclasses),\nconstructors, __call__, decorators,\n"
    "properties, callbacks, framework\nrequests and settings, string imports", size=SIZE - .5, bold_first=True)
box(64, 6.5, 82, 15.5, "Bind arguments\nto parameters;\nre-evaluate readers\nwhen a value set grows\n"
    + r"($>60$ values: unknown)", size=SIZE - .5)
box(86, 6.5, 106, 15.5, "Reach callee: record\n(caller, line, edge kind);\nunresolved call:\nrecord as open, with reason",
    size=SIZE - .5)
arrow([(13.5, 11), (20, 11)])
arrow([(31, 11), (35, 11)])
arrow([(60, 11), (64, 11)])
arrow([(82, 11), (86, 11)])
arrow([(96, 6.5), (96, 3.4), (25.5, 3.4), (25.5, 6.5)])
note(73, 3.7, "push newly reached functions until $Q$ is empty")
arrow([(94, 25.5), (94, 21), (50, 21), (50, 16.5)])
note(72, 21.2, r"load $\Sigma(x)$ when a name of $x$ is first needed")
mark(106.2, 17.2, 3)

# ---------------------------------------------------------------- (D) decision
frame(111, 2, 131, 60, "(D) Decision")
note(112, 56.3, "(Sec. 3.4.5)", ha="left", va="center", italic=False)
box(113, 33, 129, 42, "Is a target\n" + r"$t\in T_q$ reached," + "\nand did the run\nfinish?", size=SIZE - .3)
box(113, 23, 129, 29.5, "REACHABLE\n" + r"witness $\hat{W}_q$ from the" + "\nrecorded callers", size=SIZE - .3,
    bold_first=True)
box(113, 13, 129, 19.5, "NO_PATH\nqueue emptied;\nopen calls listed", size=SIZE - .3, bold_first=True)
box(113, 3.5, 129, 10, "UNKNOWN\n120 s or 300,000\nfunctions exceeded", size=SIZE - .3, bold_first=True)
arrow([(106, 52.5), (121, 52.5), (121, 42)])
arrow([(108, 11), (110, 11), (110, 37.5), (113, 37.5)])
arrow([(121, 33), (121, 29.5)])
note(121.5, 31.2, "yes", ha="left", va="center")
line([(129, 37.5), (130.4, 37.5), (130.4, 6.75)])
arrow([(130.4, 16.25), (129, 16.25)])
arrow([(130.4, 6.75), (129, 6.75)])
mark(113, 29.5, 5)

figure.savefig(OUT / "fvra-method.png", dpi=300, bbox_inches="tight", pad_inches=.05)
print("wrote", OUT / "fvra-method.png")
