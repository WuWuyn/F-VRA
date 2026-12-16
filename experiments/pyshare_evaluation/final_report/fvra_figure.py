"""Fig. B: the F-VRA method in one landscape figure, with the detail of the code that runs.

  .venv/Scripts/python.exe experiments/pyshare_evaluation/final_report/fvra_figure.py

Writes figures/framework/fvra-method.png. One drawing unit is 0.1 inch. Five blocks, with sources:
(A) CVE-to-VF localization: src/pyshare/evaluation/rq3.py (P_DUAL; candidate_limit=100 from
    vf_experiment.py), localization/retrieval/candidates.py, code/tracker.py, ranking/methods/pairwise.py
(B) Project analysis: tools/build_reachability.py (application facts, entry_points, package_roots)
(C) Package fact extraction and reuse: tools/build_reachability.py (root_groups, group_key),
    tools/pyshare_facts.py (facts-7)
(D) Application-context linking: tools/pyshare_link.py (CONFIGS["T1"])
(E) Impact decision and evidence: tools/pyshare_eval.py (answer)
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import Rectangle  # noqa: E402

OUT = Path(__file__).resolve().parent / "figures/framework"
plt.rcParams.update({"font.family": "Times New Roman", "mathtext.fontset": "stix", "font.size": 10})
SIZE = 10
S = SIZE - .4


class Canvas:
    def __init__(self, width, height):
        self.figure = plt.figure(figsize=(width / 10, height / 10))
        self.ax = self.figure.add_axes([0, 0, 1, 1])
        self.ax.set(xlim=(0, width), ylim=(0, height))
        self.ax.axis("off")

    def frame(self, x0, y0, x1, y1, name=""):
        self.ax.add_patch(Rectangle((x0, y0), x1 - x0, y1 - y0, fill=False, lw=.8, edgecolor="#555555"))
        if name:
            self.ax.text(x0 + .6, y1 - .4, name, ha="left", va="top", fontsize=SIZE + .5, fontweight="bold",
                         linespacing=1.15)

    def box(self, x0, y0, x1, y1, title, body=(), size=S, double=False, gap=1.95):
        self.ax.add_patch(Rectangle((x0, y0), x1 - x0, y1 - y0, facecolor="white", edgecolor="black", lw=.9,
                                    zorder=2))
        if double:
            self.ax.add_patch(Rectangle((x0 + .45, y0 + .45), x1 - x0 - .9, y1 - y0 - .9, fill=False, lw=.7,
                                        zorder=3))
        lines = [(title, True)] * bool(title) + [(line, False) for line in body]
        top = (y0 + y1) / 2 + gap * (len(lines) - 1) / 2
        for i, (text, bold) in enumerate(lines):
            self.ax.text((x0 + x1) / 2, top - i * gap, text, ha="center", va="center", zorder=3,
                         fontsize=size + .4 if bold else size, fontweight="bold" if bold else "normal")

    def arrow(self, points, label=None, at=None, ha="center", va="bottom"):
        xs, ys = zip(*points)
        self.ax.plot(xs[:-1], ys[:-1], color="black", lw=.9, zorder=1)
        self.ax.annotate("", xy=points[-1], xytext=points[-2], zorder=1,
                         arrowprops=dict(arrowstyle="-|>", color="black", lw=.9, shrinkA=0, shrinkB=0,
                                         mutation_scale=10))
        if label:
            self.note(*at, label, ha=ha, va=va)

    def line(self, points):
        xs, ys = zip(*points)
        self.ax.plot(xs, ys, color="black", lw=.9, zorder=1)

    def note(self, x, y, text, ha="center", va="bottom", italic=True):
        self.ax.text(x, y, text, ha=ha, va=va, fontsize=SIZE - .8, style="italic" if italic else "normal",
                     zorder=4)


c = Canvas(168, 86)
U = 11  # block A lies in the upper band, from y = 53

# ---------------------------------------------------------------- inputs
c.frame(1, 2, 16.5, 84.5, "Input")
c.box(2.5, 57 + U, 15, 69 + U, "", ["CVE", "text, CWE,", "patch"], size=SIZE)
c.box(2.5, 43 + U, 15, 54 + U, "", ["Functions of", "the affected", "release"], size=SIZE)
c.box(2.5, 34, 15, 47, "", ["Application", "code, entry", "points"], size=SIZE)
c.box(2.5, 13, 15, 26, "", ["Installed", "releases"], size=SIZE)

# ---------------------------------------------------------------- (A) CVE-to-VF localization
c.frame(19, 42 + U, 163.5, 73.5 + U, "(A) CVE-to-VF localization")
c.box(21, 58 + U, 39, 68 + U, "Query", ["CVE text + CWE"])
c.box(43, 63.5 + U, 57, 69.5 + U, "BM25", ["lexical rank"])
c.box(43, 56 + U, 57, 62 + U, "Embedding", ["semantic rank"])
c.box(61, 56 + U, 89, 69.5 + U, "Rank fusion", ["reciprocal rank fusion"])
c.box(21, 44 + U, 57, 51 + U, "Patch tracker (if patch)", ["functions the patch touches,", "with their callers and callees"])
c.box(61, 44 + U, 89, 51 + U, "Candidate pool", ["patch functions first,", "at most 100"])
c.box(93, 44 + U, 127, 51 + U, "Pairwise LLM ranking", ["which of two functions", "is the vulnerable one?"])
c.box(131, 44 + U, 157, 51 + U, "Output", [r"top-$K$ functions", r"$\rightarrow$ targets $T_q$"])
c.arrow([(15, 64 + U), (21, 64 + U)])
c.arrow([(39, 66.5 + U), (43, 66.5 + U)])
c.arrow([(39, 59 + U), (43, 59 + U)])
c.line([(15, 52.6 + U), (41, 52.6 + U), (41, 59 + U)])
c.arrow([(15, 46.5 + U), (21, 46.5 + U)])
c.arrow([(15, 60 + U), (18, 60 + U), (18, 49.2 + U), (21, 49.2 + U)])
c.arrow([(57, 66.5 + U), (61, 66.5 + U)])
c.arrow([(57, 59 + U), (61, 59 + U)])
c.arrow([(57, 47.5 + U), (61, 47.5 + U)])
c.arrow([(75, 56 + U), (75, 51 + U)])
c.arrow([(89, 47.5 + U), (93, 47.5 + U)])
c.arrow([(127, 47.5 + U), (131, 47.5 + U)])

# ---------------------------------------------------------------- (B) project analysis
c.frame(19, 32, 80, 49, "(B) Project analysis")
c.box(21, 35, 48, 45, "Application facts", ["same extractor as (C),", "built for each application"])
c.box(52, 35, 78, 45, r"Start set $E_p$", ["entry points and library", "handlers the application activates"])
c.arrow([(15, 40), (21, 40)])
c.arrow([(15, 44.5), (17.5, 44.5), (17.5, 51), (65, 51), (65, 45)], "entry points", (41, 51.3))

# ---------------------------------------------------------------- (C) package fact extraction and reuse
c.frame(19, 2, 80, 29.5, "(C) Package fact extraction and reuse")
c.box(21, 15, 36, 23, "Split", ["into import roots"])
c.box(40, 15, 61, 23, "In the store?", ["looked up by content"])
c.box(65, 15, 78, 23, "Fact store", ["one entry", "per root"], double=True)
c.box(21, 3.5, 54, 11.5, "Extract facts (once)", ["parameters, types, attributes, call sites,", "kept unresolved"])
c.arrow([(15, 19), (21, 19)])
c.arrow([(36, 19), (40, 19)])
c.arrow([(61, 19), (65, 19)], "yes", (63, 19.4))
c.arrow([(46, 15), (46, 11.5)], "no", (46.6, 13.25), ha="left", va="center")
c.arrow([(54, 7.5), (71.5, 7.5), (71.5, 15)], "store", (72.1, 11.25), ha="left", va="center")

# ---------------------------------------------------------------- (D) application-context linking
c.frame(83, 2, 137.5, 49, "(D) Application-context linking")
c.box(86, 27, 110, 37, "Resolve call", ["bind arguments, add callee;", "unresolved: open call"])
c.box(114, 29, 135, 36, "Worklist", [r"starts with $E_p$"])
c.box(114, 12.5, 135, 19.5, "Process function", ["each call site"])
c.box(86, 11, 110, 21, "Evaluate values", ["load package facts", "when first needed"])
c.box(114, 3.5, 135, 8.5, "", ["Status: done or limit hit"], size=S)
c.line([(34.5, 35), (34.5, 31), (82, 31), (82, 18)])
c.arrow([(78, 18), (86, 18)])
c.arrow([(78, 41), (124.5, 41), (124.5, 36)])
c.arrow([(124.5, 29), (124.5, 19.5)])
c.arrow([(114, 16), (110, 16)])
c.arrow([(98, 21), (98, 27)])
c.arrow([(110, 32.5), (114, 32.5)])
c.note(112, 32.9, "new")
c.arrow([(124.5, 12.5), (124.5, 8.5)])

# ---------------------------------------------------------------- (E) impact decision and evidence
c.frame(140, 2, 163.5, 49, "(E) Impact decision\n      and evidence")
c.box(142.5, 21.5, 161.5, 42, "Decision", ["target reached:", "REACHABLE", "not finished:", "UNKNOWN", "else NO_PATH"])
c.box(142.5, 3.5, 161.5, 16.5, "Evidence", ["call path from an", "entry point to the", "target, file and line"])
c.arrow([(135, 32.5), (142.5, 32.5)])
c.arrow([(135, 6), (138.75, 6), (138.75, 25), (142.5, 25)])
c.arrow([(152, 21.5), (152, 16.5)])
c.arrow([(157, 47.5 + U), (165.5, 47.5 + U), (165.5, 37), (161.5, 37)], r"$T_q$", (165, 46.9 + U),
        ha="right", va="top")

c.figure.savefig(OUT / "fvra-method.png", dpi=300, bbox_inches="tight", pad_inches=.05)
print("wrote", OUT / "fvra-method.png")
