"""Fig. 5 (method view): F-VRA as a composition of transformations, matching APPROACH_EN.md.

  .venv/Scripts/python.exe experiments/pyshare_evaluation/final_report/fvra_core.py

Writes figures/framework/fvra-core.png. One drawing unit is 0.1 inch. Localization is abstract (L),
project and package analysis are the extractor phi with the store S, linking is the fixpoint Lambda.
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import Rectangle  # noqa: E402

OUT = Path(__file__).resolve().parent / "figures/framework"
plt.rcParams.update({"font.family": "Times New Roman", "mathtext.fontset": "stix", "font.size": 10})
SIZE = 10
S = SIZE - .3
GAP = 2.0


class Canvas:
    def __init__(self, width, height):
        self.figure = plt.figure(figsize=(width / 10, height / 10))
        self.ax = self.figure.add_axes([0, 0, 1, 1])
        self.ax.set(xlim=(0, width), ylim=(0, height))
        self.ax.axis("off")

    def frame(self, x0, y0, x1, y1, name="", tag="", dashed=False):
        self.ax.add_patch(Rectangle((x0, y0), x1 - x0, y1 - y0, fill=False, lw=.8, edgecolor="#555555",
                                    ls=(0, (4, 3)) if dashed else "-"))
        if name:
            self.ax.text(x0 + .6, y1 - .5, name, ha="left", va="top", fontsize=SIZE + .5, fontweight="bold")
        if tag:
            self.ax.text(x1 - .6, y1 - .5, tag, ha="right", va="top", fontsize=SIZE - .6, style="italic")

    def box(self, x0, y0, x1, y1, title, body=(), size=S, double=False, dashed=False):
        self.ax.add_patch(Rectangle((x0, y0), x1 - x0, y1 - y0, facecolor="white", edgecolor="black", lw=.9,
                                    zorder=2, ls=(0, (4, 3)) if dashed else "-"))
        if double:
            self.ax.add_patch(Rectangle((x0 + .45, y0 + .45), x1 - x0 - .9, y1 - y0 - .9, fill=False, lw=.7,
                                        zorder=3))
        lines = [(title, True)] * bool(title) + [(line, False) for line in body]
        top = (y0 + y1) / 2 + GAP * (len(lines) - 1) / 2
        for i, (text, bold) in enumerate(lines):
            self.ax.text((x0 + x1) / 2, top - i * GAP, text, ha="center", va="center", zorder=3,
                         fontsize=size + .4 if bold else size, fontweight="bold" if bold else "normal")

    def arrow(self, points, label=None, at=None, ha="center", va="bottom"):
        xs, ys = zip(*points)
        self.ax.plot(xs[:-1], ys[:-1], color="black", lw=.9, zorder=1)
        self.ax.annotate("", xy=points[-1], xytext=points[-2], zorder=1,
                         arrowprops=dict(arrowstyle="-|>", color="black", lw=.9, shrinkA=0, shrinkB=0,
                                         mutation_scale=10))
        if label:
            self.note(*at, label, ha=ha, va=va)

    def note(self, x, y, text, ha="center", va="bottom"):
        self.ax.text(x, y, text, ha=ha, va=va, fontsize=SIZE - .6, style="italic", zorder=4)


c = Canvas(152, 74)

# ---------------------------------------------------------------- inputs
c.frame(1, 2, 17, 72, "Input")
c.box(2.5, 57, 15.5, 66, "", ["CVE $c$,", "release $r$"], size=SIZE)
c.box(2.5, 35, 15.5, 47, "", ["Application", "code $C_p$,", "start set $E_p$"], size=SIZE)
c.box(2.5, 9, 15.5, 21, "", ["Installed", "packages", r"$k \in \mathit{Env}_p$"], size=SIZE)

# ---------------------------------------------------------------- (A) localization, abstract
c.frame(20, 54, 149, 70, "(A) CVE-to-VF localization", "depends on $c$ only")
c.box(24, 55.5, 66, 65.5, r"$\mathcal{L}(c, r)$", [r"ranks $\mathit{Fun}(r)$ by likelihood", "of holding the vulnerability"],
      dashed=True)
c.box(72, 55.5, 100, 65.5, "Targets", [r"$T_q = \mathrm{top}\text{-}K\,(\mathcal{L}(c, r))$",
                                        r"(RQ1–2: $T_q = V_c$)"])
c.arrow([(15.5, 61.5), (24, 61.5)])
c.arrow([(66, 60.5), (72, 60.5)])

# ---------------------------------------------------------------- (B) project analysis
c.frame(20, 30, 63, 50, "(B) Project analysis", "per application")
c.box(23, 33, 60, 45, r"$F_p = \varphi(C_p)$", ["symbolic facts: parameters, types,", "assignments, call sites",
                                                r"with callees left unevaluated"])
c.arrow([(15.5, 41), (23, 41)])

# ---------------------------------------------------------------- (C) package analysis with reuse
c.frame(20, 2, 63, 27, "(C) Package analysis", "once per package")
c.box(23, 14.5, 40, 22, r"$h(k) \in \mathrm{dom}(S)$?", ["digest of the source"])
c.box(44, 14.5, 60, 22, r"$F_k = S[h(k)]$", ["reuse"], double=True)
c.box(23, 4, 60, 10.5, r"$F_k = \varphi(k)$", [r"$S \leftarrow S \cup \{h(k) \mapsto F_k\}$"])
c.arrow([(15.5, 18.25), (23, 18.25)])
c.arrow([(40, 18.25), (44, 18.25)], "yes", (42, 18.6))
c.arrow([(31.5, 14.5), (31.5, 10.5)], "no", (32.1, 12.5), ha="left", va="center")

# ---------------------------------------------------------------- (D) linking fixpoint
c.frame(66, 2, 120, 50, r"(D) Linking $\Lambda$", "per application")
c.box(69, 38, 115, 45, "Start", [r"$R_p \supseteq E_p$"])
c.box(69, 26, 115, 34, "Evaluate callee", [r"for $f \in R_p$, $s = e_0(e_1,\dots,e_n)$: $o \in [\![e_0]\!]_\sigma$"])
c.box(69, 14, 115, 22, "Bind and reach", [r"$\mathit{callee}(o) \in R_p$,  $\sigma(\mathsf{param}) \supseteq [\![e_i]\!]_\sigma$,",
                                          r"$\mathit{pred}_p(\mathit{callee}(o)) = (f, s)$"])
c.box(69, 4, 115, 10.5, "", [r"widen: $|[\![e]\!]_\sigma| > \kappa \Rightarrow \top$ (open call $\in O_p$)",
                              r"until fixpoint or budget ($\mathit{done}_p$)"])
c.arrow([(92, 38), (92, 34)])
c.arrow([(92, 26), (92, 22)])
c.arrow([(115, 18), (117, 18), (117, 30), (115, 30)])
c.ax.text(118.6, 24, "repeat", ha="center", va="center", rotation=90, fontsize=SIZE - .6, style="italic")
c.arrow([(92, 14), (92, 10.5)])
# facts feed the linker
c.arrow([(60, 41), (64.5, 41), (64.5, 30), (69, 30)])
c.arrow([(60, 18.25), (64.5, 18.25), (64.5, 28), (69, 28)])
c.ax.plot([60, 62, 62], [7.25, 7.25, 18.25], color="black", lw=.9, zorder=1)
c.note(67.5, 30.3, r"$F_p$")
c.note(67.5, 27.7, r"$F_k$", va="top")
# E_p to start
c.arrow([(15.5, 44), (18.5, 44), (18.5, 52), (65.5, 52), (65.5, 43), (69, 43)], r"$E_p$", (40, 52.3))

# ---------------------------------------------------------------- (E) decision and witness
c.frame(123, 2, 149, 50, "(E) Decision", "per query")
c.box(125, 24, 147, 44, r"$\delta(q) = \Delta(T_q, R_p)$", [r"$T_q \cap R_p \neq \emptyset$:", "REACHABLE",
                                                            r"not finished or", "code missing: UNKNOWN",
                                                            "else NO_PATH"])
c.box(125, 4, 147, 18, r"Witness $\pi(q)$", [r"follow $\mathit{pred}_p$", r"back from $t \in T_q \cap R_p$",
                                             "to an entry point;", "open calls $O_p$"])
c.arrow([(115, 41.5), (125, 41.5)], r"$R_p$", (122.5, 41.9))
c.arrow([(115, 7), (125, 7)], r"$\mathit{pred}_p, O_p$", (122.6, 7.4))
c.arrow([(136, 24), (136, 18)])
c.arrow([(100, 60.5), (136, 60.5), (136, 44)], r"$T_q$", (136.6, 52), ha="left", va="center")

c.figure.savefig(OUT / "fvra-core.png", dpi=300, bbox_inches="tight", pad_inches=.05)
print("wrote", OUT / "fvra-core.png")
