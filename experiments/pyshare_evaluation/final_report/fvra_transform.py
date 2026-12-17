"""Fig. 5 (methodology view, landscape): F-VRA as processing steps with the data passed between them.

  .venv/Scripts/python.exe experiments/pyshare_evaluation/final_report/fvra_transform.py

Writes figures/framework/fvra-transform.png. Shaded square boxes are input and output data; rounded boxes are
processing steps, each named by what it does and written as the mapping it computes; the data passed from one step to the next is written on the
arrow, so the figure reads as the chain of transformations. One unit is 0.05 inch.
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyBboxPatch, Rectangle  # noqa: E402

OUT = Path(__file__).resolve().parent / "figures/framework"
plt.rcParams.update({"font.family": "Times New Roman", "mathtext.fontset": "stix"})
SIZE = 9
GAP = 3.2
W, H = 302, 137


class Canvas:
    def __init__(self):
        self.figure = plt.figure(figsize=(W / 20, H / 20))
        self.ax = self.figure.add_axes([0, 0, 1, 1])
        self.ax.set(xlim=(0, W), ylim=(0, H))
        self.ax.axis("off")

    def text(self, x, y, text, kind="n", ha="center", va="center"):
        style = dict(fontsize=SIZE, ha=ha, va=va, zorder=4)
        if kind == "b":
            style.update(fontweight="bold", fontsize=SIZE + .3)
        elif kind == "i":
            style.update(style="italic", fontsize=SIZE - .5)
        elif kind == "s":
            style.update(fontsize=SIZE - .6)
        self.ax.text(x, y, text, **style)

    def frame(self, x0, y0, x1, y1, name):
        self.ax.add_patch(Rectangle((x0, y0), x1 - x0, y1 - y0, fill=False, lw=.7, edgecolor="#555555",
                                    ls=(0, (4, 3))))
        self.text(x0 + 1.2, y1 - 1.0, name, "b", ha="left", va="top")

    def _lines(self, x0, y0, x1, y1, title, body):
        lines = [(title, "b")] + [(line, "s") for line in body]
        top = (y0 + y1) / 2 + GAP * (len(lines) - 1) / 2
        for i, (text, kind) in enumerate(lines):
            self.text((x0 + x1) / 2, top - i * GAP, text, kind)

    def step(self, x0, y0, x1, y1, title, *body):
        """A processing step: rounded box, the operation in bold, how it is done below."""
        self.ax.add_patch(FancyBboxPatch((x0, y0), x1 - x0, y1 - y0, boxstyle="round,pad=0,rounding_size=2",
                                         facecolor="white", edgecolor="black", lw=.9, zorder=2))
        self._lines(x0, y0, x1, y1, title, body)

    def data(self, x0, y0, x1, y1, title, *body):
        """Input or output data: square shaded box."""
        self.ax.add_patch(Rectangle((x0, y0), x1 - x0, y1 - y0, facecolor="#e4e4e4", edgecolor="black",
                                    lw=.9, zorder=2))
        self._lines(x0, y0, x1, y1, title, body)

    def flow(self, points, data=None, at=None, ha="center", va="bottom"):
        """An arrow and the data it carries."""
        xs, ys = zip(*points)
        self.ax.plot(xs[:-1], ys[:-1], color="black", lw=.9, zorder=1)
        self.ax.annotate("", xy=points[-1], xytext=points[-2], zorder=1,
                         arrowprops=dict(arrowstyle="-|>", color="black", lw=.9, shrinkA=0, shrinkB=0,
                                         mutation_scale=9))
        if data:
            self.text(*at, data, "i", ha=ha, va=va)


c = Canvas()
EV0, EV = r"$[\![e_0]\!]_\sigma$", r"$[\![e_i]\!]_\sigma$"

# ================================================================ inputs
c.text(16, 135.5, "Input", "b", va="top")
c.data(2, 103, 30, 127, r"Advisory of CVE $c$", "description,", r"fixing patch", r"$\mathit{fix}_c$ (if any)")
c.data(2, 88, 30, 99, r"Release $r$", "source files")
c.data(2, 28, 30, 78, r"Application $p$", r"code $C_p$,", r"installed", r"packages $k$,", r"entry points $E_p$")

# ================================================================ localization  L : (c, r) -> T_q
c.frame(33, 85, 228, 133, r"Vulnerable-function localization   $\mathcal{L} : (c, r) \mapsto T_q$")
c.step(38, 89, 62, 99, "Extract functions", r"$r \mapsto \mathit{Fun}(r)$")
c.step(76, 112, 118, 125, "Score by text", "BM25 + embedding, RRF:",
       r"$s(g) = \Sigma_m\, w_m / (60 + \mathit{rk}_m(g))$")
c.step(76, 97, 118, 108, "Map patch",
       r"$\mathit{Fun}_{\mathit{fix}} = \{g \mid g \cap \mathit{fix}_c \neq \emptyset\}$")
c.step(130, 97, 158, 125, "Build pool", r"$P = \mathit{Fun}^{+}_{\mathit{fix}} \cdot \mathit{rank}_s$,", r"$|P| \leq 100$")
c.step(170, 97, 202, 125, "Compare by LLM", r"$g \succ g'$ for $g, g' \in P$:", "8 Swiss rounds,",
       "round robin of top 20")
c.step(212, 104, 226, 118, "Select", r"$T_q =$", r"$\{g_1..g_K\}$")
c.flow([(30, 120.5), (76, 120.5)], r"$c$", (53, 121.1))
c.flow([(30, 105.5), (76, 105.5)], r"$\mathit{fix}_c$", (53, 106.1))
c.flow([(30, 94), (38, 94)])
c.flow([(62, 94), (68, 94), (68, 100), (76, 100)], r"$\mathit{Fun}(r)$", (60, 99.5), ha="left", va="bottom")
c.flow([(68, 100), (68, 116), (76, 116)])
c.flow([(118, 118.5), (130, 118.5)], r"$\mathit{rank}_s$", (124, 119.1))
c.flow([(118, 102.5), (130, 102.5)], r"$\mathit{Fun}^{+}_{\mathit{fix}}$", (124, 103.1))
c.flow([(158, 111), (170, 111)], r"$P$", (164, 111.6))
c.flow([(202, 111), (212, 111)], r"$\langle g_i \rangle$", (207, 111.6))

# ================================================================ fact extraction  phi : C -> F
c.frame(33, 53, 228, 82, r"Fact extraction   $\varphi : C_p \mapsto F_p,\; k \mapsto F_k$")
fy0, fy1 = 63, 76
c.step(42, fy0, 66, fy1, "Look up store", r"$h(k) \in \mathrm{dom}(S)$?")
c.step(80, fy0, 104, fy1, "Parse files", r"$\mathit{file} \mapsto \mathit{AST}$", "never executed")
c.step(118, fy0, 146, fy1, "Collect bindings", r"$\mathit{AST} \mapsto \{x \leftarrow v\}$", "two passes per scope")
c.step(160, fy0, 186, fy1, "Encode values", r"$v \mapsto e \in \mathcal{E}$", r"$\leq 6$ per name")
c.step(200, fy0, 226, fy1, "Record facts", r"$F = \varphi(\cdot)$,", r"$S[h(k)] \leftarrow F_k$")
c.flow([(30, 69.5), (42, 69.5)], r"$C_p$, $k$", (36, 70.1))
c.flow([(66, 69.5), (80, 69.5)], "miss", (73, 70.1))
c.flow([(104, 69.5), (118, 69.5)], r"$\mathit{AST}$", (111, 70.1))
c.flow([(146, 69.5), (160, 69.5)], r"$\{x \leftarrow v\}$", (153, 70.1))
c.flow([(186, 69.5), (200, 69.5)], r"$\{x \leftarrow e\}$", (193, 70.1))
c.flow([(54, 63), (54, 58), (220, 58), (220, 52.5)])
c.text(137, 58.6, r"hit: $F_k = S[h(k)]$", "i", va="bottom")
c.ax.plot([213, 213, 220], [63, 58, 58], color="black", lw=.9, zorder=1)

# ================================================================ linking  Lambda : (F, E_p) -> (R_p, pred_p, O_p, done_p)
c.frame(33, 4, 228, 50, r"Application-context linking   $\Lambda : (F_p, \{F_k\}, E_p) \mapsto (R_p, \mathit{pred}_p, O_p, \mathit{done}_p)$")
ly0, ly1 = 26, 41
c.step(40, ly0, 62, ly1, "Seed worklist", r"$W \leftarrow E_p$,", r"$R_p \leftarrow E_p$")
c.step(72, ly0, 108, ly1, "Evaluate callee", r"$s = e_0(e_1..e_n)$ in $f$,", r"$O = $" + EV0)
c.step(120, ly0, 156, ly1, "Resolve call", r"$g = \mathit{callee}(o)$, $o \in O$;", r"$\mathit{pred}_p(g) = (f, s)$")
c.step(168, ly0, 210, ly1, "Propagate values", r"$\sigma(\mathsf{param}(g, i)) \supseteq$" + EV,
       r"$R_p \leftarrow R_p \cup \{g\}$;", r"$|[\![e]\!]_\sigma| > \kappa \Rightarrow \{\top\}$")
c.flow([(30, 33.5), (40, 33.5)], r"$E_p$", (35, 34.1))
c.flow([(62, 33.5), (72, 33.5)], r"$f \in W$", (67, 34.1))
c.flow([(220, 52.5), (220, 44.6), (90, 44.6), (90, 41)], r"$F_p$, $\{F_k\}$", (155, 45.1))
c.flow([(108, 33.5), (120, 33.5)], r"$O$", (114, 34.1))
c.flow([(156, 33.5), (168, 33.5)], r"$g$", (162, 34.1))
c.flow([(189, 26), (189, 21.5), (98, 21.5), (98, 26)],
       r"$\sigma$ grew: $W \leftarrow W \cup \mathit{readers}$", (143.5, 21), va="top")
c.step(120, 6, 176, 15, "Check termination", r"$W = \emptyset$, or budget: $\mathit{done}_p = \mathit{false}$")
c.flow([(80, 26), (80, 10.5), (120, 10.5)], r"$W$", (100, 11.1))

# ================================================================ decision  Delta, pi
c.frame(231, 4, 270, 133, r"Impact decision $\Delta$")
c.step(234, 30, 266, 44, "Intersect", r"$T_q \cap R_p \neq \emptyset$?",
       r"$\delta(q) = \Delta(T_q, R_p, \mathit{done}_p)$")
c.step(234, 6, 266, 19, "Trace back", r"$\pi(q) = \langle e, \ldots,$", r"$\mathit{pred}_p(t), t \rangle$")
c.flow([(226, 111), (250, 111), (250, 44)], r"$T_q$", (251, 80), ha="left", va="center")
c.flow([(176, 10.5), (234, 10.5)], r"$\mathit{pred}_p$, $O_p$", (198, 11.1))
c.flow([(216, 10.5), (216, 37), (234, 37)], r"$R_p$, $\mathit{done}_p$", (215, 18), ha="right", va="center")
c.flow([(250, 30), (250, 19)], r"$t \in T_q \cap R_p$", (251, 24.5), ha="left", va="center")

# ================================================================ outputs
c.text(287, 135.5, "Output", "b", va="top")
c.data(274, 28, 300, 46, r"Verdict $\delta(q)$", "REACHABLE,", "NO_PATH,", "UNKNOWN")
c.data(274, 5, 300, 20, r"Path $\pi(q)$", r"from $e \in E_p$", r"to $t \in T_q$")
c.flow([(266, 37), (274, 37)])
c.flow([(266, 12.5), (274, 12.5)])

c.figure.savefig(OUT / "fvra-transform.png", dpi=300, bbox_inches="tight", pad_inches=.05)
print("wrote", OUT / "fvra-transform.png")
