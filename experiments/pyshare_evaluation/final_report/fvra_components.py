"""Fig. B split into components, each with its formal notation, drawn from the code that runs.

  .venv/Scripts/python.exe experiments/pyshare_evaluation/final_report/fvra_components.py

Writes figures/framework/fvra-b0-overview.png ... fvra-b3-linking.png. One drawing unit is 0.1 inch.
Sources: src/pyshare/evaluation/rq3.py (P_DUAL, candidate_limit=100 from vf_experiment.py),
src/pyshare/localization/{retrieval/candidates.py, code/tracker.py, ranking/methods/pairwise.py},
tools/build_reachability.py (root_groups, group_key), tools/pyshare_facts.py (facts-7),
tools/pyshare_link.py (CONFIGS["T1"]), tools/pyshare_eval.py (answer). Black discs mark the contributions.
"""
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import Circle, Rectangle  # noqa: E402

OUT = Path(__file__).resolve().parent / "figures/framework"
OUT.mkdir(parents=True, exist_ok=True)
plt.rcParams.update({"font.family": "Times New Roman", "mathtext.fontset": "stix", "font.size": 10})
SIZE = 10


class Canvas:
    def __init__(self, width, height):
        self.figure = plt.figure(figsize=(width / 10, height / 10))
        self.ax = self.figure.add_axes([0, 0, 1, 1])
        self.ax.set(xlim=(0, width), ylim=(0, height))
        self.ax.axis("off")

    def frame(self, x0, y0, x1, y1, name="", lw=.8, color="#555555"):
        self.ax.add_patch(Rectangle((x0, y0), x1 - x0, y1 - y0, fill=False, lw=lw, edgecolor=color))
        if name:
            self.ax.text(x0 + .6, y1 - .4, name, ha="left", va="top", fontsize=SIZE + .5, fontweight="bold")

    def box(self, x0, y0, x1, y1, title, body=(), size=SIZE, double=False, align="center", gap=1.95):
        self.ax.add_patch(Rectangle((x0, y0), x1 - x0, y1 - y0, facecolor="white", edgecolor="black", lw=.9,
                                    zorder=2))
        if double:
            self.ax.add_patch(Rectangle((x0 + .45, y0 + .45), x1 - x0 - .9, y1 - y0 - .9, fill=False, lw=.7,
                                        zorder=3))
        lines = [(title, True)] * bool(title) + [(line, False) for line in body]
        top = (y0 + y1) / 2 + gap * (len(lines) - 1) / 2
        x = (x0 + x1) / 2 if align == "center" else x0 + 1.0
        for i, (text, bold) in enumerate(lines):
            self.ax.text(x, top - i * gap, text, ha=align, va="center", fontsize=size, zorder=3,
                         fontweight="bold" if bold else "normal")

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

    def note(self, x, y, text, ha="center", va="bottom", size=SIZE - .7, italic=True):
        self.ax.text(x, y, text, ha=ha, va=va, fontsize=size, style="italic" if italic else "normal", zorder=4)

    def mark(self, x, y, number):
        self.ax.add_patch(Circle((x, y), 1.2, facecolor="black", zorder=5))
        self.ax.text(x, y - .05, str(number), ha="center", va="center", fontsize=SIZE - .5, color="white",
                     fontweight="bold", zorder=6)

    def save(self, name):
        self.figure.savefig(OUT / f"{name}.png", dpi=300, bbox_inches="tight", pad_inches=.05)
        plt.close(self.figure)
        print("wrote", OUT / f"{name}.png")


# ================================================================ B0: overview
c = Canvas(112, 40)
c.frame(1, 1, 18, 39, "Input")
c.box(2.5, 29, 16.5, 36.5, "", ["CVE $c$", r"$(d_c,\ w_c,\ \Delta_c)$"])
c.box(2.5, 20, 16.5, 26.5, "", ["Vulnerable source", r"functions $\mathcal{F}(x)$"])
c.box(2.5, 11, 16.5, 17.5, "", [r"Application $s_p$", r"entry points $E_p$"])
c.box(2.5, 2.5, 16.5, 8.5, "", ["Environment", r"$D_p=\{x_1,\dots,x_n\}$"])

c.box(23, 24, 50, 36.5, "Localization (Fig. B1)", [r"$L:\ (c,\ \mathcal{F}(x))\ \mapsto\ \hat{V}^{K}_{c}$",
                                                   "retrieval, then pairwise LLM ranking"])
c.box(23, 2.5, 50, 17.5, "Release facts (Fig. B2)", [r"$x\ \mapsto\ \{r_1,\dots,r_m\}$ import roots",
                                                    r"$\mathcal{K}[k(r)]=\Sigma(r)$, built once",
                                                    r"$\Sigma(s_p)$ for the application"])
c.box(57, 2.5, 82, 17.5, "Linking (Fig. B3)", [r"$\Phi(s_p,\ D_p,\ E_p)=(R_p,\ \pi,\ O,\ \sigma)$",
                                              r"reached set $R_p$, callers $\pi$,", r"open calls $O$, status $\sigma$"])
c.box(88, 2.5, 110, 36.5, r"Decision $\delta(q)$", [r"for each $q=(p,c,x)$:", r"$T_q=\hat{V}^{K}_{c}$ or $V^{*}_{q}$", "",
                                                     r"$T_q\cap R_p\neq\emptyset$:", r"REACHABLE, witness $W_q$", "",
                                                     r"$\sigma\neq$ DONE:", "UNKNOWN", "", "otherwise:", "NO_PATH"],
      gap=2.25)
c.arrow([(16.5, 32.75), (23, 32.75)])
c.arrow([(16.5, 23.25), (19.5, 23.25), (19.5, 27.5), (23, 27.5)])
c.arrow([(16.5, 14.25), (19.5, 14.25), (19.5, 12), (23, 12)])
c.arrow([(16.5, 5.5), (23, 5.5)])
c.arrow([(50, 10), (57, 10)], r"$\Sigma$ on demand", (53.5, 10.4))
c.arrow([(50, 30), (88, 30)], r"targets $T_q$ (RQ3: $\hat{V}^{K}_{c}$)", (69, 30.4))
c.arrow([(82, 10), (88, 10)])
c.line([(16.5, 15.8), (20.8, 15.8), (20.8, 19.6), (54.5, 19.6), (54.5, 14)])
c.arrow([(54.5, 14), (57, 14)])
c.note(37, 20.0, r"$E_p$", va="bottom")
c.mark(50, 36.5, 4)
c.mark(23, 17.5, 1)
c.mark(50, 17.5, 2)
c.mark(82, 17.5, 3)
c.save("fvra-b0-overview")

# ================================================================ B1: localization
c = Canvas(122, 48)
c.frame(1, 1, 17, 47, "Input")
c.box(2.5, 33, 15.5, 43.5, "", ["CVE $c$", r"description $d_c$", r"CWE $w_c$", r"patch $\Delta_c$ (optional)"])
c.box(2.5, 18, 15.5, 26, "", ["Vulnerable", "source functions", r"$\mathcal{F}(x)$"])
c.box(20.5, 34, 40, 43.5, "Query", [r"$q_c=d_c\ \oplus\ \mathrm{CWE}(w_c)$"])
c.box(44.5, 38.5, 64, 44.5, "BM25", [r"$s_{lex}(f)$"])
c.box(44.5, 31, 64, 37, "Embedding", [r"$s_{sem}(f)$"])
c.box(68.5, 31, 96, 44.5, "Reciprocal rank fusion",
      [r"$s(f)=0.45/(60+r_{lex}(f))$", r"$\qquad+\ 0.55/(60+r_{sem}(f))$", r"divided by $\max_f s(f)$",
       r"$r_{lex}$ only where $s_{lex}(f)>0$"], gap=2.25)
c.box(20.5, 16, 64, 27, r"Patch tracker (only with $\Delta_c$)",
      [r"$S_0$: $f$ overlaps changed lines or hunk scope, is named by a changed call,",
       "or references a changed symbol (name fan-out capped)",
       r"$S_\Delta$: $S_0$ expanded over callers, callees and data peers, depth $\leq 2$"], size=SIZE - .4)
c.box(68.5, 16, 96, 27, r"Candidate pool, $|P_c|\leq 100$",
      [r"with $\Delta_c$: $S_\Delta$ first, then by $s(f)$", r"without $\Delta_c$: top 100 by $s(f)$",
       r"evidence $\mathrm{ev}(f)$ kept per candidate"], size=SIZE - .3)
c.box(20.5, 2.5, 64, 12.5, "Pairwise LLM judge",
      [r"$J(q_c,f_a,f_b)\in\{1,\ \frac{1}{2},\ 0\}$ for A, TIE, B",
       "shown: description, name, file, lines, source (2,200 characters)"], size=SIZE - .3)
c.box(68.5, 2.5, 96, 12.5, "Swiss rounds, then finalists",
      [r"start order: $s(f)+\min(0.5,\ 0.1\,|\mathrm{ev}(f)|)$", "8 rounds pair neighbours by score;",
       r"top 20 play every pair: $w(f)=\sum J\ /\ \max$"], size=SIZE - .3)
c.box(100.5, 2.5, 120.5, 12.5, "Output", [r"$\hat{V}^{K}_{c}$: top $K$ by $w(f)$", r"(ranked list, $\leq 20$)"])
c.box(100.5, 31, 120.5, 44.5, "Binding", ["to the installed release", "by qualified name,", "file and line",
                                         r"$\rightarrow$ targets $T_q$"])
c.arrow([(15.5, 40), (20.5, 40)])
c.arrow([(40, 41.5), (44.5, 41.5)])
c.arrow([(40, 34.5), (42.2, 34.5), (42.2, 34), (44.5, 34)])
c.line([(15.5, 22), (18.5, 22), (18.5, 29), (42.2, 29), (42.2, 34.5)])
c.note(30, 29.3, r"scored over every $f\in\mathcal{F}(x)$")
c.arrow([(18.5, 22), (20.5, 22)])
c.arrow([(15.5, 35), (17.8, 35), (17.8, 24), (20.5, 24)])
c.note(17.6, 30.8, r"$\Delta_c$", ha="right", va="center", italic=False)
c.arrow([(64, 41.5), (68.5, 41.5)])
c.arrow([(64, 34), (68.5, 34)])
c.arrow([(64, 21.5), (68.5, 21.5)])
c.arrow([(82.25, 31), (82.25, 27)])
c.arrow([(82.25, 16), (82.25, 12.5)])
c.arrow([(64, 7.5), (68.5, 7.5)], "used by", (66.25, 7.9))
c.arrow([(96, 7.5), (100.5, 7.5)])
c.arrow([(110.5, 12.5), (110.5, 31)])
c.mark(120.5, 44.5, 4)
c.save("fvra-b1-localization")

# ================================================================ B2: release facts
c = Canvas(122, 50)
c.frame(1, 1, 17, 49, "Input")
c.box(2.5, 33, 15.5, 43, "", ["Release archive $x$", "in $D_p$", "(wheel or sdist)"])
c.box(2.5, 9, 15.5, 19, "", ["Application", r"snapshot $s_p$", "(never shared)"])
c.box(20.5, 33, 38, 43, "Split by import root", [r"$x\mapsto\{r_1,\dots,r_m\}$"])
c.box(42, 33, 74, 43, "Content key", [r"$k(r)=\mathrm{SHA256}(\mathrm{stem}(r)\ \|$",
                                      r"$\langle\,\mathrm{path}_i,\ \mathrm{SHA256}(\mathrm{bytes}_i)\,\rangle_{i})$",
                                      "same sources, same key"])
c.box(78, 34.5, 92, 41.5, "", [r"$k(r)\in\mathcal{K}$ ?"])
c.box(98, 33, 120.5, 43, r"Fact store $\mathcal{K}$", [r"$\mathcal{K}[k(r)]=\Sigma(r)$", "format facts-7",
                                                     "read by every application"], double=True)
c.arrow([(15.5, 38), (20.5, 38)])
c.arrow([(38, 38), (42, 38)])
c.arrow([(74, 38), (78, 38)])
c.arrow([(92, 38), (98, 38)], "hit: reuse", (95, 38.4))
c.box(20.5, 3, 38, 26, "Parse", ["each module of $r$", "into an AST;", "a file that does", "not parse is skipped",
                                 "and recorded"])
c.box(42, 3, 80, 26, r"Records of $\Sigma(r)$",
      [r"module $m$: imports, bindings $n\mapsto[e]$, star imports",
       r"class $C$: bases $[e]$, methods $n\mapsto f$,", r"attributes $n\mapsto[e]$",
       r"function $f$: kind, parameters, types $\tau_f(n)$,", r"defaults, decorators $[e]$, locals $n\mapsto[e]$,",
       r"returns $[e]$, call sites $(\ell,\ e,\ \bar{e},\ \{n{:}e\})$,", r"attribute reads $(\ell,\ e,\ n)$"],
      size=SIZE - .3, gap=2.25)
c.box(84, 3, 120.5, 26, r"Symbolic values $e$",
      [r"$e::=g(n)\mid p(f,n)\mid l(f,n)\mid a(e,n)$", r"$\mid c(e)\mid t(e)\mid \mathrm{import}(e)\mid s(\mathit{text})$",
       r"$\mid f\mid C\mid b(\tau)\mid \mathrm{super}(C)\mid \mathrm{prop}(e)$", r"$\mid e_1|\cdots|e_k\mid u$", "",
       r"$k\leq 6$ per name, depth $\leq 8$", "resolved only when linked (Fig. B3)"], size=SIZE - .2, gap=2.25)
c.arrow([(85, 34.5), (85, 30.5), (29.25, 30.5), (29.25, 26)], "miss: extract", (57, 30.9))
c.arrow([(15.5, 14), (20.5, 14)])
c.arrow([(38, 14), (42, 14)])
c.line([(80, 14.5), (84, 14.5)])
c.arrow([(76, 26), (76, 28.6), (109, 28.6), (109, 33)], r"store $\Sigma(r)$ under $k(r)$", (100, 29.0))
c.mark(120.5, 26, 1)
c.mark(74, 43, 2)
c.save("fvra-b2-facts")

# ================================================================ B3: linking and decision
c = Canvas(134, 58)
c.frame(1, 1, 64, 57, r"(a) Linking $\Phi$ and decision $\delta$")
c.box(2.5, 43, 16, 52, "", [r"Entry points $E_p$", "application and", "package-activated"])
c.box(2.5, 27, 16, 36, "", [r"Fact store $\mathcal{K}$", r"and $\Sigma(s_p)$"], double=True)
c.box(2.5, 4, 16, 12.5, "", [r"Targets $T_q$", "of every query", "of the application"])
c.box(21, 43, 40, 52, r"Worklist $Q\leftarrow E_p$",
      [r"class $\mapsto$ its __init__", "module bodies: silent pass", "(constructor arguments only)"], size=SIZE - .4)
c.box(21, 28, 40, 38, r"Process $f\in Q$",
      ["call sites, decorators,", "property reads"], size=SIZE - .3)
c.box(45, 28, 62, 38, r"Evaluate $[\![e]\!]\subseteq\mathcal{V}$",
      ["rules in (b);", r"$|[\![e]\!]|>60\ \Rightarrow\ \emptyset$"], size=SIZE - .3)
c.box(45, 15, 62, 25, "Call rule", [r"$A(g,p_i)\ \cup\!=\ [\![\bar{e}_i]\!]$", r"reach $g$: $\pi(g)=(f,\ell,\kappa)$"],
      size=SIZE - .3)
c.box(21, 15, 40, 25, "Unresolved site", [r"$O\ \cup\!=\ (f,\ \ell,\ n,\ \mathit{reason})$"], size=SIZE - .3)
c.box(21, 4, 40, 12.5, r"Status $\sigma$", [r"DONE when $Q=\emptyset$", "TIMEOUT after 120 s", r"SIZE_LIMIT: $|R_p|>300{,}000$"],
      size=SIZE - .4)
c.box(45, 4, 62, 12.5, r"Decision $\delta(q)$", [r"$T_q\cap R_p\neq\emptyset$: REACHABLE", r"$\sigma\neq$ DONE: UNKNOWN",
                                              "otherwise: NO_PATH"], size=SIZE - .4)
c.arrow([(16, 47.5), (21, 47.5)])
c.arrow([(30.5, 43), (30.5, 38)], "pop", (31.1, 39.2), ha="left", va="center")
c.arrow([(40, 33), (45, 33)], r"site $e$", (42.5, 33.4))
c.arrow([(16, 31.5), (19, 31.5), (19, 40.6), (53.5, 40.6), (53.5, 38)], r"load $\Sigma(r)$ when a name of $r$ is first needed",
        (50, 41.0))
c.arrow([(53.5, 28), (53.5, 25)], r"values $v$", (54.1, 26.5), ha="left", va="center")
c.arrow([(45, 30), (42.5, 30), (42.5, 20), (40, 20)])
c.note(42.2, 26.5, r"$\emptyset$", ha="right", va="center", italic=False)
c.line([(62, 20), (63, 20), (63, 54.5), (30.5, 54.5)])
c.arrow([(30.5, 54.5), (30.5, 52)])
c.note(47, 54.9, r"new $g$ joins $Q$; a grown set re-runs its readers")
c.arrow([(30.5, 15), (30.5, 12.5)])
c.arrow([(40, 8.25), (45, 8.25)])
c.arrow([(16, 8.25), (18.5, 8.25), (18.5, 2.0), (53.5, 2.0), (53.5, 4)])
c.note(36, 2.3, "witness $W_q$: follow $\\pi$ back to $E_p$")
c.mark(64, 57, 3)

c.frame(67, 1, 133, 57, r"(b) Evaluation rules over values $\mathcal{V}$")
rules = [
    r"$\mathcal{V}\ni v::=\mathrm{func}\ f\mid\mathrm{bound}(f,v)\mid\mathrm{class}\ C\mid\mathrm{inst}\ C\mid\mathrm{mod}\ m$",
    r"$\qquad\mid\mathrm{prop}\ f\mid\mathrm{super}\ C\mid\mathrm{prim}\ \tau\mid\mathrm{ext}\ n\mid\mathrm{made}\ n$",
    "",
    r"$[\![g(n)]\!]=\mathrm{resolve}(n)$: module members, star imports;",
    r"$\qquad$loads the import root of $n$ the first time",
    r"$[\![p(f,n)]\!]=A(f,n)\ \cup\ [\![\tau_f(n)]\!]\ \cup\ [\![\mathrm{default}_f(n)]\!]$",
    r"$\qquad$self $\mapsto\mathrm{inst}\ C$; request $\mapsto$ framework request type",
    r"$[\![a(e,n)]\!]=\bigcup_{v\in[\![e]\!]}\mathrm{attr}(v,n)$: method order, attributes,",
    r"$\qquad$properties, Django settings and their defaults",
    r"$[\![c(e)]\!]$: $\mathrm{func}\to$ returns, $\mathrm{class}\ C\to\mathrm{inst}\ C$, $\mathrm{inst}\to$ __call__",
    r"$[\![t(e)]\!]=\mathrm{inst}\ C\ \cup\ \{\mathrm{inst}\ C'\ :\ C'\prec C\}$ if at most 8 subclasses",
    r"$[\![\mathrm{import}(e)]\!]=\mathrm{resolve}(\mathit{text})$ for each string in $[\![e]\!]$",
    r"$[\![e_1|\cdots|e_k]\!]=\bigcup_i[\![e_i]\!]$,   $[\![u]\!]=\emptyset$",
    "",
    r"Call at $(f,\ell,e,\bar{e})$, for each $v\in[\![e]\!]$:",
    r"$\quad\mathrm{class}\ C$: call __init__, __new__, __post_init__ bound to $\mathrm{inst}\ C$",
    r"$\quad\mathrm{inst}\ C$: call __call__;   $\mathrm{func}/\mathrm{bound}\ g$: bind $\bar{e}$, reach $g$",
    r"$\quad\mathrm{ext}\ n$ of the standard library: reach the callbacks in $\bar{e}$",
    r"Decorator $d$ on $f$: $A(d,p_1)\ni f$, reach what $d$ returns",
    r"Edge kinds $\kappa$: name, receiver, constructor, callback, decorator, property",
]
for i, text in enumerate(rules):
    c.ax.text(68.5, 53.5 - i * 2.5, text, ha="left", va="center", fontsize=SIZE - .2)
c.mark(133, 57, 1)
c.save("fvra-b3-linking")
