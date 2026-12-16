"""Figures of Chapter VI (v15), drawn from stored results only.

  <python with matplotlib> experiments/pyshare_evaluation/final_report/figures.py
"""
from collections import Counter
import csv
import gzip
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import PathPatch, Rectangle  # noqa: E402
from matplotlib.path import Path as Shape  # noqa: E402

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
STATS = HERE.parent / "stats"
RUN = REPO / "artifacts/pipeline_runs/evaluation-v15-20261214"
BLUE, ORANGE, AQUA, YELLOW = "#257de0", "#f47230", "#00b894", "#f2a600"
INK, MUTED, GRID, AXIS, GRAY = "#191919", "#666666", "#e7e7e7", "#c2c2c2", "#a3a3a3"
WIDTH = 6.3  # inches: the text width of the report, so type prints at its real size
plt.rcParams.update({
    "font.family": "Arial", "font.size": 9, "text.color": INK, "axes.edgecolor": AXIS, "axes.labelcolor": MUTED,
    "xtick.color": MUTED, "ytick.color": MUTED, "axes.spines.top": False, "axes.spines.right": False,
    "axes.axisbelow": True, "axes.titlesize": 9, "axes.titleweight": "bold", "axes.titlelocation": "left",
    "grid.color": GRID, "grid.linewidth": .8, "legend.frameon": False, "savefig.dpi": 300})


def table(name):
    with (STATS / name).open(encoding="utf-8-sig", newline="") as stream:
        return list(csv.DictReader(stream))


def save(figure, name):
    figure.savefig(HERE / f"figures/{name}.png", bbox_inches="tight", pad_inches=.06)
    plt.close(figure)


def precision_recall():
    rows = {row["config"]: {k: 100 * float(v) for k, v in row.items() if k != "config"} for row in table("accuracy.csv")}
    figure, axis = plt.subplots(figsize=(WIDTH, 4))
    for f1 in (20, 40, 60, 80):
        points = [(r, f1 * r / (2 * r - f1)) for r in [f1 / 2 + x / 10 for x in range(1, 1000)] if r <= 100]
        points = [(r, p) for r, p in points if p <= 100]
        axis.plot(*zip(*points), color=GRID, lw=1, zorder=0)
        axis.text(101, 100 * f1 / (200 - f1), f"F1 = {f1}", color=MUTED, fontsize=8, va="center")
    for key, label, dx, dy, side in (
            ("B0", "SCA alert, any scanner", -2, 5, "right"), ("B1", "Package imported", -2, 5, "right"),
            ("pycg", "PyCG", 0, 5, "center"), ("pyflow", "PyFlow", 0, 5, "center"),
            ("semgrep", "Semgrep reachability", 3, -5, "left"), ("N", "F-VRA, name matching", 3, 6, "left"),
            ("T1", "F-VRA", 2, -5, "left")):
        row, color = rows[key], BLUE if key == "T1" else GRAY
        axis.plot([row["recall_low"], row["recall_high"]], [row["precision"]] * 2, color=color, lw=1.4, alpha=.6)
        axis.plot([row["recall"]] * 2, [row["precision_low"], row["precision_high"]], color=color, lw=1.4, alpha=.6)
        axis.plot(row["recall"], row["precision"], "o", ms=8, color=color, mec="white", mew=1.3)
        axis.text(row["recall"] + dx, row["precision"] + dy, label, ha=side, va="center",
                  fontweight="bold" if key == "T1" else "normal")
    axis.set(xlim=(0, 100), ylim=(0, 110), xlabel="Recall (%)", ylabel="Precision (%)", yticks=range(0, 101, 20))
    save(figure, "1-precision-recall")


TOOLS = (("SCA alert, any scanner", 338, 3, 0, 3, 893, 0), ("Package imported", 290, 51, 0, 506, 390, 0),
         ("PyCG", 34, 31, 276, 149, 0, 747), ("PyFlow", 93, 202, 46, 827, 0, 69),
         ("Semgrep reachability", 47, 173, 121, 595, 16, 285), ("F-VRA, name matching", 127, 214, 0, 895, 1, 0),
         ("F-VRA", 213, 127, 1, 880, 16, 0))  # TP, FN, no answer (+), TN, FP, no answer (-)


def outcomes():
    figure, axes = plt.subplots(1, 2, figsize=(WIDTH, 2.9), sharey=True)
    parts = ((BLUE, "Correct"), (ORANGE, "Wrong"), ("#d4d4d4", "No answer"))
    for axis, title, columns, total in ((axes[0], "341 reachable queries", (1, 2, 3), 341),
                                        (axes[1], "896 unreachable queries", (4, 5, 6), 896)):
        for y, row in enumerate(reversed(TOOLS)):
            left = 0
            assert sum(row[c] for c in columns) == total
            for (color, label), column in zip(parts, columns):
                share = 100 * row[column] / total
                axis.barh(y, share, left=left, height=.62, color=color, ec="white", lw=1.2,
                          label=label if y == 0 and axis is axes[0] else None)
                if share >= 7:
                    axis.text(left + share / 2, y, f"{share:.0f}", ha="center", va="center", fontsize=8,
                              color="white" if color != "#d4d4d4" else INK)
                left += share
        axis.set(xlim=(0, 100), title=title, xlabel="Share of queries (%)")
        axis.tick_params(length=0)
        axis.spines["left"].set_visible(False)
    axes[0].set_yticks(range(len(TOOLS)), [row[0] for row in reversed(TOOLS)], color=INK)
    axes[0].get_yticklabels()[0].set_fontweight("bold")
    figure.legend(loc="upper center", ncol=3, bbox_to_anchor=(.58, 1.06), fontsize=8.5)
    figure.tight_layout(w_pad=1.5)
    save(figure, "1-outcomes")


def overlap():
    parts = (("F-VRA only", 106, "#1757ac"), ("F-VRA and PyFlow", 71, "#338ced"),
             ("F-VRA, PyFlow and Semgrep", 22, "#7fb6f2"), ("F-VRA and Semgrep", 14, "#b6d5f8"),
             ("Semgrep only", 11, AQUA), ("No tool", 117, "#d4d4d4"))
    assert sum(n for _l, n, _c in parts) == 341
    figure, axis = plt.subplots(figsize=(WIDTH, 2.5))
    wedges, _ = axis.pie([n for _l, n, _c in parts], colors=[c for _l, _n, c in parts], startangle=90, counterclock=False,
                         wedgeprops={"width": .38, "edgecolor": "white", "linewidth": 1.5}, radius=1)
    axis.text(0, .08, "341", ha="center", va="center", fontsize=13, fontweight="bold")
    axis.text(0, -.2, "reachable", ha="center", va="center", fontsize=8, color=MUTED)
    axis.legend(wedges, [f"{label}: {n} ({100 * n / 341:.1f}%)" for label, n, _c in parts], loc="center left",
                bbox_to_anchor=(1.05, .5), fontsize=8.5, handlelength=1, handleheight=1)
    axis.set(aspect="equal")
    save(figure, "1b-overlap")


def alert_flow():
    figure, axis = plt.subplots(figsize=(WIDTH, 3.3))
    gap, found, false, missed, rest = 55, 212, 16, 126, 877
    total = found + false + missed + rest

    def band(x0, x1, left, right, size, color, alpha):
        mid = (x0 + x1) / 2
        axis.add_patch(PathPatch(Shape(
            [(x0, left), (mid, left), (mid, right), (x1, right), (x1, right + size), (mid, right + size),
             (mid, left + size), (x0, left + size), (x0, left)], [1, 4, 4, 4, 2, 4, 4, 4, 79]), fc=color, alpha=alpha, lw=0))
    drop, keep = missed + rest, found + false
    band(.05, .45, 0, 0, drop, GRAY, .35)
    band(.05, .45, drop, drop + gap, keep, BLUE, .4)
    high = rest + false + gap
    band(.5, .95, 0, 0, rest, GRAY, .35)
    band(.5, .95, rest, high, missed, ORANGE, .7)
    band(.5, .95, drop + gap, rest, false, YELLOW, .95)
    band(.5, .95, drop + gap + false, high + missed, found, BLUE, .4)
    for x, spans in ((0, [(0, total)]), (.45, [(0, drop), (drop + gap, keep)]), (.95, [(0, rest + false), (high, missed + found)])):
        for low, size in spans:
            axis.add_patch(Rectangle((x, low), .05, size, fc="#474747", lw=0))
    top = total + gap + 35
    for x, text in ((.025, "SCA alerts"), (.475, "F-VRA finding"), (.975, "Reference label")):
        axis.text(x, top, text, ha="center", color=MUTED)
    axis.text(-.02, total / 2, f"{total:,}", ha="right", va="center", fontweight="bold")
    axis.text(.25, drop + gap / 2 + keep / 2, f"Path found: {keep}", ha="center", va="center", fontweight="bold")
    axis.text(.25, drop / 2, f"No path found:\n{drop:,}", ha="center", va="center", fontweight="bold")
    axis.text(1.02, high + missed + found / 2, f"{found} reachable, kept", va="center")
    axis.text(1.02, high + missed / 2, f"{missed} reachable, set aside", va="center")
    axis.text(1.02, rest + 6, f"{false} unreachable, kept", va="center")
    axis.text(1.02, rest / 2, f"{rest} unreachable, set aside", va="center")
    axis.set(xlim=(-.12, 1.42), ylim=(-8, top + 60))
    axis.axis("off")
    save(figure, "2-alert-flow")


def ablation():
    rows = {row["removed"]: [100 * float(row[k]) for k in ("f1_gain_of_t1", "low", "high")] for row in table("ablation.csv")}
    names = (("A-names", "Type inference"), ("A-callback", "Callbacks and decorators"), ("A-params", "Values passed as parameters"),
             ("A-framework", "Framework rules"), ("A-cross", "Parameters across packages"), ("A-declared", "Declared parameter types"))
    figure, axis = plt.subplots(figsize=(WIDTH, 2.3))
    for y, (key, _label) in enumerate(reversed(names)):
        value, low, high = rows[key]
        color = BLUE if low > 0 else GRAY
        axis.plot([low, high], [y, y], color=color, lw=2)
        axis.plot(value, y, "o", ms=7.5, color=color, mec="white", mew=1.2)
        axis.text(50, y, f"{value:+.1f}".replace("-", "−"), ha="right", va="center")
    axis.axvline(0, color=MUTED, lw=1, zorder=0)
    axis.set_yticks(range(len(names)), [label for _key, label in reversed(names)], color=INK)
    axis.set(xlim=(-4, 50), xlabel="F1 points lost when the part is removed")
    axis.grid(axis="x")
    axis.tick_params(length=0)
    axis.spines["left"].set_visible(False)
    save(figure, "3-ablation")


def path_structure():
    labels = {row["query_id"]: row for row in json.loads((RUN / "inputs/labels.json").read_text(encoding="utf-8"))}
    found, count = Counter(), Counter()
    for path in (RUN / "eval/final/T1").glob("*.json"):
        for key, answer in json.loads(path.read_text(encoding="utf-8"))["answers"].items():
            if labels[key]["decision"] != "REACHABLE":
                continue
            length, steps = len(labels[key]["path"]), sum(edge["kind"] == "implicit" for edge in labels[key]["edges"])
            cell = (min(steps, 3), next(i for i, top in enumerate((1, 3, 6, 9, 999)) if length <= top))
            count[cell] += 1
            found[cell] += answer["verdict"] == "REACHABLE"
    assert sum(count.values()) == 341 and sum(found.values()) == 213
    ramp = matplotlib.colors.LinearSegmentedColormap.from_list("blue", ["#eaf3fe", "#9dc8f7", "#338ced", "#1757ac"])
    figure, axis = plt.subplots(figsize=(WIDTH, 2.75))
    for (row, column), n in count.items():
        share, small = found[row, column] / n, n < 10
        axis.add_patch(Rectangle((column - .48, row - .46), .96, .92, fc="#f4f4f4" if small else ramp(share), lw=0))
        ink = MUTED if small else "white" if share > .55 else INK
        axis.text(column, row - .09, f"{100 * share:.0f}%", ha="center", va="center", color=ink, fontsize=10, fontweight="bold")
        axis.text(column, row + .23, f"{found[row, column]} of {n}", ha="center", va="center", color=ink, fontsize=8)
    axis.set_xticks(range(5), ["1", "2–3", "4–6", "7–9", "10 or more"], color=INK)
    axis.set_yticks(range(4), ["0", "1", "2", "3 or more"], color=INK)
    axis.set(xlim=(-.5, 4.5), ylim=(3.5, -.5), xlabel="Functions on the reference path", ylabel="Steps made by a framework")
    axis.tick_params(length=0)
    for side in axis.spines.values():
        side.set_visible(False)
    save(figure, "4-path-structure")


def cost():
    rows = table("cost_repos.csv")
    figure, axis = plt.subplots(figsize=(WIDTH, 3))
    for key, color, line, label in (
            ("t1_cold_slice", BLUE, "-", "F-VRA, dependency slice"), ("t1_cold_full", BLUE, (0, (4, 2)), "F-VRA, all installed packages"),
            ("pyflow", ORANGE, "-", "PyFlow"), ("pycg", AQUA, "-", "PyCG (stops included)")):
        values = sorted(float(row[key]) for row in rows)
        axis.step(values, [100 * (i + 1) / len(values) for i in range(len(values))], where="post", color=color, lw=2, ls=line, label=label)
    axis.legend(loc="upper left", fontsize=8.5, handlelength=2.6)
    axis.set_xscale("log")
    axis.set_xticks([1, 10, 60, 600, 3600], ["1 s", "10 s", "1 min", "10 min", "1 h"])
    axis.minorticks_off()
    axis.set(xlabel="Time for one application, from scratch (log scale)", ylabel="Applications finished\nor stopped (%)", ylim=(0, 101))
    axis.grid()
    save(figure, "5-cost")


def sharing():
    data = json.loads((HERE / "data/sharing.json").read_text(encoding="utf-8"))
    figure, axes = plt.subplots(1, 2, figsize=(WIDTH, 2.8), width_ratios=(1, 1.25))
    axis = axes[0]
    whole = data["all installed"]
    count = range(1, len(whole["shared_curve"]) + 1)
    axis.plot(count, [v / 3600 for v in whole["alone_curve"]], color=ORANGE, lw=2, label="Each application alone")
    axis.plot(count, [v / 3600 for v in whole["shared_curve"]], color=BLUE, lw=2, label="Package facts shared")
    axis.set(xlabel="Applications analysed", ylabel="Cumulative CPU time (h)", xlim=(0, len(count)), ylim=(0, None),
             title="All installed packages")
    axis.legend(loc="upper left", fontsize=8)
    axis.grid(axis="y")
    axis = axes[1]
    for values, color, line, label in (
            (data["slice"]["scratch_seconds"], BLUE, "-", "F-VRA, dependency slice"),
            (whole["scratch_seconds"], BLUE, (0, (4, 2)), "F-VRA, all installed"),
            (data["pyflow"]["seconds"], ORANGE, "-", "PyFlow"), (data["pycg"]["seconds"], AQUA, "-", "PyCG (stops included)")):
        values = sorted(values)
        axis.step(values, [100 * (i + 1) / len(values) for i in range(len(values))], where="post", color=color, lw=2, ls=line, label=label)
    axis.set_xscale("log")
    axis.set_xticks([.1, 1, 10, 60, 600, 3600], ["0.1 s", "1 s", "10 s", "1 min", "10 min", "1 h"])
    axis.minorticks_off()
    axis.set(xlabel="Time for one application from scratch", ylabel="Applications done (%)", ylim=(0, 101),
             title="Per application")
    axis.legend(loc="upper center", bbox_to_anchor=(.45, -.3), ncol=2, fontsize=7.5, handlelength=2.4)
    axis.grid()
    figure.tight_layout(w_pad=1.8)
    save(figure, "5-sharing")


def localization():
    with gzip.open(HERE / "data/ranks.json.gz", "rt", encoding="utf-8") as stream:
        data = json.load(stream)
    modes = {"P_DUAL_PRESENT": ("Patch present", BLUE, "-"), "P_DUAL_HIDDEN": ("Patch hidden", ORANGE, "-"),
             "D_LEX": ("Lexical", YELLOW, "-"), "D_SEM": ("Semantic", AQUA, (0, (3, 1.2)))}
    rows = {mode: {row["case"]: row for row in data if row["mode"] == mode} for mode in modes}
    cases = sorted(set.intersection(*(set(found) for found in rows.values())))
    assert len(cases) == 1672

    def curve(mode, k, kind, field="ranks"):
        total = 0
        for case in cases:
            ranks = rows[mode][case][field]
            good = sum(rank is not None and rank <= k for rank in ranks)
            total += {"hit": good > 0, "recall": good / len(ranks), "full": good == len(ranks)}[kind]
        return 100 * total / len(cases)
    figure, axes = plt.subplots(1, 3, figsize=(WIDTH, 2.6), sharey=True)
    for axis, (kind, title) in zip(axes, (("hit", "Hit@K"), ("recall", "Recall@K"), ("full", "Full-Set Recall@K"))):
        for mode, (label, color, line) in modes.items():
            axis.plot(range(1, 21), [curve(mode, k, kind) for k in range(1, 21)], color=color, lw=2, ls=line, label=label)
        axis.axvline(5, color=AXIS, lw=1, zorder=0)
        axis.set(title=title, xlabel="K", xlim=(1, 20), ylim=(0, 100), xticks=[1, 5, 10, 15, 20])
        axis.grid(axis="y")
    axes[0].set_ylabel("Average over cases (%)")
    handles, labels = axes[0].get_legend_handles_labels()
    figure.legend(handles, labels, loc="upper center", ncol=4, bbox_to_anchor=(.5, 1.07))
    figure.tight_layout(w_pad=1.2)
    save(figure, "6-rank-curves")

    figure, axes = plt.subplots(1, 2, figsize=(WIDTH, 2.7), width_ratios=(1, 2))
    axis = axes[0]
    for mode, name, dy in (("P_DUAL_PRESENT", "Patch present", 5), ("P_DUAL_HIDDEN", "Patch hidden", -14)):
        before, after = curve(mode, 5, "hit", "pool"), curve(mode, 5, "hit")
        axis.plot([0, 1], [before, after], "o-", color=modes[mode][1], lw=2, ms=7, mec="white", mew=1.2)
        axis.text(-.09, before, f"{before:.1f}", ha="right", va="center")
        axis.text(1.09, after, f"{after:.1f}", va="center")
        axis.text(.5 if dy > 0 else .75, (before + after) / 2 + dy + (0 if dy > 0 else -2), name, ha="center", color=INK, fontsize=8)
    axis.set(xlim=(-.5, 1.5), ylim=(25, 95), ylabel="Hit@5 (%)", title="Effect of reranking")
    axis.set_xticks([0, 1], ["Retrieval", "After LLM"], color=INK)
    axis = axes[1]
    parts = (("Rank 1", "#1757ac"), ("Rank 2–5", "#519ced"), ("Rank 6–20", "#b6d5f8"), ("In pool, below 20", "#f9b795"),
             ("Not in the pool", "#d4d4d4"))
    for y, mode in enumerate(("P_DUAL_HIDDEN", "P_DUAL_PRESENT")):
        count = Counter()
        for case in cases:
            row = rows[mode][case]
            best = min((rank for rank in row["ranks"] if rank), default=999)
            count[0 if best == 1 else 1 if best <= 5 else 2 if best <= 20 else 3 if any(row["pool"]) else 4] += 1
        left = 0
        for i, (label, color) in enumerate(parts):
            share = 100 * count[i] / len(cases)
            axis.barh(y, share, left=left, height=.5, color=color, ec="white", lw=1.5, label=label if y == 0 else None)
            axis.text(left + share / 2, y, f"{share:.0f}", ha="center", va="center", color="white" if i == 0 else INK)
            left += share
    axis.set_yticks([0, 1], ["Patch\nhidden", "Patch\npresent"], color=INK)
    axis.set(xlim=(0, 100), ylim=(-.45, 1.45), xlabel="Cases (%)", title="Where the first correct function ends up")
    axis.legend(ncol=3, fontsize=8, loc="upper center", bbox_to_anchor=(.48, -.24), columnspacing=1, handlelength=1.2)
    axis.tick_params(length=0)
    axis.spines["left"].set_visible(False)
    figure.tight_layout(w_pad=1.5)
    save(figure, "7-ranking-loss")


def target_choice():
    data = json.loads((HERE / "data/targets_moves.json").read_text(encoding="utf-8"))
    names = [name for name in data if name != "Reference functions"]
    places = [0, 1.5, 2.5, 3.5, 5, 6, 7]
    figure, axis = plt.subplots(figsize=(WIDTH, 3.1))
    for y, name in zip(places, names):
        row = data[name]
        left = row.get("lost right", 0)
        axis.barh(y, -left, height=.62, color=ORANGE, label="Correct finding lost" if y == 0 else None)
        good, bad = row.get("gained right", 0), row.get("gained wrong", 0)
        axis.barh(y, good, height=.62, color=BLUE, label="Correct finding added" if y == 0 else None)
        axis.barh(y, bad, left=good + .6, height=.62, color=YELLOW, label="False finding added" if y == 0 else None)
        axis.text(-left - 1.5, y, left, ha="right", va="center")
        if good > 3:
            axis.text(good / 2, y, good, ha="center", va="center", color="white")
        axis.text(good + bad + 2, y, bad, va="center")
        axis.text(128, y, f"{100 * row['f1']:.1f}", ha="center", va="center", fontweight="bold")
    axis.text(128, -.85, f"F1\n(reference {100 * data['Reference functions']['f1']:.1f})", ha="center", va="bottom", color=MUTED, fontsize=8)
    axis.axvline(0, color=MUTED, lw=1)
    axis.set_yticks(places, names, color=INK)
    axis.set(xlim=(-68, 140), ylim=(7.6, -.9), xlabel="Queries whose finding changes, against the reference functions")
    axis.set_xticks([-60, -40, -20, 0, 20, 40, 60, 80, 100], [60, 40, 20, 0, 20, 40, 60, 80, 100])
    axis.grid(axis="x")
    axis.tick_params(length=0)
    axis.spines["left"].set_visible(False)
    axis.legend(ncol=3, fontsize=8, loc="lower left", bbox_to_anchor=(-.3, 1.0), columnspacing=1.2, handlelength=1.2)
    save(figure, "8-target-choice")


if __name__ == "__main__":
    outcomes()
    overlap()
    alert_flow()
    ablation()
    path_structure()
    if (HERE / "data/sharing.json").is_file():
        sharing()
    if (HERE / "data/ranks.json.gz").is_file():
        localization()
        target_choice()
