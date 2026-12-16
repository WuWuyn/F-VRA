"""Statistics of the evaluation as tables, CSV files and figures, written into the Vietnamese report.

  python tools/pyshare_figures.py            (reads finished runs only; run it again when PyCG ends)

Tables replace the text between <!-- BEGIN name --> and <!-- END name --> in the report; the prose around
them is written by hand. It runs no analysis and reads the labels frozen with the evaluation inputs.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
from pathlib import Path
import random
import re
import statistics

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

import build_reachability as build  # noqa: E402
import pyshare_eval as ev  # noqa: E402

HOME = build.REPO / "experiments/pyshare_evaluation"
FOUND, NO_PATH, UNKNOWN = "REACHABLE", "NO_PATH", "UNKNOWN"
BLUE, ORANGE, AQUA, GRAY, LIGHT = "#257de0", "#f47230", "#00b894", "#a3a3a3", "#d4d4d4"
INK, MUTED, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
ROUNDS = 2000
TOOLS = {  # folder -> name in tables and figures, in the order shown
    "B0": "B0 · ít nhất 1 công cụ SCA", "B1": "B1 · có import package", "pycg": "B2 · PyCG",
    "pyflow": "B3 · PyFlow", "semgrep": "B4 · Semgrep reachability", "N": "N · PyShare hiện tại", "S0": "S0", "S1": "S1", "S2-5": "S2-5",
    "S3-5": "S3-5", "S4-5": "S4-5", "T3-3": "T3-3", "T1": "T1 · cấu hình chính"}
PARTS = {"A-names": "Chỉ dùng tên, không có kiểu", "A-params": "Không truyền giá trị qua tham số",
         "A-callback": "Không theo callback, decorator", "A-framework": "Không có luật framework",
         "A-cross": "Không truyền tham số qua ranh giới package", "A-declared": "Bỏ qua kiểu khai báo của tham số"}
LENGTHS = [(1, 1), (2, 3), (4, 6), (7, 9), (10, 13), (14, 999)]


def number(value: float, digits: int = 0) -> str:
    """Vietnamese separators: 1.234,5."""
    return f"{value:,.{digits}f}".translate(str.maketrans(",.", ".,"))


def percent(value, digits: int = 1) -> str:
    return "–" if value is None else number(100 * value, digits)


def spread(value, span) -> str:
    return percent(value) + (f" [{percent(span[0], 0)}–{percent(span[1], 0)}]" if span else "")


def table(head: list[str], rows: list[list], left: int = 1) -> str:
    rule = ["---"] * left + ["---:"] * (len(head) - left)
    return "\n".join("| " + " | ".join(map(str, row)) + " |" for row in (head, rule, *rows))


class Data:
    def __init__(self):
        out = ev.OUT
        self.labels = {row["query_id"]: row for row in build.read_json(out / "inputs/labels.json")}
        self.cases = ev.cases("eval", build.RUNS / "pyshare-build" / build.engine_id())
        self.queries = {q["query_id"]: q | {"distribution": build.canonical(q["distribution"])}
                        for q in build.lines(out / "inputs/queries.jsonl") if q["status"] == "READY_FOR_REVIEW"}
        self.truth = {key: self.labels[key]["decision"] for key in self.queries}
        self.scored = [key for key, label in self.truth.items() if label in {ev.POSITIVE, ev.NEGATIVE}]
        self.positive = [key for key in self.scored if self.truth[key] == ev.POSITIVE]
        folders = {path.name: path for tag in ("final", "baselines", "ablation") for path in (out / "eval" / tag).iterdir()
                   if path.is_dir() and path.name != "requests"}
        self.runs = {name: ev.load_answers(path) for name, path in folders.items()}
        self.verdicts = {name: {key: value["verdict"] for row in runs.values() for key, value in row["answers"].items()}
                         for name, runs in self.runs.items()}
        # B0 is measured with the four scanners here; pyshare_eval.py assumes an alert on every query.
        with (HOME / "sca-v15/query_alerts.csv").open(encoding="utf-8", newline="") as stream:
            self.alerts = {row["query_id"]: row for row in csv.DictReader(stream)}
        if set(self.alerts) != set(self.queries):
            raise SystemExit("sca-v15 and the evaluation hold different queries")
        self.verdicts["B0"] = {key: FOUND if int(row["tools_alerting"]) else NO_PATH for key, row in self.alerts.items()}
        for name in self.verdicts:  # a repository that has not run yet is unanswered, not absent
            self.verdicts[name] = {key: self.verdicts[name].get(key, UNKNOWN) for key in self.queries}

    def groups(self, name: str, keep=None) -> list[list[tuple[str, str]]]:
        found = defaultdict(list)
        for key in self.scored:
            if keep is None or key in keep:
                found[self.queries[key]["repo"]].append((self.truth[key], self.verdicts[name][key]))
        return list(found.values())

    def score(self, name: str, keep=None, bootstrap: bool = True) -> dict:
        groups = self.groups(name, keep)
        row = ev.rates([item for group in groups for item in group]) | {"repos": len(groups)}
        return row | {"interval": ev.interval(groups, ROUNDS) if bootstrap else {}}

    def gain(self, name: str) -> tuple[float, list[float]]:
        """F1 of T1 minus F1 of another run, with the same repositories drawn for both."""
        pairs, source = list(zip(self.groups("T1"), self.groups(name))), random.Random(20261214)

        def gap(sample):
            first, second = (ev.rates([item for pair in sample for item in pair[side]])["f1"] or 0 for side in (0, 1))
            return first - second
        drawn = sorted(gap(source.choices(pairs, k=len(pairs))) for _ in range(ROUNDS))
        return gap(pairs), [drawn[int(ROUNDS * q)] for q in (0.025, 0.975)]


# -------------------------------------------------------------------- figures

def style() -> None:
    plt.rcParams.update({
        "font.family": ["Segoe UI", "DejaVu Sans"], "font.size": 10, "text.color": INK, "axes.labelcolor": MUTED,
        "xtick.color": MUTED, "ytick.color": INK, "axes.edgecolor": AXIS, "axes.grid": True, "grid.color": GRID,
        "grid.linewidth": .8, "axes.axisbelow": True, "axes.spines.top": False, "axes.spines.right": False,
        "xtick.major.size": 0, "ytick.major.size": 0, "legend.frameon": False, "figure.facecolor": "white",
        "axes.titlesize": 10.5, "axes.titleweight": "semibold", "axes.titlelocation": "left"})


def save(figure, folder: Path, name: str) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    figure.savefig(folder / f"{name}.png", dpi=160, bbox_inches="tight", pad_inches=.15, metadata={"Software": None})
    plt.close(figure)


def stacked(axis, names: list[str], parts: list[tuple[str, str, list[float]]], room: float = .05) -> None:
    """Horizontal stacked bars, first name on top; a value is printed only where it fits."""
    total = max(sum(values[i] for _l, _c, values in parts) for i in range(len(names)))
    left = [0.0] * len(names)
    for label, color, values in parts:
        axis.barh(range(len(names)), values, left=left, height=.62, color=color, label=label, edgecolor="white", linewidth=1.5)
        for i, value in enumerate(values):
            if value > room * total:
                axis.text(left[i] + value / 2, i, number(value), ha="center", va="center", fontsize=9,
                          color="white" if color == BLUE else INK)
            left[i] += value
    axis.set_yticks(range(len(names)), names)
    axis.set_ylim(len(names) - .5, -.5)
    axis.xaxis.set_major_formatter(lambda value, _position: number(value))
    axis.grid(axis="y", visible=False)
    axis.spines["left"].set_visible(False)


def legend(figure, axis, columns: int = 3) -> None:
    handles, names = axis.get_legend_handles_labels()
    figure.legend(handles, names, loc="lower left", bbox_to_anchor=(0, 1), ncols=columns, borderaxespad=0)


def ecdf(axis, values: list[float], color: str, label: str, line: str = "-") -> None:
    values = sorted(values)
    axis.step(values, [100 * (i + 1) / len(values) for i in range(len(values))], where="post", color=color, lw=2,
              ls=line, label=label)


# ------------------------------------------------------------------- sections

def dataset(data: Data, folder: Path) -> tuple[dict, list]:
    queries, truth = data.queries, data.truth
    rows = []

    def line(name, keys):
        keys = list(keys)
        hit = sum(truth[key] == ev.POSITIVE for key in keys)
        known = sum(truth[key] in {ev.POSITIVE, ev.NEGATIVE} for key in keys)
        rows.append([name, number(len(keys)), len({queries[key]["repo"] for key in keys}),
                     len({queries[key]["cve_id"] for key in keys}), hit, known - hit, percent(hit / known)])
    line("**Toàn bộ**", queries)
    for name, kind in (("Phụ thuộc trực tiếp", "direct"), ("Phụ thuộc gián tiếp", "transitive")):
        line(name, [key for key, q in queries.items() if q["dependency_type"] == kind])
    line("Package `django`", [key for key, q in queries.items() if q["distribution"] == "django"])
    line("Package khác", [key for key, q in queries.items() if q["distribution"] != "django"])
    overview = table(["Nhóm", "Query", "Repo", "CVE", "Tới được", "Không tới được", "Tỷ lệ tới được %"], rows)

    size = Counter(q["distribution"] for q in queries.values())
    hits = Counter(queries[key]["distribution"] for key in data.positive)
    repos = Counter(q["repo"] for q in queries.values())
    share = [sum(n for _k, n in counts.most_common(top)) / sum(counts.values())
             for counts, top in ((size, 5), (size, 10), (repos, 10), (repos, 35))]
    lengths = [len(data.labels[key]["path"]) for key in data.positive]
    shape = table(["Đặc điểm", "Giá trị"], [
        ["Số package có CVE được chấm", len(size)],
        ["Phần query thuộc 5 package lớn nhất", percent(share[0], 0) + "%"],
        ["Phần query thuộc 10 package lớn nhất", percent(share[1], 0) + "%"],
        ["Query mỗi repo: trung vị / lớn nhất", f"{statistics.median(repos.values()):.0f} / {max(repos.values())}"],
        ["Repo chỉ có 1 query", sum(n == 1 for n in repos.values())],
        ["Phần query thuộc 10 repo lớn nhất", percent(share[2], 0) + "%"],
        ["Phần query thuộc 35 repo lớn nhất (10% số repo)", percent(share[3], 0) + "%"],
        ["Số hàm trên đường gọi của nhãn \"tới được\": trung vị / lớn nhất",
         f"{statistics.median(lengths):.0f} / {max(lengths)}"]])

    top = [name for name, _n in size.most_common(15)]
    negative = Counter(queries[key]["distribution"] for key in data.scored if truth[key] == ev.NEGATIVE)
    rest = [name for name in size if name not in top]
    figure, axis = plt.subplots(figsize=(8, 5.4))
    stacked(axis, [*top, f"{len(rest)} package còn lại"],
            [("Tới được", BLUE, [hits[n] for n in top] + [sum(hits[n] for n in rest)]),
             ("Không tới được", LIGHT, [negative[n] for n in top] + [sum(negative[n] for n in rest)])], room=.03)
    axis.set_xlabel("Số query (không tính 3 query chưa rõ nhãn)")
    figure.tight_layout()
    legend(figure, axis)
    save(figure, folder, "01-dataset-packages")
    per_package = [["package", "queries", "repos", "cves", "reachable", "unreachable"]] + [
        [name, n, len({q["repo"] for q in queries.values() if q["distribution"] == name}),
         len({q["cve_id"] for q in queries.values() if q["distribution"] == name}), hits[name], negative[name]]
        for name, n in size.most_common()]
    return {"dataset": overview + "\n\n" + shape}, per_package


def accuracy(data: Data, folder: Path) -> tuple[dict, list]:
    scores = {name: data.score(name) for name in TOOLS}
    done = len(data.runs["pycg"])
    names = {name: label + (f" ({done}/{len(data.cases)} repo)" if name == "pycg" and done < len(data.cases) else "")
             for name, label in TOOLS.items()}
    rows, raw = [], [["config", "tp", "fp", "fn", "tn", "unknown_positive", "unknown_negative", "precision", "precision_low",
                      "precision_high", "recall", "recall_low", "recall_high", "f1", "f1_low", "f1_high"]]
    for name, row in scores.items():
        span = row["interval"]
        bold = "**" if name == "T1" else ""
        rows.append([bold + names[name] + bold, row["tp"], row["fp"], row["fn"], row["tn"],
                     f"{row['unknown_positive']} / {row['unknown_negative']}"]
                    + [spread(row[key], span.get(key)) for key in ("precision", "recall_all", "f1")])
        raw.append([name, *(row[key] for key in raw[0][1:7]),
                    *(value for key in ("precision", "recall_all", "f1") for value in (row[key], *span[key]))])
    text = table(["Cấu hình", "Tìm đúng", "Báo sai", "Bỏ sót", "Loại đúng", "Không trả lời (+/−)", "Precision % [95%]",
                  "Recall % [95%]", "F1 % [95%]"], rows)

    figure, axes = plt.subplots(1, 3, figsize=(10.5, 5), sharey=True)
    for axis, (key, title) in zip(axes, (("precision", "Precision, %"), ("recall_all", "Recall, %"), ("f1", "F1, %"))):
        for i, (name, row) in enumerate(scores.items()):
            color, (low, high) = BLUE if name == "T1" else GRAY, row["interval"][key]
            axis.plot([100 * low, 100 * high], [i, i], color=color, lw=2, solid_capstyle="round")
            axis.plot(100 * row[key], i, "o", color=color, ms=8, mec="white", mew=1.5)
            axis.annotate(percent(row[key], 0), (100 * row[key], i), (0, 7), textcoords="offset points", ha="center",
                          fontsize=8.5, color=INK if name == "T1" else MUTED)
        axis.set(xlim=(-3, 105), xticks=range(0, 101, 25), title=title)
        axis.spines["left"].set_visible(False)
        axis.grid(axis="y", visible=False)
    axes[0].set_yticks(range(len(scores)), [names[name] for name in scores])
    axes[0].set_ylim(len(scores) - .5, -.8)
    figure.tight_layout(w_pad=2)
    save(figure, folder, "02-accuracy")

    shown = ["B0", "B1", "pycg", "pyflow", "semgrep", "N", "T1"]
    figure, axes = plt.subplots(1, 2, figsize=(10.5, 3.9), sharey=True)
    for axis, title, keys in ((axes[0], f"{len(data.positive)} query tới được", ("tp", "fn", "unknown_positive")),
                              (axes[1], f"{len(data.scored) - len(data.positive)} query không tới được",
                               ("tn", "fp", "unknown_negative"))):
        stacked(axis, [names[name] for name in shown],
                [(label, color, [scores[name][key] for name in shown]) for label, color, key in
                 zip(("Trả lời đúng", "Trả lời sai", "Không trả lời"), (BLUE, ORANGE, LIGHT), keys)])
        axis.set(title=title, xlabel="Số query")
    figure.tight_layout(w_pad=2)
    legend(figure, axes[0])
    save(figure, folder, "03-outcomes")

    kinds = ("DONE", "ERROR", "TIMEOUT", "MEMORY_LIMIT")
    status = table(["Công cụ", "Chạy xong", "Lỗi", "Quá hạn", "Quá RAM", "Chưa chạy"], [
        [label] + [counts.get(kind, 0) for kind in kinds] + [len(data.cases) - sum(counts.values())]
        for name, label in (("T1", "T1"), ("pyflow", "PyFlow"), ("pycg", "PyCG"))
        for counts in [Counter(row["status"] for row in data.runs[name].values())]])
    common = []
    for name, label in (("pyflow", "PyFlow"), ("pycg", "PyCG")):
        keep = {key for row in data.runs[name].values() if row["status"] == "DONE" for key in row["answers"]}
        for other, title in ((name, label), ("T1", "T1")):
            row = data.score(other, keep)
            common.append([f"Repo {label} chạy xong ({row['repos']})", title, row["tp"], row["fp"], row["fn"],
                           *(spread(row[key], row["interval"].get(key)) for key in ("precision", "recall_all", "f1"))])
    common = table(["Phạm vi", "Công cụ", "Tìm đúng", "Báo sai", "Bỏ sót", "Precision % [95%]", "Recall % [95%]",
                    "F1 % [95%]"], common, left=2)
    return {"accuracy": text, "status": status, "common": common}, raw


def overlap(data: Data) -> dict:
    names = {"T1": "T1", "pyflow": "PyFlow", "semgrep": "Semgrep"}
    sets = Counter(tuple(name for name in names if data.verdicts[name][key] == FOUND) for key in data.positive)
    rows = [["Chỉ " * (len(found) == 1) + " + ".join(names[name] for name in found) or "Không công cụ nào",
             n, percent(n / len(data.positive))] for found, n in sets.most_common()]
    return {"overlap": table(["Query tới được, tìm ra bởi", "Số query", "% của nhãn tới được"], rows)}


def groups(data: Data) -> dict:
    size = Counter(q["distribution"] for q in data.queries.values())
    top = [name for name, _n in size.most_common(3)]
    django = {key for key, q in data.queries.items() if q["distribution"] == "django"}
    direct = {key for key, q in data.queries.items() if q["dependency_type"] == "direct"}
    every = set(data.queries)
    wanted = [("Toàn bộ", every), ("Package `django`", django), ("Package khác", every - django),
              ("Phụ thuộc trực tiếp", direct), ("Phụ thuộc gián tiếp", every - direct)]
    wanted += [(f"Toàn bộ, bỏ `{name}`", {key for key in every if data.queries[key]["distribution"] != name}) for name in top]
    wanted.append(("Toàn bộ, bỏ cả ba", {key for key in every if data.queries[key]["distribution"] not in top}))
    rows = []
    for name, keep in wanted:
        row = data.score("T1", keep)
        rows.append([name, row["tp"] + row["fn"] + row["unknown_positive"], row["fp"] + row["tn"] + row["unknown_negative"],
                     row["tp"], row["fp"], *(spread(row[key], row["interval"].get(key)) for key in ("precision", "recall_all", "f1"))])
    return {"groups": table(["Nhóm query", "Tới được", "Không tới được", "T1 tìm đúng", "T1 báo sai", "Precision % [95%]",
                             "Recall % [95%]", "F1 % [95%]"], rows)}


def packages(data: Data, folder: Path) -> tuple[dict, list]:
    found, false = Counter(), Counter()
    total = Counter(data.queries[key]["distribution"] for key in data.positive)
    for key in data.scored:
        if data.verdicts["T1"][key] == FOUND:
            (found if data.truth[key] == ev.POSITIVE else false)[data.queries[key]["distribution"]] += 1
    top = [name for name, n in total.most_common() if n >= 6]
    rest = [name for name in total if name not in top]
    hit = [found[name] for name in top] + [sum(found[name] for name in rest)]
    whole = [total[name] for name in top] + [sum(total[name] for name in rest)]
    figure, axis = plt.subplots(figsize=(8, 5))
    stacked(axis, [*top, f"{len(rest)} package còn lại"],
            [("T1 tìm ra", BLUE, hit), ("T1 bỏ sót", ORANGE, [b - a for a, b in zip(hit, whole)])], room=.035)
    for i, (a, b) in enumerate(zip(hit, whole)):
        axis.text(b + .8, i, f"{percent(a / b, 0)}%", va="center", fontsize=9, color=MUTED)
    axis.set_xlabel("Số query tới được; số ở cuối thanh là recall")
    figure.tight_layout()
    legend(figure, axis)
    save(figure, folder, "05-packages")
    raw = [["package", "reachable", "t1_found", "t1_missed", "t1_false"]] + [
        [name, total[name], found[name], total[name] - found[name], false[name]]
        for name in sorted({*total, *false}, key=lambda name: (-total[name], name))]
    every = [found[name] / n for name, n in total.items()]
    return {"packages": table(["Recall của T1 tính theo package", "Giá trị"], [
        ["Package có ít nhất 1 query tới được", len(total)],
        ["Trung bình recall, mỗi package một phiếu", percent(sum(every) / len(every)) + "%"],
        ["Package T1 tìm ra hết", sum(value == 1 for value in every)],
        ["Package T1 không tìm ra query nào", sum(value == 0 for value in every)]])}, raw


def paths(data: Data, folder: Path) -> tuple[dict, list]:
    series = {"T1": ("T1", BLUE), "N": ("N", AQUA), "pyflow": ("PyFlow", ORANGE)}

    def implicit(key):
        return sum(edge["kind"] == "implicit" for edge in data.labels[key]["edges"])

    def recall(name, keys):
        row = data.score(name, set(keys))
        return row["recall_all"], row["interval"]["recall_all"]
    labels = [f"{low}" if low == high else f"{low}–{high}" if high < 999 else f"≥ {low}" for low, high in LENGTHS]
    bins = {"length": [(label, [key for key in data.positive if low <= len(data.labels[key]["path"]) <= high])
                       for label, (low, high) in zip(labels, LENGTHS)],
            "implicit": [(str(n) if n < 3 else "≥ 3", [key for key in data.positive if min(implicit(key), 3) == n])
                         for n in range(4)]}
    raw, blocks, points = [["group", "bin", "queries", "repos", *series]], {}, {}
    for group, head in (("length", "Số hàm trên đường gọi"), ("implicit", "Số bước do framework gọi hộ")):
        rows = []
        points[group] = defaultdict(list)
        for label, keys in bins[group]:
            results = {name: recall(name, keys) for name in series}
            repos = len({data.queries[key]["repo"] for key in keys})
            rows.append([label, len(keys), repos, *(spread(*results[name]) for name in series)])
            raw.append([group, label, len(keys), repos, *(results[name][0] for name in series)])
            for name in series:
                points[group][name].append(results[name])
        blocks[group] = table([head, "Query tới được", "Repo", *(f"Recall {label} % [95%]" for label, _c in series.values())], rows)

    figure, axes = plt.subplots(1, 2, figsize=(10.5, 4.3), sharey=True, width_ratios=(3, 2))
    for axis, group, title in ((axes[0], "length", "Theo số hàm trên đường gọi"),
                               (axes[1], "implicit", "Theo số bước do framework gọi hộ")):
        for name, (label, color) in series.items():
            middle = [100 * value for value, _span in points[group][name]]
            axis.fill_between(range(len(middle)), [100 * span[0] for _v, span in points[group][name]],
                              [100 * span[1] for _v, span in points[group][name]], color=color, alpha=.1, lw=0)
            axis.plot(middle, "o-", color=color, lw=2, ms=8, mec="white", mew=1.5, label=label)
        axis.set_xticks(range(len(bins[group])), [f"{label}\n(n={len(keys)})" for label, keys in bins[group]])
        axis.set(title=title, ylim=(-3, 105))
        axis.grid(axis="x", visible=False)
    axes[0].set_ylabel("Recall, %")
    figure.tight_layout(w_pad=2)
    legend(figure, axes[0])
    save(figure, folder, "06-path-length")
    return blocks, raw


def breaks(data: Data) -> dict:
    """Where the agent's path leaves what T1 reached, for the queries it answered with no path."""
    short = {key[:8]: key for key in data.queries}
    counts = Counter()
    for row in build.read_json(ev.OUT / "misses.json"):
        edges = data.labels[short[row["q"]]]["edges"]
        counts[(edges[row["i"]]["file"].partition("/")[0], row["kind"]) if row["kind"] else None] += 1
    names = {"app": "Trong mã ứng dụng", "site": "Trong mã package"}
    rows = [[label, counts[where, "call"], counts[where, "implicit"], counts[where, "call"] + counts[where, "implicit"]]
            for where, label in names.items()]
    rows.append(["Đứt ngay ở điểm vào", "", "", counts[None]])
    rows.append(["**Tổng**", *(sum(counts[where, kind] for where in names) for kind in ("call", "implicit")), sum(counts.values())])
    return {"breaks": table(["Dòng mã nơi đường đi đứt", "Lời gọi thấy được trong mã", "Framework gọi hộ", "Tổng"], rows)}


def alerts(data: Data, folder: Path) -> None:
    tools = {"osv": "OSV-Scanner", "pip-audit": "pip-audit", "semgrep": "Semgrep Supply Chain", "snyk": "Snyk Open Source"}
    chosen = {name: {key for key, row in data.alerts.items() if row[tool] == "ALERT"} for tool, name in tools.items()}
    chosen["B0 · ít nhất 1 công cụ"] = {key for key, row in data.alerts.items() if int(row["tools_alerting"])}
    chosen["B0 rồi lọc bằng T1"] = {key for key in chosen["B0 · ít nhất 1 công cụ"] if data.verdicts["T1"][key] == FOUND}
    figure, axis = plt.subplots(figsize=(8, 3.4))
    stacked(axis, list(chosen), [(label, color, [sum(data.truth[key] == kind for key in keys) for keys in chosen.values()])
                                 for label, color, kind in (("Hàm lỗi tới được", BLUE, ev.POSITIVE),
                                                            ("Hàm lỗi không tới được", LIGHT, ev.NEGATIVE))])
    axis.set_xlabel("Số query bị cảnh báo (không tính 3 query chưa rõ nhãn)")
    figure.tight_layout()
    legend(figure, axis)
    save(figure, folder, "04-sca-alerts")


def ablation(data: Data, folder: Path) -> list:
    raw = [["removed", "f1_gain_of_t1", "low", "high"]] + [[name, value, *span] for name in PARTS
                                                          for value, span in [data.gain(name)]]
    figure, axis = plt.subplots(figsize=(8, 3.3))
    for i, (_name, value, low, high) in enumerate(raw[1:]):
        axis.plot([100 * low, 100 * high], [i, i], color=BLUE, lw=2, solid_capstyle="round")
        axis.plot(100 * value, i, "o", color=BLUE, ms=8, mec="white", mew=1.5)
        axis.annotate(number(100 * value, 1), (100 * value, i), (0, 7), textcoords="offset points", ha="center", fontsize=9,
                      bbox={"facecolor": "white", "edgecolor": "none", "pad": .8})
    axis.axvline(0, color=MUTED, lw=1.2, zorder=1)
    axis.set_yticks(range(len(PARTS)), list(PARTS.values()))
    axis.set_ylim(len(PARTS) - .5, -.8)
    axis.set_xlabel("F1 của T1 trừ F1 khi bỏ phần này, điểm. Bên phải 0: phần này có ích")
    axis.grid(axis="y", visible=False)
    axis.spines["left"].set_visible(False)
    figure.tight_layout()
    save(figure, folder, "07-ablation")
    return raw


def costs(data: Data, folder: Path) -> tuple[dict, list]:
    store = build.RUNS / "pyshare-build" / build.engine_id()
    seconds = {path.stem: build.read_json(path)["seconds"] for path in (store / "wheels").glob("*.json")}
    raw = [["repo", "t1_link", "t1_cold_slice", "t1_cold_full", "pyflow", "pycg", "pyflow_status", "pycg_status"]]
    for repo, row in data.cases.items():
        key = repo.replace("/", "__")
        project = build.read_json(row["project"])
        status = build.read_json(row["project"].with_name(row["project"].name.replace(".json.gz", ".status.json")))
        link = data.runs["T1"][key]["total_seconds"]
        base = link + status.get("application_seconds", 0)
        others = [data.runs[name].get(key, {}) for name in ("pyflow", "pycg")]
        raw.append([repo, link, *(base + sum(seconds.get(sha, 0) for sha in wheels) for wheels in (row["slice"], project["wheels"])),
                    *(other.get("total_seconds") for other in others), *(other.get("status", "NOT_RUN") for other in others)])
    columns = {"T1, chỉ nối và truy vấn (mọi đồ thị đã có)": 1, "T1, từ đầu, chỉ package cần": 2,
               "T1, từ đầu, toàn bộ package": 3, "PyFlow": 4, "PyCG": 5}
    rows = []
    for name, i in columns.items():
        values = sorted(row[i] for row in raw[1:] if row[i] is not None)
        picked = [values[min(len(values) - 1, int(len(values) * q))] for q in (.5, .9, .95)]
        rows.append([name, len(values), *(number(value, 1) for value in (*picked, values[-1])), number(sum(values) / 3600, 1)])
    figure, axis = plt.subplots(figsize=(8, 4.3))
    for name, i, color, line in (("T1, mọi đồ thị đã có", 1, BLUE, ":"), ("T1, từ đầu, chỉ package cần", 2, BLUE, "-"),
                                 ("PyFlow", 4, ORANGE, "-"), ("PyCG", 5, AQUA, "-")):
        values = [row[i] for row in raw[1:] if row[i] is not None]
        ecdf(axis, values, color, name + (f" ({len(values)} repo đã chạy)" if len(values) < len(data.cases) else ""), line)
    axis.set_xscale("log")
    axis.set_xticks([1, 10, 60, 600, 1800], ["1 giây", "10 giây", "1 phút", "10 phút", "30 phút"])
    axis.minorticks_off()
    axis.set(xlabel="Thời gian đồng hồ cho một repo (thang log), tính cả lần lỗi và quá hạn", ylabel="% repo dừng trong thời gian này",
             ylim=(0, 102))
    figure.tight_layout()
    legend(figure, axis, 2)
    save(figure, folder, "08-cost")
    return {"cost": table(["Giây mỗi repo", "Số repo", "Trung vị", "90% dưới", "95% dưới", "Lớn nhất", "Tổng, giờ"], rows)}, raw


def newer_labels(data: Data) -> dict:
    """The same answers against the v16 labels, on the queries both label sets share."""
    review = build.RUNS / "path-review-v16"
    with (review / "path-review-sheet.csv").open(encoding="utf-8-sig", newline="") as stream:
        sheet = {row["query_id"]: row["decision"] or row["agent_decision"] for row in csv.DictReader(stream)}

    def where(query):
        return query["repo"], query["cve_id"], build.canonical(query["distribution"]), query["version"]
    later = {where(q): sheet[q["query_id"]] for q in build.lines(review / "queries-frozen/queries.jsonl") if q["query_id"] in sheet}
    both = [key for key, query in data.queries.items() if where(query) in later]
    rows = []
    for name, label in (("T1", "T1"), ("N", "N"), ("pyflow", "PyFlow"), ("semgrep", "Semgrep")):
        for title, truth in (("v15", data.truth), ("v16", {key: later[where(data.queries[key])] for key in both})):
            row = ev.rates([(truth[key], data.verdicts[name][key]) for key in both if truth[key] in {ev.POSITIVE, ev.NEGATIVE}])
            rows.append([label, title, row["tp"], row["fp"], row["fn"] + row["unknown_positive"],
                         *(percent(row[key]) for key in ("precision", "recall_all", "f1"))])
    print(f"v16 labels exist for {len(both)} of {len(data.queries)} queries")
    return {"newer": table(["Công cụ (chạy trên v15)", "Chấm bằng nhãn", "Tìm đúng", "Báo sai", "Bỏ sót", "Precision %",
                            "Recall %", "F1 %"], rows, left=2)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--report", type=Path, default=HOME / "REPORT_2026-12-14_VI.md")
    parser.add_argument("--out", type=Path, default=HOME)
    args = parser.parse_args()
    if build.DATASET != "v15":
        raise SystemExit("The report and the SCA baseline read here are those of v15")
    style()
    data, figures, blocks, sheets = Data(), args.out / "figures", {}, {}
    for name, step in (("dataset_packages", dataset), ("accuracy", accuracy), ("t1_packages", packages),
                       ("path_recall", paths), ("cost_repos", costs)):
        found, sheets[name] = step(data, figures)
        blocks |= found
    sheets["ablation"] = ablation(data, figures)
    alerts(data, figures)
    for step in (overlap, groups, breaks, newer_labels):
        blocks |= step(data)
    (args.out / "stats").mkdir(parents=True, exist_ok=True)
    for name, rows in sheets.items():
        with (args.out / "stats" / f"{name}.csv").open("w", encoding="utf-8", newline="") as stream:
            csv.writer(stream, lineterminator="\n").writerows(rows)
    ending = "\r\n" if b"\r\n" in args.report.read_bytes() else "\n"
    text = args.report.read_text(encoding="utf-8")
    for name, block in blocks.items():
        text, n = re.subn(rf"(<!-- BEGIN {name} -->\n).*?(<!-- END {name} -->)",
                          lambda match, block=block: f"{match[1]}\n{block}\n\n{match[2]}", text, flags=re.S)
        if not n:
            print(f"no place in the report for {name}:\n{block}\n")
    args.report.write_text(text, encoding="utf-8", newline=ending)


if __name__ == "__main__":
    main()
