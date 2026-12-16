"""Tables and figures of the v16 evaluation, written between the markers of the v16 report.

  $env:PYSHARE_DATASET = "v16"; python tools/pyshare_tables_v16.py misses   (once, where T1 loses the agent's path)
  $env:PYSHARE_DATASET = "v16"; python tools/pyshare_tables_v16.py          (tables, figures, CSV files)

It reads finished runs only and reuses the figures of tools/pyshare_figures.py.
"""
from __future__ import annotations

from collections import Counter
import csv
from multiprocessing import Pool
import re
import sys
import time

import build_reachability as build
import pyshare_eval as ev
import pyshare_figures as figures
from pyshare_figures import FOUND, NO_PATH, UNKNOWN, number, percent, spread, table
import pyshare_link as link
from pyshare_report import mcnemar

REVIEW = build.RUNS / "path-review-v16"
REPORT = figures.HOME / "REPORT_V16_2026-12-14_VI.md"
FOLDERS = ("slice-2", "ablation", "context", "baselines")


class Data(figures.Data):
    def __init__(self):
        out = ev.OUT
        store = build.RUNS / "pyshare-build" / build.engine_id()
        self.cases = ev.cases("eval", store, only_slice=True)
        self.queries = {q["query_id"]: q | {"distribution": build.canonical(q["distribution"])}
                        for q in build.lines(out / "inputs/queries.jsonl") if q["status"] == "READY_FOR_REVIEW"}
        self.labels = {row["query_id"]: row for row in build.read_json(out / "inputs/labels.json")}
        for key, row in self.labels.items():  # the agent's path; the frozen decision stays the truth
            drafted = build.read_json(REVIEW / "queries" / key[:16] / "decision.json")
            same = drafted.get("decision") == row["decision"]
            row["path"], row["edges"] = (drafted.get("path") or [], drafted.get("edges") or []) if same else ([], [])
        self.truth = {key: self.labels[key]["decision"] for key in self.queries}
        self.scored = [key for key, label in self.truth.items() if label in {ev.POSITIVE, ev.NEGATIVE}]
        self.positive = [key for key in self.scored if self.truth[key] == ev.POSITIVE]
        self.runs = {path.name: ev.load_answers(path) for tag in FOLDERS if (out / "eval" / tag).is_dir()
                     for path in (out / "eval" / tag).iterdir() if path.is_dir() and path.name != "requests"}
        self.verdicts = {name: {key: value["verdict"] for row in runs.values() for key, value in row["answers"].items()}
                         for name, runs in self.runs.items()}
        with (figures.HOME / "sca-v16/query_alerts.csv").open(encoding="utf-8", newline="") as stream:
            self.alerts = {row["query_id"]: row for row in csv.DictReader(stream)}
        if set(self.alerts) != set(self.queries):
            raise SystemExit("sca-v16 and the evaluation hold different queries")
        self.verdicts["B0"] = {key: FOUND if int(row["tools_alerting"]) else NO_PATH for key, row in self.alerts.items()}
        for name in self.verdicts:
            self.verdicts[name] = {key: self.verdicts[name].get(key, UNKNOWN) for key in self.queries}


def lost(task: tuple) -> list[dict]:
    """The last function on the agent's path that T1 reached, for every query it missed."""
    repo, project, rows = task
    sys.setrecursionlimit(50000)
    held = build.read_json(project)
    program = link.Program(build.RUNS / "pyshare-build" / build.engine_id(), held["application"], held["packages"])
    linker = link.Linker(program, cap=5, deadline=time.perf_counter() + 400, **link.CONFIGS["T1"])
    try:
        linker.run([found for name in held["entry_points"] + held["package_roots"] if (found := program.start(name))], 300000)
    except link.Limit:
        pass
    found = []
    for row in rows:
        path, edges = row["path"], row["edges"]
        i = len(path) - 1
        while i >= 0 and path[i] not in linker.parent and path[i].removeprefix("app.") not in linker.parent:
            i -= 1
        edge = edges[i] if 0 <= i < len(edges) else {}
        found.append({"q": row["query_id"], "repo": repo, "i": i, "n": len(path), "last": path[i] if i >= 0 else None,
                      "next": path[i + 1] if i + 1 < len(path) else None, "kind": edge.get("kind"),
                      "file": edge.get("file"), "line": edge.get("line"), "why": edge.get("why")})
    return found


def misses(data: Data) -> None:
    tasks = []
    for repo, case in data.cases.items():
        rows = [data.labels[q["id"]] for q in case["queries"] if data.truth[q["id"]] == ev.POSITIVE
                and data.verdicts["T1"][q["id"]] != FOUND and data.labels[q["id"]]["path"]]
        if rows:
            tasks.append((repo, case["project"], rows))
    with Pool(3) as pool:
        rows = [row for found in pool.imap_unordered(lost, tasks) for row in found]
    build.write_json(ev.OUT / "misses.json", sorted(rows, key=lambda row: row["q"]))
    print(len(rows), Counter(row["kind"] for row in rows))


def breaks(data: Data) -> dict:
    rows = build.read_json(ev.OUT / "misses.json")
    counts = Counter("start" if row["i"] < 0 else ("app" if row["file"].startswith("app/") else "site", row["kind"])
                     if row["kind"] else "end" for row in rows)
    names = {"app": "Trong mã ứng dụng", "site": "Trong mã package"}
    body = [[label, counts[where, "call"], counts[where, "implicit"], counts[where, "call"] + counts[where, "implicit"]]
            for where, label in names.items()]
    if counts["start"]:
        body.append(["Đứt ngay ở điểm vào", "", "", counts["start"]])
    if counts["end"]:
        body.append(["T1 tới được hàm cuối nhưng khác hàm đích", "", "", counts["end"]])
    body.append(["**Tổng**", *(sum(counts[where, kind] for where in names) for kind in ("call", "implicit")), len(rows)])
    return {"breaks": table(["Dòng mã nơi đường đi đứt", "Lời gọi thấy được trong mã", "Framework gọi hộ", "Tổng"], body)}


def triage(data: Data) -> dict:
    """The tool as a filter on the alerts of the SCA tools; a query without an answer keeps its alert."""
    every = [key for key in data.scored if data.verdicts["B0"][key] == FOUND]
    real = [key for key in every if data.truth[key] == ev.POSITIVE]
    rows = []
    for name in ("N", "T1", "T3-3", "S3-5", "pyflow", "pycg", "semgrep"):
        hidden = [key for key in every if data.verdicts[name][key] == NO_PATH]
        wrong = [key for key in hidden if data.truth[key] == ev.POSITIVE]
        kept = len(every) - len(hidden)
        label = "**T1**" if name == "T1" else figures.TOOLS[name]
        rows.append([label, kept, percent(len(hidden) / len(every)), percent((len(real) - len(wrong)) / kept),
                     percent(len(wrong) / len(real)), percent(len(wrong) / len(hidden))])
    rows.insert(0, ["Không lọc (B0)", len(every), percent(0), percent(len(real) / len(every)), percent(0), "–"])
    return {"triage": table(["Bộ lọc", "Cảnh báo còn lại", "Giảm cảnh báo %", "Thật trong số còn lại %",
                             "Ẩn nhầm cảnh báo thật %", "Thật trong nhóm bị ẩn %"], rows)}


def paired(data: Data) -> dict:
    rows = []
    for name in ("B1", "pycg", "pyflow", "semgrep", "N", "S1", "S3-5", "T3-3"):
        value, span = data.gain(name)
        test = mcnemar(data.verdicts["T1"], data.verdicts[name], data.truth)
        rows.append([figures.TOOLS[name], f"{number(100 * value, 1)} [{number(100 * span[0], 1)} tới {number(100 * span[1], 1)}]",
                     test["only_first"], test["only_second"], "< 0,001" if test["p"] < .001 else number(test["p"], 3)])
    return {"paired": table(["So với T1", "T1 hơn bao nhiêu điểm F1 [95%]", "Chỉ T1 đúng", "Chỉ bên kia đúng", "p (McNemar)"], rows)}


def scanners(data: Data) -> dict:
    names = {"osv": "OSV-Scanner", "pip-audit": "pip-audit", "semgrep": "Semgrep Supply Chain (chỉ theo phiên bản)", "snyk": "Snyk Open Source"}
    sets = {label: {k for k, row in data.alerts.items() if row[tool] == "ALERT"} for tool, label in names.items()}
    sets["**Ít nhất 1 công cụ (B0)**"] = {k for k, row in data.alerts.items() if int(row["tools_alerting"])}
    sets["B0 rồi lọc bằng T1"] = {k for k in sets["**Ít nhất 1 công cụ (B0)**"] if data.verdicts["T1"][k] == FOUND}
    rows = []
    for label, keys in sets.items():
        row = ev.rates([(data.truth[k], FOUND if k in keys else NO_PATH) for k in data.scored])
        rows.append([label, row["tp"] + row["fp"], row["tp"], row["fp"], *(percent(row[k]) for k in ("precision", "recall_all", "f1"))])
    return {"sca": table(["Công cụ", "Query bị cảnh báo", "Tới được", "Không tới được", "Precision %", "Recall %", "F1 %"], rows)}


def parts(data: Data) -> dict:
    rows = []
    for name in ("T1", *figures.PARTS):
        row, gain = data.score(name, bootstrap=False), ""
        if name != "T1":
            value, span = data.gain(name)
            gain = f"{number(100 * value, 1)} [{number(100 * span[0], 1)} tới {number(100 * span[1], 1)}]"
        rows.append([figures.PARTS.get(name, "T1 đầy đủ"), row["tp"], row["fp"], *(percent(row[k]) for k in ("precision", "recall_all", "f1")), gain])
    return {"parts": table(["Cấu hình", "Tìm đúng", "Báo sai", "Precision %", "Recall %", "F1 %", "T1 hơn bao nhiêu điểm F1 [95%]"], rows)}


def context(data: Data) -> dict:
    one, two = data.runs["T1"], data.runs["C1-16"]
    both = [key for key in one if one[key]["status"] == two[key]["status"] == "DONE"]
    moved = sum(data.verdicts["T1"][key] != data.verdicts["C1-16"][key] for key in data.queries)
    scores = [data.score(name, bootstrap=False) for name in ("T1", "C1-16")]
    size = next((key for key in ("reached", "functions", "reached_functions") if key in one[both[0]]), None)
    rows = [["Precision / Recall / F1, %", *(" / ".join(percent(row[k]) for k in ("precision", "recall_all", "f1")) for row in scores)],
            ["Query đổi kết luận so với T1", "", moved],
            [f"Tổng thời gian nối, giây ({len(both)} repo cả hai chạy xong)", *(number(sum(run[key]["total_seconds"] for key in both)) for run in (one, two))],
            ["Repo không chạy xong", *(sum(row["status"] != "DONE" for row in run.values()) for run in (one, two))]]
    if size:
        rows.insert(2, ["Số hàm tới được", *(number(sum(run[key][size] for key in both)) for run in (one, two))])
    return {"context": table([f"{len(data.cases)} repo, {number(len(data.scored))} query", "T1", "C1"], rows)}


def runs(data: Data) -> dict:
    """Which programming or resource limit ended PyCG, and where each result comes from."""
    errors = Counter(re.sub(r"[:(].*", "", row.get("error") or "") for row in data.runs["pycg"].values() if row["status"] == "ERROR")
    print("PyCG errors", dict(errors))
    print("carried from v15", {name: sum(row.get("carried_from") == "v15" for row in data.runs[name].values()) for name in ("pyflow", "pycg")})
    return {"errors": table(["Lỗi của PyCG", "Số repo"], [[f"`{name}`", n] for name, n in errors.most_common()])}


def cost(data: Data, folder) -> tuple[dict, list]:
    blocks, raw = figures.costs(data, folder)
    # These runs hold only the sliced packages, so the row of all packages would repeat the one above it.
    blocks["cost"] = "\n".join(line for line in blocks["cost"].splitlines() if "toàn bộ package" not in line)
    return blocks, [[value for i, value in enumerate(row) if i != 3] for row in raw]


def main() -> None:
    if build.DATASET != "v16":
        raise SystemExit("Set PYSHARE_DATASET=v16")
    data = Data()
    if sys.argv[1:] == ["misses"]:
        return misses(data)
    figures.style()
    blocks, sheets, folder = {}, {}, figures.HOME / "figures-v16"
    for name, step in (("dataset_packages", figures.dataset), ("accuracy", figures.accuracy), ("t1_packages", figures.packages),
                       ("path_recall", figures.paths), ("cost_repos", cost)):
        found, sheets[name] = step(data, folder)
        blocks |= found
    sheets["ablation"] = figures.ablation(data, folder)
    for step in (figures.overlap, figures.groups, breaks, triage, paired, scanners, parts, context, runs):
        blocks |= step(data)
    stats = figures.HOME / "stats-v16"
    stats.mkdir(parents=True, exist_ok=True)
    for name, rows in sheets.items():
        with (stats / f"{name}.csv").open("w", encoding="utf-8", newline="") as stream:
            csv.writer(stream, lineterminator="\n").writerows(rows)
    if not REPORT.is_file():
        for name, block in blocks.items():
            print(f"## {name}\n{block}\n")
        return
    text = REPORT.read_text(encoding="utf-8")
    for name, block in blocks.items():
        text, n = re.subn(rf"(<!-- BEGIN {name} -->\n).*?(<!-- END {name} -->)",
                          lambda match, block=block: f"{match[1]}\n{block}\n\n{match[2]}", text, flags=re.S)
        if not n:
            print(f"no place in the report for {name}:\n{block}\n")
    REPORT.write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
