"""Installing by dependency against installing everything: what each scope costs and what it misses.

  python tools/pyshare_tradeoff.py

Three scopes, on the queries v15 and v16 share and against the same v16 labels, which were drafted on
whole environments:
  v15    only the vulnerable package and the packages that depend on it are installed
         (T1 and S1 ran on exactly that; N, S3-5 and T3-3 on all that v15 holds for a repository)
  slice  everything is installed, the same kind of selection is analysed
  full   everything is installed and analysed, releases X.Y.* outside the slice sharing one build
A scope that has not run is left out. It writes tradeoff.md and tradeoff.csv and runs no analysis.

Two build costs are shown. The wheels step builds the package graphs that N and S0-S4 read and the
syntax facts, and its time is the first. T1 reads the facts alone; their time, measured again by
tools/pyshare_facts_cost.py, is the second, and the one the cost of T1 is counted with.
"""
from __future__ import annotations

from collections import Counter
import csv
import json
import os
import random
import subprocess
import sys

import build_reachability as build
import pyshare_eval as ev
from pyshare_figures import number, percent, table

HOME = build.REPO / "experiments/pyshare_evaluation"
TITLES = {"v15": "Cài theo phụ thuộc (v15)", "slice": "Cài đủ, phân tích theo phụ thuộc", "full": "Cài đủ, phân tích toàn bộ"}
CONFIGS = ("T1", "N", "S1", "S3-5", "T3-3")
FOUND, ROUNDS = "REACHABLE", 2000


def collect(scope: str) -> dict:
    """In its own process, because the data set is fixed when the tools are imported."""
    store = build.RUNS / "pyshare-build" / build.engine_id()
    folder = ev.OUT / "eval" / {"v15": "final", "slice": "slice-2", "full": "final"}[scope]
    if scope == "full" and not (folder / "T1").is_dir():
        return {}
    cases = ev.cases("eval", store, only_slice=scope == "slice", merged=scope == "full")
    names = {}
    for row in build.lines(ev.OUT / "inputs/queries.jsonl"):
        if row["status"] == "READY_FOR_REVIEW":
            names[row["query_id"]] = "|".join((row["repo"], row["cve_id"], build.canonical(row["distribution"]), row["version"]))
    labels, repos = ev.labels("eval"), {}
    for repo, case in cases.items():
        if not case["project"].is_file():
            continue
        # Some v15 repositories hold more than the selection; count and time only the selection.
        wheels = case["slice"] if scope == "v15" else build.read_json(case["project"])["wheels"]
        state = build.read_json(case["project"].with_name(case["project"].name.replace(".json.gz", ".status.json")))
        repos[repo] = {"wheels": wheels, "application": state.get("application_seconds", 0),
                       "app": "app:" + build.read_json(case["project"])["application"]}
    result = {"labels": {names[key]: value for key, value in labels.items() if key in names}, "repos": repos, "answers": {}, "link": {}}
    for config in CONFIGS:
        run = folder / (config + "@slice" if scope == "v15" and (folder / (config + "@slice")).is_dir() else config)
        rows = ev.load_answers(run) if run.is_dir() else {}
        if len(rows) == len(cases):
            result["answers"][config] = {names[key]: value["verdict"] for row in rows.values() for key, value in row["answers"].items()}
            result["link"][config] = {name.replace("__", "/", 1): row["total_seconds"] for name, row in rows.items()}
            result.setdefault("failed", {})[config] = sum(row["status"] != "DONE" for row in rows.values())
    used = {sha for row in repos.values() for sha in row["wheels"]}
    result["seconds"] = {sha: build.read_json(store / "wheels" / f"{sha}.json")["seconds"] for sha in used}
    timed = build.read_json(store / "facts_seconds.json") if (store / "facts_seconds.json").is_file() else {}
    result["facts"] = {key: timed[key]["seconds"] for key in used | {row["app"] for row in repos.values()}
                       if "seconds" in timed.get(key, {})}
    return result


def rates(keys: list[str], truth: dict, verdicts: dict) -> dict:
    return ev.rates([(truth[key], verdicts.get(key, "UNKNOWN")) for key in keys])


def middle(values: list[float], q: float = .5) -> float:
    values = sorted(values)
    return values[min(len(values) - 1, int(len(values) * q))]


def main() -> None:
    if sys.argv[1:2] == ["_collect"]:
        print("RESULT " + json.dumps(collect(sys.argv[2])))
        return
    data = {}
    for scope in TITLES:
        environment = os.environ | {"PYSHARE_DATASET": "v15" if scope == "v15" else "v16", "PYTHONUTF8": "1"}
        done = subprocess.run([sys.executable, __file__, "_collect", scope], env=environment, capture_output=True, encoding="utf-8")
        if done.returncode:
            raise SystemExit(done.stderr)
        found = json.loads(next(line[7:] for line in done.stdout.splitlines() if line.startswith("RESULT ")))
        if found.get("answers", {}).get("T1"):
            data[scope] = found
    truth = data["slice"]["labels"]
    shared = sorted(key for key in data["v15"]["labels"].keys() & truth.keys() if truth[key] in {ev.POSITIVE, ev.NEGATIVE})
    repos = sorted({key.split("|")[0] for key in shared})
    text = [f"Cùng {number(len(shared))} query của {len(repos)} repo, chấm bằng nhãn v16 "
            f"({sum(truth[key] == ev.POSITIVE for key in shared)} query tới được).", "", "### Chi phí", ""]

    rows, raw = [], [["scope", "config", "tp", "fp", "missed", "precision", "recall", "f1", "package_uses", "packages", "build_hours", "facts_hours"]]
    cost = {}
    for scope, held in data.items():
        wheels = {repo: held["repos"][repo]["wheels"] for repo in repos}
        seconds, unique = held["seconds"], {sha for part in wheels.values() for sha in part}
        cold = [sum(seconds[sha] for sha in wheels[repo]) + held["repos"][repo]["application"] + held["link"]["T1"][repo] for repo in repos]
        facts = held["facts"]
        measured = unique | {held["repos"][repo]["app"] for repo in repos} <= facts.keys()
        cost[scope] = {"uses": sum(map(len, wheels.values())), "packages": len(unique), "hours": sum(seconds[sha] for sha in unique) / 3600,
                       "facts_hours": sum(facts[sha] for sha in unique) / 3600 if measured else None}
        light = [sum(facts[sha] for sha in wheels[repo]) + facts[held["repos"][repo]["app"]] + held["link"]["T1"][repo]
                 for repo in repos] if measured else []
        rows.append([TITLES[scope], number(middle([len(part) for part in wheels.values()])), number(cost[scope]["packages"]),
                     number(cost[scope]["hours"], 1), number(middle(cold)), number(middle(cold, .95)),
                     number(cost[scope]["facts_hours"], 2) if measured else "chưa đo",
                     number(middle(light), 1) if measured else "chưa đo", number(middle(light, .95)) if measured else "chưa đo",
                     number(middle([held["link"]["T1"][repo] for repo in repos]), 1), number(sum(held["link"]["T1"][repo] for repo in repos) / 60, 1),
                     held["failed"]["T1"]])
    text += [table(["Phạm vi", "Package mỗi repo, trung vị", "Package khác nhau phải dựng",
                    "Giờ dựng đồ thị và ghi chú (N, S0–S4)", "Giây một repo từ đầu, trung vị", "95% dưới",
                    "Giờ chỉ ghi chú (T1)", "Giây một repo từ đầu cho T1, trung vị", "95% dưới",
                    "Giây nối và truy vấn, trung vị", "Tổng phút nối và truy vấn", "Repo T1 không chạy xong"], rows), "",
             "Giờ dựng là thời gian cộng dồn của mọi package, không phải thời gian chờ khi chạy song song. "
             "\"Từ đầu\" là một repo khi chưa có package nào dựng sẵn, gồm cả phần nối và truy vấn.", "", "### Độ chính xác", ""]

    rows = []
    for config in CONFIGS:
        for scope, held in data.items():
            if config in held["answers"]:
                row = rates(shared, truth, held["answers"][config])
                missed = row["fn"] + row["unknown_positive"]
                rows.append([config, TITLES[scope], row["tp"], row["fp"], missed, *(percent(row[k]) for k in ("precision", "recall_all", "f1"))])
                raw.append([scope, config, row["tp"], row["fp"], missed, row["precision"], row["recall_all"], row["f1"],
                            cost[scope]["uses"], cost[scope]["packages"], round(cost[scope]["hours"], 2),
                            cost[scope]["facts_hours"] and round(cost[scope]["facts_hours"], 3)])
    text += [table(["Cấu hình", "Phạm vi", "Tìm đúng", "Báo sai", "Bỏ sót", "Precision %", "Recall %", "F1 %"], rows, left=2), "",
             "### T1 đổi gì khi mở rộng phạm vi", ""]

    rows = []
    for small, large in (("v15", "slice"), ("slice", "full"), ("v15", "full")):
        if not {small, large} <= data.keys():
            continue
        first, second = data[small]["answers"]["T1"], data[large]["answers"]["T1"]
        moved = Counter((truth[key], first.get(key) == FOUND, second.get(key) == FOUND) for key in shared)
        groups = {repo: [key for key in shared if key.split("|")[0] == repo] for repo in repos}
        source = random.Random(20261215)

        def gap(sample):
            keys = [key for repo in sample for key in groups[repo]]
            a, b = rates(keys, truth, first), rates(keys, truth, second)
            return [(b[k] or 0) - (a[k] or 0) for k in ("recall_all", "f1")]
        now, drawn = gap(repos), [gap(source.choices(repos, k=len(repos))) for _ in range(ROUNDS)]
        spans = [sorted(row[i] for row in drawn) for i in (0, 1)]
        change = [f"{number(100 * now[i], 1)} [{number(100 * spans[i][int(.025 * ROUNDS)], 1)} tới {number(100 * spans[i][int(.975 * ROUNDS)], 1)}]" for i in (0, 1)]
        more = moved[ev.POSITIVE, False, True] - moved[ev.POSITIVE, True, False]
        light = cost[large]["facts_hours"] is not None and cost[small]["facts_hours"] is not None
        hours = cost[large]["facts_hours"] - cost[small]["facts_hours"] if light else cost[large]["hours"] - cost[small]["hours"]
        rows.append([f"{TITLES[small]} → {TITLES[large]}", moved[ev.POSITIVE, False, True], moved[ev.POSITIVE, True, False],
                     moved[ev.NEGATIVE, False, True], moved[ev.NEGATIVE, True, False], *change, number(hours, 2),
                     number(60 * hours / more, 1) if more > 0 and hours > 0 else "–", "chỉ ghi chú" if light else "đồ thị và ghi chú"])
    text += [table(["So sánh", "Tìm thêm đúng", "Mất đúng", "Thêm báo sai", "Bớt báo sai", "Recall đổi, điểm [95%]", "F1 đổi, điểm [95%]",
                    "Thêm giờ dựng", "Phút dựng cho mỗi query tìm thêm", "Giờ dựng tính theo"], rows), "", "### Nhãn phụ thuộc phạm vi cài đặt", ""]
    old = data["v15"]["labels"]
    moved = Counter((old[key], truth[key]) for key in shared)
    short = {ev.POSITIVE: "Tới được", ev.NEGATIVE: "Không tới được", "UNKNOWN": "Chưa rõ"}
    text += [table(["Nhãn khi chỉ cài theo phụ thuộc (v15)", "Nhãn khi cài đủ (v16)", "Số query"],
                   [[short[a], short[b], n] for (a, b), n in moved.most_common()], left=2), ""]
    if "full" not in data:
        text.append("> Phạm vi toàn bộ chưa chạy xong, nên chưa có trong các bảng trên.")
    (HOME / "tradeoff.md").write_text("\n".join(text) + "\n", encoding="utf-8", newline="\n")
    with (HOME / "tradeoff.csv").open("w", encoding="utf-8", newline="") as stream:
        csv.writer(stream, lineterminator="\n").writerows(raw)
    print("\n".join(text))


if __name__ == "__main__":
    main()
