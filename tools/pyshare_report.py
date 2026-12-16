"""Tables of the evaluation: accuracy, groups, paired tests and cost, as JSON and Markdown.

  python tools/pyshare_report.py --main T1 --tag final
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import json
from math import comb
from pathlib import Path

import build_reachability as build
import pyshare_eval as ev


def percent(value, digits: int = 1) -> str:
    return "-" if value is None else f"{100 * value:.{digits}f}"


def accuracy_row(name: str, row: dict) -> str:
    span = row.get("interval", {})

    def with_span(key: str) -> str:
        found = span.get(key)
        return percent(row[key]) + (f" [{percent(found[0], 0)}–{percent(found[1], 0)}]" if found else "")
    return (f"| {name} | {row['tp']} | {row['fp']} | {row['fn']} | {row['tn']} | {row['unknown_positive']} / "
            f"{row['unknown_negative']} | {with_span('precision')} | {with_span('recall_all')} | "
            f"{percent(row['recall'])} | {with_span('f1')} | {percent(row['false_positive_rate'])} | "
            f"{percent(row['concluded'])} |")


HEADER = ("| Cấu hình | TP | FP | FN | TN | Bỏ ngỏ (+/−) | Precision % | Recall % | Recall (trừ bỏ ngỏ) % | F1 % | "
          "FPR % | Kết luận được % |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")


def mcnemar(first: dict, second: dict, truth: dict) -> dict:
    """Exact two-sided test on the queries where exactly one of two tools is right."""
    def right(verdict: str, label: str) -> bool:
        return verdict == ("REACHABLE" if label == ev.POSITIVE else "NO_PATH")
    only = Counter()
    for key, label in truth.items():
        if label in {ev.POSITIVE, ev.NEGATIVE} and key in first and key in second:
            a, b = right(first[key], label), right(second[key], label)
            only["first" if a and not b else "second" if b and not a else "same"] += 1
    n, k = only["first"] + only["second"], min(only["first"], only["second"])
    p = min(1.0, 2 * sum(comb(n, i) for i in range(k + 1)) / 2**n) if n else 1.0
    return {"only_first": only["first"], "only_second": only["second"], "p": p}


def verdicts(folder: Path) -> dict[str, str]:
    return {key: value["verdict"] for row in ev.load_answers(folder).values() for key, value in row["answers"].items()}


def quantiles(values: list[float]) -> dict:
    values = sorted(values)
    pick = lambda q: values[min(len(values) - 1, int(len(values) * q))]  # noqa: E731
    return {"n": len(values), "median": pick(.5), "p90": pick(.9), "p95": pick(.95), "p99": pick(.99),
            "max": values[-1], "total": round(sum(values))} if values else {"n": 0}


def costs(store: Path, folder: Path, cases: dict) -> dict:
    """Seconds of the separate steps, with and without reuse of package graphs."""
    wheels = {path.stem: build.read_json(path) for path in (store / "wheels").glob("*.json")}
    cold, shared, over = [], set(), {}
    sliced, slice_cold = set(), []
    applications, links = [], []
    answers = ev.load_answers(folder)
    for repo, row in cases.items():
        if not row["project"].is_file():
            continue
        project = build.read_json(row["project"])
        status = build.read_json(row["project"].with_name(row["project"].name.replace(".json.gz", ".status.json")))
        link = answers.get(repo.replace("/", "__"), {}).get("total_seconds", 0)
        packages = sum(wheels[sha]["seconds"] for sha in project["wheels"] if sha in wheels)
        shared |= set(project["wheels"])
        sliced |= set(row["slice"])
        applications.append(status.get("application_seconds", 0))
        links.append(link)
        cold.append(packages + applications[-1] + link)
        over[repo.replace("/", "__")] = cold[-1]
        slice_cold.append(sum(wheels[sha]["seconds"] for sha in row["slice"] if sha in wheels) + applications[-1] + link)
    once = sum(wheels[sha]["seconds"] for sha in shared if sha in wheels)
    used = sum(len(build.read_json(row["project"])["wheels"]) for row in cases.values() if row["project"].is_file())
    return {"wheel_status": dict(Counter(row["status"] for row in wheels.values())),
            "wheel_seconds": quantiles([row["seconds"] for row in wheels.values()]),
            "wheel_peak_gib": quantiles([row["peak_gib"] for row in wheels.values()]),
            "application_seconds": quantiles(applications), "link_seconds": quantiles(links),
            "cold_seconds_per_repo": quantiles(cold),
            "total_without_reuse": round(sum(cold)),
            "total_with_reuse": round(once + sum(applications) + sum(links)),
            "slice_packages": len(sliced), "slice_seconds": round(sum(wheels[s]["seconds"] for s in sliced if s in wheels)),
            "slice_cold_seconds_per_repo": quantiles(slice_cold),
            "package_uses": used, "distinct_packages": len(shared), "cold": over}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--main", default="T1")
    parser.add_argument("--tag", default="final")
    args = parser.parse_args()
    store = build.RUNS / "pyshare-build" / build.engine_id()
    folder, baselines = ev.OUT / "eval" / args.tag, ev.OUT / "eval" / "baselines"
    truth, cases = ev.labels("eval"), ev.cases("eval", store)
    queries = {query["id"]: query | {"repo": repo} for repo, row in cases.items() for query in row["queries"]}
    truth = {key: value for key, value in truth.items() if key in queries}
    tools = {path.name: path for path in sorted(folder.iterdir()) if path.is_dir() and any(path.glob("*.json"))}
    tools |= {path.name: path for path in sorted(baselines.iterdir()) if path.is_dir()} if baselines.is_dir() else {}
    main_name = args.main.replace(":", "-")
    result = {"labels": dict(Counter(truth.values())), "repos": len(cases), "tools": {}, "groups": {}, "paired": {}}
    text = ["## Độ chính xác trên toàn bộ query", "", HEADER]
    for name, path in tools.items():
        row = result["tools"][name] = ev.score(path, truth)
        text.append(accuracy_row(name, row))

    django = {key for key, query in queries.items() if query["distribution"] == "django"}
    groups = {"Django": django, "Không phải Django": set(queries) - django,
              "Phụ thuộc trực tiếp": {k for k, q in queries.items() if q["direct"] == "direct"},
              "Phụ thuộc gián tiếp": {k for k, q in queries.items() if q["direct"] != "direct"}}
    text += ["", f"## Theo nhóm ({args.main})", "", HEADER]
    for name, keep in groups.items():
        row = result["groups"][name] = ev.score(tools[main_name], truth, keep, bootstrap=False)
        text.append(accuracy_row(f"{name} (n={row['queries']})", row))

    per_repo = [ev.rates([(truth[k], v["verdict"]) for k, v in row["answers"].items() if truth.get(k) in {ev.POSITIVE, ev.NEGATIVE}])
                for row in ev.load_answers(tools[main_name]).values()]
    for key in ("precision", "recall_all"):
        values = [row[key] for row in per_repo if row[key] is not None]
        result[f"macro_{key}"] = sum(values) / len(values) if values else None
        result[f"macro_{key}_repos"] = len(values)

    text += ["", f"## So cặp với {args.main} (McNemar chính xác)", "",
             "| Công cụ | Chỉ cấu hình chính đúng | Chỉ công cụ này đúng | p |", "|---|---:|---:|---:|"]
    held = verdicts(tools[main_name])
    for name, path in tools.items():
        if name != main_name:
            row = result["paired"][name] = mcnemar(held, verdicts(path), truth)
            text.append(f"| {name} | {row['only_first']} | {row['only_second']} | {row['p']:.2g} |")

    # A tool that fails on hard repositories looks better than it is, so compare on its own successes too.
    text += ["", "## Chỉ trên các repo mà từng baseline chạy xong", "", HEADER]
    result["common"] = {}
    for name in ("pyflow", "pycg"):
        if name not in tools:
            continue
        done = {key for value in ev.load_answers(tools[name]).values()
                                           if value["status"] == "DONE" for key in value["answers"]}
        result["common"][name] = {}
        for other in (name, main_name + "@slice", main_name):
            if other in tools:
                row = result["common"][name][other] = ev.score(tools[other], truth, done, bootstrap=False)
                text.append(accuracy_row(f"{other} (repo {name} chạy xong, n={row['queries']})", row))
    result["baseline_runs"] = {}
    kinds = ("DONE", "ERROR", "TIMEOUT", "MEMORY_LIMIT", "NO_ENTRY_POINT")
    text += ["", "## Baseline chạy ra sao (số repo)", "", "| Công cụ | " + " | ".join(kinds) + " |",
             "|---|" + "---:|" * len(kinds)]
    for name in ("pyflow", "pycg"):
        if name in tools:
            runs = list(ev.load_answers(tools[name]).values())
            result["baseline_runs"][name] = {
                "repos": len(runs), "status": dict(Counter(row["status"] for row in runs)),
                "seconds": quantiles([row.get("total_seconds", 0) for row in runs]),
                "peak_gib": quantiles([row.get("peak_gib", 0) for row in runs])}
            counts = result["baseline_runs"][name]["status"]
            text.append(f"| {name} | " + " | ".join(str(counts.get(kind, 0)) for kind in kinds) + " |")

    cost = costs(store, tools[main_name], cases)
    cold = cost.pop("cold")
    result["cost"] = cost
    rows = []
    for repo, row in ev.load_answers(tools[main_name]).items():
        late = cold.get(repo, 0) > 900
        rows += [(truth[k], "UNKNOWN" if late else v["verdict"]) for k, v in row["answers"].items()
                 if truth.get(k) in {ev.POSITIVE, ev.NEGATIVE}]
    result["cold_capped_900"] = ev.rates(rows) | {"repos_over": sum(value > 900 for value in cold.values())}

    reasons = defaultdict(Counter)
    for name, path in tools.items():
        for row in ev.load_answers(path).values():
            for value in row["answers"].values():
                if value["verdict"] == "UNKNOWN":
                    reasons[name][value["reason"]] += 1
    result["unknown_reasons"] = {name: dict(row) for name, row in reasons.items()}
    build.write_json(ev.OUT / "report.json", result)
    (ev.OUT / "tables.md").write_text("\n".join(text) + "\n", encoding="utf-8")
    print("\n".join(text))
    print(json.dumps({key: result[key] for key in ("labels", "cost", "cold_capped_900", "unknown_reasons", "baseline_runs",
                                                   "macro_precision", "macro_recall_all")}, indent=1))


if __name__ == "__main__":
    main()
