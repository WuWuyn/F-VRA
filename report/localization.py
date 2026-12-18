"""Rank of every reference function in the CVE-to-function runs in data/localization/outputs, with corrected name matching.

  .venv/Scripts/python.exe report/localization.py

The reference labels name a function by its repository path (src.websockets.legacy.auth.check); the runs name it by
its import path (websockets.legacy.auth.check). The scorer in src/pyshare/evaluation/vf_metrics.py compares the two
strings and so misses every package kept under src/ or a similar folder. Here a prediction is the labelled function
when the file is the same and the name is the same once the module prefix taken from the path is removed.

Also computes the baseline "every function the fixing patch changes" (P_MODIFIED of vf_localize.py), which was never run.
Writes data/ranks.json.gz; reads no network and calls no model.
"""
from concurrent.futures import ProcessPoolExecutor
import gzip
import io
import json
from pathlib import Path
import sys

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "src"))
INPUT = REPO / "data/localization/inputs/vf-input-aa79242b904b7c68"
OUT = Path(__file__).parent / "data/ranks.json.gz"
MODES = ("D_LEX", "D_SEM", "P_DUAL_HIDDEN", "P_DUAL_PRESENT")


def norm(path) -> str:
    return str(path or "").replace("\\", "/").removeprefix("./")


def same(label: dict, row: dict) -> bool:
    file, name = norm(label["file_path"]), label["qualified_name"]
    if norm(row["file_path"]) != file:
        return False
    local, module = row["qualified_name"], row.get("module_qualified_name") or ""
    prefix = file.removesuffix(".py").removesuffix("/__init__").replace("/", ".")
    return name in (local, module) or name == f"{prefix}.{local}" or bool(module) and name.endswith("." + module)


def strict(label: dict, row: dict) -> bool:
    """The comparison of vf_metrics.py, kept to show what it misses."""
    return norm(row["file_path"]) == norm(label["file_path"]) and label["qualified_name"] in (
        row["qualified_name"], row.get("module_qualified_name"))


def ranks(labels: list[dict], rows: list[dict], match=same) -> list:
    files = {norm(label["file_path"]) for label in labels}
    near = [(i, row) for i, row in enumerate(rows, 1) if norm(row["file_path"]) in files]
    return [next((i for i, row in near if match(label, row)), None) for label in labels]


def shard(item: tuple[int, str]) -> list[dict]:
    import zipfile
    from pyshare.localization.sources.patch import parse_patch_text

    number, mode = item
    truth = {}
    for line in (INPUT / "ground_truth.jsonl").open(encoding="utf-8"):
        row = json.loads(line)
        unique = {}
        for label in row["vulnerable_functions"]:  # a function labelled as root cause and as usage site counts once
            key = (norm(label["file_path"]), label["qualified_name"])
            if key not in unique or label["role"] == "root_cause_vf":
                unique[key] = label
        truth[row["case_id"]] = list(unique.values())
    patches = {}
    if mode == "D_LEX":
        for line in (INPUT / "p_dual_present.jsonl").open(encoding="utf-8"):
            row = json.loads(line)
            patches[row["case_id"]] = row["patch_text"]
    name, found = f"machine-00{number}-of-006", []
    with zipfile.ZipFile(REPO / f"data/localization/outputs/{name}-vf-cross-machine-v1.zip") as archive, \
            archive.open(f"{name}/{mode}.jsonl") as stream:
        for line in stream:
            row = json.loads(line)
            if row["status"] != "complete":
                continue
            case, rows = row["case_id"], row["predictions"]
            labels = truth[case]
            item = {"case": case, "mode": mode, "roles": [label["role"] for label in labels],
                    "ranks": ranks(labels, rows), "strict": ranks(labels, rows, strict), "functions": row["raw_candidate_count"],
                    "top": [each.get("module_qualified_name") for each in rows[:20]], "calls": row.get("llm_calls"),
                    "ms": row.get("runtime_ms")}
            if mode.startswith("P_"):
                item["pool"] = ranks(labels, row["candidate_details"])
            if mode == "D_LEX" and patches.get(case, "").strip():
                changed = []
                for change in parse_patch_text(patches[case]).files:
                    path, old = norm(change.file_path), change.old_lines | change.old_hunk_lines
                    for each in rows:
                        file = norm(each["file_path"])
                        if (file == path or file.endswith("/" + path) or path.endswith("/" + file)) and any(
                                each["start_line"] <= line <= each["end_line"] for line in old):
                            changed.append((each, any(each["start_line"] <= line <= each["end_line"] for line in change.old_lines)))
                unique = {each["function_id"]: (each, touched) for each, touched in changed}
                item["modified"] = [each.get("module_qualified_name") for each, _ in unique.values()]
                item["modified_found"] = [rank is not None for rank in ranks(labels, [each for each, _ in unique.values()])]
                removed = [each for each, touched in unique.values() if touched]
                item["removed_size"] = len(removed)
                item["removed_found"] = [rank is not None for rank in ranks(labels, removed)]
            found.append(item)
    return found


if __name__ == "__main__":
    work = [(number, mode) for mode in MODES for number in range(1, 7)]
    with ProcessPoolExecutor(4) as pool:
        rows = [row for part in pool.map(shard, work) for row in part]
    # mtime=0: the same rows give the same bytes on every run.
    with gzip.GzipFile(OUT, "wb", mtime=0) as raw, io.TextIOWrapper(raw, encoding="utf-8") as stream:
        json.dump(rows, stream)
    print(len(rows), {mode: sum(row["mode"] == mode for row in rows) for mode in MODES},
          "with patch set", sum("modified" in row for row in rows))
