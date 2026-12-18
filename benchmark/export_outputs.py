"""Export the output of every pipeline step as small tables, with an index of sources and hashes.

Reads the sealed workspace and the VF and path labels; writes nothing back to them. Each label keeps its
final value only, and a ready query has the status READY.
Raw captures (wheels, archives, API responses) and per-hit search rows stay in the workspace.

    python -m benchmark.export_outputs --out <folder>
"""

from __future__ import annotations

import argparse
import csv
import os
import hashlib
import json
import shutil
from collections import Counter, defaultdict
from pathlib import Path

from pyshare import paths
from pyshare.evaluation.reachability_dataset import READY, is_ready, read_label_sheet

ROOT = paths.REPO
RUN = "reachability-v16"  # the name of the run; its workspace is data/benchmark/workspace


def jsonl(path: Path):
    with path.open(encoding="utf-8-sig") as stream:
        for line in stream:
            if line.strip():
                yield json.loads(line)


def digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def cell(value):
    if value is None:
        return ""
    if isinstance(value, (list, dict)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    return value


class Export:
    def __init__(self, out: Path):
        self.out, self.index = out, []

    def _add(self, path: Path, rows, sources, note: str) -> None:
        self.index.append({
            "file": path.relative_to(self.out).as_posix(), "rows": rows, "bytes": path.stat().st_size,
            "sha256": digest(path), "note": note,
            "sources": [source.relative_to(ROOT).as_posix() for source in sources],
        })

    def table(self, name: str, rows, sources, note: str, drop=()) -> None:
        """CSV with the union of the fields, in first-seen order; nested values are JSON text."""
        rows = list(rows)
        fields = [key for key in dict.fromkeys(key for row in rows for key in row) if key not in drop]
        path = self.out / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("w", newline="", encoding="utf-8-sig") as stream:
            writer = csv.writer(stream)
            writer.writerow(fields)
            writer.writerows([cell(row.get(key)) for key in fields] for row in rows)
        self._add(path, len(rows), sources, note)

    def lines(self, name: str, rows, sources, note: str) -> None:
        rows = list(rows)
        path = self.out / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n" for row in rows),
                        encoding="utf-8", newline="\n")
        self._add(path, len(rows), sources, note)

    def copy(self, name: str, source: Path, note: str, rows=None) -> None:
        path = self.out / name
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, path)
        self._add(path, rows, [source], note)

    def json(self, name: str, value, source: Path, note: str, **style) -> None:
        path = self.out / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value, ensure_ascii=False, **style), encoding="utf-8", newline="\n")
        self._add(path, None, [source], note)


# Columns of the label sheets that record how a label was checked, not the label.
CHECKS = ("annotation_concern", "check_errors")
COMPACT = {"separators": (",", ":"), "sort_keys": True}
# Fields of the sealed workspace that recorded how a label was drafted; the export keeps the final label only.
LIBRARY_DRAFT = {"agent_label", "agent_note", "status"}
LIBRARY_DRAFT_INPUTS = {"agent_labels", "review_sheet"}
LIBRARY_REPORT = {"flagged": "flagged", "final": "labels", "final_by_reason": "labels_by_reason"}


def renamed(value, names: dict):
    """The value with every dictionary key in names renamed, at any depth."""
    if isinstance(value, dict):
        return {names.get(key, key): renamed(item, names) for key, item in value.items()}
    if isinstance(value, list):
        return [renamed(item, names) for item in value]
    return value


def ready_query(row: dict) -> dict:
    """A frozen query with status READY and the provenance of its VFs without who bound them."""
    anchors = [anchor | {"provenance": anchor["provenance"].rsplit(":", 1)[-1]} for anchor in row.get("vf_anchors") or []]
    return row | {"status": READY if is_ready(row["status"]) else row["status"]} | (
        {"vf_anchors": anchors} if "vf_anchors" in row else {})


def nested(rows, field: str, name: str = "value"):
    """One row per item of a list field, keyed by repository."""
    for row in rows:
        for item in row.get(field, []):
            yield {"repo_id": row["repo_id"], "repo": row["repo"]} | (
                item if isinstance(item, dict) else {name: item})


def counted(row: dict, *fields: str) -> dict:
    """Replace list fields by their length; a field the step did not record stays empty."""
    return row | {key: len(row[key]) if key in row else None for key in fields}


def affected_versions(path: Path):
    versions, files = defaultdict(set), Counter()
    for row in jsonl(path):
        key = row["cve_id"], row["distribution"]
        versions[key].add(row["version"])
        files[key] += 1
    for key in sorted(versions):
        yield {"cve_id": key[0], "distribution": key[1], "affected_versions": len(versions[key]),
               "release_files": files[key], "versions": " ".join(sorted(versions[key]))}


def sealed_steps(export: Export, work: Path) -> None:
    stages = {
        "cves": "01_cves", "cve_sample": "02_cve_sample", "search": "03a_search", "repos": "03b_repos",
        "sbom": "03b_sbom", "lockfiles": "03c_lockfiles", "screen": "04.1a_screen",
        "library": "04.1b_library", "downstream": "04.1c_cohort", "pins": "04.2_pins",
        "install": "04.3_install", "profiles": "04.4_profiles",
    }
    for stage, folder in stages.items():
        manifest = work / stage / "manifest.json"
        for output in json.loads(manifest.read_text(encoding="utf-8"))["outputs"].values():
            if digest(work / output["path"]) != output["sha256"]:
                raise ValueError(f"sealed output changed: {output['path']}")
        if stage == "library":
            sealed = json.loads(manifest.read_text(encoding="utf-8"))
            sealed["inputs"] = {key: value for key, value in sealed["inputs"].items() if key not in LIBRARY_DRAFT_INPUTS}
            export.json(f"{folder}/manifest.json", sealed, manifest,
                        "Manifest đã khóa, có hash của đầu ra gốc (không kèm tệp nhãn đầu vào)", **COMPACT)
            report = work / stage / "report.json"
            summary = json.loads(report.read_text(encoding="utf-8"))
            export.json(f"{folder}/report.json", {LIBRARY_REPORT[key]: summary[key] for key in LIBRARY_REPORT},
                        report, "Số liệu tổng hợp của bước", **COMPACT)
            continue
        export.copy(f"{folder}/manifest.json", manifest, "Manifest đã khóa, có hash của đầu ra gốc")
        for name in ("report.json", "collection-summary.json"):
            report = work / stage / name
            if report.exists() and stage == "downstream":
                export.json(f"{folder}/{name}", renamed(json.loads(report.read_text(encoding="utf-8")),
                                                        {"library_review": "library_label"}),
                            report, "Số liệu tổng hợp của bước", **COMPACT)
            elif report.exists():
                export.copy(f"{folder}/{name}", report, "Số liệu tổng hợp của bước")

    def plain(name, source, note, drop=()):
        export.table(name, jsonl(work / source), [work / source], note, drop)

    plain("01_cves/cve_package_scope.csv", "cves/cve_scope.jsonl", "Cặp CVE–package và trạng thái advisory",
          ("cve_record", "claims"))
    plain("01_cves/vf_candidates.csv", "cves/vf_candidates.jsonl", "Hàm lỗi ứng viên từ seed")
    source = work / "cves/affected_releases.jsonl"
    export.table("01_cves/affected_versions.csv", affected_versions(source), [source],
                 "Phiên bản bị ảnh hưởng, gộp theo cặp CVE–package")
    plain("02_cve_sample/frame.csv", "cve_sample/frame.jsonl", "Mọi cặp CVE–package và lý do giữ hoặc loại")
    plain("02_cve_sample/weakness.csv", "cve_sample/weakness.jsonl", "Nhóm CWE và mức nghiêm trọng")
    plain("02_cve_sample/package_types.csv", "cve_sample/package_types.jsonl", "Loại package",
          ("metadata_capture",))
    plain("03a_search/queries.csv", "search/queries.jsonl", "Lượt tìm GitHub theo package và loại tệp", ("receipt",))
    plain("03b_repos/repositories.csv", "repos/repositories.jsonl", "Mọi repo và lý do giữ hoặc loại")
    plain("03b_sbom/screening.csv", "sbom/sbom_screening.jsonl", "Kết quả sàng SBOM theo repo", ("receipt",))
    plain("03b_sbom/matches.csv", "sbom/matches.jsonl", "Kết quả khớp SBOM theo CVE và repo")
    plain("03c_lockfiles/repo_screening.csv", "lockfiles/repo_screening.jsonl", "Kết quả kiểm lockfile theo repo",
          ("tree",))
    plain("03c_lockfiles/pairs.csv", "lockfiles/pairs.jsonl", "Cặp CVE–repo và lý do giữ hoặc loại")
    plain("03c_lockfiles/selection.csv", "lockfiles/selection.jsonl", "Repo đạt, theo thứ tự chọn")
    plain("04.1a_screen/repo_screening.csv", "screen/repo_screening.jsonl", "Kết quả sàng mã nguồn",
          ("commit_capture", "source_archive", "source_capture"))
    source = work / "library/labels.jsonl"
    export.table("04.1b_library/labels.csv",
                 ({key: value for key, value in row.items() if key not in LIBRARY_DRAFT} | {"note": row["note"] or row["agent_note"]}
                  for row in jsonl(source)), [source], "Nhãn thư viện hay ứng dụng")
    source = work / "downstream/projects.jsonl"
    export.table("04.1c_cohort/projects.csv", (renamed(row, {"library_review": "library_label"}) for row in jsonl(source)),
                 [source], "Repo trong tập nghiên cứu", ("source_archive", "source_capture"))
    plain("04.1c_cohort/pairs.csv", "downstream/pairs.jsonl", "Cặp CVE–repo trong tập nghiên cứu")

    source = work / "pins/projects.jsonl"
    rows = list(jsonl(source))
    export.table("04.2_pins/projects.csv",
                 (counted(row, "packages", "pair_checks") for row in rows),
                 [source], "Nguồn pin, Python và số package theo repo")
    export.table("04.2_pins/pair_checks.csv", nested(rows, "pair_checks"), [source], "Cặp CVE–repo sau khi xét môi trường")

    source = work / "install/projects.jsonl"
    rows = list(jsonl(source))
    export.table("04.3_install/projects.csv",
                 (counted(row, "missing", "pair_checks") for row in rows),
                 [source], "Kết quả cài và chi phí theo repo")
    export.table("04.3_install/pair_checks.csv", nested(rows, "pair_checks"), [source], "Package lỗi đã cài hay chưa")
    export.table("04.3_install/missing_packages.csv", nested(rows, "missing"), [source], "Package cài thiếu và lý do")

    plain("04.4_profiles/projects.csv", "profiles/profile_audit.jsonl", "Trạng thái scope theo repo")
    source = work / "profiles/runtime_profiles.jsonl"
    rows = list(jsonl(source))
    export.table("04.4_profiles/packages.csv", nested(rows, "packages"), [source], "Package trong từng môi trường",
                 ("artifact", "index_receipt", "wheel"))
    export.table("04.4_profiles/entry_points.csv", nested(rows, "entry_points", "entry_point"), [source],
                 "Điểm vào theo repo")


def sca(export: Export) -> None:
    four, coverage, frame = paths.SCA_FOUR, paths.SCA_COVERAGE, paths.SCA / "scans/cve_to_vf"
    export.copy("04.5_sca/four_tools_projects.csv", four / "projects.csv", "Bốn công cụ SCA theo repo (v15)",
                sum(1 for _ in csv.DictReader((four / "projects.csv").open(encoding="utf-8-sig"))))
    export.copy("04.5_sca/four_tools_summary.json", four / "summary.json", "Tổng hợp bốn công cụ (v15)")
    export.copy("04.5_sca/coverage_projects.csv", coverage / "projects.csv", "Độ phủ trên cùng đầu vào (v15)",
                sum(1 for _ in csv.DictReader((coverage / "projects.csv").open(encoding="utf-8-sig"))))
    export.copy("04.5_sca/coverage_summary.json", coverage / "summary.json", "Tổng hợp độ phủ (v15)")
    summary = json.loads((frame / "summary.json").read_text(encoding="utf-8"))
    summary["query_statuses"] = {READY if is_ready(key) else key: count for key, count in summary["query_statuses"].items()}
    export.json("04.5_sca/cve_to_vf_summary.json", summary, frame / "summary.json",
                "Công cụ SCA khớp được query nào (v15)", indent=2)


def calibration(export: Export) -> None:
    folder = paths.CALIBRATION
    export.copy("05_calibration/limits.json", folder / "limits.json", "Giới hạn của lần chạy thử (v14)")
    export.table("05_calibration/trials.csv",
                 ({key: len(value) if key == "matched_entry_points" else value for key, value in row.items()}
                  for row in jsonl(folder / "trials.jsonl")),
                 [folder / "trials.jsonl"], "Phép đo thử trên repo phát triển (v14)")


def vulnerable_functions(export: Export, labels: Path) -> None:
    folder = paths.VF_LABELS
    export.table("06_vf/vf_labels.csv", read_label_sheet(paths.VF_LABEL_SHEET), [folder],
                 "Hàm lỗi theo CVE và phiên bản đã cài", CHECKS)
    bindings = folder / "provisional/vf-bindings.jsonl"
    export.lines("06_vf/vf_bindings.jsonl",
                 ({key: value for key, value in row.items() if key not in {"reviewer", "evidence"}} for row in jsonl(bindings)),
                 [bindings], "Hàm lỗi đã dùng để tạo query")
    frozen = labels / "queries-frozen"
    export.table("06_queries/queries.csv",
                 ({**ready_query(row), "entry_points": len(row["entry_points"])} for row in jsonl(frozen / "queries.jsonl")),
                 [frozen / "queries.jsonl"], "Mọi query và trạng thái (cột entry_points là số lượng)")
    export.table("06_queries/sample.csv", jsonl(frozen / "sample.jsonl"), [frozen / "sample.jsonl"], "Mẫu 97 query")


def path_labels(export: Export, labels: Path) -> None:
    export.table("07_path_labels/path_labels.csv", read_label_sheet(paths.PATH_LABEL_SHEET), [labels],
                 "Nhãn đường gọi của từng query", CHECKS)
    folders = sorted((labels / "queries").iterdir())
    keys = ("query_id", "repo", "repo_id", "commit_sha", "cve_id", "distribution", "version", "artifact_sha256")

    def decisions():
        for folder in folders:
            record = json.loads((folder / "query.json").read_text(encoding="utf-8"))
            decision = json.loads((folder / "decision.json").read_text(encoding="utf-8-sig"))
            decision.pop("carried_from", None)
            yield decision | {key: record[key] for key in keys}

    export.lines("07_path_labels/decisions.jsonl", decisions(), [labels / "queries"],
                 "Quyết định đầy đủ: đường đi, từng cạnh, frontier, lý do")


def readme(export: Export, work: Path) -> None:
    groups = defaultdict(list)
    for row in export.index:
        groups[row["file"].split("/")[0]].append(row)
    text = [
        f"# Đầu ra từng bước của pipeline, `{RUN}`", "",
        "Tạo bằng `python -m benchmark.export_outputs`. "
        "Nguồn và SHA-256 của từng file nằm trong `index.json`.", "",
        "Bước 1 đến 4.4 lấy từ workspace đã khóa; bước 6 và 7 từ data/benchmark/vf_labels và path_labels. "
        "Bước 4.5 (quét SCA) chạy trên cùng các repo ở đợt đo trước, bước 5 là lần chạy thử trên 5 repo phát triển. "
        "Kết quả đánh giá nằm ở data/evaluation, không ở đây.", "",
        "Không xuất: dữ liệu thô (wheel, mã nguồn repo, phản hồi API) và từng kết quả tìm GitHub; "
        "chúng vẫn nằm trong workspace.", "",
        "| File | Số dòng | Nội dung |", "|---|---:|---|",
    ]
    for rows in groups.values():
        for row in rows:
            count = f"{row['rows']:,}".replace(",", ".") if row["rows"] is not None else ""
            text.append(f"| [{row['file']}]({row['file']}) | {count} | {row['note']} |")
    (export.out / "README.md").write_text("\n".join(text) + "\n", encoding="utf-8", newline="\n")
    (export.out / "index.json").write_text(
        json.dumps(export.index, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")


def main() -> None:
    csv.field_size_limit(2**31 - 1)
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--work", type=Path, default=paths.WORKSPACE)
    parser.add_argument("--labels", type=Path, default=paths.PATH_LABELS)
    parser.add_argument("--out", type=Path, required=True, help="New folder for the export")
    args = parser.parse_args()
    out = args.out.resolve()
    if out.exists() and any(out.iterdir()):
        parser.error(f"{out} is not empty")
    # absolute but not resolved: data/ holds links (tools/link_data.py), and the index names repository paths
    work, labels = Path(os.path.abspath(args.work)), Path(os.path.abspath(args.labels))
    out.mkdir(parents=True, exist_ok=True)
    export = Export(out)
    sealed_steps(export, work)
    sca(export)
    calibration(export)
    vulnerable_functions(export, labels)
    path_labels(export, labels)
    readme(export, work)
    print(json.dumps({"files": len(export.index), "bytes": sum(row["bytes"] for row in export.index)}))


if __name__ == "__main__":
    main()
