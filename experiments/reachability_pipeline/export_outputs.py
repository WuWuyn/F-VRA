"""Export the output of every pipeline step as small tables, with an index of sources and hashes.

Reads the sealed workspace and the provisional VF and path reviews; writes nothing back to them.
Raw captures (wheels, archives, API responses) and per-hit search rows stay in the workspace.

    python -m experiments.reachability_pipeline.export_outputs --out <folder>
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import shutil
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUNS = ROOT / "artifacts/pipeline_runs"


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
        export.copy(f"{folder}/manifest.json", manifest, "Manifest đã khóa, có hash của đầu ra gốc")
        for report in ("report.json", "collection-summary.json"):
            if (work / stage / report).exists():
                export.copy(f"{folder}/{report}", work / stage / report, "Số liệu tổng hợp của bước")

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
    plain("04.1b_library/labels.csv", "library/labels.jsonl", "Nhãn thư viện hay ứng dụng")
    plain("04.1c_cohort/projects.csv", "downstream/projects.jsonl", "Repo trong tập nghiên cứu",
          ("source_archive", "source_capture"))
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
    four, coverage, frame = RUNS / "sca-four-v15-20261213", RUNS / "sca-coverage-v15", RUNS / "sca-cve-vf-v15"
    export.copy("04.5_sca/four_tools_projects.csv", four / "projects.csv", "Bốn công cụ SCA theo repo (v15)",
                sum(1 for _ in csv.DictReader((four / "projects.csv").open(encoding="utf-8-sig"))))
    export.copy("04.5_sca/four_tools_summary.json", four / "summary.json", "Tổng hợp bốn công cụ (v15)")
    export.copy("04.5_sca/coverage_projects.csv", coverage / "projects.csv", "Độ phủ trên cùng đầu vào (v15)",
                sum(1 for _ in csv.DictReader((coverage / "projects.csv").open(encoding="utf-8-sig"))))
    export.copy("04.5_sca/coverage_summary.json", coverage / "summary.json", "Tổng hợp độ phủ (v15)")
    export.copy("04.5_sca/cve_to_vf_summary.json", frame / "summary.json", "Công cụ SCA khớp được query nào (v15)")


def calibration(export: Export) -> None:
    folder = RUNS / "reachability-v14-caltry/calibration"
    export.copy("05_calibration/limits.json", folder / "limits.json", "Giới hạn của lần chạy thử (v14)")
    export.table("05_calibration/trials.csv",
                 ({key: len(value) if key == "matched_entry_points" else value for key, value in row.items()}
                  for row in jsonl(folder / "trials.jsonl")),
                 [folder / "trials.jsonl"], "Phép đo thử trên repo phát triển (v14)")


def vulnerable_functions(export: Export, reviews: Path) -> None:
    folder = RUNS / "vf-review-v15"
    sheet = folder / "vf-review-sheet.csv"
    export.copy("06_vf/vf_review_sheet.csv", sheet, "Quyết định VF của agent, chưa có người duyệt",
                sum(1 for _ in csv.DictReader(sheet.open(encoding="utf-8-sig"))))
    bindings = folder / "provisional/vf-bindings.jsonl"
    export.copy("06_vf/vf_bindings_provisional.jsonl", bindings, "Binding VF tạm đã dùng để tạo query",
                sum(1 for _ in jsonl(bindings)))
    frozen = reviews / "queries-frozen"
    export.table("06_queries/queries.csv",
                 ({**row, "entry_points": len(row["entry_points"])} for row in jsonl(frozen / "queries.jsonl")),
                 [frozen / "queries.jsonl"], "Mọi query và trạng thái (cột entry_points là số lượng)")
    export.table("06_queries/sample.csv", jsonl(frozen / "sample.jsonl"), [frozen / "sample.jsonl"], "Mẫu 97 query")


def path_labels(export: Export, reviews: Path) -> None:
    sheet = reviews / "path-review-sheet.csv"
    export.copy("07_path_labels/path_review_sheet.csv", sheet, "Nhãn đường gọi của agent, chưa có người duyệt",
                sum(1 for _ in csv.DictReader(sheet.open(encoding="utf-8-sig"))))
    folders = sorted((reviews / "queries").iterdir())
    keys = ("query_id", "repo", "repo_id", "commit_sha", "cve_id", "distribution", "version", "artifact_sha256")

    def decisions():
        for folder in folders:
            record = json.loads((folder / "query.json").read_text(encoding="utf-8"))
            decision = json.loads((folder / "decision.json").read_text(encoding="utf-8-sig"))
            yield decision | {key: record[key] for key in keys}

    export.lines("07_path_labels/decisions.jsonl", decisions(), [reviews / "queries"],
                 "Quyết định đầy đủ: đường đi, từng cạnh, frontier, lý do")


def evaluation(export: Export) -> None:
    run = RUNS / "evaluation-v15-20261214"
    queries = {row["query_id"]: row for row in jsonl(run / "inputs/queries.jsonl")}
    # The label snapshot the evaluation froze, not the folder it was taken from.
    labels = {row["query_id"]: row["decision"]
              for row in json.loads((run / "inputs/labels.json").read_text(encoding="utf-8"))}
    ready = {key for key, row in queries.items() if row["status"] == "READY_FOR_REVIEW"}
    if labels.keys() != ready:
        raise ValueError("label snapshot does not cover the evaluated queries")
    tools = sorted(
        folder for parent in ("final", "baselines") for folder in (run / "eval" / parent).iterdir()
        if folder.is_dir() and folder.name != "requests")
    verdicts, status, paths = defaultdict(dict), [], []
    for folder in tools:
        for path in sorted(folder.glob("*.json")):
            result = json.loads(path.read_text(encoding="utf-8"))
            answers = result.get("answers") or {}
            status.append({"tool": folder.name, "project": path.stem, "queries": len(answers)}
                          | {key: value for key, value in result.items() if key != "answers"})
            for query, answer in answers.items():
                verdicts[query][folder.name] = answer["verdict"]
                if folder.name == "T1":
                    paths.append({"query_id": query, **answer})
    rows = [
        {"query_id": query, "repo": queries[query]["repo"], "cve_id": queries[query]["cve_id"],
         "distribution": queries[query]["distribution"], "version": queries[query]["version"],
         "label_v15": labels[query]}
        | {folder.name: verdicts[query].get(folder.name, "NOT_RUN") for folder in tools}
        for query in sorted(labels)
    ]
    export.table("08_evaluation/query_results.csv", rows, [*tools, run / "inputs/labels.json"], "Kết luận của từng công cụ trên từng query (v15)")
    export.table("08_evaluation/run_status.csv", status, tools, "Trạng thái, thời gian, RAM theo công cụ và repo (v15)")
    export.lines("08_evaluation/T1_paths.jsonl", paths, [run / "eval/final/T1"], "Đường gọi PyShare T1 tìm được (v15)")
    export.copy("08_evaluation/report.json", run / "report.json", "Báo cáo đã tính trước khi baseline chạy tiếp (v15)")
    export.copy("08_evaluation/tables.md", run / "tables.md", "Bảng đã tính trước khi baseline chạy tiếp (v15)")


def readme(export: Export, work: Path) -> None:
    groups = defaultdict(list)
    for row in export.index:
        groups[row["file"].split("/")[0]].append(row)
    text = [
        f"# Đầu ra từng bước của pipeline, `{work.name}`", "",
        "Tạo bằng `python -m experiments.reachability_pipeline.export_outputs`. "
        "Nguồn và SHA-256 của từng file nằm trong `index.json`.", "",
        "**Nhãn VF và nhãn đường gọi do agent gán, chưa có người duyệt.** "
        "Bước 1 đến 4.4 lấy từ workspace đã khóa. Bước 6 và 7 là bản tạm. "
        "Bước 4.5 và 8 chạy trên v15, bước 5 là lần thử trên v14, nên không ghép trực tiếp với nhãn v16.", "",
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
    parser.add_argument("--work", type=Path, default=RUNS / "reachability-v16")
    parser.add_argument("--reviews", type=Path, default=RUNS / "path-review-v16")
    parser.add_argument("--out", type=Path, required=True, help="New folder for the export")
    args = parser.parse_args()
    out = args.out.resolve()
    if out.exists() and any(out.iterdir()):
        parser.error(f"{out} is not empty")
    work, reviews = args.work.resolve(), args.reviews.resolve()
    out.mkdir(parents=True, exist_ok=True)
    export = Export(out)
    sealed_steps(export, work)
    sca(export)
    calibration(export)
    vulnerable_functions(export, reviews)
    path_labels(export, reviews)
    evaluation(export)
    readme(export, work)
    print(json.dumps({"files": len(export.index), "bytes": sum(row["bytes"] for row in export.index)}))


if __name__ == "__main__":
    main()
