"""Render the Vietnamese comparison from scan receipts, including partial coverage."""
import argparse
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import sys; sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src")); from pyshare.paths import SCA_FOUR as OUT  # the scan folder in data/
REPORT = Path(__file__).resolve().parents[3] / "benchmark/SCA_FOUR_PROJECTS_V15_VI.md"
LINK = "../data/sca/scans/four"
LABEL = {"osv":"OSV-Scanner","pip-audit":"pip-audit","snyk":"Snyk Open Source","semgrep":"Semgrep Supply Chain"}


def n(value):
    return format(value,",").replace(",",".")


def render(data):
    date = datetime.now(timezone(timedelta(hours=7))).strftime("%H:%M ngày %d/%m/%Y")
    done = data["completed_attempts"]
    totals = data["all"]
    common = data["common_python"]
    state = (f"**Chốt lúc {date}, giờ Việt Nam.** Đã có biên nhận cho Snyk và Semgrep trên 376/376 repo, "
             "gồm các lượt chạy lại." if data["complete"] else
             f"**Số tạm lúc {date}, giờ Việt Nam.** Snyk đã có biên nhận cho {done['snyk']}/376 repo. "
             f"Semgrep đã có biên nhận cho {done['semgrep']}/376 repo. Các tổng và phần giao còn thay đổi.")
    lines = ["# Đối chiếu bốn công cụ SCA trên 376 repo v15","",state,"",
        "## 1. Đầu vào và đơn vị đếm","",
        "Dùng cùng 371 repo chính và 5 repo phát triển. Mỗi repo gắn với đúng commit và SHA-256 của archive "
        "từ bước 4.1. Đã xác minh cả 376 archive và giải nén 228.142 tệp thường. Một cảnh báo được tính một lần "
        "cho mỗi bộ **repo, distribution PyPI, phiên bản và CVE**. Tên và phiên bản được chuẩn hóa theo Python "
        "Packaging. CVE và GHSA được đối chiếu với đúng distribution của danh mục 1.503 CVE. "
        f"[Cohort]({LINK}/cohort.json) · [Biên nhận nguồn]({LINK}/source-receipts.json)","",
        "## 2. Phạm vi từng công cụ","",
        "| Công cụ | Repo có thành phần Python | Repo có cảnh báo nghiên cứu | Bộ cảnh báo | CVE khác nhau |",
        "|---|---:|---:|---:|---:|"]
    for k, t in totals["tools"].items():
        lines.append(f"| {LABEL[k]} | {n(t['python_repos'])} | {n(t['affected_repos'])} | {n(t['study_alerts'])} | {n(t['unique_cves'])} |")
    lines += ["",f"Trong các đầu ra đã thu, hợp bốn công cụ có **{n(totals['union'])}** bộ cảnh báo, "
              f"giao cả bốn có **{n(totals['intersection'])}**. Có **{common['repos']} repo** mà cả bốn công cụ "
              "đều cho thấy ít nhất một thành phần Python. Bảng sau chỉ tính các repo ấy. Hai công cụ có thể "
              "đọc các tệp hoặc các phiên bản khác nhau trong cùng một repo.","",
              "| Công cụ | Bộ cảnh báo trên tập repo chung | Bộ chỉ công cụ này báo trên tập repo chung |",
              "|---|---:|---:|"]
    for k,t in common["tools"].items():
        lines.append(f"| {LABEL[k]} | {n(t['study_alerts'])} | {n(t['exclusive'])} |")
    lines += ["",f"Trên tập repo chung, hợp có **{n(common['union'])}** bộ và giao cả bốn có **{n(common['intersection'])}** bộ. "
              "Các số này đo sự đồng thuận giữa đầu ra của scanner. Việc đánh giá đúng, sai hoặc bỏ sót còn cần nhãn độc lập.","",
              "## 3. Phần giao theo từng cặp","",
              "| Công cụ A | Công cụ B | Repo cả hai có thành phần Python | Cả hai báo, mọi repo đã có đầu ra | Cả hai báo, tập repo chung của bốn công cụ |",
              "|---|---|---:|---:|---:|"]
    for pair,p in totals["pairs"].items():
        a,b = pair.split(" / ")
        lines.append(f"| {LABEL[a]} | {LABEL[b]} | {p['python_both']} | {n(p['shared'])} | {n(common['pairs'][pair]['shared'])} |")
    coverage = data["ecosystem_repos"]
    lines += ["", "### Độ phủ ngoài phạm vi 1.503 CVE", "",
              "Mỗi ô là số repo mà đầu ra cho thấy ít nhất một thành phần thuộc hệ sinh thái tương ứng. "
              "Một repo đa ngôn ngữ có thể xuất hiện ở nhiều dòng. Dấu gạch ngang biểu thị hệ sinh thái nằm "
              "ngoài phạm vi của phép đo pip-audit.","",
              "| Hệ sinh thái | OSV-Scanner | pip-audit | Semgrep Supply Chain | Snyk Open Source |",
              "|---|---:|---:|---:|---:|"]
    for eco in sorted(set().union(*(v.keys() for v in coverage.values())),key=lambda x:(x!="PyPI",x)):
        cells = ["—" if k=="pip-audit" and eco!="PyPI" else str(coverage[k].get(eco,0))
                 for k in ("osv","pip-audit","semgrep","snyk")]
        lines.append("| "+" | ".join(["Chưa xác định" if eco=="unspecified" else eco,*cells])+" |")
    lines += ["","## 4. Repo thiếu dữ liệu và cảnh báo phân tích","",
              "| Trạng thái của repo | Snyk | Semgrep |","|---|---:|---:|"]
    labels = {"python_components":"Có thành phần Python", "other_components":"Chỉ có thành phần của hệ sinh thái khác",
              "no_reported_components":"Có output nhưng chưa thấy thành phần", "no_supported_manifest":"CLI báo thiếu manifest hỗ trợ",
              "scan_error":"Lỗi quét", "no_valid_report":"Thiếu JSON đọc được, kể cả hết giờ", "pending":"Chưa có biên nhận"}
    for k,label in labels.items():
        lines.append(f"| {label} | {data['status']['snyk'].get(k,0)} | {data['status']['semgrep'].get(k,0)} |")
    diag = data["diagnostics"]
    retry = data["retry"]
    lines += ["",f"Semgrep ghi chẩn đoán trong JSON ở {diag['semgrep_repos_with_diagnostics']} repo và có "
              f"subproject chưa giải được ở {diag['semgrep_repos_with_unresolved']} repo. Snyk có phần tử báo lỗi "
              f"ở {diag['snyk_repos_with_target_errors']} repo. Một repo có thể đồng thời có kết quả hợp lệ ở "
              "một tệp và có lỗi ở tệp khác. Ô trống ở cột số cảnh báo trong CSV biểu thị thiếu bằng chứng về "
              f"thành phần Python. [CSV từng repo]({LINK}/projects.csv) · [Tổng theo cohort]({LINK}/summary.json)","",
              f"Đã kiểm tra các tệp Python bị Snyk bỏ sót ở **{retry['processed_repos']}/376 repo**. Trong "
              f"{retry['native_targets']} tệp requirements hoặc Pipfile gốc được chạy lại, "
              f"{retry['native_targets_with_python']} tệp cho kết quả có dependency Python, bổ sung "
              f"**{n(retry['native_added'])}** bộ cảnh báo vào bảng so sánh. Mỗi lượt dùng pip 26.3.1 để "
              "đọc metadata wheel, và truyền `--allow-missing` cho bộ phân tích Python của Snyk.","",
              f"**Bổ sung cho uv.** Dùng uv 0.9.29 để xuất requirements từ lockfile ở chế độ frozen, offline, "
              "bao gồm các nhóm và extras. Chỉ giữ phiên bản có cả trong bản xuất và trong các wheel của repo ở bước 4.3. "
              f"Snyk đã đọc được dependency trên đầu vào chuyển đổi ở **{retry['uv_repos']} repo**, với "
              f"**{n(retry['uv_alerts'])}** bộ cảnh báo khớp đúng pin đã xuất. Trong đó "
              f"**{n(retry['uv_added'])}** bộ bổ sung cho kết quả trên tệp gốc. Nếu cộng cả phép chuyển đổi, "
              f"Snyk phủ **{retry['native_or_uv_repos']} repo Python** và **{n(retry['native_or_uv_alerts'])}** "
              f"bộ cảnh báo. Khi đó có {data['with_uv_export']['common_python']['repos']} repo cả bốn công cụ "
              f"đọc được thành phần Python và **{n(data['with_uv_export']['all']['intersection'])}** bộ cảnh báo cả bốn cùng thấy. "
              f"Các bảng bốn công cụ ở trên chỉ dùng đầu vào gốc của Snyk. [Lệnh chạy lại]({LINK}/snyk_retry.py)","",
              "## 5. Quy trình quét","",
              "1. **OSV-Scanner 2.2.3.** Đọc lại JSON của lần quét đệ quy toàn bộ snapshot với "
              "`--no-ignore --no-resolve`. Kiểm lại 10.352 bộ cảnh báo trong danh mục nghiên cứu.",
              "2. **pip-audit 2.10.1.** Đọc lại kết quả kiểm các cặp package và phiên bản được ghim chính xác trong "
              "manifest hoặc lockfile Python của toàn dự án. Ghép kết quả về từng repo. Kiểm lại 9.914 bộ và "
              "9.716 bộ trùng với OSV. [Báo cáo hai công cụ](SCA_FULL_PROJECTS_2026-12-13_VI.md)",
              "3. **Snyk Open Source 1.1307.4.** Chạy `snyk test --all-projects --dev` trên các manifest khai báo "
              "được runner nhận diện ở mọi độ sâu. Với Python, cung cấp metadata của wheel đã cài ở bước 4.3 và "
              "dùng Python 3.12, pip và Pipenv. Dùng `--skip-unresolved=true` cho dependency mà môi trường này "
              "không giải được. Dữ liệu dependency được gửi tới Snyk. Phạm vi chịu ảnh hưởng của danh sách tệp "
              "được staging, các trình quản lý gói được CLI hỗ trợ và phiên bản Python. Script xây dựng như "
              "`setup.py` và Gradle nằm ngoài danh sách staging. Giới hạn 600 giây cho mỗi lệnh test. "
              f"[Runner Snyk]({LINK}/snyk_test.py) · [Định dạng Python được Snyk hỗ trợ](https://docs.snyk.io/supported-languages/supported-languages-list/python/snyk-cli-for-python)",
              "   Trong 376 repo có 194 repo chứa ít nhất một `uv.lock`. Khi thử trực tiếp một lockfile cùng "
              "`pyproject.toml` gốc và uv 0.9.29, CLI của lần đo trả `Could not detect package manager for file: uv.lock`. "
              "Một repo dùng uv vẫn có thể có kết quả Snyk từ requirements hoặc một lockfile khác. "
              "[Điều kiện hỗ trợ uv của Snyk](https://docs.snyk.io/supported-languages/supported-languages-list/python/support-for-uv)",
              "4. **Semgrep Supply Chain 1.168.0.** Chạy một lần độc lập từ thư mục gốc của từng snapshot. "
              "CLI xác thực để lấy cấu hình và rule. `ci --supply-chain --dry-run --metrics=off` giữ findings "
              "và JSON trên máy. Lượt đầu dùng một job cho mỗi repo, giới hạn 900 giây cho mỗi lệnh. "
              f"Đã chạy lại {diag['semgrep_retries']} repo bằng ba job với ngân sách 1.800 giây, "
              f"trong đó {diag['semgrep_recovered']} repo đã trả kết quả. Tệp được xét còn "
              f"phụ thuộc bộ lọc của Semgrep. [Runner Semgrep]({LINK}/sem_local.py)",
              "   Snyk dùng dịch vụ advisory tại thời điểm quét. Semgrep lấy rule theo cấu hình tài khoản ở từng "
              "lượt chạy. Kết quả thô được giữ trên máy. Hai công cụ này không cung cấp cho phép đo một "
              "snapshot advisory có thể khóa về ngày cutoff của mã nguồn.",
              "5. **Đối chiếu.** Khử trùng lặp theo bốn trường, rồi tính hợp, giao, độ phủ theo repo và các "
              f"phần chỉ một công cụ báo. [Mã đối chiếu]({LINK}/compare.py)","",
              "## 6. Tín hiệu reachability từ Semgrep",""]
    r=data["semgrep_reachability"]
    lines += [f"Trong các bộ cảnh báo nghiên cứu của Semgrep, **{n(r['semgrep_rule_positive'])}** có ít nhất một finding "
              "mà rule reachability trả `reachable=true`. "
              f"**{n(r['semgrep_rule_without_positive'])}** có rule reachability nhưng chưa có finding dương. "
              f"**{n(r['semgrep_no_reachability_rule'])}** chỉ có cảnh báo dependency từ các rule khác. "
              "Bước đánh giá đường gọi từ điểm vào của ứng dụng đến đúng hàm lỗi trên artifact đã cài là một "
              "phép đo riêng. [Kết quả thử trên tập phát triển](MEASUREMENTS_2026-12-13_VI.md)",""]
    temp = REPORT.with_suffix(".tmp")
    temp.write_text("\n".join(lines), encoding="utf-8")
    temp.replace(REPORT)


def receipt():
    def digest(path):
        with path.open("rb") as f:
            return hashlib.file_digest(f,"sha256").hexdigest()
    paths = [p for p in OUT.glob("*") if p.is_file() and p.name != "receipt.json"]
    for tool in ("snyk","semgrep","snyk-retry","semgrep-retry"):
        paths.extend(p for p in (OUT/tool).glob("*") if p.is_file())
    record = dict(timezone="Asia/Saigon", cutoff="2026-12-01T00:00:00Z",
                  images={"pyshare-snyk-open-source:local":"sha256:e69f7654578029a88402455c14d17655e59f5e94760e11f05c837dea48b65b33",
                          "semgrep/semgrep:1.168.0":"sha256:59fbed6127ea7c5dde3ba6a85142733bb20ea9aaa36120c953904f1539aaf66e"},
                  versions={"snyk":"1.1307.4","semgrep":"1.168.0","pipenv":"2025.1.1","uv":"0.9.29",
                            "retry_pip":"26.3.1","retry_pip_wheel_sha256":"5a08f47025d7d2502ca1434017098ba9ad26ab253cbfde8065aa4accc0d22afb"},
                  report_sha256=digest(REPORT),
                  prior_receipt_sha256=digest(OUT.parent/"projects/receipt.json"),
                  files={p.relative_to(OUT).as_posix():digest(p) for p in sorted(paths)})
    (OUT/"receipt.json").write_text(json.dumps(record,indent=2)+"\n",encoding="utf-8")


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--receipt",action="store_true")
    args = cli.parse_args()
    data = json.loads((OUT/"summary.json").read_bytes())
    render(data)
    if args.receipt:
        assert data["complete"]
        receipt()
