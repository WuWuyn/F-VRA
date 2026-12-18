"""Write the common-input result alongside the earlier native project result."""
import hashlib,json
from pathlib import Path
from datetime import datetime,timezone,timedelta

import sys; sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "src")); from pyshare.paths import SCA_COVERAGE as out  # the scan folder in data/
docs=out.parents[3]/"benchmark"
data=json.loads((out/"summary.json").read_bytes())
prior=json.loads((out.parent/"four/summary.json").read_bytes())
labels={"osv":"OSV-Scanner","pip-audit":"pip-audit","semgrep":"Semgrep Supply Chain","snyk":"Snyk Open Source"}
def n(value): return f"{value:,}".replace(",",".")
link="../data/sca/scans/coverage"
lines=["# Độ phủ SCA trên toàn bộ 376 repo v15","",
       f"Chốt lúc {datetime.now(timezone(timedelta(hours=7))).strftime('%H:%M ngày %d/%m/%Y')} theo giờ Việt Nam. "
       f"Đã kiểm tra cùng {n(data['source_pins'])} lượt package Python–phiên bản trên {data['repos']} snapshot. "
       f"Sau khi chuẩn hóa cách viết phiên bản, còn {n(data['canonical_repo_pins'])} lượt theo repo và "
       f"{n(data['distinct_pins'])} cặp khác nhau khi gộp giữa các repo. OSV trong bảng dưới đếm theo phiên bản chuẩn hóa. "
       "Với ba công cụ còn lại, số lượt được lấy từ các tệp đầu ra của công cụ.","",
       "| Công cụ | Repo có kết quả Python từ tệp gốc | Repo có kết quả Python trên đầu vào chung | Lượt thành phần công cụ trả về | Query khớp đúng phiên bản / 1.240 |",
       "|---|---:|---:|---:|---:|"]
for k,label in labels.items():
    s=data["tools"][k];lines.append(f"| {label} | {prior['all']['tools'][k]['python_repos']} | {s['repos']} | {n(s['components'])} | {n(s['matched_queries'])} |")
lines+=["",f"Trên đầu vào chung, {n(data['queries_with_pin'])}/1.240 query có đúng package và phiên bản trong danh sách đầu vào. "
        f"Ít nhất một công cụ báo {n(data['query_union'])} query và cả bốn cùng báo {n(data['query_intersection'])}. "
        "Một query khớp khi cảnh báo có đúng repo tại commit đã khóa, distribution, phiên bản và CVE trong benchmark.","",
        "## Phạm vi và cách kiểm","",
        "1. Dùng biên nhận của lần duyệt đệ quy 376 archive ở các commit v15. Gom các phiên bản Python ghim chính xác "
        "trong tệp phụ thuộc và lockfile mà bộ đọc hỗ trợ, kể cả trong thư mục con. Mỗi repo giữ riêng danh sách của mình. "
        "Ở ba repo mà bộ đọc trước đây bỏ qua registry mirror, đã xác minh 325 lượt package–phiên bản bằng SHA-256 của tệp "
        "phát hành trong lockfile đối chiếu với PyPI. Bộ đọc ghi nhận 1.104 tệp được hỗ trợ và 7.892 lượt khai báo "
        "không ghi phiên bản chính xác tại 320 repo. Một khai báo như vậy vẫn được đại diện nếu package có pin ở "
        "tệp khác. Các khoảng phiên bản chưa có pin tương ứng nằm ngoài phép đo.",
        f"2. Với mỗi repo, xuất danh sách sang CycloneDX cho Snyk và requirements cho ba công cụ còn lại. "
        f"Tách các phiên bản thay thế của cùng package thành các tệp riêng. Tổng cộng có {data['input_files']} tệp requirements. "
        "Hai biểu diễn giữ cùng tập cặp tên–phiên bản, không suy diễn quan hệ gọi hàm hay cây phụ thuộc giữa các cặp.",
        "3. OSV-Scanner 2.2.3 quét đệ quy đầu vào bằng database offline của đợt trước. pip-audit 2.10.1 đọc từng tệp với các phiên bản đã khóa. "
        "Semgrep 1.168.0 quét theo lô thư mục, dùng đường dẫn subproject để quy kết quả về repo, bật dry-run và tắt metrics. "
        "Snyk CLI 1.1307.4 chạy `snyk sbom test` riêng cho từng SBOM và gửi thông tin thành phần tới Snyk. "
        "Đây là phép đo cảnh báo ở cấp package. Kết quả reachability từ mã ứng dụng cần lượt phân tích mã nguồn riêng.",
        f"4. Kiểm mã thoát, đường dẫn, số lượng và SHA-256 của đầu vào. Với OSV và pip-audit, đối chiếu các tên và phiên bản "
        f"được xuất. Với Semgrep và Snyk, dùng số thành phần mà công cụ trả về rồi kiểm các package có cảnh báo theo đúng đầu vào của repo. "
        f"Semgrep giải được {data['semgrep_resolved_files']}/{data['input_files']} tệp. pip-audit ghi bỏ qua {data['pip_skips']} lượt "
        "thành phần theo repo. Một repo vẫn có thể có kết quả hữu dụng cho các thành phần còn lại.","",
        "Cột tệp gốc giữ kết quả khi mỗi công cụ tự nhận diện đầu vào dự án. Trong báo cáo cũ, Snyk đạt 356 repo sau "
        "khi bổ sung requirements xuất từ uv và giới hạn theo wheel đã cài. Phép đo mới dùng danh sách pin của toàn cây dự án, "
        "kể cả các phiên bản dùng cho ví dụ hoặc cấu hình khác. Độ phủ repo và độ phủ mọi dependency trong mọi môi trường "
        "là hai đại lượng riêng.","",
        f"[CSV theo 376 repo]({link}/projects.csv) · [Tổng hợp]({link}/summary.json) · [Biên nhận đầu vào]({link}/manifest.json) "
        f"· [Báo cáo quét tệp gốc](SCA_FOUR_PROJECTS_V15_VI.md)",""]
report=docs/"SCA_COVERAGE_376_V15_VI.md"
report.write_text("\n".join(lines),encoding="utf-8")
paths=[p for p in out.glob("*.py")]+[out/x for x in ("manifest.json","mirror-verification.json","projects.csv","summary.json","jobs.json")]
for folder in ("raw","sbom","common"):
    paths.extend(p for p in (out/folder).rglob("*") if p.is_file())
def sha(p):
    with p.open("rb") as f: return hashlib.file_digest(f,"sha256").hexdigest()
(out/"receipt.json").write_text(json.dumps({
    "report_sha256":sha(report),"source_scan_receipt_sha256":sha(out.parent/"projects/receipt.json"),
    "native_comparison_receipt_sha256":sha(out.parent/"four/receipt.json"),
    "images":{"osv":"sha256:fca9be4446310094be881b63f6862879282647f121ad3326e91dd90afbf8ef50",
              "pip-audit":"sha256:87bd8cd7f31f9a0719eff50d02d688981cebeb0c16a20b2a375c659eb56d0ce8",
              "semgrep":"sha256:59fbed6127ea7c5dde3ba6a85142733bb20ea9aaa36120c953904f1539aaf66e",
              "snyk":"sha256:e69f7654578029a88402455c14d17655e59f5e94760e11f05c837dea48b65b33"},
    "files":{p.relative_to(out).as_posix():sha(p) for p in paths}},indent=2))
