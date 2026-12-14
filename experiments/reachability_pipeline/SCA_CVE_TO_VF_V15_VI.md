# Bốn công cụ SCA khớp với benchmark CVE → VF của v15 đến đâu?

**Ngày 13/12/2026.** Trong 1.240 query có ánh xạ tạm tới hàm lỗi (VF), **1.239** có ít nhất một cảnh báo SCA khớp, **592** được cả bốn công cụ báo trên tệp phụ thuộc gốc. Nếu tính thêm phép chuyển đổi lockfile uv cho Snyk, số được cả bốn báo tăng lên **1.122**. Đây là kết quả đối chiếu trước khi xét đường gọi từ điểm vào ứng dụng.

## Từ danh mục CVE đến query có hàm đích

1. Danh mục bước 2 có **1.503 CVE trên 366 package**. Trên 376 repo của đợt quét toàn dự án, ít nhất một công cụ báo **519 CVE** thuộc danh mục và đúng package. Cả bốn từng báo **353 CVE**. Ở mức này, các công cụ có thể báo cùng CVE ở các repo hoặc phiên bản khác nhau. Số 519 phụ thuộc cả vào các phiên bản thực sự xuất hiện trong cohort.
2. Bước 6 tạo **1.301 query tạm**. Có **1.240 query** đủ điều kiện trên **350 repo và 286 CVE**. Trong số 61 query còn lại, 22 có xung đột đường dẫn nguồn, 16 thiếu điểm vào, 12 thiếu ánh xạ VF, 7 có VF vắng mặt trong bản phát hành và 4 thiếu mã nguồn dependency.
3. Với từng query đủ điều kiện, đã kiểm tra commit của repo và đối chiếu package, phiên bản, SHA-256 của artifact cùng wheel trong profile. Có 1.207 query dùng artifact phát hành dạng wheel, 33 dùng bản phân phối nguồn và có wheel tương ứng trong scope. Sau đó ghép cảnh báo SCA theo repo, tên distribution và phiên bản đã chuẩn hóa, cùng CVE hoặc alias đã xác minh cho đúng distribution. SHA-256 dùng để kiểm tra phía benchmark. Scanner không cần xuất SHA-256 hay tên hàm để được tính là khớp.

## Kết quả trên tệp phụ thuộc gốc

| Công cụ | CVE từng báo trong danh mục 1.503 | Query khớp / 1.240 | Query có output Python ở repo nhưng chưa khớp | Query thuộc repo thiếu output Python | CVE khác nhau trong các query khớp / 286 |
|---|---:|---:|---:|---:|---:|
| OSV-Scanner | 509 | 1.234 | 0 | 6 | 282 |
| pip-audit | 488 | 1.171 | 45 | 24 | 278 |
| Semgrep Supply Chain | 489 | 1.212 | 23 | 5 | 280 |
| Snyk Open Source | 365 | 633 | 17 | 590 | 239 |

Trong 1.240 query, có **1** query được 0 công cụ báo, **4** được đúng 1 công cụ báo, **51** được đúng 2 công cụ báo, **592** được đúng 3 công cụ báo và **592** được đủ 4 công cụ báo. Việc một repo có output Python chỉ xác nhận scanner thấy ít nhất một thành phần Python ở repo đó. Scanner có thể chưa đọc được package hoặc phiên bản cụ thể của query.

Trên **648 query** thuộc các repo mà cả bốn scanner đều đọc được thành phần Python, OSV khớp **648**, pip-audit **624**, Semgrep **629** và Snyk **631**. Với đầu vào bổ sung là requirements xuất từ uv và được đối chiếu với wheel đã thu, Snyk khớp **1.210/1.240** query. Trong 30 query còn lại của cấu hình bổ sung, 25 thuộc repo thiếu output Python và 5 có output Python nhưng chưa khớp.

## Liên hệ với hàm lỗi

Tập 1.240 query chứa **1.162 tổ hợp CVE, SHA-256 của artifact và tên đầy đủ của VF**, sau khi gộp các repo dùng cùng ánh xạ. Các query có cảnh báo OSV liên kết tới **1.157** tổ hợp, pip-audit **1.114**, Semgrep **1.140** và Snyk **727**. Snyk tính thêm uv liên kết tới **1.139** tổ hợp. Một query có thể chứa nhiều VF. Các số này đếm hàm đích do benchmark cung cấp cho các query khớp SCA. Phiếu ánh xạ VF hiện còn trống trường người duyệt ở cả 848 dòng. Việc xác nhận ứng dụng có đường gọi tới VF cần kết quả reachability trên cùng query.

## Mẫu pilot và phạm vi quét

Trên **97 query pilot**, số khớp lần lượt là **95 OSV**, **93 pip-audit**, **94 Semgrep** và **53 Snyk**. Cả bốn cùng báo **50/97**. Tính thêm đầu vào uv, Snyk khớp **95/97** và cả bốn cùng báo **90/97**.

Đợt quét inventory đã cài trước đây cho OSV **1.240/1.240** và pip-audit **1.201/1.240**. Bảng trên dùng kết quả quét tệp phụ thuộc của toàn dự án. Giữ rõ phạm vi đầu vào giúp giải thích vì sao cùng một query có thể xuất hiện trong hai báo cáo với kết quả khác nhau. [Phép đo inventory](MEASUREMENTS_2026-12-13_VI.md) · [Phép đo toàn dự án](SCA_FOUR_PROJECTS_V15_VI.md)

[Số liệu và hash đầu vào](../../artifacts/pipeline_runs/sca-cve-vf-v15/summary.json) · [Mã đối chiếu](../../artifacts/pipeline_runs/sca-cve-vf-v15/compare_frame.py) · [Mẫu CVE bước 2](../../artifacts/pipeline_runs/reachability-v15/cve_sample/report.json) · [Tiến độ duyệt VF và query](PROGRESS_2026-12-13_VI.md)
