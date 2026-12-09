# Báo cáo chạy `reachability-v5` (bước 1 → 3c)

> **Đã được thay thế** bởi [RUN_REPORT_reachability-v8.md](RUN_REPORT_reachability-v8.md). Báo cáo này chỉ giữ để tra lịch sử quyết định.

Workspace: `artifacts/pipeline_runs/reachability-v5`. Ngày chạy: 2026-12-09. Cutoff: 2026-12-01.
Code: commit `9a93914c` (bước 3c, protocol mới) và `d279f057` (sửa so khớp VF), đều chỉ commit cục bộ.

## Thay đổi so với v4 (đã duyệt ngày 2026-12-09, trước mọi kết quả của bước 3c)

| Thay đổi | Lý do |
|---|---|
| Ngưỡng Python tối đa: 2 MB → **10 MB** | Cỡ repo thành tiêu chí xếp hạng ở bước 3c (nhỏ hơn đứng trước), không còn là điều kiện loại sớm |
| Repo **không có SBOM** không bị loại, chuyển sang bước 3c | 544 repo (v4) bị 404 vì GitHub không có dependency graph; 45% repo tạo năm 2025 và 77% năm 2026 bị như vậy, nên loại sẽ làm lệch về repo cũ |
| Bước 3c mới: đọc file phụ thuộc **tại commit cuối trước cutoff** | SBOM là trạng thái hiện tại, không phải tại cutoff |
| Package bị lỗi phải là **Python thuần** | Nghiên cứu phải build và phân tích chính package đó |
| VF phải **có thật trong phiên bản đang khóa** | Mỗi cặp phải ánh xạ được với dataset CVE-to-VF |
| **Chọn repo tham lam** theo số CVE chưa được phủ | Ưu tiên repo nhiều CVE mà không lặp lại CVE |
| Repo không hội tụ call graph | Không tính vào reachable/unreachable; báo cáo và phân tích ở phần Discussion |

Bước 1, 2, 3a chạy lại offline và **khớp từng byte** với v4 (`affected_releases`, `vf_candidates`, `sample`, `hits`).

## Bước 1–3a (không đổi so với v4)

- 1.503 CVE đủ điều kiện, 366 package.
- 62.749 repo từ Code Search.

## Bước 3b: lọc theo metadata

| Điều kiện | Loại | Còn lại |
|---|---:|---:|
| Đầu vào từ 3a | | **62.749** |
| Không còn metadata | −7 | 62.742 |
| **Không có mô tả** | −17.021 | 45.721 |
| Private, fork, mirror hoặc template | −441 | 45.280 |
| Bị archive | −1 | 45.279 |
| Tạo sau cutoff | −83 | 45.196 |
| **Không có từ khóa web** | −32.942 | 12.254 |
| Có từ khóa "không phải ứng dụng" | −2.388 | 9.866 |
| Python < 30 KB | −2.417 | 7.449 |
| Python > **10 MB** (v4: > 2 MB, loại 948) | −232 | 7.217 |
| Python < 25% số byte | −687 | 6.530 |
| Dung lượng > 200 MB | −171 | 6.359 |
| Không có commit trước cutoff | −2 | 6.357 |
| < 20 commit trước cutoff | −909 | 5.448 |
| **Không có commit trong 90 ngày trước cutoff** | −3.141 | **2.307** |

So với v4: **+431 repo** (1.876 → 2.307).
- 255 request GraphQL cho lượt nặng, 684 cho lượt nhẹ.
- 28 request phải chia đôi vì timeout.

## Bước 3b: lọc theo SBOM

| Điều kiện | Loại | Còn lại |
|---|---:|---:|
| Đầu vào | | **2.307** |
| Không có SBOM (404) → **chuyển sang 3c, không loại** | (684) | 1.623 |
| Không có web framework | −264 | 1.359 |
| > 150 package PyPI | −205 | 1.154 |
| Không khóa phiên bản lỗi nào | −982 | **172** |

- Qua SBOM: 172 repo, 611 cặp (CVE, repo) khóa đúng phiên bản lỗi, 262 CVE.
- Đi tiếp vào 3c: **856 repo** (172 có SBOM và qua lọc, 684 không có SBOM).

## Bước 3c: xác nhận tại cutoff

### Theo repo

| Điều kiện | Loại | Còn lại |
|---|---:|---:|
| Đầu vào | | **856** |
| Không đọc được file phụ thuộc nào | −3 | 853 |
| Không có web framework trong file phụ thuộc | −183 | 670 |
| Lockfile > 150 package | −14 | 656 |
| Không còn cặp (CVE, repo) nào qua | −496 | **160** |

| Nguồn | Qua | Không có web framework | Không có cặp qua | Khác |
|---|---:|---:|---:|---:|
| Có SBOM (172) | **112** | 10 | 50 | 0 |
| Không có SBOM (684) | **48** | 173 | 446 | 17 |

### Theo cặp (CVE, repo)

| Điều kiện | Loại | Còn lại |
|---|---:|---:|
| Đầu vào: mọi CVE × mọi repo tìm thấy cho package đó | | **7.905** |
| Không khóa phiên bản lỗi tại cutoff | −7.196 | 709 |
| Package bị lỗi không phải Python thuần | −80 | 629 |
| VF không có trong phiên bản đang khóa | −64 | **565** |

- Cặp qua nằm trong repo qua: **540**.
- **179 CVE**, **66 package**.
- Phân loại các phiên bản đang khóa:
  - wheel thuần: 176;
  - sdist thuần: 12;
  - wheel theo nền tảng: 12 (aiohttp 65 cặp, curl-cffi 7, cbor2 3, websockets 2, protobuf 1, tornado 1);
  - sdist có phần biên dịch: 1 (llama-cpp-python).
- VF bị loại chủ yếu ở fastmcp, apache-airflow, django-allauth, django-rest-framework. Lý do: hàm hoặc file được thêm sau phiên bản đang khóa.
  - Ví dụ: mistune 0.8.4 chỉ có một file `mistune.py`.
  - Ví dụ: hàm `allauth/idp/oidc/...` chưa tồn tại ở bản 0.45.0.

### Nhãn của 540 cặp qua (chỉ ghi, không dùng để lọc)

| Nhãn | Phân bố |
|---|---|
| Trực tiếp / gián tiếp | 368 / 172 |
| Độ sâu | 1: 324 · 2: 127 · 3: 27 · không xác định: 62 |
| Runtime / dev / không rõ | 491 / 41 / 8 |
| Khớp VF: đúng tên đầy đủ / chỉ trùng tên trong cùng file | 521 / 19 |

### Độ phủ

| Mức nghiêm trọng | CRITICAL 9 · HIGH 67 · MODERATE 81 · LOW 22 |
|---|---|
| **Nhóm CWE** | khác 56 · injection 31 · tài nguyên 29 · truy cập 27 · đường dẫn 18 · tham chiếu ngoài 18 |

| Số CVE mỗi repo | 1 | 2 | 3 | 4–5 | 6–11 | 14–26 |
|---|---:|---:|---:|---:|---:|---:|
| Số repo | 72 | 31 | 17 | 13 | 19 | 8 |

**Chọn tham lam:** chỉ **56 repo** là phủ hết 179 CVE. 104 repo còn lại không thêm CVE mới, nhưng thêm cặp (CVE, repo) cho RQ4 (một CVE ở nhiều repo).

| Hạng | Repo | CVE mới | Tổng CVE | Package lỗi | Python |
|---:|---|---:|---:|---:|---:|
| 1 | okfde/django-filingcabinet | 26 | 26 | 2 | 280 KB |
| 2 | mnemox-ai/idea-reality-mcp | 19 | 19 | 6 | 525 KB |
| 3 | fermat01/real-time-streaming-data-platform | 19 | 19 | 2 | 43 KB |
| 4 | autotraderuk/fastapi-mlflow | 11 | 11 | 5 | 39 KB |
| 5 | livehybrid/splunk-mcp | 7 | 14 | 3 | 82 KB |
| 6 | KLR-Pattern/pydantic-resolve | 6 | 7 | 3 | 1.441 KB |
| 7 | hotosm/tasking-manager | 6 | 6 | 1 | 2.985 KB |
| 8 | GDGVIT/iris (không có SBOM) | 5 | 6 | 2 | 157 KB |
| 9 | nrbnlulu/strawberry-django-auth | 4 | 25 | 4 | 175 KB |
| 10 | CAVEconnectome/AnnotationEngine | 4 | 9 | 3 | 81 KB |

## Vấn đề còn mở: lockfile mà bước 3a không tìm thấy

Trong 611 cặp SBOM khóa đúng phiên bản lỗi, **176 cặp không xác nhận được tại cutoff**:

| Mức tại cutoff | Có đọc được file ghim phiên bản? | Số cặp | Diễn giải |
|---|---|---:|---|
| Chỉ khớp khoảng phiên bản | **Không** | 87 | 3a chỉ thấy `pyproject.toml`; lockfile có (SBOM thấy) nhưng Code Search không trả về |
| Không khớp | Không | 70 | Như trên, hoặc phiên bản đổi sau cutoff |
| Không khớp | Có | 17 | Phiên bản thật sự đổi sau cutoff |
| Chỉ khớp khoảng phiên bản | Có | 2 | |

- **45 CVE** chỉ có thể lấy lại bằng lockfile chưa được đọc.
- Cách sửa: ở bước 3c, đọc thêm các tên lockfile chuẩn (`poetry.lock`, `uv.lock`, `Pipfile.lock`, `requirements.txt`) trong mỗi thư mục có manifest, tại commit trước cutoff.
- Chi phí: khoảng 3.400 request, chừng 45 phút.
- Đây là đổi quy tắc đã ghi trong protocol, nên phải chạy ở workspace mới (v6). Bước 1–SBOM sẽ dùng lại toàn bộ phản hồi đã lưu.
