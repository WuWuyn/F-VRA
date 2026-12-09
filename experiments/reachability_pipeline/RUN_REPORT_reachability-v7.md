# Báo cáo chạy `reachability-v7` (bước 1 → 3c)

> **Đã được thay thế** bởi [RUN_REPORT_reachability-v8.md](RUN_REPORT_reachability-v8.md). Báo cáo này chỉ giữ để tra lịch sử quyết định.

Workspace: `artifacts/pipeline_runs/reachability-v7`. Chạy ngày 2026-12-09/10, cutoff 2026-12-01.

Code (chỉ commit cục bộ, chưa push):
- `61b9ec64`: protocol v6;
- `1b91718d`: đọc file qua GraphQL;
- `2cd0d2e8`: sửa lỗi trùng tên biến;
- `ca1db0c0`: đọc lại bằng REST các file mà GraphQL cắt.

v6 là workspace trung gian. v6 dừng ở bước 3c (đọc bằng REST, ước tính khoảng 2 giờ). v7 dùng lại toàn bộ dữ liệu đã lưu của v6 cho bước 1 → SBOM, nên các con số tới SBOM của v6 và v7 giống nhau.

## Thay đổi so với v5 (duyệt ngày 2026-12-09, trước mọi kết quả của bước 4)

| Thay đổi | Lý do |
|---|---|
| Cửa sổ hoạt động ở bước 3b: 90 → **365 ngày** (riêng cho 3b; bước 4 giữ 90 ngày) | v5 cho thấy CVE mất ở khâu khớp phiên bản, không phải ở metadata. Repo ít hoạt động là nhóm hay còn khóa phiên bản cũ có lỗ hổng. Ngưỡng 1 năm theo chiều hoạt động của Munaiah 2017 |
| Số commit tối thiểu trước cutoff: 20 → **10** | Như trên |
| > 150 package PyPI: **không loại nữa**, gắn nhãn `large_environment` | Giữ project dùng package lớn. Nếu môi trường không cài được hoặc call graph không hội tụ, các cặp của repo đó được báo cáo ở phần Discussion, không tính là reachable/unreachable |
| Bước 3c đọc **cây thư mục và file qua GraphQL** `object(expression: "<commit>:<path>")`, nhiều repo mỗi request | Đọc được lockfile mà Code Search bỏ sót, đúng tại commit trước cutoff. 383 request thay cho khoảng 2 giờ request REST |
| File GraphQL cắt (lockfile lớn) được **đọc lại bằng REST** ở cùng commit | 113 file (106 `uv.lock`), đọc lại đủ 113/113 |

Không đổi: bước 1–3a; danh sách từ khóa web và từ khóa "không phải ứng dụng"; yêu cầu Python thuần; yêu cầu VF có thật trong phiên bản đang khóa; cách chọn repo tham lam.

## Bước 1–3a (không đổi)

- 1.503 CVE, 366 package.
- 62.749 repo từ Code Search (mỗi truy vấn lấy trang đầu, 100 kết quả).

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
| Python > 10 MB | −232 | 7.217 |
| Python < 25% số byte | −687 | 6.530 |
| Dung lượng > 200 MB | −171 | 6.359 |
| Không có commit trước cutoff | −2 | 6.357 |
| **< 10 commit** trước cutoff (v5: < 20, loại 909) | −500 | 5.857 |
| **Không có commit trong 365 ngày** trước cutoff (v5: 90 ngày, loại 3.141) | −2.311 | **3.546** |

So với v5 (2.307 repo): **+1.239 repo**.

## Bước 3b: lọc theo SBOM (lọc thô, 1 request mỗi repo)

| Điều kiện | Loại | Còn lại |
|---|---:|---:|
| Đầu vào | | **3.546** |
| Không có SBOM → **chuyển sang 3c** | (1.266) | 2.280 |
| Không có web framework | −382 | 1.898 |
| Không khóa phiên bản lỗi nào | −1.541 | **357** |

Đi tiếp vào 3c: **1.623 repo** (357 có SBOM và qua lọc, 1.266 không có SBOM).

## Bước 3c: xác nhận tại commit trước cutoff

**Cách đọc:**
- 195 request GraphQL cho cây thư mục, 188 cho nội dung file, 65 lần phải chia đôi request.
- Đọc được cây thư mục của 1.623/1.623 repo.
- 3.760 file phụ thuộc: 3.647 đọc qua GraphQL, 113 đọc lại bằng REST.

### Theo repo

| Điều kiện | Loại | Còn lại |
|---|---:|---:|
| Đầu vào | | **1.623** |
| Không đọc được file phụ thuộc nào | −1 | 1.622 |
| Không có web framework trong file phụ thuộc | −182 | 1.440 |
| Không còn cặp (CVE, repo) nào qua | −996 | **444** |

| Nguồn | Qua | Không có web framework | Không có cặp qua | Không đọc được file |
|---|---:|---:|---:|---:|
| Có SBOM (357) | **282** | 2 | 73 | 0 |
| Không có SBOM (1.266) | **162** | 180 | 923 | 1 |

### Theo cặp (CVE, repo)

| Điều kiện | Loại | Còn lại |
|---|---:|---:|
| Đầu vào: mọi CVE × mọi repo tìm thấy cho package đó | | **15.573** |
| Không khóa phiên bản lỗi tại cutoff | −13.350 | 2.223 |
| Package bị lỗi không phải Python thuần | −278 | 1.945 |
| VF không có trong phiên bản đang khóa | −278 | **1.667** |

- Cặp qua nằm trong repo qua: **1.654**.
- **301 CVE**, **100 package**.
- Không phải Python thuần: aiohttp 215 cặp, curl-cffi 17, protobuf 8, cbor2 6, twisted 6.
- Phân loại các phiên bản đang khóa: wheel thuần 418; sdist thuần 18; wheel theo nền tảng 33; sdist có phần biên dịch 1; không có file 2.

### Nhãn của 1.654 cặp qua (chỉ ghi, không dùng để lọc)

| Nhãn | Phân bố |
|---|---|
| Trực tiếp / gián tiếp | 1.264 / 390 |
| Độ sâu | 1: 1.153 · 2: 258 · 3: 59 · không xác định: 184 |
| Runtime / dev / không rõ | 1.510 / 118 / 26 |
| Khớp VF: đúng tên đầy đủ / chỉ trùng tên trong cùng file | 1.601 / 53 |
| `large_environment` (> 150 package) | **59 repo, 201 cặp** |

### Độ phủ

| Mức nghiêm trọng | CRITICAL 23 · HIGH 120 · MODERATE 126 · LOW 32 |
|---|---|
| **Nhóm CWE** | khác 87 · injection 66 · tài nguyên 54 · đường dẫn 37 · truy cập 33 · tham chiếu ngoài 23 · không có CWE 1 |

### Chia sẻ giữa các repo (cho phân tích yếu tố chung)

| Số repo mỗi CVE | 1 | 2 | 3 | 4–6 | 7–9 | ≥ 10 |
|---|---:|---:|---:|---:|---:|---:|
| Số CVE | 125 | 31 | 32 | 25 | 30 | **58** |

- **176 CVE có ≥ 2 repo**; 104 CVE có ≥ 5 repo. Ở v5 là 106 và 46.
- 121/351 cặp (package, phiên bản) được ≥ 2 repo cùng khóa.
- Package dùng chung nhiều nhất (số repo): fastmcp 29, authlib 28, python-multipart 27, social-auth-app-django 26, django 24, starlette 23, werkzeug 19, pyjwt 19, django-allauth 17, twisted 16.

### Chọn repo tham lam

**84 repo** là phủ hết 301 CVE. 360 repo còn lại không thêm CVE mới, nhưng thêm cặp cho phân tích chia sẻ.

| Hạng | Repo | CVE mới | Tổng CVE | Package lỗi | Python | Môi trường lớn |
|---:|---|---:|---:|---:|---:|---|
| 1 | openparty/openparty | 44 | 44 | 4 | 136 KB | |
| 2 | Police-Data-Accessibility-Project/data-sources-app | 32 | 32 | 9 | 1.701 KB | |
| 3 | AmbitionEng/django-pghistory | 23 | 27 | 4 | 443 KB | |
| 4 | fermat01/real-time-streaming-data-platform | 19 | 19 | 2 | 43 KB | |
| 5 | tcprescott/sahabot2 | 13 | 13 | 1 | 4.397 KB | |
| 6 | lenML/Speech-AI-Forge | 12 | 12 | 4 | 7.169 KB | có |
| 7 | thisis-Shitanshu/hybrid-signalforge | 9 | 9 | 1 | 65 KB | |
| 8 | bentoml/OpenLLM | 8 | 8 | 1 | 65 KB | có |
| 9 | vexxhost/keystone-keycloak-backend | 7 | 20 | 7 | 59 KB | |
| 10 | dtpstat/dtp-stat | 7 | 7 | 3 | 174 KB | |

## Tiến triển qua các lần chạy

| | v4 | v5 | **v7** |
|---|---:|---:|---:|
| Repo sau 3b | 1.876 | 2.307 | **3.546** |
| Repo qua cuối cùng | 152 (chỉ SBOM) | 160 | **444** |
| Cặp (CVE, repo) | 556 (chưa kiểm tra tại cutoff) | 540 | **1.654** |
| CVE | 250 (chưa kiểm tra tại cutoff) | 179 | **301** |
| CVE có ≥ 2 repo | — | 106 | **176** |

## Hạn chế cần ghi trong bài

- **Code Search chỉ lấy trang đầu** (100 kết quả mỗi truy vấn). 997/2.525 truy vấn bị cắt, liên quan 1.142 CVE. Với package phổ biến, số repo thật nhiều hơn nhiều.
- Lọc web dựa trên từ khóa trong mô tả và topics (giữ nguyên theo quyết định ngày 2026-12-09).
- aiohttp (215 cặp) bị loại vì có wheel theo nền tảng, dù có bản dự phòng thuần Python.
