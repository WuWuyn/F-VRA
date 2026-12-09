# Báo cáo chạy `reachability-v8` (bước 1 → 3c)

Workspace: `artifacts/pipeline_runs/reachability-v8`. Chạy ngày 2026-12-10, cutoff 2026-12-01.
Code: commit `a9b52014` (chỉ commit cục bộ, chưa push).

## Thay đổi so với v7 (duyệt ngày 2026-12-10, trước mọi kết quả của bước 4)

Bỏ yêu cầu **"bản phát hành phải là Python thuần"**, thay bằng yêu cầu **"VF phải là code Python"**:

| Quy tắc / nhãn | Ý nghĩa | Vai trò |
|---|---|---|
| `RELEASE_UNAVAILABLE` | Không đọc được archive của phiên bản đang khóa | Loại |
| `VF_NOT_PYTHON` | Không VF nào của CVE là module `.py` trong bản phát hành; module chỉ có bản biên dịch thì không tính | Loại |
| `compiled_parts` | Bản phát hành có wheel theo nền tảng hoặc file biên dịch, nên call graph có thể đứt khi đi qua module biên dịch | Nhãn |
| `compiled_twin` | Module chứa VF có bản biên dịch thay thế cùng tên (`http_parser.py` ↔ `_http_parser.pyx`), nên lúc chạy thật có thể dùng bản C | Nhãn. Phân tích theo đường Python và báo cáo ở phần Discussion |

Lý do: ở v7, quy tắc Python thuần loại 278 cặp và 61 CVE, trong đó 215 cặp là aiohttp. Phần C của aiohttp chỉ là bộ tăng tốc tùy chọn, còn VF của nó là code `.py`.

Bước 1 → SBOM **giống hệt v7**: 3.546 repo sau 3b; 357 repo qua SBOM, cộng 1.266 repo không có SBOM. Xem [RUN_REPORT_reachability-v7.md](RUN_REPORT_reachability-v7.md).

## Bước 3c

### Theo repo

| Điều kiện | Loại | Còn lại |
|---|---:|---:|
| Đầu vào (357 có SBOM + 1.266 không có SBOM) | | **1.623** |
| Không đọc được file phụ thuộc nào | −1 | 1.622 |
| Không có web framework trong file phụ thuộc | −182 | 1.440 |
| Không còn cặp (CVE, repo) nào qua | −974 | **466** |

Theo nguồn:
- **Có SBOM: 297 qua**; 58 không có cặp nào qua; 2 không có web framework.
- **Không có SBOM: 169 qua**; 916 không có cặp nào qua; 180 không có web framework; 1 không đọc được file.

### Theo cặp (CVE, repo)

| Điều kiện | Loại | Còn lại |
|---|---:|---:|
| Đầu vào | | **15.573** |
| Không khóa phiên bản lỗi tại cutoff | −13.350 | 2.223 |
| Không đọc được bản phát hành (waitress 2, djangorestframework 1) | −3 | 2.220 |
| VF không phải code Python (blacksheep 1) | −1 | 2.219 |
| VF không có trong phiên bản đang khóa | −305 | **1.914** |

- Cặp qua nằm trong repo qua: **1.899**.
- **345 CVE**, **111 package**.
- Phiên bản đang khóa được kiểm tra trên: wheel thuần 428; sdist 37; wheel theo nền tảng 5; không có file 2. Có 40 phiên bản mang `compiled_parts`.

### Nhãn của 1.899 cặp qua

| Nhãn | Phân bố |
|---|---|
| Trực tiếp / gián tiếp | 1.478 / 421 |
| Độ sâu | 1: 1.363 · 2: 263 · 3: 59 · không xác định: 214 |
| Runtime / dev / không rõ | 1.745 / 122 / 32 |
| Khớp VF: đúng tên đầy đủ / chỉ trùng tên trong cùng file | 1.845 / 54 |
| `compiled_parts` | 251 cặp (aiohttp 209, curl-cffi 12, cbor2 5, twisted 5, tornado 3, vllm 3, monai 3, lxml 2) |
| `compiled_twin` → phần Discussion | **45 cặp** (aiohttp 43, lxml 2) |
| `large_environment` → phần Discussion nếu không cài được hoặc không hội tụ | **63 repo, 266 cặp** |

**Cặp tính trực tiếp** (không có `compiled_twin`, không có `large_environment`): **1.598 cặp, 308 CVE, 403 repo**.

### Độ phủ

| Mức nghiêm trọng | CRITICAL 25 · HIGH 131 · MODERATE 145 · LOW 44 |
|---|---|
| **Nhóm CWE** | khác 102 · injection 75 · tài nguyên 67 · đường dẫn 40 · truy cập 35 · tham chiếu ngoài 25 · không có CWE 1 |

### Chia sẻ giữa các repo

| Số repo mỗi CVE | 1 | 2 | 3 | 4–6 | 7–9 | ≥ 10 |
|---|---:|---:|---:|---:|---:|---:|
| Số CVE | 137 | 41 | 32 | 29 | 31 | **75** |

- **208 CVE có ≥ 2 repo**; 124 CVE có ≥ 5 repo.
- 128/375 cặp (package, phiên bản) được ≥ 2 repo cùng khóa.
- Package dùng chung nhiều nhất (số repo): fastmcp 29, authlib 28, python-multipart 27, social-auth-app-django 26, django 24, starlette 23, werkzeug 19, pyjwt 19, twisted 17, django-allauth 17.

### Chọn repo tham lam

**90 repo** là phủ hết 345 CVE.

| Hạng | Repo | CVE mới | Tổng CVE | Package lỗi | Python | Môi trường lớn |
|---:|---|---:|---:|---:|---:|---|
| 1 | openparty/openparty | 44 | 44 | 4 | 136 KB | |
| 2 | cumbucadev/cinemaempoa | 34 | 34 | 7 | 1.339 KB | có |
| 3 | Police-Data-Accessibility-Project/data-sources-app | 24 | 32 | 9 | 1.701 KB | |
| 4 | OmenApps/django-tomselect | 22 | 29 | 1 | 1.288 KB | |
| 5 | fermat01/real-time-streaming-data-platform | 19 | 19 | 2 | 43 KB | |
| 6 | tcprescott/sahabot2 | 13 | 13 | 1 | 4.397 KB | |
| 7 | statichum/brainzmash-hearring-aid | 12 | 31 | 4 | 162 KB | |
| 8 | lenML/Speech-AI-Forge | 12 | 12 | 4 | 7.169 KB | có |
| 9 | thisis-Shitanshu/hybrid-signalforge | 9 | 9 | 1 | 65 KB | |
| 10 | bentoml/OpenLLM | 8 | 8 | 1 | 65 KB | có |

## Tiến triển qua các lần chạy

| | v5 | v7 | **v8** |
|---|---:|---:|---:|
| Repo qua | 160 | 444 | **466** |
| Cặp (CVE, repo) | 540 | 1.654 | **1.899** |
| CVE | 179 | 301 | **345** |
| Package | 66 | 100 | **111** |
| CVE có ≥ 2 repo | 106 | 176 | **208** |

## Hạn chế cần ghi trong bài

- **Code Search chỉ lấy trang đầu** (100 kết quả mỗi truy vấn). 997/2.525 truy vấn bị cắt, liên quan 1.142 CVE.
- Lọc web dựa trên từ khóa trong mô tả và topics.
- 45 cặp `compiled_twin` và các repo `large_environment` không cài được hoặc không hội tụ sẽ được báo cáo ở phần Discussion.
