# Báo cáo chạy `reachability-v8` (bước 1 → 3c), bản chính thức

**Đây là bản chạy hiện hành.** Các báo cáo v3, v4, v5, v7 chỉ còn giá trị lịch sử.

- Workspace: `artifacts/pipeline_runs/reachability-v8` (git bỏ qua). Ngày chạy: 2026-12-10. Cutoff: 2026-12-01.
- Bản sao kết quả chính được git theo dõi: [`results/reachability-v8/`](results/reachability-v8/README.md).
- Code: commit `a9b52014`.
- Dữ liệu thô dùng lại của v7, chạy lại offline từ bước 1 tới SBOM. Bước 3c chỉ tải thêm file phát hành từ PyPI.

| Stage | stage_id |
|---|---|
| cves | `90fb7ea7…4152815` |
| cve_sample | `dc2a809d…ce6f495` |
| search | `e1b4dd81…fa96d8951` |
| repos | `3514bcd8…69692d0d` |
| sbom | `a7ba2258…a638fb2` |
| lockfiles | `e377a1ef…64e98d0` |

## Bộ quy tắc hiện hành (đã duyệt trước mọi kết quả của bước 4)

| Bước | Quy tắc chính | Ngày duyệt |
|---|---|---|
| 3b metadata | Có mô tả; có từ khóa web, không có từ khóa "không phải ứng dụng"; Python 30 KB–10 MB và ≥ 25% số byte; repo ≤ 200 MB; ≥ 10 commit trước cutoff; có commit trong 365 ngày trước cutoff | 2026-12-09 |
| SBOM | Có web framework; khóa ít nhất một phiên bản lỗi. Repo không có SBOM được chuyển sang 3c. Repo có > 150 package chỉ được gắn nhãn `large_environment` | 2026-12-09 |
| 3c | Đọc file tại commit trước cutoff qua GraphQL; file bị cắt thì đọc lại bằng REST. Cặp phải khóa phiên bản lỗi tại cutoff; VF phải là code Python; VF phải có trong phiên bản đang khóa | 2026-12-09; quy tắc "VF là code Python" duyệt 2026-12-10 |
| Nhãn, không dùng để lọc | Trực tiếp/gián tiếp, độ sâu, runtime/dev, `large_environment`, `compiled_parts`, `compiled_twin` | |

Cặp có `compiled_twin` và repo `large_environment` không cài được hoặc không hội tụ sẽ được báo cáo ở phần Discussion, không tính là reachable/unreachable.

## Bước 1: từ seed CVE→VF đến cặp (CVE, package)

| | Số lượng |
|---|---:|
| Dòng trong seed CVE→VF | 1.699 |
| Cặp sau khi lọc CVE | 1.629 |
| Có advisory đã kiểm duyệt trên PyPI, có khoảng phiên bản lỗi | **1.605** |

## Bước 2: khóa tập CVE

| Điều kiện | Loại | Còn lại |
|---|---:|---:|
| Đầu vào | | 1.629 |
| Không có claim PyPI được hỗ trợ | −24 | 1.605 |
| Không có file phát hành bị lỗi nào | −95 | 1.510 |
| Không có VF candidate | −7 | **1.503** |

**1.503 CVE, 366 package.** Mức nghiêm trọng: CRITICAL 222 · HIGH 582 · MODERATE 590 · LOW 109.

## Bước 3a: tìm repo qua Code Search

- 2.525 truy vấn (mỗi truy vấn lấy trang đầu, 100 kết quả); **997 truy vấn bị cắt**.
- 108.157 hit, 75.378 file, **62.852 repo**. 3 package không có hit nào.
- Hit theo loại file: requirements.txt 29.922 · pyproject.toml 27.766 · poetry.lock 19.439 · uv.lock 18.097 · Pipfile.lock 12.933.
- Bỏ repo của chính package (633 hit, 103 repo; không có fork) → **62.749 repo** vào bước 3b.

## Bước 3b: lọc theo metadata

| Điều kiện | Loại | Còn lại |
|---|---:|---:|
| Đầu vào | | **62.749** |
| Không còn metadata | −7 | 62.742 |
| Không có mô tả | −17.021 | 45.721 |
| Private, fork, mirror hoặc template | −441 | 45.280 |
| Bị archive | −1 | 45.279 |
| Tạo sau cutoff | −83 | 45.196 |
| Không có từ khóa web | −32.942 | 12.254 |
| Có từ khóa "không phải ứng dụng" | −2.388 | 9.866 |
| Python < 30 KB | −2.417 | 7.449 |
| Python > 10 MB | −232 | 7.217 |
| Python < 25% số byte | −687 | 6.530 |
| Dung lượng > 200 MB | −171 | 6.359 |
| Không có commit trước cutoff | −2 | 6.357 |
| < 10 commit trước cutoff | −500 | 5.857 |
| Không có commit trong 365 ngày trước cutoff | −2.311 | **3.546** |

## Bước 3b: lọc theo SBOM

| Điều kiện | Loại | Còn lại |
|---|---:|---:|
| Đầu vào | | **3.546** |
| Không có SBOM → **chuyển sang 3c** | (1.266) | 2.280 |
| Không có web framework | −382 | 1.898 |
| Không khóa phiên bản lỗi nào | −1.541 | **357** |

## Bước 3c: xác nhận tại commit trước cutoff

**Cách đọc:**
- 195 request GraphQL cho cây thư mục, 188 cho nội dung file.
- 3.760 file phụ thuộc: 3.647 đọc qua GraphQL, 113 đọc lại bằng REST vì GraphQL cắt.

### Theo repo

| Điều kiện | Loại | Còn lại |
|---|---:|---:|
| Đầu vào (357 có SBOM + 1.266 không có SBOM) | | **1.623** |
| Không đọc được file phụ thuộc nào | −1 | 1.622 |
| Không có web framework trong file phụ thuộc | −182 | 1.440 |
| Không còn cặp (CVE, repo) nào qua | −974 | **466** |

| Nguồn | Qua | Không có cặp qua | Không có web framework | Không đọc được file |
|---|---:|---:|---:|---:|
| Có SBOM (357) | **297** | 58 | 2 | 0 |
| Không có SBOM (1.266) | **169** | 916 | 180 | 1 |

### Theo cặp (CVE, repo)

| Điều kiện | Loại | Còn lại |
|---|---:|---:|
| Đầu vào: mọi CVE × mọi repo tìm thấy cho package đó | | **15.573** |
| Không khóa phiên bản lỗi tại cutoff | −13.350 | 2.223 |
| Không đọc được bản phát hành (waitress 2, djangorestframework 1) | −3 | 2.220 |
| VF không phải code Python (blacksheep 1) | −1 | 2.219 |
| VF không có trong phiên bản đang khóa | −305 | **1.914** |

- Cặp qua nằm trong repo qua: **1.899**.
- **345 CVE**, **111 package**.

### Nhãn của 1.899 cặp

| Nhãn | Phân bố |
|---|---|
| Trực tiếp / gián tiếp | 1.478 / 421 |
| Độ sâu | 1: 1.363 · 2: 263 · 3: 59 · không xác định: 214 |
| Runtime / dev / không rõ | 1.745 / 122 / 32 |
| Khớp VF: đúng tên đầy đủ / chỉ trùng tên trong cùng file | 1.845 / 54 |
| `compiled_parts` | 251 cặp (aiohttp 209, curl-cffi 12, cbor2 5, twisted 5, tornado 3, vllm 3, monai 3, lxml 2) |
| `compiled_twin` → Discussion | **45 cặp** (aiohttp 43, lxml 2) |
| `large_environment` | **63 repo, 266 cặp** |
| MCP server (theo mô tả/topics; chưa phải nhãn trong code) | 79 repo, 369 cặp; chỉ 7 CVE chỉ có ở nhóm này |

**Cặp tính trực tiếp** (không có `compiled_twin`, không có `large_environment`): **1.598 cặp, 308 CVE, 403 repo**.

### Độ phủ

| Mức nghiêm trọng | CRITICAL 25 · HIGH 131 · MODERATE 145 · LOW 44 |
|---|---|
| **Nhóm CWE** | khác 102 · injection 75 · tài nguyên 67 · đường dẫn 40 · truy cập 35 · tham chiếu ngoài 25 · không có CWE 1 |

Framework của các repo không phải MCP: Django 110, Flask 56, FastAPI/Starlette 50, aiohttp + FastAPI 49.

### Chia sẻ giữa các repo

| Số repo mỗi CVE | 1 | 2 | 3 | 4–6 | 7–9 | ≥ 10 |
|---|---:|---:|---:|---:|---:|---:|
| Số CVE | 137 | 41 | 32 | 29 | 31 | **75** |

- **208 CVE có ≥ 2 repo**; 124 CVE có ≥ 5 repo.
- 128/375 cặp (package, phiên bản) được ≥ 2 repo cùng khóa.
- Package dùng chung nhiều nhất (số repo): fastmcp 29, authlib 28, python-multipart 27, social-auth-app-django 26, django 24, starlette 23, werkzeug 19, pyjwt 19, twisted 17, django-allauth 17.

### Thứ tự chạy cho bước 4

**90 repo** đầu theo thứ tự tham lam đã phủ hết 345 CVE.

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

| | v4 | v5 | v7 | **v8** |
|---|---:|---:|---:|---:|
| Repo sau 3b | 1.876 | 2.307 | 3.546 | **3.546** |
| Repo qua cuối cùng | 152 (chỉ SBOM) | 160 | 444 | **466** |
| Cặp (CVE, repo) | 556 (chưa kiểm tra tại cutoff) | 540 | 1.654 | **1.899** |
| CVE | 250 (chưa kiểm tra tại cutoff) | 179 | 301 | **345** |
| CVE có ≥ 2 repo | — | 106 | 176 | **208** |

Thay đổi chính qua từng lần chạy:
- **v5:** thêm bước 3c, đọc file tại commit trước cutoff bằng REST.
- **v7:** cửa sổ hoạt động 365 ngày, ≥ 10 commit; giữ `large_environment`; đọc file qua GraphQL kèm đọc lại bằng REST.
- **v8:** bỏ yêu cầu bản phát hành phải là Python thuần, thay bằng "VF phải là code Python" kèm hai nhãn `compiled_parts` và `compiled_twin`.

## Hạn chế cần ghi trong bài

- **Code Search chỉ lấy trang đầu.** 997/2.525 truy vấn bị cắt, liên quan 1.142 CVE. Với package phổ biến, số repo thật nhiều hơn nhiều. Lấy thêm trang 2–5 mất khoảng 6,5 giờ; ngày 2026-12-10 đã chốt không làm vì thời gian có hạn.
- Lọc web dựa trên từ khóa trong mô tả và topics.
- Metadata repo (cờ, ngôn ngữ, dung lượng) là giá trị hiện tại của GitHub; lịch sử commit đọc theo ngày commit.
- 45 cặp `compiled_twin` và các repo `large_environment` không cài được hoặc không hội tụ sẽ được báo cáo ở phần Discussion.

## Bước tiếp theo (đã thống nhất ngày 2026-12-10)

1. **Sửa bước 4** (`step04_screen`). Hiện bước này vẫn đọc `step03_discovery`; cần đọc `lockfiles/selection.jsonl` và `pairs.jsonl` thay thế, dùng sẵn `head_before_cutoff`. Sau đó tải mã nguồn tại commit, tìm entry point web, cài môi trường đúng phiên bản đã khóa.
2. **Chạy thử 10 repo đầu** theo thứ tự tham lam, để bắt lỗi và đo dung lượng, thời gian mỗi repo. Báo ước tính tổng chi phí trước khi chạy thật.
3. **Chạy cả 466 repo** theo thứ tự tham lam. 90 repo đầu phủ hết CVE nên nếu phải dừng giữa chừng vẫn đủ cho RQ1–RQ3; phần còn lại phục vụ RQ4 và phân tích chia sẻ.
4. Bước 5 hiệu chỉnh giới hạn chạy → bước 6 tạo truy vấn → bước 7 review thủ công → bước 8 đánh giá.

Đã chốt ngày 2026-12-10: bước 4 gắn nhãn `mcp_server` khi file phụ thuộc tại `head_before_cutoff` khai báo trực tiếp `mcp` hoặc `fastmcp`. Nhãn chỉ dùng để phân nhóm khi báo cáo, không loại repo nào.

Đã chốt ngày 2026-12-10: RQ1 tính cả đường gọi tới VF đi qua code Python của package trung gian đã cài, không chỉ lời gọi trực tiếp từ code app.
