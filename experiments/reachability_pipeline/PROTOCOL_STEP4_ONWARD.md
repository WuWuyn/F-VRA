# Protocol từ bước 4 trở đi (bản định nghĩa lại, 2026-12-10)

Tài liệu này thay phần bước 4–8 của [PROTOCOL_REVISION_PROPOSAL.md](PROTOCOL_REVISION_PROPOSAL.md) (bản nháp 09/12). Nó gom mọi quyết định đã chốt ở [HANDOFF.md](HANDOFF.md) mục 4 thành một luồng duy nhất. Tham số cụ thể và lý do nằm trong [protocol.json](protocol.json).

Ký hiệu trạng thái: ✅ đã có code · 🟡 đã viết, chưa test/commit · ⬜ chưa viết · ❓ còn chờ quyết định.

## 0. Nguyên tắc chung

1. **Đơn vị:** cặp (CVE, repo) tại `head_before_cutoff`, tức commit cuối trên default branch trước **2026-12-01**. Bước 3c đã xác nhận repo khóa phiên bản lỗi của package và VF có trong phiên bản đó.
2. **Đầu vào của bước 4:** 466 repo và 1.899 cặp của bước 3c, xếp theo thứ tự tham lam (90 repo đầu phủ đủ 345 CVE, các repo sau xếp theo số release dùng chung).
3. **Câu hỏi đo:** từ code chạy thật của **ứng dụng** (entry point web, HTTP API hoặc MCP), có đường gọi tới VF trong **môi trường mà repo thật sự cài** hay không. Đường gọi tính cả các bước đi qua code Python của package trung gian.
4. **Phạm vi phân tích:** chỉ code Python, chỉ nền tảng `linux/amd64`.
5. **Gắn nhãn thay vì xóa:** cặp nào không đo được vẫn nằm trong dataset, mang nhãn lý do, và được báo trong phễu hoặc phần Discussion.
6. **Chốt trước khi có kết quả:** mọi quy tắc phải được ghi vào protocol trước khi có kết quả reachability nào. Đổi protocol thì tạo workspace mới; lần chạy bước 4 dùng workspace **v9**.
7. **Không sửa tay từng ca:** mọi quyết định do quy tắc tự động thực hiện, ngoại trừ review thủ công ở bước 7 và phân loại ở mục 4.1b (nếu được duyệt).

## 1. Luồng tổng thể

| Bước | Script | Việc | Trạng thái |
|---|---|---|---|
| 4.1 | `step04_screen.py` | Tải source tại commit, xác nhận là ứng dụng, gắn nhãn, gắn cờ thư viện | ✅ |
| 4.1b | `step04_library.py` | Agent phân loại repo bị gắn cờ (APPLICATION, LIBRARY, OTHER), người review lại | ✅ |
| 4.1c | `step04_screen.py --freeze` | Loại LIBRARY, chọn cohort dev, khóa cohort | ✅ |
| 4.2 | `step04b_pins.py` | Đọc lockfile → danh sách package thật sự cài trên target; kiểm từng cặp | 🟡 |
| 4.3 | `step04c_install.py` | Resolve phần chưa pin, cài trong Docker, đo chi phí build | ✅ |
| 4.4 | `step04_profiles.py` | Tìm entry point, ghi profile môi trường, lấy source để phân tích | ✅ cần sửa |
| 4.5 | (mới) | So sánh với công cụ SCA | ⬜ |
| 5 | `step05_calibrate.py` | Hiệu chuẩn giới hạn chạy analyzer trên cohort dev | ✅ |
| 6 | `step06_queries.py` | Tạo query, chọn mẫu phân tầng | ✅ cần xem lại |
| 7 | `step07_reviews.py` | Hai người review độc lập, Cohen's κ, thảo luận | ✅ |
| 8 | `step08_evaluate.py` | Chạy PyCG, PyFlow, PyShare và đánh giá | ✅ |

## 2. Bước 4.1 — Sàng repo và khóa cohort

**Làm gì.** Với mỗi repo: tải archive source tại `head_before_cutoff` qua GitHub, rồi quét các file Python chạy thật (bỏ `tests/`, `docs/`, `examples/`…).

**Quy tắc ở mức repo (loại khỏi phép đo, vẫn ghi trong phễu):**

| Trạng thái | Khi nào |
|---|---|
| `COMMIT_UNAVAILABLE` | Commit không còn đọc được |
| `COMMIT_AFTER_CUTOFF` | Commit có ngày sau cutoff |
| `SOURCE_UNAVAILABLE` | Không tải được archive |
| `OUT_OF_SCOPE_APP_TYPE` | Không có dấu hiệu nào của ứng dụng web/HTTP/MCP trong code chạy thật (15 framework web và các mẫu MCP trong `screen.web_patterns`) |
| `OUT_OF_SCOPE_LIBRARY` | Nhãn sau review là LIBRARY (xem 4.1b) |
| `OUT_OF_SCOPE_APP_TYPE` (từ 4.1b) | Nhãn sau review là OTHER: chạy được nhưng không phải dịch vụ |
| `PINNED_IN_SCOPE` | Qua |

**Nhãn (không loại repo nào, chỉ dùng để phân nhóm khi báo cáo):** `web_frameworks`, `mcp_server`, `transport` (`http`/`stdio`), `large_environment` (> 150 package).

**Cohort dev:** 5 repo chọn theo hash, chỉ lấy từ các repo mà bỏ đi không làm mất CVE nào, ưu tiên phủ Django, Flask, FastAPI và MCP. Cohort dev chỉ dùng cho hiệu chuẩn (bước 5) và dựng codebook (bước 7), không có trong kết quả chính.

**Đầu ra:** `screen/repo_screening.jsonl` (kèm `library_flag`), rồi sau 4.1b: `library/labels.jsonl`, và khi khóa cohort: `downstream/projects.jsonl`, `downstream/pairs.jsonl`.

### 4.1b Repo là thư viện, không phải ứng dụng (chốt 2026-12-10)

**Vấn đề.** Mẫu ở 4.1 chỉ hỏi "code có dùng framework web không". Một **thư viện** cho Django (ví dụ djoser, django-tomselect) cũng dùng Django, nên cũng qua bước này. Nhưng thư viện không có ứng dụng chạy thật của riêng nó: "entry point" của nó là API công khai để app khác gọi. Nếu giữ lại, ta sẽ đo "thư viện có gọi VF không" chứ không phải "ứng dụng có gọi VF không", và điều đó trái với câu hỏi nghiên cứu.

**Số liệu đã đo (chỉ đọc, trên v8):**
- 90/466 repo phát hành package trên PyPI trước cutoff, và PyPI trỏ về đúng repo đó. 90 repo này chứa 515 cặp. Trong đó có cả thư viện (djoser, hvac, requests-cache, flask-classful) lẫn ứng dụng phát hành qua PyPI (OpenLLM, Gerapy, 22 MCP server).
- 18 repo khác có tên kiểu extension (`django-…`, `flask-…`, `pydantic-…`) nhưng không phát hành.
- Classifier của PyPI không tách được hai nhóm, nên không có quy tắc tự động nào đủ sạch.

**Quy tắc đã chốt:**
1. Gắn cờ tự động (`library_flag`, trên v8 là 108 repo):
   - `published_on_pypi`: tên project trong `pyproject.toml` gốc có bản phát hành trên PyPI trước cutoff, và PyPI trỏ về đúng repo;
   - `name_prefix`: tên repo bắt đầu bằng `django-`, `flask-`, `fastapi-`, `drf-`, `pydantic-`… (`screen.library.name_prefixes`).
2. Agent phân loại mọi repo bị gắn cờ theo [library-codebook.md](../protocol/library-codebook.md), mỗi repo kèm một ghi chú bằng chứng (`library_review/agent_labels.csv`). Sau đó một người review lại từng dòng; nhãn nào bị đổi thì phải ghi lý do:
   - **APPLICATION**: dịch vụ triển khai được, như web app, HTTP API, MCP server, server hoặc bot chạy lâu dài. Giữ trong cohort.
   - **LIBRARY**: code để app khác import, như extension, SDK, framework, toolkit. Loại với `OUT_OF_SCOPE_LIBRARY`.
   - **OTHER**: chạy được nhưng không phải dịch vụ, như CLI, scanner, công cụ sinh project, pipeline dữ liệu, tập ví dụ. Loại với `OUT_OF_SCOPE_APP_TYPE`.
   - Báo cáo tỉ lệ đồng ý và κ giữa agent và người review. Người review thấy nhãn của agent, nên con số này đo tần suất bị sửa, không phải đồng ý độc lập.
   - Trên v8, agent gắn 45 APPLICATION, 57 LIBRARY, 6 OTHER. Nếu giữ nguyên: còn 403 repo, 1.475 cặp, 337 CVE (mất 8 CVE: 7 của django, cùng sanic, urllib3, web3, mlflow, copier, reflex; số đếm chồng nhau)
3. LIBRARY → `OUT_OF_SCOPE_LIBRARY`. `--freeze` từ chối chạy khi chưa có stage `library` phủ đúng các repo bị gắn cờ, nên việc phân loại luôn xong trước 4.2.
4. Ảnh hưởng tối đa: nếu cả 90 repo đã phát hành đều là thư viện, số CVE giảm từ 345 xuống 332.

## 3. Bước 4.2 — Package thật sự cài trên target 🟡

**Làm gì.** Từ file phụ thuộc tại commit, tính tập package mà repo cài trên `linux/amd64`.

**Quy tắc:**
- **Chọn file:** trong các lockfile (`uv.lock`, `poetry.lock`, `Pipfile.lock`), chọn file pin nhiều cặp nhất, rồi file nông nhất. Repo không có lockfile → `RESOLVE_AT_CUTOFF` (91 repo), làm ở 4.3.
- **Tập active:** đi từ các phụ thuộc của chính project (gồm mọi extra và nhóm dev) theo các cạnh có marker đúng trên target.
- **Python:**
  - Lấy phiên bản ghi rõ trong repo nếu có (`.python-version`, `Pipfile`, …).
  - Nếu không, thử mọi phiên bản trong 3.8–3.13 mà khoảng khai báo cho phép, và chọn phiên bản cài được nhiều cặp nhất. Hòa thì ưu tiên 3.12, rồi phiên bản cao nhất.

**Nhãn ở mức cặp:**

| Nhãn | Ý nghĩa | Tính vào RQ1? |
|---|---|---|
| `ACTIVE` | Lockfile cài đúng phiên bản lỗi | Có |
| `PINNED_FOR_RESOLUTION` | Repo không lockfile, phiên bản lỗi được pin trong requirements | Có |
| `NOT_INSTALLED_ON_TARGET` | Môi trường thật không cài phiên bản lỗi; thường do chỉ một file phụ (requirements cũ, dev/docs) pin nó | Không; báo ở Discussion |

**Số liệu trên v8 (chạy offline):** 375 repo có lockfile, 91 repo cần resolve, 1 repo lockfile không có mục project (`roots_complete: false`). **1.809/1.899 cặp** được cài đúng phiên bản; 90 cặp `NOT_INSTALLED_ON_TARGET`. 70 package lấy từ git/URL/đường dẫn thay vì PyPI.

**Đầu ra:** `pins/projects.jsonl`, `pins/report.json`.

## 4. Bước 4.3 — Cài môi trường ✅ (`step04c_install.py`)

Repo xử lý lần lượt theo thứ tự tham lam của 3c. Wheel dùng chung một kho `raw/wheels/<sha256>.whl`.

**Chỉ cài lát cắt (chốt 2026-12-10, trước mọi kết quả 4.3).** Đường gọi từ code app tới VF chỉ có thể đi qua các package phụ thuộc vào package có lỗ hổng, trực tiếp hoặc bắc cầu. Vì vậy mỗi repo chỉ cài **lát cắt** của nó:
- các bản có lỗ hổng mà môi trường của repo cài (theo 4.2);
- mọi package phụ thuộc vào chúng, đi ngược theo cạnh phụ thuộc.

Cạnh phụ thuộc lấy từ:
- `uv.lock` và `poetry.lock`: bước 4.2 ghi `requires` cho mỗi package, tính cả mọi marker và extra. Đây là ước lượng dư, nên lát cắt chỉ có thể lớn hơn mức cần;
- repo resolve tại cutoff: ghi chú `# via` của uv.

Repo không có cạnh phụ thuộc (`Pipfile.lock`, `PINS_ONLY`) cài toàn bộ môi trường (`FULL_NO_EDGES`).

Trên v9, 187 repo dùng `uv.lock` chỉ cần 527/19.307 package (3%).

**Mẫu kiểm chứng:** 5 repo dev và 20 repo chọn theo `rank(seed, "full", repo_id)` cài toàn bộ môi trường (`FULL`). Mọi repo đều ghi lát cắt của mình, nên với mẫu này có thể tính reachability trên cả môi trường đầy đủ lẫn lát cắt rồi so sánh.

**Hạn chế:** lát cắt bỏ sót đường gọi qua callback, khi app truyền một đối tượng của package có lỗ hổng vào một package không khai báo phụ thuộc nó, và đường đi qua import không được khai báo.

**Với mỗi repo:**
1. **Resolve** (chỉ với `RESOLVE_AT_CUTOFF`): chạy `uv pip compile --python-version X --python-platform x86_64-manylinux_2_36 --exclude-newer 2026-12-01T00:00:00Z` **bên trong image đích**.
   - Các pin của package lỗi nằm trong đầu vào nên được giữ nguyên.
   - Sdist nào cần build metadata thì chỉ build trong container, không bao giờ trên máy host, và không được cài.
   - Nếu các dòng requirements xung đột nhau (ví dụ `pillow==12.2.0` cùng với `weasyprint==63.0`, vốn cần `pillow<11`): gắn `PINS_ONLY` và cài đúng các dòng `name==version` mà marker đúng trên đích. Package không được pin thì thiếu.
2. **Chọn wheel** từ PyPI simple index:
   - đúng phiên bản, upload trước cutoff, không bị yank;
   - tag ưu tiên cao nhất cho CPython X trên manylinux x86_64, với glibc ≤ 2.36;
   - chỉ lấy hash mà lockfile ghi, nếu lockfile có ghi.
   - Không có wheel thì ghi lý do: `SDIST_ONLY`, `NO_COMPATIBLE_WHEEL`, `HASH_NOT_IN_LOCK` hoặc `NO_RELEASE_FILES`.
3. **Tải** mỗi wheel một lần vào kho chung và kiểm hash. Wheel đã có trong kho tính là cache hit.
4. **Cài** bằng `docker run --platform linux/amd64 --network none ghcr.io/astral-sh/uv:pythonX-bookworm-slim@<digest>`, rồi `uv pip install --no-deps --no-index --offline` trên các wheel đã chọn.
   - Nếu cài cả lô lỗi thì cài từng wheel một.
   - Sau đó kiểm kê môi trường bằng `importlib.metadata` từ trong container.

**Nhãn repo:** `INSTALLED`, `INSTALLED_PARTIAL` hoặc `NOTHING_TO_INSTALL`; kèm `resolution` (`RESOLVED`/`PINS_ONLY`) cho repo không có lockfile. Danh sách `missing` liệt kê package nào thiếu và vì sao.

**Nhãn cặp:** `ENV_INCOMPLETE` khi bản lỗi không được cài, và cặp này đưa vào Discussion. Package trung gian bị thiếu thì được liệt kê theo repo. Việc nó có nằm trên đường gọi hay không sẽ quyết ở 4.4, dựa trên metadata đã cài.

**Đo chi phí (RQ4):** mỗi repo ghi số wheel, cache hit, byte tải mới, byte lấy từ kho, thời gian tải và thời gian cài, tính trên tập package thực sự cài (lát cắt hoặc toàn bộ). Chi phí khi không chia sẻ là tổng kích thước wheel của từng repo. Chi phí của môi trường đầy đủ được đo trên mẫu `FULL`. Với `--cold`, chọn 20 repo theo `rank(seed, "cold", repo_id)` và tải lại vào thư mục trống để kiểm chứng ước lượng.

**Ghi một lần:** kết quả mỗi repo (`install/envs/<repo_id>/result.json`, `install/resolve/...`) được ghi một lần rồi phát lại ở các lần chạy sau, nên stage niêm phong không đổi. Lần chạy bị ngắt giữa chừng thì chạy lại từ đầu cho repo đó.

**Đầu ra:** `install/projects.jsonl`, `install/report.json`, và với mỗi repo một `installed.json`, theo định dạng `installed` mà `step04_profiles` đọc.

**Thử thật trên v8 (2026-12-10):**
- fermat01/real-time-streaming-data-platform (lockfile, Python 3.11): cài 138/142 package, 78 MB, tải 26 s, cài 8 s; mọi cặp `COMPLETE`.
- manjurulhoque/django-job-portal (requirements, 3.12): xung đột pin → `PINS_ONLY`, 5 cache hit; cặp CVE-2025-61783 `COMPLETE`.

## 5. Bước 4.4 — Entry point và profile ✅ cần sửa

**Entry point** (theo [entrypoint-policy.md](../protocol/entrypoint-policy.md), bản 2026-12-10, khối `entrypoints` trong protocol): route web/websocket, lệnh CLI, `__main__`, script bảo trì, và hai loại thêm ngày 2026-12-10 (scanner `src/pyshare/analysis/project/entrypoints.py` đã hỗ trợ):
- view Django khai báo trong `urlpatterns` (`path`, `re_path`, `url`); với `View.as_view()` và `router.register(prefix, ViewSet)` của DRF, mọi method định nghĩa trong class;
- handler MCP (`@mcp.tool`, `resource`, `prompt`, `list_tools`, `call_tool`…, và `mcp.add_tool(func)`), loại entry point `mcp`.

Tham chiếu sang module khác được giải qua import; tham chiếu không khớp được ghi vào `unresolved`, không đoán.

Repo không có entry point nào → mọi cặp thành `UNKNOWN_UNRESOLVED_FRONTIER`, không tính reachable hay unreachable.

**Source để phân tích:** code app tại commit, cộng source của mọi package đã cài (wheel lấy theo hash từ PyPI, hoặc sdist thuần Python đã giải nén). Call graph phải đi được qua code package trung gian.

**Việc cần sửa trong code:** chấp nhận môi trường thiếu một phần (gắn `ENV_INCOMPLETE` theo cặp thay vì từ chối cả repo), và nhận source từ sdist.

## 6. Bước 4.5 — So sánh với công cụ SCA ⬜

Theo [PROTOCOL_REVISION_PROPOSAL.md](PROTOCOL_REVISION_PROPOSAL.md) III.9:
- osv-scanner và pip-audit chạy trên cùng danh sách package đã cài ở 4.3.
- Chỉ so trên tập CVE của nghiên cứu.
- Semgrep Supply Chain và Snyk chỉ đưa vào nếu truy cập được.

## 7. Bước 5–8

- **Bước 5, hiệu chuẩn:** trên cohort dev, đặt cùng wall-clock và RAM cho mọi analyzer. Tham số vòng lặp tăng cho tới khi kết quả bão hòa. Kiểm tra tại đây rằng analyzer dựng được đường gọi qua package trung gian.
- **Bước 6, query và mẫu:** query = (cặp, VF). Phân tầng theo loại dependency/độ sâu × "module VF có trong import closure từ entry point". Tối đa m query mỗi repo. Cỡ mẫu tính sau pilot (đo hiệu ứng cụm ρ). ❓ m và sai số mục tiêu chốt sau pilot.
- **Bước 7, review:** codebook dựng từ cohort dev. Hai người review độc lập, không xem output của analyzer. Giữ nhãn trước thảo luận để tính κ, rồi thảo luận để ra nhãn cuối.
- **Bước 8, đánh giá:**
  - Tách độ phủ (abstention) khỏi độ chính xác.
  - Báo precision/recall kèm khoảng Wilson, và McNemar giữa các analyzer.
  - Lát cắt theo độ sâu dependency, kích thước, `mcp_server`, `transport`.
  - Workload reuse báo riêng.

## 8. Một cặp đi qua những trạng thái nào

```
3c PASS (1.899)
 ├─ repo bị loại ở 4.1 (commit/source/app type/library) ─────────► phễu
 ├─ 4.2 NOT_INSTALLED_ON_TARGET ────────────────────────────────► Discussion
 ├─ compiled_twin (từ 3c) ──────────────────────────────────────► Discussion
 ├─ 4.3 ENV_INCOMPLETE ─────────────────────────────────────────► Discussion
 ├─ 4.4 không có entry point → UNKNOWN_UNRESOLVED_FRONTIER ─────► báo riêng
 ├─ cohort dev ─────────────────────────────────────────────────► chỉ hiệu chuẩn/codebook
 └─ còn lại = mẫu số RQ1
      ├─ REACHABLE / UNREACHABLE
      └─ call graph không hội tụ ───────────────────────────────► Discussion
```

## 9. Còn chờ quyết định

| # | Câu hỏi | Đề xuất |
|---|---|---|
| D1 | Loại repo là thư viện thế nào? | **Đã chốt 2026-12-10**: gắn cờ tự động, agent phân loại rồi người review (4.1b) |
| D2 | Mở rộng entry point (Django `urlpatterns`, handler MCP) | **Đã chốt 2026-12-10**: đã ghi vào policy và scanner |
| D3 | m query mỗi repo và sai số mục tiêu ở bước 6 | Chốt sau pilot |

Các khối protocol của bước 4 (`screen`, `pins`, `entrypoints`) coi như cố định. Bước 4.3 (cài môi trường) thêm khối `install`; nên dựng lại workspace v9 sau khi khối đó được viết, để chỉ phải chạy lại bước 1 → 3c offline một lần.
