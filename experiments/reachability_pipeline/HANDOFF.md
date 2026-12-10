# Bàn giao context: dataset CVE reachability (cập nhật 2026-12-10)

Tài liệu này gom đủ bối cảnh để tiếp tục trên máy khác hoặc trong một phiên làm việc mới mà không phải đọc lại toàn bộ lịch sử trao đổi. Thông tin kỹ thuật chi tiết nằm ở [README.md](README.md). Số liệu phễu nằm ở [RUN_REPORT_reachability-v8.md](RUN_REPORT_reachability-v8.md).

## 1. Mục tiêu

Xây một dataset CVE reachability **khách quan, tái lập được** cho bài báo, trên **ứng dụng web và HTTP API viết bằng Python**.

| RQ | Câu hỏi |
|---|---|
| RQ1 | Tỷ lệ cặp (CVE, repo) mà code của app thật sự gọi tới vulnerable function (VF) |
| RQ2 | Độ tin cậy của PyCG, PyFlow và PyShare so với nhãn review thủ công |
| RQ3 | Độ nhạy của kết quả theo cách chọn VF |
| RQ4 | Tái sử dụng kết quả phân tích giữa các repo; các yếu tố chung giữa project/repo (package, phiên bản dùng chung) |
| Thêm | So sánh với công cụ SCA (chỉ dựa trên phiên bản) |

Đơn vị dữ liệu: cặp (CVE, repo) tại commit cuối cùng trước **cutoff 2026-12-01**, với phiên bản package lỗi đang được khóa ở commit đó.

## 2. Trạng thái hiện tại

- **Bản chạy chính thức: `reachability-v8`**, đã chạy hết bước 3c. Code tại commit `fb026589` trở đi, nhánh `experiment`.
- Kết quả: **466 repo, 1.899 cặp, 345 CVE, 111 package**.
  - Cặp tính trực tiếp (bỏ `compiled_twin` và `large_environment`): 1.598 cặp, 308 CVE, 403 repo.
  - 208 CVE có ≥ 2 repo.
  - 90 repo đầu theo thứ tự tham lam phủ hết 345 CVE.
- Bản sao nhỏ của kết quả chính được git theo dõi: [results/reachability-v8/](results/reachability-v8/README.md).
- **Bước 4 trở đi chưa chạy.** Code bước 4 (`step04_screen`) vẫn đọc đầu ra của `step03_discovery` cũ nên phải sửa trước.

## 3. Khôi phục workspace trên máy mới

Workspace v8 (4,8 GB, 18.444 file) không nằm trong git. Nó được nén thành `reachability-v8.zip` (2,7 GB), tạo trên máy cũ tại `artifacts/pipeline_runs/` và chuyển bằng ổ cứng hoặc Drive.

1. Clone repo và checkout nhánh `experiment`.
2. Cài môi trường theo đầu [README.md](README.md). Các lệnh ở đây dùng `uv run --no-project --with-editable .`.
3. Tạo `.env` ở thư mục gốc từ `.env.example`, điền `GITHUB_TOKEN`. Token không có trong zip, và **không bao giờ commit `.env`**.
4. Giải nén zip vào `artifacts\pipeline_runs\`, sao cho có thư mục `artifacts\pipeline_runs\reachability-v8\`.
5. Kiểm tra dữ liệu nguyên vẹn:

```powershell
uv run --no-project --with-editable . python -m experiments.reachability_pipeline.step09_lookup --work artifacts/pipeline_runs/reachability-v8 --verify
```

Kết quả đúng: `"verified_files":16401` với 6 stage `cve_sample, cves, lockfiles, repos, sbom, search`. Lệnh mất khoảng 3 phút.

Các workspace cũ (`reachability`, `-main`, v2–v7) không cần mang sang.

## 4. Các quyết định đã chốt (theo thời gian)

Mọi quyết định đều được duyệt **trước khi có bất kỳ kết quả nào của bước 4**. Cách làm này tránh việc chỉnh bộ lọc theo kết quả.

| Ngày | Quyết định |
|---|---|
| 2026-12-09 | Lấy toàn bộ CVE đủ điều kiện, không chọn mẫu (1.503 CVE, 366 package) |
| 2026-12-09 | Bước 3 tách thành: 3a tìm qua Code Search (chưa tải gì) → 3b lọc metadata qua GraphQL → lọc SBOM → 3c đọc file phụ thuộc tại commit trước cutoff |
| 2026-12-09 | Giữ nguyên danh sách từ khóa web và từ khóa "không phải ứng dụng", kể cả "learning" |
| 2026-12-09 | Bước 3c: cặp phải khóa phiên bản lỗi tại cutoff; VF phải có trong phiên bản đang khóa (ánh xạ về dataset CVE→VF); thứ tự tham lam theo số CVE chưa phủ, rồi số package lỗi khác nhau, rồi kích thước Python nhỏ hơn; Python tối đa 10 MB |
| 2026-12-09 | Call graph không hội tụ thì **không** báo là reachable/unreachable, nhưng vẫn là một kết quả và được đưa vào phần Discussion |
| 2026-12-09 | Vì thời gian có hạn: chọn A (đọc lockfile mà Code Search bỏ sót, qua cây thư mục) và B (cửa sổ hoạt động 365 ngày, ≥ 10 commit). **Không làm** C (Code Search trang 2–5, khoảng 6,5 giờ) và D (bỏ từ khóa web) |
| 2026-12-09 | Giữ project có package lớn: > 150 package chỉ gắn nhãn `large_environment`. Nếu không cài được hoặc không hội tụ thì báo ở phần Discussion |
| 2026-12-09 | Bước 3c đọc cây thư mục và file qua GraphQL theo lô; file bị GraphQL cắt thì đọc lại bằng REST |
| 2026-12-10 | Bỏ yêu cầu "bản phát hành phải là Python thuần", thay bằng "VF phải là code Python" (`VF_NOT_PYTHON`), kèm hai nhãn `compiled_parts` và `compiled_twin`. Cặp `compiled_twin` đưa vào phần Discussion |
| 2026-12-10 | Thứ tự chạy bước 4: chạy thử 10 repo đầu (để bắt lỗi và đo chi phí), rồi chạy **cả 466 repo** theo thứ tự tham lam. Không loại repo nào; 90 repo đầu đã phủ hết CVE |

## 5. Việc tiếp theo

1. **Sửa `step04_screen`** để đọc `lockfiles/selection.jsonl` và `lockfiles/pairs.jsonl`, dùng sẵn `head_before_cutoff`. Sau đó: tải mã nguồn tại commit, tìm entry point web, cài môi trường đúng phiên bản đã khóa. Phải viết lại cả mục Step 4 trong README.
2. Chạy thử 10 repo đầu; báo dung lượng và thời gian mỗi repo, cùng ước tính tổng, **trước** khi chạy thật.
3. Chạy cả 466 repo theo thứ tự tham lam.
4. Bước 5 hiệu chỉnh giới hạn chạy (`step05_calibrate`) → bước 6 tạo truy vấn (`step06_queries`) → bước 7 review thủ công (`step07_reviews`) → bước 8 đánh giá (`step08_evaluate`).

**Còn chờ quyết định:**
- Có gắn nhãn `mcp_server` trong code hay không. Hiện có 79 repo, 369 cặp là MCP server, phần lớn dính authlib gián tiếp qua fastmcp; chỉ 7 CVE chỉ có ở nhóm này.
- Có làm C (Code Search trang 2–5) hay không. Hiện 997/2.525 truy vấn bị cắt.

## 6. Quy ước làm việc

- **Lệnh pipeline:** người dùng tự chạy từng bước. Đưa lệnh PowerShell cho từng bước, kèm mô tả đầu ra, thay vì tự chạy các bước dài hoặc có gọi mạng. Chỉ tự chạy (chạy nền và theo dõi) khi người dùng bảo chạy giúp. Kiểm tra nhanh chỉ đọc thì vẫn tự làm được.
- **Đổi kế hoạch:** đưa kế hoạch và ước tính trước khi tải nặng. Số liệu phễu trình bày dạng bảng (điều kiện / loại / còn lại) và lưu ra file markdown.
- **Workspace ghi một lần:** `protocol.json` bị khóa trong workspace. Đổi protocol thì tạo workspace mới (v9, …), chép `raw/` của workspace trước và chạy lại offline.
  - Khi chép `raw/`, **phải chép cả các bản ghi `runner/source-*.json`** mà receipt trỏ tới. Thiếu chúng thì `--verify` lỗi `FileNotFoundError`; đây là lỗi đã gặp ở v8 và đã sửa.
- **Capture live** (`--fetch`) đòi hỏi source sạch (`require_clean_source`). Commit trước khi chạy.
- **Git:**
  - Không commit `.env`, các script trong `experiments/` mà người dùng đã xóa, `artifacts/t-*`, `experiments/reachability_pipeline/PAPER_REPOSITIONING.md`, `uv.lock`.
  - `artifacts/pipeline_runs/` bị `.gitignore` loại.
- **GitHub:** dùng GraphQL theo lô (25 repo mỗi request), request lỗi thì chia đôi. SBOM của GitHub là dependency graph hiện tại (không phải tại cutoff), nên bước 3c phải đọc lại file tại commit trước cutoff.
- **Windows:** viết file qua heredoc trong Bash dễ làm hỏng `\n` và `\r`. Sửa code bằng công cụ Edit, hoặc script Python đọc/ghi ở chế độ nhị phân.

## 7. Hạn chế cần ghi trong bài

- Code Search chỉ lấy trang đầu (100 kết quả mỗi truy vấn): 997/2.525 truy vấn bị cắt, liên quan 1.142 CVE.
- Lọc web dựa trên từ khóa trong mô tả và topics.
- Metadata repo là giá trị hiện tại của GitHub; lịch sử commit lọc theo ngày commit, mà ngày này người commit có thể tự đặt.
- Các cặp `compiled_twin` và các repo `large_environment` không cài được hoặc không hội tụ được báo ở phần Discussion.

## 8. Bản đồ file

| File | Nội dung |
|---|---|
| [README.md](README.md) | Cách chạy, quy tắc từng bước, mục *Current state* |
| [protocol.json](protocol.json) | Toàn bộ ngưỡng và lý do (`rationale`) |
| [RUN_REPORT_reachability-v8.md](RUN_REPORT_reachability-v8.md) | Phễu đầy đủ bước 1 → 3c, nhãn, chia sẻ, hạn chế |
| [results/reachability-v8/](results/reachability-v8/README.md) | Report, manifest, thứ tự repo, repo và cặp qua |
| `RUN_REPORT_reachability-v3/v4/v5/v7.md` | Lịch sử quyết định (đã được v8 thay thế) |
| [PROTOCOL_REVISION_PROPOSAL.md](PROTOCOL_REVISION_PROPOSAL.md) | Bản nháp đề xuất ban đầu (09/12), các bước 4–8 |
| `step03a_search.py`, `step03b_repos.py`, `step03b_sbom.py`, `step03c_lockfiles.py` | Bước 3 hiện hành |
| `step04_screen.py` … `step08_evaluate.py` | Bước 4–8; bước 4 cần sửa |
| `step09_lookup.py` | Tra cứu và `--verify` |
| `tests/unit/test_cve_reachability_pipeline.py` | 35 test của pipeline |
