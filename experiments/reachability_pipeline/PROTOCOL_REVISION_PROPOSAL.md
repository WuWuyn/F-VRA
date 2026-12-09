# Đề xuất sửa protocol dataset reachability (bản nháp, 09/12/2026)

Tài liệu gom toàn bộ đề xuất sửa protocol trước khi thu dữ liệu chính. Phần I mô tả quy trình tổng thể. Phần II nêu các sửa nền phải làm trước. Phần III đi qua từng bước của pipeline. Phần IV–VII là tài liệu, pilot, thứ tự triển khai và các câu hỏi cần chốt. Bối cảnh và số liệu nền nằm trong [RESEARCH_CONTEXT.md](RESEARCH_CONTEXT.md).

**Trạng thái khi viết.** Workspace `artifacts/pipeline_runs/reachability/` mới có manifest của Step 1. Discovery theo keyword cũ có 194 receipt và chưa có manifest. Discovery có bộ lọc chưa chạy. Mọi bước từ cohort trở đi mới chạy trên fixture. Vì chưa có dữ liệu chính, đây là thời điểm ít tốn kém nhất để sửa protocol.

**Quy ước.** Các con số đánh dấu *(giả định)* là ước lượng để thiết kế. Pilot sẽ đo lại và thay bằng số thật trước khi khóa protocol chính.

---

## I. Tổng quan

### Dataset trả lời câu hỏi gì

Với mỗi CVE, tìm repo thật đang cài đúng artifact bị lỗi, rồi xác định code của app có đường gọi tới vulnerable function (VF) hay không. Hai người gán nhãn đưa ra đáp án chuẩn. Sau đó chạy PyShare, PyFlow và PyCG với cùng ngân sách và so với đáp án.

**Đơn vị dữ liệu** là một query `(CVE, distribution, version, artifact_sha256, repo, commit, profile)` kèm nhãn `REACHABLE`, `UNREACHABLE_IN_SCOPE` hoặc `UNKNOWN`.

### Các bước

Trạng thái: ✅ đã chạy trên dữ liệu thật · 🟢 có code, chưa chạy dữ liệu thật · 🟡 có code, cần sửa · 🆕 viết mới

| # | Bước | Đầu ra | Trạng thái | Mục |
|---|---|---|---|---|
| 0 | Dọn nền: commit sạch, gom tham số vào protocol | Snapshot truy được về mã nguồn | 🆕 | II |
| 1 | Snapshot CVE + PyPI tại cutoff | 1.605 cặp CVE–distribution, 175.001 version bị lỗi | ✅ | — |
| 2 | Khóa tập CVE (lấy toàn bộ) | Danh sách CVE khóa cứng, gắn nhãn CWE, mức nghiêm trọng, loại package | 🟢 | III.1 |
| 3 | Tìm repo qua manifest/lockfile | Ứng viên kèm version khai báo, đường cong share | 🟡 | III.2 |
| 4 | Sàng và khóa cohort dev/main | `downstream/projects.jsonl` | 🟡 | III.3 |
| 5 | Dựng môi trường, xác nhận exposure, tính loại dependency | Profile, exposure, độ sâu dependency | 🟡 | III.4 |
| 6 | Hiệu chuẩn ngân sách và nhóm kích thước | `limits.json`, ngưỡng kích thước | 🟡 | III.5 |
| 7 | Bind VF trên wheel đúng version | VF bindings | 🟢 | — |
| 8 | Tạo query và lấy mẫu phân tầng | Hàng đợi review có xác suất chọn | 🟡 | III.6 |
| 9 | Gán nhãn độc lập | Nhãn chuẩn, κ, loại đường gọi | 🟡 | III.7 |
| 10 | Chạy tool và báo kết quả | Độ chính xác, độ phủ, thời gian, RAM, reuse | 🟡 | III.8 |
| 11 | Kiểm tra chuỗi hash | `step09_lookup --verify` | 🟢 | — |

Số bước ở đây là bước của quy trình, không trùng với số module. Ví dụ bước 6 dùng `step05_calibrate`, bước 7–8 dùng `step06_queries`.

### Lấy toàn bộ, không chọn mẫu (cập nhật 09/12/2026)

Bỏ vòng pilot riêng vì không còn thời gian. Bỏ luôn bốc thăm theo đợt và quy tắc cắt đợt:
1. **Không chọn mẫu CVE.** Khung chỉ có 1.503 cặp trên 366 package, đủ nhỏ để tìm hết. Mọi CVE của seed CVE→VF đạt điều kiện bước 1 và công bố trước cutoff đều được giữ, nên tập CVE chỉ phụ thuộc vào seed và cutoff, không phụ thuộc thứ tự ngẫu nhiên nào.
2. **Loại CWE, mức nghiêm trọng (GitHub-reviewed severity) và loại package chỉ là nhãn để chia kết quả,** không dùng để chọn. Độ phổ biến (số repo downstream của mỗi CVE) đo ở bước 3–4.
3. **Mỗi bước chạy trọn trên toàn bộ đầu vào** và khóa manifest trước khi sang bước sau.
4. Vài package có rất nhiều CVE (Django 140, Airflow 91), nên kết quả báo cả theo CVE lẫn theo package.
5. Nếu bước 5–8 không đủ ngân sách cho toàn bộ, chọn bớt theo **một tiêu chí nói ra được** (ví dụ số repo downstream, hoặc mức nghiêm trọng), ghi vào protocol trước khi xem kết quả reachability.

Lịch sử: một lượt trước bốc 206 cặp theo 10 đợt × 21 cặp phân tầng theo CWE, rồi cắt theo con số tạm `3 × query_limit`. Con số đó chờ pilot mà pilot đã bỏ, nên thiết kế này bị thay. Dữ liệu GitHub của lượt đó (153 package) được dùng lại nguyên vẹn.

---

## II. Sửa nền (P0, làm trước mọi lượt thu mới)

> **Đã triển khai (09/12/2026).** II.1–II.4 đã có trong code và test. Replay Step 1 offline cho đúng hash manifest cũ `efcf908d…`. Các giá trị tham số vẫn giữ như trước, mỗi giá trị có `rationale` và được đánh dấu PROVISIONAL nếu chưa có căn cứ. Điểm khác so với đề xuất:
> - **II.1:** thay vì cờ `--allow-dirty`, protocol có khóa `require_clean_source`. Mọi receipt mới trỏ tới `runner/source-<id>.json`, ghi commit, trạng thái dirty, danh sách file thay đổi và diff của file đã track. File untracked chỉ được liệt kê, không lưu nội dung.
> - **II.3:** API `commits?until=` xếp theo lịch sử, không đảm bảo first-parent. Trường `revision_source` ghi rõ cách lấy revision.

### II.1. Snapshot phải trỏ về một commit sạch

**Vấn đề.** `runner/toolchain.json` ghi `source_commit = b85cc74c` và `source_dirty = true`. Toàn bộ `experiments/reachability_pipeline/`, bốn module `src/pyshare/evaluation/reachability_*.py`, OpenSpec và hai file test đều đang untracked. Working tree cũng xóa `protocol-v1…v11.yaml` và `EXECUTION_PLAN.md` mà chưa commit. Người khác hiện không lấy lại được đúng byte mã đã tạo snapshot.

**Đề xuất.**
1. Commit pipeline, test và OpenSpec. Gắn tag cho bản dùng để thu, ví dụ `dataset-capture-v1`.
2. Chuyển các protocol cũ vào `experiments/protocol/archive/` thay vì xóa, để giữ lịch sử quyết định.
3. Collector từ chối capture chính khi `source_dirty = true`. Pilot được dùng cờ `--allow-dirty`, và manifest ghi rõ cờ này kèm `git diff --binary` trong `runner/`.
4. Sau khi commit, chạy lại Step 1 offline trên workspace hiện có. Hash dữ liệu phải giữ nguyên, chỉ `runner/toolchain.json` thay đổi.

### II.2. Mọi tham số nằm trong protocol có version

**Vấn đề.** Nhiều tham số quyết định cohort đang là hằng số trong code, nằm ngoài `protocol.json` mà manifest băm:

- `commit_since`, `screen_limit = 300`, `screen_limit_cap = 2500`, `repo_target = 97`, bốn mẫu README và `sort: updated` ở [step02_eda.py:42](step02_eda.py#L42).
- `OPTIONS = {max_depth: 25, pyflow_iterations: 50000, pycg_iterations: 256}` ở [reachability_run.py:28](../../src/pyshare/evaluation/reachability_run.py#L28).

**Đề xuất.**
- Gom mọi tham số vào `protocol.json` có `frozen_on` và một trường `rationale` cho từng tham số. Không đánh số phiên bản protocol: lịch sử thay đổi nằm trong git, còn mỗi workspace khóa bản protocol nó đã dùng. Danh sách tham số nằm ở Phần V.
- Code đọc giá trị từ protocol và báo lỗi khi thiếu khóa.
- Thêm test kiểm rằng không còn số cứng trùng với khóa protocol.

### II.3. Không để dữ liệu sau cutoff lọt vào

**Vấn đề.**
- Cận trên ngày tạo repo lấy `datetime.now(UTC)` khi chạy ([step02_eda.py:417](step02_eda.py#L417)). Lượt cũ ghi `2026-12-07T04:01:15Z`, sáu ngày sau cutoff.
- Sàng lọc lấy HEAD hiện tại của default branch. Điều kiện duy nhất là `commit_date ≥ commit_since` ([step02_eda.py:264](step02_eda.py#L264)), không có cận trên. Commit sau cutoff vẫn được nhận.

**Đề xuất.**
1. `search_created_before = cutoff`.
2. Revision quan sát là commit cuối trên first-parent của default branch có committer date nhỏ hơn cutoff. Lấy bằng `GET /repos/{owner}/{repo}/commits?sha=<branch>&until=<cutoff>&per_page=1` và lưu receipt. [API List commits](https://docs.github.com/en/rest/commits/commits#list-commits)
3. Ghi `revision_source`: `head_before_cutoff` (HEAD đã trước cutoff) hoặc `history_walk` (phải lùi lịch sử). Committer date có thể bị đặt tùy ý, nên báo số ca `history_walk` trong phần hạn chế.
4. Lượt discovery cũ (cận 07/12, cửa sổ push 7 ngày) chỉ dùng làm EDA thăm dò, không đưa vào cohort chính.

**Lý do.** Snapshot CVE, PyPI và revision downstream phải cùng một thời điểm quan sát, để nhãn exposure chỉ dùng thông tin đã có tại cutoff. *Out of Sight, Out of Mind?* (ICSE 2022) cũng phân tích revision theo một cửa sổ cố định.

### II.4. Tách exposure khỏi các ca artifact không tương thích

**Vấn đề.** Step 4 gắn `package["artifact"]` trước khi kiểm `requires_python` và wheel tag ([step04_profiles.py:308](step04_profiles.py#L308)). Step 6 chỉ kiểm khóa bốn trường cùng sự hiện diện của `artifact` ([step06_queries.py:350](step06_queries.py#L350)). Vì vậy các dòng `ARTIFACT_PYTHON_MISMATCH` và `ARTIFACT_PLATFORM_MISMATCH` vẫn được tính là exposure.

**Đề xuất.** Dùng ba mức và báo cả ba mẫu số:

| Mức | Điều kiện | Dùng cho |
|---|---|---|
| `LOCK_MATCH` | Lock có version thuộc dải ảnh hưởng | Mẫu số kiểu SCA dựa trên manifest |
| `ARTIFACT_MATCH` | Thêm artifact hash khớp PyPI, chưa xét tương thích | Audit |
| `EXPOSURE_CONFIRMED` | Thêm tương thích Python/platform và inventory đã cài khớp hash | Mẫu số chính, nguồn tạo query |

Chỉ gắn `artifact` vào `package` sau khi đã qua kiểm tương thích. Thêm test fixture có `ARTIFACT_PYTHON_MISMATCH`.

---

## III. Thiết kế theo từng bước

### III.1. Bước 2 — Chọn mẫu CVE

> **Đã triển khai (09/12/2026), lấy toàn bộ.** Không còn bốc mẫu (xem Phần I). Bước 2 khóa toàn bộ 1.503 cặp (CVE, package) đạt điều kiện và gắn ba nhãn để báo cáo:
> - **Nhóm lỗ hổng (CWE).** CWE lấy từ `database_specific.cwe_ids` của reviewed advisory (1.480/1.503 cặp có CWE). Mỗi CWE quy về nhóm theo cây `ChildOf` của view CWE-1000 trong danh mục MITRE v5.0 (phát hành 27/10/2026, trước cutoff), lưu kèm receipt. Bảy nhóm, xét theo thứ tự: injection (CWE-74), path_resolution (CWE-706), external_reference (CWE-610), resource_consumption (CWE-400), access_control (CWE-284), other_weakness, no_cwe. Report đếm thêm theo pillar của CWE-1000.
> - **Mức nghiêm trọng:** mức cao nhất trong `database_specific.severity` (LOW, MODERATE, HIGH, CRITICAL) của các reviewed advisory hỗ trợ cặp đó.
> - **Loại package:** từ PyPI Trove classifier của release bị lỗi mới nhất.
>
> | Nhóm | Cặp |
> |---|---:|
> | injection | 356 |
> | access_control | 252 |
> | path_resolution | 173 |
> | external_reference | 149 |
> | resource_consumption | 145 |
> | other_weakness | 405 |
> | no_cwe | 23 |
>
> Đề xuất cũ bên dưới (chọn mẫu theo nhóm) giữ lại làm lịch sử.

**Vấn đề.** Pilot 12 ca hiện dùng bốn nhóm chức năng do người phân loại, khó bảo vệ tính khách quan. Quota 3 ca mỗi nhóm không gắn với phân phối thật của 1.605 cặp.

**Đề xuất.**
1. **Khung chọn.** Cặp CVE–distribution có reviewed advisory, ít nhất một file hash khớp, tham chiếu fix upstream để bind VF, và công bố trước cutoff.
2. **Phân nhóm bằng PyPI Trove classifiers** của release bị ảnh hưởng mới nhất:
   - `Framework ::*` hoặc `Topic :: Internet :: WWW/HTTP*` → web/HTTP
   - `Topic :: Database*` → dữ liệu
   - `Topic :: Text Processing*` hoặc `Topic :: Software Development :: Libraries :: Python Modules` → parsing/serialization
   - còn lại → khác

   Thu metadata JSON của PyPI kèm receipt. Ca không có classifier vào nhóm `unclassified` và vẫn được báo. Quy tắc phân loại, người không chỉnh tay.
3. **Phân bổ tỷ lệ theo nhóm**, tối thiểu 2 ca mỗi nhóm. Trong nhóm, xếp theo `rank(seed, "cve", CVE|dist)`.
4. **Mỗi distribution tối đa k CVE** (đề xuất k = 2), để framework lớn không chiếm mẫu.
5. **Khóa danh sách CVE trước discovery.** CVE có 0 downstream vẫn nằm trong báo cáo funnel.

**Tham khảo.** VPSS (ASE 2025) lấy mẫu CVE trước rồi lọc qua dependency, import và call graph. PyReach (APSEC 2025) dùng 15 CVE với 45 client làm mốc quy mô.

### III.2. Bước 3 — Tìm repo dùng package

> **Đã triển khai (09/12/2026)** trong [step03_discovery.py](step03_discovery.py), commit `0f217ddd` và `6019bd72`, tham số ở khối `code_search`. Khác so với đề xuất bên dưới:
> - **Chạy trên toàn bộ 366 package của tập CVE**, mỗi loại file 1 trang (100 kết quả), không dùng quota q repo mỗi CVE. Tìm theo package, nên mọi CVE của một package so với cùng các file. Lượt trước đã tìm 153 package; lượt này dùng lại các trang và file đó, chỉ tìm thêm 213 package.
> - **`filename:` của GitHub khớp chuỗi con**: truy vấn thử với aiohttp cho 13/100 file đúng tên `poetry.lock` (còn lại là `.bak`, `.txt`…). Thêm `extension:` nâng lên 95/100, rồi lọc tên chính xác. Với pip, nhận mọi `requirements*.txt` / `*requirements.txt`.
> - **Chọn file để tải theo hash của seed** trong trang kết quả (tối đa 10 file mỗi package × loại file), bỏ fork và repo upstream của chính package.
> - **Ba mức khớp:** `LOCK_MATCH` (pin chính xác vào phiên bản lỗi), `CONSTRAINT_MATCH` (dải phiên bản chứa phiên bản lỗi), `NO_MATCH`.
> - **Chưa làm:** chia truy vấn theo `size:` để thoát thứ tự best-match, và đối chiếu deps.dev. Mẫu repo trong mỗi package vì vậy là mẫu thuận tiện theo xếp hạng của GitHub; truy vấn bị cắt có cờ `truncated`.

#### Nguồn

**Vấn đề.** Discovery theo README có ba hạn chế:
1. Tìm repo *nhắc tới* lệnh cài đặt, nên kết quả nhiều thư viện, tutorial và demo.
2. Bỏ sót dependency bắc cầu. Ví dụ `h11` có 0 repo theo README nhưng xuất hiện trong 51.584 file `poetry.lock`.
3. Độ phủ lệch theo độ phổ biến: `requests` có 3.861 repo, `aim` có 2.

**Đề xuất.**
1. **Nguồn chính:** GitHub Code Search theo tên distribution trong `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock` và `Pipfile.lock`. Chỉ truy vấn distribution thuộc mẫu CVE, không truy vấn cả 370 tên. [REST Search code](https://docs.github.com/en/rest/search/search#search-code)
2. **Parse trước khi nhận.** Chỉ giữ file mà tên distribution nằm trong trường dependency đã parse, kèm nhóm (main, dev hoặc extra). Text match ngoài trường dependency bị loại và ghi lý do.
3. **Nguồn phụ để đối chiếu:** `deps_dev_v1.Dependents` tại một `SnapshotAt` trước cutoff. Nguồn này chủ yếu chứa package đã publish, nên chỉ dùng để đo độ trùng và độ phủ. README chuyển sang vai trò xác minh loại ứng dụng.
4. **Không thêm `is:public` vào Code Search**, vì khảo sát cho 0 kết quả. Kiểm trạng thái public qua metadata repo.

#### Kiểm soát số lượng: tính ngược từ số query cần

Không cần lấy hết repo. Chỉ cần đủ query (III.6). Với 155 query và tối đa 3 query mỗi repo, cần khoảng 55–60 repo có exposure xác nhận. Funnel đi từ rẻ tới đắt, mỗi tầng tự dừng khi đủ cho tầng sau:

| Tầng (rẻ → đắt) | Tỷ lệ giữ lại *(giả định)* | Số cần xử lý | Chi phí mỗi repo |
|---|---|---:|---|
| Ứng viên từ Code Search | — | ~730 | 1 dòng trong trang kết quả |
| Đọc manifest/lockfile, version thuộc dải lỗi | 30% | ~220 | Tải 1 file nhỏ |
| Qua sàng ở bước 4 | 50% | ~110 | Vài request metadata |
| **Dựng được môi trường, exposure xác nhận** | 50% | **~55** | **Tải source và cài đặt** |

Năm van kiểm soát:
1. **Mẫu CVE giới hạn package cần tìm** (III.1), mỗi distribution tối đa k CVE.
2. **Quota mỗi CVE, duyệt luân phiên.** Mỗi lượt lấy một lô ứng viên của từng CVE theo vòng. CVE đủ q repo có exposure thì dừng tìm cho CVE đó (q do pilot quyết định, ví dụ 3). Số CVE × q phải lớn hơn số repo cần, cộng phần dư cho các CVE không đủ quota: với khoảng 55 repo và q = 3 là khoảng 20–30 CVE.
3. **Lọc theo version trước khi tải gì nặng.** Chỉ repo khóa đúng version bị lỗi mới sang tầng sau.
4. **Giới hạn trang mỗi truy vấn**, ví dụ tối đa 2 trang (200 kết quả) cho mỗi cặp distribution × loại file. Với 30 CVE và 5 loại file là tối đa khoảng 300 request, chạy khoảng 30 phút ở mức 10 request/phút.
5. **Quy tắc dừng ghi trước:** đủ quota, hết trang, hoặc hết ngân sách request. Lý do dừng của từng CVE ghi vào báo cáo.

#### Package hiếm và thứ tự xếp hạng của GitHub

- **CVE có ít hoặc 0 repo** vẫn giữ trong báo cáo với số thật. Suất thiếu chuyển cho CVE khác **cùng nhóm**, theo thứ tự hash của seed.
- **GitHub chỉ trả 1.000 kết quả đầu theo "best match".** Lấy vài trang đầu là lấy theo xếp hạng của GitHub, không phải mẫu ngẫu nhiên. Có hai cách:
  - Chia truy vấn theo dải kích thước file bằng qualifier `size:`, rồi dùng seed để bốc ngẫu nhiên vài dải. Cần thử trên API trong pilot vì chưa kiểm chứng.
  - Nếu không làm được, ghi `truncated = true` cùng tổng số GitHub báo, và mô tả trong bài là mẫu thuận tiện theo từng CVE.

#### Đo mức share package ngay ở tầng lockfile

Ở tầng 2 đã đọc lockfile của khoảng 220 repo. Từ đó tính được, trước khi dựng môi trường nào:
- với mỗi `(distribution, version)`, số project dùng;
- đường cong share: tỷ lệ dependency xuất hiện ở ≥2, ≥5 và ≥10 project.

Tính trên **toàn bộ closure** của app, không chỉ package bị lỗi. Số liệu này quyết định có cần cohort reuse riêng hay không (III.8).

### III.3. Bước 4 — Sàng và khóa cohort

> **Đã triển khai (09/12/2026)** trong [step04_screen.py](step04_screen.py), tham số ở khối `screen`. Chưa chạy thật.
> - **Đầu vào:** mọi cặp (CVE, repo) `LOCK_MATCH` của bước 3.
> - **Sàng:** public, không fork, không archived, dưới 500 MiB; revision trên default branch trước cutoff, có commit trong 90 ngày trước cutoff (W = 90 mặc định, PROVISIONAL vì chưa chạy EDA W ∈ {30, 90, 365}); có manifest Python cạnh source chạy thật.
> - **Đọc lại manifest tại revision** đã khóa và so lại với phiên bản bị lỗi, vì Code Search phản ánh trạng thái hiện tại chứ không phải lúc cutoff.
> - **Phạm vi web app:** quét file Python chạy thật trong source archive tìm điểm vào của framework web (Flask, FastAPI, Django, aiohttp, Starlette, Sanic, Tornado, Gradio, Streamlit…). Không có thì `OUT_OF_SCOPE_APP_TYPE`, có thì giữ file và dòng làm bằng chứng.
> - **Cohort:** 5 repo đầu theo hash `dev` làm cohort dev, còn lại là cohort chính `cve_discovery`. Xuất `downstream/projects.jsonl` cùng định dạng cũ để bước 5 trở đi dùng lại.

**Cửa sổ hoạt động.** `pushed:>=2026-11-24` (7 ngày) không có lý do được ghi lại và ưu tiên repo push dày. Protocol OpenDigger chỉ dùng một giờ dữ liệu (`2026-11-30T23:00Z` → `2026-12-01T00:00Z`).

**Đề xuất.**
1. "Đang được bảo trì" là có ít nhất một commit non-bot trong `[cutoff − W, cutoff)`.
2. Trong EDA, báo tỷ lệ đủ điều kiện và phân bố kích thước với W ∈ {30, 90, 365} ngày. Chọn W trước khi khóa cohort. Mặc định W = 90 nếu chưa có cơ sở khác, vì cửa sổ này bao được chu kỳ release theo quý.
3. Luồng OpenDigger mở rộng ra toàn bộ `[activity_start, cutoff)`, hoặc ghi rõ là chỉ để đối chiếu.

**Phạm vi web app.** `ELIGIBLE_PROJECT` hiện chỉ kiểm cấu trúc repo. Thêm quy tắc tự động: tại revision có route hoặc handler của framework web (decorator route, URLconf, ASGI/WSGI app). Repo không thỏa ghi `OUT_OF_SCOPE_APP_TYPE`, kèm bằng chứng.

**Cohort dev và main** tách bằng seed như code hiện có. Dev dùng cho hiệu chuẩn (III.5), codebook (III.7) và không xuất hiện trong kết quả chính.

### III.3b. Lượt tìm thứ hai cho CVE chưa có repo (đăng ký 09/12/2026, chưa có code)

Quy tắc này nằm trong khối `top_up` của protocol. Nó được ghi **trước khi có bất kỳ kết quả nào của bước 4**; commit thêm khối này là mốc thời gian đăng ký.

**Lý do.** Ở bước 3, mỗi lượt tìm trả tối đa 100 kết quả, nhưng mỗi package × loại file chỉ đọc 10 file. Độ sâu đó đủ cho phần lớn CVE, nhưng có thể khiến một số CVE không còn repo nào sau khi qua sàng ở bước 4. Nếu đợi xem kết quả rồi mới chọn CVE nào để tìm thêm, mẫu sẽ phụ thuộc vào những gì đã thấy. Vì vậy điều kiện, phạm vi và cách làm đều được chốt từ trước.

**Quy tắc.**

1. **Điều kiện kích hoạt.** Xét một lần, trên kết quả sàng lượt 1 đã khóa. Một CVE gọi là *thiếu repo* khi có ít hơn `min_screened_repos_per_cve` (= 1) repo đạt `PINNED_IN_SCOPE` mà tại commit đã khóa vẫn khớp CVE đó (trường `cves_at_revision` trong `screen/repo_screening.jsonl`). Điều kiện này chỉ dùng số đếm trạng thái sàng, không dùng exposure, nhãn reachability, kết quả review hay output của analyzer.
2. **Phạm vi.** Mọi package có ít nhất một CVE thiếu repo.
3. **Cách làm.** Với mỗi package đó, đọc **mọi kết quả còn lại** trên các trang tìm kiếm đã lưu ở bước 3 (các file mang trạng thái `NOT_FETCHED` ở lượt 1), tối đa `fetch_per_query` (= 100, tức cả trang) mỗi package × loại file. Thứ tự đọc (hash của seed), cách loại fork và repo upstream, bộ parser và các mức khớp đều giữ nguyên như bước 3.
4. **Không tìm kiếm mới** (`new_searches = false`). Chỉ dùng các trang đã lưu, nên không tốn giới hạn 10 lượt/phút của Code Search và không mở rộng cửa sổ "best match" của GitHub ra ngoài trang 1.
5. **So khớp với mọi CVE của package**, không chỉ CVE thiếu repo. Nhờ vậy lượt 2 chỉ phụ thuộc vào package, không phụ thuộc CVE nào đã kích hoạt nó.
6. **Sàng.** Repo mới chưa gặp ở lượt 1 đi qua bước 4 với đúng các quy tắc cũ. Repo đã sàng ở lượt 1 giữ nguyên kết quả cũ, không sàng lại.
7. **Chỉ chạy một lần** (`passes = 1`). Không lặp lại cho tới khi đạt một con số nào đó, vì như vậy mẫu sẽ phụ thuộc vào việc dừng tìm lúc nào.
8. **Truy vết.** Mọi ứng viên, dòng sàng và project đều ghi `discovery_pass` (1 hoặc 2). Mọi kết quả đều báo được theo hai cách: có và không có lượt 2.
9. **Báo cáo.** Ghi số CVE và package thiếu repo trước lượt 2; số file đọc thêm; số ứng viên mới theo mức khớp; số repo mới theo trạng thái sàng; số CVE vẫn thiếu repo sau lượt 2. Các CVE còn thiếu được ghi là *"không tìm thấy repo bị ảnh hưởng trong phạm vi tìm"*, không phải "không bị ảnh hưởng".

**Chi phí.** Tối đa (100 − 10) file mỗi package × loại file × cách viết tên, tải theo giới hạn API thông thường (5.000 request/giờ). Không tốn lượt tìm kiếm.

**Lý do chọn từng tham số** (ghi đầy đủ trong `rationale` của protocol):
- Ngưỡng = 1 vì lượt 2 nhằm phục vụ CVE **hoàn toàn không có** repo dùng được. Ngưỡng cao hơn là một lựa chọn độ sâu mẫu mà không có pilot để biện minh. Một repo là mức tối thiểu để CVE đó sinh ra được query.
- Đọc 100 = cả trang đã lưu, nên không có thêm lựa chọn tùy ý nào về số file đọc.

**Gợi ý viết trong bài báo (threats to validity).** Repo được lấy từ trang kết quả đầu tiên theo xếp hạng "best match" của GitHub Code Search, nên đây là mẫu thuận tiện trong từng package, không phải mẫu xác suất của mọi repo trên GitHub. Kết quả vì thế được diễn giải là tỉ lệ trên các trường hợp bị ảnh hưởng mà ta tìm được, báo theo CVE và theo package; không phải ước lượng độ phổ biến trên GitHub. Số kết quả GitHub báo, số kết quả đã đọc và cờ `truncated` được lưu cho từng truy vấn.

### III.4. Bước 5 — Dựng môi trường, exposure và loại dependency

**Cài đặt.**
- Chỉ cài bằng wheel có sẵn (`--only-binary :all:`), đúng Python version mà lock yêu cầu.
- Cài hỏng thì ghi `ENV_BUILD_FAILED` kèm lý do. **Không override tay từng ca**, vì sửa tay không tái lập được. Protocol v11 cũ đã sa vào việc này qua `legacy_build_overrides` và `stale_lock_overrides`.
- Exposure theo ba mức ở II.4.

**Loại dependency và độ sâu, tính tự động.** Hiện `dependency_type` do người nhập vào profile.
- Đồ thị dependency lấy từ `Requires-Dist` trong `.dist-info/METADATA` của các wheel đã cài. Cách này không phụ thuộc định dạng lockfile.
- **Direct** là package khai báo trong manifest của app tại commit đó.
- **Độ sâu** là đường ngắn nhất từ app tới package: 1 (direct), 2, hoặc ≥3.
- **`unknown`** chỉ dùng khi không tách được khai báo gốc, ví dụ chỉ có `requirements.txt` kiểu `pip freeze`. Ghi lý do, và ghi kèm ước lượng theo gốc của đồ thị.

### III.5. Bước 6 — Hiệu chuẩn, nhóm kích thước và ngân sách analyzer

**Ngân sách công bằng.** `OPTIONS` cố định `pyflow_iterations = 50000` và `pycg_iterations = 256`, chênh khoảng 195 lần, và nằm ngoài cơ chế hiệu chuẩn của Step 5 (vốn chỉ đặt timeout và RAM). Smoke test cho thấy PyCG có VF node nhưng thiếu cạnh vào VF, và điều này có thể do ngân sách thay vì do khả năng của tool.

**Đề xuất.**
1. Ràng buộc công bằng chính là **cùng wall-clock và RAM** từ hiệu chuẩn cho mọi backend.
2. Tham số vòng lặp đặt đủ lớn để không chạm trước timeout. Chọn trên cohort dev bằng đường cong bão hòa: tăng gấp đôi cho tới khi số cạnh và số VF tới được không đổi trên ít nhất 95% scope dev.
3. `max_depth` giữ một giá trị chung. Ca chạm giới hạn độ sâu báo như một dạng abstention.
4. Mọi tham số chuyển vào protocol (II.2) và ghi vào run manifest.

**Package lớn: không loại, mà chia nhóm.** Web app gần như đều dùng Django, FastAPI hay SQLAlchemy. Loại package lớn thì dataset mất tính đại diện.
- Chia scope theo kích thước AST của app cộng closure: nhỏ, vừa, lớn. Ngưỡng là tertile trên cohort dev.
- Ca vượt giới hạn tài nguyên ghi `SIZE_OUT_OF_SCOPE` (code đã có), vẫn nằm trong báo cáo exposure và độ phủ.
- Tầng "lớn" là nơi thể hiện lợi thế tóm tắt theo import root của PyShare, nên phải có trong kết quả.

### III.6. Bước 8 — Tạo query, cỡ mẫu và phân tầng

#### Cỡ mẫu tính theo query và hiệu ứng cụm

`repo_limit = 97` và `query_limit = 97` không có lý do được ghi lại. Con số 97 trùng với cỡ mẫu Cochran để ước lượng một tỷ lệ với độ tin cậy 95% và sai số ±10%:

  n = z²·p(1−p)/E² = 1,96² × 0,25 / 0,10² = 96,04 → 97

Công thức này áp cho số **query** được gán nhãn, không phải số repo. Các query trong cùng repo lại tương quan, vì dùng chung app, entry point và môi trường.

- **Đơn vị phân tích** là query.
- **Tối đa m query mỗi repo** (đề xuất m = 3) để giảm hiệu ứng cụm. Cỡ mẫu nhân với design effect DEFF = 1 + (m − 1)·ρ, với ρ đo từ pilot:

| Sai số mong muốn (95%) | n độc lập | m = 2, ρ = 0,3 | m = 3, ρ = 0,3 | m = 3, ρ = 0,5 |
|---|---:|---:|---:|---:|
| ±10% | 97 | 125 | 154 | 193 |
| ±7,5% | 171 | 222 | 274 | 342 |
| ±5% | 385 | — | — | — |

- **Số repo là hệ quả** (khoảng n/m), không còn là tham số đặt trước.
- Đề xuất mục tiêu **±10%, m = 3, khoảng 150–160 query**. Pilot cho ρ thực tế, rồi khóa n.

#### Phân tầng hai chiều để có đủ ca REACHABLE

**Vấn đề.** Theo Bloat (FSE 2024), chỉ 26/816 cặp (≈ 3,2%) có đường gọi tới vị trí lỗi và 62/816 (≈ 7,6%) chưa xác định. Lấy ngẫu nhiên 97 query thì kỳ vọng chỉ có khoảng 3 ca `REACHABLE`. Muốn khoảng 30 ca bằng lấy ngẫu nhiên thì cần khoảng 940 query.

Ca quan trọng nhất cho bài là **transitive và REACHABLE**: cảnh báo SCA nhiễu nhiều nhất ở đây, và đây là nơi tool phải nối đồ thị qua thư viện. Đây cũng là ca hiếm nhất. Phân tầng hiện tại (`dependency_type × một/nhiều VF`, chia theo tỷ lệ, [step06_queries.py:105](step06_queries.py#L105)) sẽ cho rất nhiều transitive mà gần như không có ca reachable nào.

**Đề xuất.**

1. **Pha 1, tín hiệu rẻ.** Gắn cho mọi query đủ điều kiện một tín hiệu "module chứa VF có nằm trong import closure tính từ entry point hay không", kiểm bằng AST import. Tín hiệu này không được dùng output của PyShare, PyFlow hay PyCG.
2. **Phân tầng hai chiều:**

   | | VF module trong import closure | Không trong closure |
   |---|---|---|
   | **Direct** | ô A | ô B |
   | **Transitive, độ sâu 2** | ô C | ô D |
   | **Transitive, độ sâu ≥3** | ô E | ô F |
   | **Unknown** | ô G | ô H |

3. **Phân bổ không theo tỷ lệ.** Dồn suất vào các ô "trong closure" (A, C, E, G), vì REACHABLE gần như chỉ nằm ở đó. Các ô còn lại chỉ cần ít suất để kiểm chứng giả định.
4. **Số suất mỗi ô tính từ pilot:** n_ô = số REACHABLE mong muốn ÷ tỷ lệ reachable của ô. Ví dụ minh họa *(giả định)*: ô C có 20% reachable và muốn 15 ca thì cần khoảng 75 query.
5. **Phân bổ cố định trước khi lấy mẫu.** Không "lấy tới khi đủ rồi dừng", vì cách đó làm lệch ước lượng tỷ lệ. Mỗi query ghi xác suất chọn để tính lại tỷ lệ trên quần thể bằng trọng số Horvitz–Thompson.
6. Ràng buộc m query mỗi repo và quota mỗi CVE vẫn áp dụng trong từng ô.

### III.7. Bước 9 — Gán nhãn

**Vấn đề.** Step 7 đã có hai reviewer và người phân xử ([step07_reviews.py:74](step07_reviews.py#L74)), nhưng chưa tính độ đồng thuận, chưa có codebook, và chưa ràng buộc reviewer không thấy output analyzer. Với closure lớn, chứng minh `UNREACHABLE` bằng tay rất khó, nên tỷ lệ `UNKNOWN` có thể cao.

**Quy tắc bằng chứng cho từng nhãn** (không dùng tool đang đánh giá):

| Nhãn | Bằng chứng chấp nhận |
|---|---|
| `REACHABLE` | Ưu tiên **chạy thật**: gọi entry point hoặc test của app với tracing (`sys.settrace` hoặc coverage) và thấy VF được gọi. Nếu không chạy được, dùng đường gọi tĩnh do người đọc code xác nhận từng cạnh. |
| `UNREACHABLE_IN_SCOPE` | **Mức import:** module chứa VF không nằm trong import closure từ entry point, có ghi nhận các import động. Hoặc **mức gọi:** người đọc code xác nhận frontier đầy đủ, bao mọi VF đã bind. |
| `UNKNOWN` | Không đủ bằng chứng cho hai nhãn trên. Ghi lý do (import động, reflection, closure quá lớn…). |

**Thêm vào mỗi nhãn:**
- **Loại bằng chứng** (tracing, tĩnh, import-level), để báo độ tin cậy theo loại.
- **Loại đường gọi**: trực tiếp (app → VF) hay qua trung gian (app → thư viện → VF). Package direct vẫn có thể bị gọi tới qua thư viện khác, nên trường này tách khỏi `dependency_type`.

**Quy trình.**
1. Viết `REVIEW_CODEBOOK.md` định nghĩa các nhãn kèm ví dụ biên. Hai reviewer thử trên 10–15 query của cohort dev, sửa codebook, rồi khóa trước khi gán nhãn chính.
2. Step 7 báo raw agreement và Cohen's κ **trước** phân xử, cùng ma trận nhầm lẫn giữa hai reviewer. Ngưỡng tham chiếu là κ ≥ 0,61 ("substantial", Landis & Koch 1977). Thấp hơn thì xem lại codebook trước khi gán tiếp.
3. Step 8 từ chối chạy với `--reviews` nếu manifest review chưa được khóa trước mọi run manifest của cùng workspace. Review queue không chứa trace của analyzer.

### III.8. Bước 10 — Đánh giá và báo cáo

**Tách độ chính xác khỏi độ phủ.** Tool build hỏng, timeout hoặc thiếu VF là **abstention** và không đổi nhãn chuẩn. Code hiện đã làm vậy. Với mỗi tool, báo:
- **Độ phủ**: tỷ lệ query tool trả lời được, chia theo lý do abstention;
- **Precision và recall** trên các query tool trả lời và nhãn chuẩn khác `UNKNOWN`, kèm khoảng tin cậy Wilson;
- tỷ lệ `UNKNOWN` của nhãn chuẩn, như một kết quả riêng.

**Các lát cắt bắt buộc:**
- theo loại dependency và độ sâu (direct, transitive 2, transitive ≥3, unknown);
- theo nhóm kích thước (nhỏ, vừa, lớn);
- tỷ lệ trên quần thể có trọng số, tách khỏi số thô trong mẫu.

**Ô có ít ca.** Ô nào có dưới khoảng 10 ca `REACHABLE` thì không báo recall dạng phần trăm vì khoảng tin cậy quá rộng. Thay vào đó báo số thô và phân tích từng ca: tool nào tìm được, tool nào bỏ sót, và vì sao. Ô transitive độ sâu ≥3 gần như rỗng cũng là một phát hiện cần báo.

**So sánh analyzer** trên cùng query dùng kiểm định McNemar cho cặp quyết định, kèm số cặp bất đồng.

**Hai workload, không trộn:**
1. **Workload chính xác** dùng mẫu phân tầng ở III.6. Không chỉnh mẫu để tăng share, vì làm vậy sẽ lệch kết quả độ chính xác.
2. **Workload reuse** dùng chính cohort đó với mức share tự nhiên, và báo đường cong share đo ở III.2.
   - Nếu share tự nhiên quá thấp để đo được gì, thêm một **cohort reuse riêng**: chọn vài `(distribution, version, artifact_sha256)` phổ biến và lấy nhiều repo dùng đúng artifact đó. Cohort này ghi rõ là chọn có chủ đích, chỉ dùng để đo hiệu năng reuse.
   - Reuse khớp theo **hash artifact**, không chỉ theo version. Hai repo cùng `django==4.2.1` nhưng khác wheel không dùng chung summary được, và điều này cần báo.

### III.9. So sánh với công cụ SCA (chốt 09/12/2026, chưa có code)

Mục tiêu: đo mức giảm cảnh báo so với các công cụ SCA mà developer dùng thật: osv-scanner, pip-audit, Snyk, Semgrep Supply Chain. Phép so chỉ có nghĩa khi công cụ và phân tích của mình nhìn **cùng một thứ**.

**Đầu vào chung cho mọi công cụ**, với mỗi repo trong cohort:
1. **Revision:** commit đã khóa trước cutoff ở bước 4, tức cùng source mà phân tích reachability dùng.
2. **Danh sách phụ thuộc chung:** `pip freeze` của môi trường đã dựng và xác nhận ở bước 5, lưu thành một `requirements.txt` pin đủ cả gói bắc cầu. Mỗi công cụ đọc lockfile một kiểu (pip-audit không đọc `poetry.lock` hay `Pipfile.lock`), nên dùng chung một file để chênh lệch kết quả đến từ khả năng phát hiện chứ không đến từ khả năng đọc file.
3. **Chế độ gốc** của từng công cụ trên repo ở revision đó: chạy thêm để báo kết quả dùng thực tế, chỉ là kết quả phụ.

**Chỉ so trên tập CVE của nghiên cứu.** Cảnh báo được map về CVE qua alias (GHSA, PYSEC, CVE). Cảnh báo ngoài 1.503 CVE (thư viện khác, hoặc công bố sau cutoff) đếm riêng, không vào phép so.

**Hai nhóm công cụ:**

| Nhóm | Công cụ | Đo gì |
|---|---|---|
| Chỉ dựa vào phiên bản | osv-scanner, pip-audit | Cảnh báo trên CVE của nghiên cứu là mẫu số. Mức giảm = tỉ lệ cảnh báo mà nhãn chuẩn xác định VF không được gọi tới |
| Có phân tích reachability | Semgrep Supply Chain, Snyk (nếu hỗ trợ Python) | Precision và recall của nhãn reachable của họ so với nhãn chuẩn đã review tay, cùng thước đo với PyCG, PyFlow, PyShare |

**Ghi lại để tái lập:** phiên bản công cụ, ngày quét, phiên bản cơ sở dữ liệu lỗ hổng nếu công cụ cho biết, lệnh chạy, và toàn bộ output thô kèm receipt. Mọi công cụ chạy trong cùng một ngày.

**Rủi ro cần kiểm tra trước khi viết code:**
- Cơ sở dữ liệu lỗ hổng của công cụ là dữ liệu hôm nay, không khóa được tại cutoff. Lọc theo tập CVE xử lý phần lớn vấn đề; phần còn lại ghi vào hạn chế.
- Semgrep Supply Chain và Snyk là dịch vụ thương mại. Cần kiểm tra quyền truy cập, giới hạn gói miễn phí, và mức hỗ trợ reachability cho Python trước khi đưa vào thiết kế cuối.

**Vị trí trong pipeline:** một bước mới sau bước 5 (dựng môi trường), trước bước gán nhãn. Bước 3–4 không đổi.

---

## IV. Tài liệu và nguồn

**Vấn đề.**
- Seed `data/pyshare_cve_vf_benchmark.jsonl` (1.699 dòng) là đầu vào của toàn bộ pipeline nhưng chưa có tài liệu nêu nguồn, cách tạo và tiêu chí.
- Mục 7 của RESEARCH_CONTEXT liệt kê nghiên cứu tham chiếu, nhưng chưa tham số nào trong protocol neo vào chúng. Ghi chú về PyReach §IV chưa được kiểm.

**Đề xuất.**
1. Viết `data/SEED_PROVENANCE.md`: nguồn, ngày tạo, script tạo, hash, tiêu chí đưa vào hoặc loại.
2. Mỗi tham số trong `protocol.json` có `rationale` trỏ tới một trong ba loại căn cứ: tài liệu tham khảo, kết quả EDA hoặc pilot (kèm đường dẫn manifest), hoặc ràng buộc chi phí (kèm con số).
3. Tạo `DEVIATIONS.md`. Mọi thay đổi sau khi khóa protocol đều ghi ngày, lý do và các stage bị ảnh hưởng.
4. Kiểm lại PyReach §IV trước khi dùng làm mốc so sánh.
5. Chạy replay offline trên một máy Linux (CI) để xác nhận snapshot không phụ thuộc Windows.

---

## V. Pilot: đo gì và chốt tham số nào

> **Cập nhật 09/12/2026:** không chạy pilot riêng. Các đại lượng dưới đây được đo trên đợt đầu của mẫu chính (xem Phần I).

### Những gì pilot phải đo

| Đại lượng | Dùng để chốt |
|---|---|
| Tỷ lệ giữ lại ở từng tầng funnel (version khớp, qua sàng, dựng được môi trường) | Số ứng viên và số trang cần tìm |
| Tỷ lệ đủ điều kiện theo W = 30/90/365 ngày | W |
| Tương quan nội repo ρ của nhãn | n, m |
| Tỷ lệ query rơi vào từng ô phân tầng, và tỷ lệ REACHABLE mỗi ô | Phân bổ suất từng ô |
| Tỷ lệ `ENV_BUILD_FAILED`, `SIZE_OUT_OF_SCOPE` và phân bố kích thước | Ngưỡng nhóm kích thước, ngân sách |
| Tỷ lệ `UNKNOWN` của nhãn chuẩn và κ của hai reviewer | Codebook, khả năng gán nhãn |
| Đường cong share từ lockfile | Có cần cohort reuse riêng không |
| Qualifier `size:` của Code Search có chia được kết quả không | Cách lấy mẫu với package phổ biến |

### Tham số khóa vào `protocol.json` sau pilot

| Tham số | Giá trị đề xuất ban đầu | Căn cứ để chốt |
|---|---|---|
| `cutoff` | `2026-12-01T00:00:00Z` | Đã khóa ở Step 1 |
| `seed` | `pyshare-reachability-v1` | Đã khóa |
| Số CVE vòng chính | 20–30 | Số repo cần ÷ q, cộng dư cho CVE thiếu quota |
| `max_cves_per_distribution` (k) | 2 | Chống framework lớn chiếm mẫu |
| `repos_per_cve` (q) | 3 | Pilot |
| `pages_per_query` | 2 | Ngân sách request |
| `activity_window_days` (W) | 90 | Phân tích độ nhạy |
| `queries_per_repo` (m) | 3 | Hiệu ứng cụm |
| `query_target` (n) | 150–160 | Sai số ±10% với DEFF đo được |
| Phân bổ suất từng ô | Dồn vào ô trong closure | Tỷ lệ REACHABLE mỗi ô |
| Ngưỡng nhóm kích thước | Tertile trên dev | Hiệu chuẩn |
| Timeout và RAM | Từ hiệu chuẩn | Step 5 |
| Tham số vòng lặp analyzer | Từ đường cong bão hòa | Step 5 |
| `max_depth` | 25 | Báo số ca chạm giới hạn |
| Ngưỡng κ | 0,61 | Landis & Koch 1977 |

Sau khi khóa, xóa các giá trị cũ `repo_limit = 97`, `query_limit = 97`, `screen_limit = 300`, `screen_limit_cap = 2500` và `commit_since = 2026-11-24`, hoặc thay bằng tham số mới có `rationale`.

---

## VI. Thứ tự triển khai

1. **Sửa nền (II.1–II.4).** Chạy lại Step 1 offline để xác nhận hash dữ liệu không đổi.
2. **Viết bước 2 mới (III.1)** và **sửa bước 3 (III.2)**: Code Search theo manifest/lockfile, parse, quota, quy tắc dừng, đo share.
3. **Sửa bước 4–5 (III.3–III.4)**: quy tắc web app, cửa sổ W, cài bằng wheel, tính loại dependency tự động.
4. **Sửa bước 8–9 (III.6–III.7)**: tín hiệu import closure, phân tầng hai chiều, xác suất chọn, codebook, κ.
5. **Sửa ngân sách analyzer (III.5)**.
6. **Chạy pilot khoảng 12 CVE**, đo các đại lượng ở Phần V.
7. **Khóa protocol chính** với `rationale` cho từng tham số.
8. **Thu chính trong workspace mới**, rồi gán nhãn, rồi chạy tool.

Bước 1 là điều kiện cho mọi bước sau. Bước 2–5 có thể làm song song nếu không đụng cùng file.

---

## VII. Câu hỏi cần chốt

1. **Sai số mục tiêu:** ±10% (khoảng 150–160 query) hay ±7,5% (khoảng 270 query)? Quyết định này phụ thuộc thời gian review của hai reviewer.
2. **RQ chính:** ước lượng tỷ lệ reachable trên quần thể, hay so precision/recall của analyzer? Câu trả lời quyết định mức dồn suất vào các ô "trong closure".
3. **Phạm vi web app:** giữ hay mở rộng? Nếu giữ, quy tắc route/handler ở III.3 có đủ không?
4. **Nhóm `unclassified`** ở III.1 tính vào mẫu hay báo riêng?
5. **Số REACHABLE mục tiêu cho transitive:** bao nhiêu thì đủ cho bài? Con số này quyết định số suất của ô C và E.
6. **Ai là hai reviewer**, và có người thứ ba để phân xử không?
