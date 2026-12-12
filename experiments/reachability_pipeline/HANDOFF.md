# Bàn giao context: dataset CVE reachability (cập nhật 2026-12-11)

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
| 2026-12-10 | Gắn nhãn `mcp_server` ở bước 4. Nhãn chỉ dùng để phân nhóm khi báo cáo (RQ1 tách nhóm có và không có MCP), không loại repo hay cặp nào. Nhãn xác định từ phụ thuộc: file phụ thuộc tại `head_before_cutoff` khai báo trực tiếp `mcp` hoặc `fastmcp`. Mô tả và topics chỉ ghi làm bằng chứng phụ |
| 2026-12-10 | Chốt **không làm** C (Code Search trang 2–5). Việc chỉ lấy trang đầu được ghi là hạn chế của nghiên cứu |
| 2026-12-10 | Phạm vi phân tích chỉ gồm code Python: VF phải là code Python, và phần biên dịch nằm ngoài phạm vi (giữ nguyên các nhãn `compiled_parts`, `compiled_twin`) |
| 2026-12-10 | RQ1 tính cả đường gọi đi qua code Python của package trung gian đã cài (ví dụ code app → fastmcp → authlib), không chỉ lời gọi trực tiếp từ code app. Quy tắc áp dụng cho mọi repo, nên call graph phải bao gồm mã nguồn Python của các package đã cài trong môi trường đã khóa |
| 2026-12-10 | MCP server được nhận vào phạm vi bất kể cách chạy, gắn thêm nhãn `transport` (`http` hoặc `stdio`). Khi báo cáo có thể tách nhóm `stdio`; cách xử lý này được ghi ở phần Hạn chế |
| 2026-12-10 | Thiết lập bước 4 mới làm đổi protocol, nên tạo workspace **v9**: chép `raw/` và `runner/` từ v8, chạy lại bước 1 → 3c offline, rồi kiểm tra vẫn ra 466 repo và 1.899 cặp |
| 2026-12-10 | Cài môi trường trong Docker Linux bằng `uv pip install --no-deps --only-binary=:all:` theo danh sách đã khóa. Phiên bản Python lấy từ lockfile, không có thì dùng 3.12. Không sửa tay từng ca, và không loại các wheel GPU/ML. Package không cài được thì ghi lại; cặp bị ảnh hưởng gắn `ENV_INCOMPLETE` và đưa vào phần Discussion |
| 2026-12-10 | Cohort dev gồm 5 repo chọn theo hash, chỉ lấy từ các repo mà bỏ đi không làm mất CVE nào khỏi kết quả chính; nếu được thì phủ nhiều framework khác nhau (Django, Flask, FastAPI, MCP) |
| 2026-12-10 | Đổi thứ tự bước 3c cho repo 91–466 (sau khi đã phủ đủ CVE): ưu tiên repo khóa nhiều (package, phiên bản) đã có ở các repo trước (`shared_releases`), rồi số CVE, rồi các tiêu chí cũ. 90 repo đầu không đổi. Mục đích: phục vụ RQ4 và chi phí build dùng chung. Runner cài môi trường sẽ ghi thời gian cài, dung lượng tải và số package lấy từ cache cho từng repo |
| 2026-12-10 | Runner cài môi trường, phụ thuộc chưa pin: 91/466 repo không có lockfile (88 chỉ có `requirements*.txt`, 3 chỉ có `pyproject.toml`/`Pipfile`). Phần chưa pin được resolve bằng `uv pip compile --exclude-newer 2026-12-01` và repo được gắn nhãn `resolved_at_cutoff`. Package lỗi đã được pin ở bước 3c nên không đổi |
| 2026-12-10 | Runner cài môi trường, nền tảng: chỉ `linux/amd64` |
| 2026-12-10 | Runner cài môi trường, package không có wheel: lần chạy đầu không build sdist. Cặp có package lỗi, hoặc package nằm giữa app và package lỗi, không cài được thì gắn `ENV_INCOMPLETE`. Sdist thuần Python được giải nén để lấy mã nguồn cho phân tích tĩnh. Nếu số cặp `ENV_INCOMPLETE` lớn thì xét build sdist riêng cho package lỗi |
| 2026-12-10 | Chi phí build: chạy một lần theo thứ tự đã xếp với cache dùng chung, ghi số package lấy từ cache và dung lượng tải; chi phí khi không chia sẻ ước lượng từ kích thước wheel trên PyPI; một mẫu khoảng 20 repo build lại với cache trống để kiểm chứng ước lượng |
| 2026-12-10 | Review thủ công (bước 7): hai người review độc lập toàn bộ mẫu phân tầng, theo codebook dựng từ cohort dev. Nhãn trước khi thảo luận được giữ lại để tính Cohen's κ; chỗ không đồng ý được hai người thảo luận để ra nhãn cuối, và ghi lại lý do. Cỡ mẫu tính ở bước 6 |
| 2026-12-10 | Bước 4.2: cặp mà môi trường thật của repo không cài phiên bản lỗi (thường do chỉ file phụ như requirements cũ, dev, docs pin nó) gắn `NOT_INSTALLED_ON_TARGET`, giữ trong dataset, đưa vào Discussion, không tính reachable/unreachable. Trên v8: 90/1.899 cặp. Không ghi rõ phiên bản Python thì thử mọi phiên bản khoảng khai báo cho phép, chọn bản cài được nhiều cặp nhất |
| 2026-12-10 | Repo là thư viện (extension, SDK, toolkit) nằm ngoài phạm vi. Gắn cờ tự động (phát hành trên PyPI trước cutoff và trỏ về repo, hoặc tên kiểu `django-…`), hai người phân loại độc lập APPLICATION/LIBRARY theo `experiments/protocol/library-codebook.md`, giữ nhãn trước thảo luận để tính κ; LIBRARY → `OUT_OF_SCOPE_LIBRARY`. Trên v8 ước tính 108 repo bị gắn cờ |
| 2026-12-10 | Entry point thêm view Django trong `urlpatterns` (kể cả `as_view()` và router DRF) và handler MCP (loại `mcp`); ghi vào `entrypoint-policy.md` bản 2026-12-10 |
| 2026-12-10 | Bước 4.1b đổi cách phân loại: agent gắn nhãn mọi repo bị gắn cờ (`library_review/agent_labels.csv`, có ghi chú bằng chứng), sau đó một người review lại; nhãn bị đổi phải ghi lý do. Thay cho hai người phân loại độc lập. Thêm nhãn **OTHER** (chạy được nhưng không phải dịch vụ: CLI, scanner, công cụ sinh project, pipeline, tập ví dụ) → `OUT_OF_SCOPE_APP_TYPE`. Trên v8 agent gắn 45 APPLICATION, 57 LIBRARY, 6 OTHER |
| 2026-12-10 | Bước 4.3 (`step04c_install`): resolve tại cutoff chạy trong image đích, nên sdist chỉ được build metadata trong container. Repo có pin xung đột thì gắn `PINS_ONLY` và cài đúng các pin `==`. Wheel chọn theo tag cho manylinux x86_64, glibc ≤ 2.36 (image `ghcr.io/astral-sh/uv:pythonX-bookworm-slim`, ghi digest), cài với `--network none` |
| 2026-12-10 | Review nhãn thư viện trên v9: người review giữ nguyên cả 76 nhãn của agent (43 APPLICATION, 32 LIBRARY, 1 OTHER), kể cả 5 dòng ranh giới đã được nêu ra (brozzler APPLICATION, vbox-api LIBRARY, pounce LIBRARY, Flask_BestPractices APPLICATION, litestar-fullstack-inertia APPLICATION). Trước khi quyết, agent đã soát lại mã nguồn tại commit của 12 dòng nghi ngờ. Cohort v9 sau khi khóa: 376 repo (5 dev, 371 chính), 1.368 cặp, 315 CVE. Mất 30 CVE so với 3c, trong đó 15 của apache-airflow vì repo duy nhất chứa chúng chỉ là Airflow DAG và Spark, không có web server |
| 2026-12-10 | Bước 4.3 chỉ cài **lát cắt**: các bản có lỗ hổng mà môi trường cài, cộng mọi package phụ thuộc vào chúng (cạnh lấy từ `uv.lock`/`poetry.lock` hoặc ghi chú `# via` của uv). Lý do: đường gọi tới VF chỉ đi qua các package này; trên v9, lát cắt chỉ bằng 3% số package. Repo không có cạnh thì cài toàn bộ. 5 repo dev và 20 repo chọn theo hash cài toàn bộ để kiểm chứng lát cắt. Callback và import không khai báo ghi vào phần Hạn chế. Protocol đổi nên dựng **v10** (chạy lại offline từ bước 1 đến 4.2, dùng lại bảng review nhãn) |
| 2026-12-10 | Bước 4.2: thêm Python **3.14** vào `pins.python_versions` (11 repo yêu cầu 3.14 và lockfile chỉ có wheel cp314; trước đây chúng rơi về 3.12). Khoảng phiên bản chấp nhận một bản minor nếu có bản patch nào thoả (`>=3.13.2` chấp nhận 3.13). Phát hiện khi cài thử, trước mọi kết quả 4.3; vẫn dựng trong v10 |
| 2026-12-10 | Kết quả 4.3 trên v10: 376 repo, 1.314 cặp cài trên target, trong đó 69 cặp `ENV_INCOMPLETE` (25 repo). Khoảng 30 cặp do chọn Python 3.12 mặc định cho lockfile cũ (aiohttp 3.7.3 chỉ có wheel tới cp39; một repo mất 27 cặp), khoảng 35 cặp do bản lỗi chỉ phát hành sdist (django-allauth 22). Hai đổi cho **v11**, trước mọi kết quả reachability: (1) `pins.prefer_wheels`: trong các phiên bản Python khoảng khai báo cho phép, vẫn ưu tiên bản cài nhiều cặp nhất; nếu hoà thì chọn bản có wheel tương thích cho nhiều cặp nhất. Repo không lockfile cũng thử mọi phiên bản như vậy. (2) `install.build_sdists: slice`: package trong lát cắt không có wheel thì build sdist bằng `uv build --wheel` trong image đích (có mạng để tải build requirement, không có compiler C), gắn `BUILT_FROM_SDIST`; repo không có cạnh thì chỉ build bản có lỗ hổng. v11 dựng offline từ `raw/` của v10 (hard link, dùng lại kho wheel) |
| 2026-12-11 | Kết quả 4.3 trên v11: `ENV_INCOMPLETE` giảm từ 69 xuống 12 cặp (INSTALLED 285 → 307); 31 sdist build được, 30 cặp nhờ wheel tự build. Trong 12 cặp còn lại có 3 lỗi của pipeline: django-allauth 0.45.0 hỏng vì setuptools ở mốc cắt đã bỏ `convert_path`; websockets 4.0.1 build được nhưng bị loại vì thẻ `linux_x86_64`; Twisted 20.3.0 không được build vì sdist là `.tar.bz2`. Sửa cho **v12**, trước mọi kết quả reachability: nhận sdist `.tar.bz2`; wheel build trong image đích được nhận khi mang thẻ `linux_x86_64` với interpreter/ABI đích chấp nhận; `install.build_retry: era` build lại một lần với `UV_EXCLUDE_NEWER` là ngày muộn hơn giữa ngày upload sdist và ngày phát hành Python đích (`install.python_released`), mỗi lần thử giữ log riêng. lxml 4.2.6, llama-cpp-python (cần thư viện C/compiler) và yt-dlp của Linguflex (hai pin mâu thuẫn) vẫn là giới hạn đã biết. v12 dựng offline từ `raw/` của v11 (hard link) |
| 2026-12-11 | Kết quả 4.3 trên v12: `ENV_INCOMPLETE` giảm từ 12 xuống 9 cặp (1.305/1.314 cặp đủ môi trường, 99,3%; INSTALLED 308). django-allauth 0.45.0 build được ở lần thử thứ hai (Python 3.9 với mốc 2021-07-11, Python 3.12 với mốc 2023-10-02), websockets 4.0.1 được nhận với thẻ `linux_x86_64`. Twisted 20.3.0 đã được build nhưng hỏng ở cả hai lần vì `src/twisted/test/raiser.c` cần `gcc`. 9 cặp còn lại là giới hạn đã biết, đưa vào Discussion: 8 cặp cần compiler C hoặc thư viện hệ thống (twisted 5, lxml 2, llama-cpp-python 1) và 1 cặp yt-dlp của Linguflex (hai pin mâu thuẫn). Không thêm toolchain vào image, để môi trường đích vẫn là image chính thức. `pair_checks` của 4.2 giống hệt v11; cold rebuild 20/20 ok. v12 là workspace dùng cho bước 4.3 (bước 5 chạy trên v14) |
| 2026-12-11 | Bước 4.4 (`step04_profiles`) đọc thẳng kết quả 4.3, không cần file `--profiles` viết tay nữa (chế độ cũ vẫn giữ cho workspace cũ). Entry point lấy bằng `scan_project` trên mã nguồn tại commit, giữ loại `main`, `cli`, `web`, `mcp` (bỏ test); một entry point được nhận khi tên của nó định nghĩa ở đúng một file của app, còn lại ghi vào `entry_points_unresolved`. Package được kiểm tra với PyPI theo hash và thẻ wheel của đích (`target_tags`, như 4.3); wheel tự build giữ hash sdist làm origin. File của app che file cùng đường dẫn của package (như `sys.path`), file giống hệt nhau từ hai package tính một lần (namespace `__init__.py`); `_stage` của analyzer theo cùng quy tắc. Chạy thử trên bản sao v12: 373/376 repo có scope (366 `SCOPE_VERIFIED`, 4 `NO_ENTRY_POINT`, 3 `SOURCE_PATH_COLLISION` do hai package ghi khác nội dung vào cùng file: nvidia-*, dbt-*, aioquic/aioquic-mitmproxy); 22.606 entry point, 6.705 package `VERIFIED`. 3 repo lỗi đã sửa (Requires-Python không hợp lệ bị bỏ qua như pip; tên file không phải mã nguồn không cần hợp lệ; wheel có hai file chỉ khác hoa thường thành `SOURCE_NOT_PORTABLE`). Còn 1.653 entry point (103 repo) định nghĩa lồng trong hàm (app factory, hàm đăng ký MCP) chưa được nhận: chờ bước 5 xem analyzer đặt tên hàm lồng thế nào |
| 2026-12-11 | Kết quả 4.4 trên v12 (stage `profiles`, `stage_id` 473dd7b1…): cả 376 repo `ENV_CAPTURED`; `SCOPE_VERIFIED` 369, `NO_ENTRY_POINT` 4 (0xsirsaif/frappeapi, lups2000/mitmproxy-MCP, oatmeaI/pomelo, viventriglia/personal-finance-for-newbies), `SOURCE_PATH_COLLISION` 3 (lenML/Speech-AI-Forge, raw-labs/mxcp, jcifox/WAScope). 22.999 entry point (web 20.219, main 2.293, mcp 1.764, cli 453), 1.656 chưa nhận (lồng trong hàm). Package: VERIFIED 6.983, `ARTIFACT_PYTHON_MISMATCH` 2, `SOURCE_NOT_PORTABLE` 1 (autobahn); không package lỗi nào trong số đó. Cặp primary sẵn sàng cho bước 5–6: 1.268 trong 1.300 cặp đủ môi trường (290 CVE, 101 package, 355 repo); mất 23 cặp do trùng đường dẫn và 9 do không có entry point, chỉ mất 1 CVE (CVE-2024-47164, gradio, chỉ có ở Speech-AI-Forge). 321 file Python của app không parse được, ở 14 repo |
| 2026-12-11 | Kiểm tra trước bước 5 tìm ra ba lỗi, đã sửa, cần workspace **v13** cho 4.4 (`entrypoints.policy_revision` 2026-12-10 → 2026-12-11): (1) scanner bỏ tên hàm bao ngoài khi đặt tên hàm lồng (`mod.apply_verdict` thay vì `mod.create_mcp_server.apply_verdict`), nên PyCG/PyFlow không nhận và PyFlow dừng với lỗi seed. Giờ scanner và `source_metrics` đặt tên `module.outer.inner` như PyCG và PyFlow; trên v12 cách đặt tên này nhận lại khoảng 1.575/1.656 entry point chưa nhận (62 cái còn lại có nguyên nhân khác, chưa xem). (2) PyShare không phân tích hàm lồng (cả app lẫn summary package): giờ index đăng ký hàm lồng trong hàm/method làm đơn vị riêng, cùng tên `module.outer.inner`, và lời gọi tên trần tới hàm lồng của chính hàm đó hoặc hàm bao ngoài được nối cạnh; class định nghĩa trong hàm vẫn không được index. (3) Lỗi nặng của benchmark PyShare: summary package đặt tên hàm tương đối với import root (`core.vf`) còn VF mang tên đầy đủ (`lib.core.vf`) với `exact_targets=True`, nên mọi VF chỉ tới được qua hàm bên trong package đều bị bỏ sót. Engine giờ thử thêm tên có tiền tố root khi so S_i với VF; worker ghi `vf_nodes` theo tên đầy đủ. Runner đặt `PYTHONUTF8=1` cho worker (PyCG đọc file bằng encoding của locale và lỗi trên Windows). Còn chờ quyết định: bước 5 loại cả scope khi một file app không parse được (repo dev Yohaaaaan/ai-cold-caller bị loại vì một script bảo trì) |
| 2026-12-11 | Kết quả 4.4 trên **v13** (stage `profiles`, `stage_id` 73162ddc…): 4.3 giống hệt v12 (376 repo, package VERIFIED 6.983). Entry point nhận được 24.635 (v12: 22.999), chưa nhận giảm từ 1.656 còn **63** (0,26%). lups2000/mitmproxy-MCP chuyển từ `NO_ENTRY_POINT` sang `SCOPE_VERIFIED` (23 hàm MCP đăng ký trong hàm), nên còn 370 / 3 / 3. Trong 63 entry point còn lại, 62 là hàm định nghĩa trong khối `if`/`try`/`for` ở cấp module (phần lớn dưới `if __name__ == "__main__":`). Scanner thấy chúng, còn `source_metrics` và `LibraryIndex` của PyShare chỉ đọc `tree.body`. Cái còn lại thuộc FAKE0704/QuantOL: repo có cả `Scripts/` lẫn `scripts/`, và trên Windows scanner ghi đường dẫn theo thư mục kia. **Chốt giữ nguyên, không dựng v14**; đưa vào phần Hạn chế. Khi dựng workspace mới bằng hard link, ngoài `raw/` và `runner/` phải link cả `install/{envs,builds,resolve,images,cold}`, vì 4.3 lưu kết quả từng repo trong thư mục stage |
| 2026-12-11 | Bước 5 và 6 không còn loại cả scope khi có file Python không parse được (trước đây là `SOURCE_PARSE_INCOMPLETE`). File hỏng bị bỏ qua, như scanner và PyShare (`skipped_files`) vẫn làm: Python không import được nó, nên nó không nằm trên đường gọi nào. Số file hỏng của app và của từng package được ghi trong các dòng size của bước 6. VF nằm trong file hỏng thì cặp đó thành `VF_VERIFICATION_FAILED`; entry point không thể nằm trong file hỏng vì scanner bỏ qua những file này. Trên v13 quy tắc cũ loại 19 scope (18 repo chính và repo dev Yohaaaaan/ai-cold-caller), 78 cặp, 29 CVE (phần lớn của django). File hỏng gần như đều là code chết: script Python 2, fixture cố ý sai cú pháp, template cookiecutter, celery/kombu bản cũ dùng `async` làm tên biến. Hạn chế: file được parse bằng ngữ pháp Python 3.12 chứ không phải phiên bản đích (3.8/3.9 ở vài repo); PyCG/PyFlow có thể dừng nếu app import một file hỏng, khi đó ghi là lỗi của công cụ ở bước 8. Thay đổi nằm trong code bước 5/6, chưa stage nào chạy trên v13, nên không cần workspace mới |
| 2026-12-11 | Bước 4.4 trên v13 vẫn giữ **3.052 entry point (145 repo) nằm dưới các thư mục `tests`, `test`, `docs`, `examples`, `example`, `tutorials`, `benchmarks`, `benchmark`**, trái với `entrypoint-policy.md`: scanner chỉ nhận danh sách bỏ qua mặc định (venv, build, dist…). Phần lớn là route mà test tự dựng (web 2.741, main 291, cli 12, mcp 8). Đã sửa: thêm `entrypoints.exclude_dirs` vào protocol, scanner bỏ các thư mục này ở mọi độ sâu. Kích thước app vẫn đếm cả các thư mục này vì analyzer nạp toàn bộ cây app. Dự kiến 3 repo chỉ có entry point trong test sẽ thành `NO_ENTRY_POINT` (aluiziolira/rate-limit-patterns, googlecolab/colab-mcp, SE-Sustainability-OSS/ecodev-core). Khoảng 158 entry point trong file `test_*.py` hoặc thư mục `testing/` nằm ngoài danh sách của policy vẫn được giữ. Protocol đổi nên dựng **v14**: hard link `raw/`, `runner/` và `install/{envs,builds,resolve,images,cold}` từ v13, chạy lại offline bước 1 → 4.4 |
| 2026-12-11 | Kết quả 4.4 trên **v14** (stage `profiles`, `stage_id` 334a1ea4…): bước 1 → 4.3 giống hệt v13 (output và report trùng nhau). Entry point từ 24.635 còn **21.583** (web 17.474, main 1.989, mcp 1.756, cli 441), không còn entry point nào dưới thư mục bị loại; chưa nhận giảm từ 63 còn 50. `SCOPE_VERIFIED` 367, `NO_ENTRY_POINT` 6 (thêm aluiziolira/rate-limit-patterns, googlecolab/colab-mcp, SE-Sustainability-OSS/ecodev-core), `SOURCE_PATH_COLLISION` 3. Cặp primary có scope đủ và cài trên đích: 1.264 (v13: 1.272), 351 repo, 293 CVE, không mất CVE nào. Cả 5 repo dev vẫn có entry point (ai-cold-caller 238, PROCOLLAB/api 260). **v14 là workspace dùng cho bước 5** |
| 2026-12-12 | Đo thử bước 5 trên bản sao `reachability-v14-caltry` (30 phút/job, 16 GB, 484 job) cho thấy hai lỗi, nên chưa chốt ngân sách. (1) **RAM đo sai**: mọi job ra khoảng 4 MiB, vì trên Windows `sys.executable` của uv/venv là trình khởi chạy và Python thật chạy trong tiến trình con. `call_worker` giờ cộng RSS của cả cây tiến trình và kill cả cây khi quá giới hạn (job pygments đo lại: 223 MiB). (2) **PyShare chạy theo hàm mũ trên chuỗi gọi dài**: ba bộ giải lời gọi trong `_eval_types` đều tính lại receiver, nên `a.f().g()…` tốn 3^n bước. Pygments (387k node) và nltk (531k) quá 30 phút trong khi sympy (5,4M) xong, làm ngưỡng package tụt về 377k và chỉ còn 250/359 scope. Đã thêm memo cho mỗi lần đánh giá cấp cao nhất (state không đổi trong lúc đánh giá): pygments từ >1.800 s xuống 8 s; summary của requests, pyyaml, redis, sqlparse, urllib3, django giống hệt từng byte với `PYTHONHASHSEED=0`. Mã PyShare đổi nên phải đo lại bước 5 trên một bản sao mới; số đo của `caltry` không dùng được |
| 2026-12-12 | Đo lại bước 5 trên `caltry` sau hai bản sửa (số đo hợp lệ). Ở mọi mức từ 600 s và 12 GB trở lên, ngưỡng là app 404.300, package 3.102.432, environment 10.461.712 và còn 333/359 scope, 1.047/1.099 cặp, 247/264 CVE. Đề xuất 900 s và 12 GB, chưa seal vào v14. Rà soát protocol: **chưa có benchmark cuối cùng**. Hiện mới có tập ứng viên (scope, cặp). Benchmark là các query có nhãn, cần bước 6 (VF binding cho 687 phiên bản của 247 cặp CVE–package; 247/247 có VF ứng viên) và bước 7 (hai người review độc lập). Còn mở: (a) tham số analyzer PROVISIONAL (`max_depth`, `pyflow_iterations`, `pycg_iterations`) chưa có code đo bão hòa, và vì chúng nằm trong protocol nên phải chốt trước khi seal bước 5; (b) `query_limit`/`repo_limit` = 97 PROVISIONAL, chờ pilot (D3); (c) bước 4.5 SCA chưa có code; (d) so sánh lát cắt với môi trường FULL trên 20 repo mẫu chưa có ở bước 8; (e) các tham số discovery PROVISIONAL đã dùng để khóa cohort, cần ghi lý do hoặc phân tích độ nhạy trong bài |
| 2026-12-12 | **Nguyên tắc lọc chốt lại**: chỉ loại cặp khi câu hỏi bản chất không trả lời được (không có VF trong bản đã cài, package lỗi không cài trên target, không có entry point) hoặc nằm ngoài định nghĩa quần thể. Giới hạn vận hành (scope lớn, công cụ quá giờ/RAM, build lỗi) được giữ và gắn nhãn. Vì vậy ngưỡng kích thước của bước 5 thành nhãn: khối `queries.size_caps: label` trong protocol; bước 6 gắn `size_class` (`WITHIN_CALIBRATION`, `OVER_CALIBRATION`, `UNCALIBRATED`) cho scope và query, không còn `SIZE_OUT_OF_SCOPE`. Workspace tới v14 giữ quy tắc cũ. Đính chính số cặp: tính cả `PINNED_FOR_RESOLUTION`, tập chính có 359 scope, 1.264 cặp, 293 CVE; trong ngưỡng thử có 333 scope, 1.195 cặp, 273 CVE, nên quy tắc mới giữ thêm 26 scope, 69 cặp, 20 CVE. Protocol đổi nên dựng **v15**: hard link `raw/`, `runner/` và `install/{envs,builds,resolve,images,cold}` từ v14, chạy lại offline bước 1 → 4.4. Bước 5 trên v15 vẫn chờ chốt tham số analyzer (đo PyFlow, PyCG) |

## 5. Việc tiếp theo

1. **`step04_screen` đã viết lại (2026-12-10)**: đọc đầu ra bước 3c, tải mã nguồn tại `head_before_cutoff`, tìm entry point web/MCP, gắn nhãn `mcp_server` và `transport`, chọn cohort dev, có chế độ `--probe N`. README mục Step 4 đã viết lại. Protocol đổi khối `screen`, nên bước 4 chạy trong workspace **v9**. Việc còn lại: tạo v9 và chạy lại bước 1 → 3c offline. Cài môi trường (runner Docker cho `step04_profiles`) là phần việc riêng, chưa viết.
2. Chạy thử 10 repo đầu; báo dung lượng và thời gian mỗi repo, cùng ước tính tổng, **trước** khi chạy thật.
3. Chạy cả 466 repo theo thứ tự tham lam.
4. **Viết runner cài môi trường (bước 4b)** theo các quyết định ngày 2026-12-10 ở mục 4: chuyển mọi loại lockfile thành danh sách pin chung, resolve phần chưa pin tại cutoff, cài trong Docker `linux/amd64` bằng wheel, ghi chi phí và cache cho từng repo, rồi xuất bằng chứng tự động cho `step04_profiles`. Ở bước 5, kiểm tra trên repo dev rằng analyzer dựng được đường gọi đi qua package trung gian.
5. So sánh SCA (osv-scanner, pip-audit; Semgrep/Snyk nếu truy cập được): bước mới sau khi cài môi trường, chưa có code.
6. Bước 5 hiệu chỉnh giới hạn chạy (`step05_calibrate`) → bước 6 tạo truy vấn (`step06_queries`) → bước 7 review thủ công (`step07_reviews`) → bước 8 đánh giá (`step08_evaluate`).

**Còn chờ quyết định:** xem [PROTOCOL_STEP4_ONWARD.md](PROTOCOL_STEP4_ONWARD.md) mục 9 (D1 loại repo là thư viện, D2 mở rộng entry point, D3 cỡ mẫu bước 6).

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
| [PROTOCOL_STEP4_ONWARD.md](PROTOCOL_STEP4_ONWARD.md) | **Protocol bước 4–8 hiện hành** (định nghĩa lại 10/12), kèm các điểm còn chờ quyết định |
| [PROTOCOL_REVISION_PROPOSAL.md](PROTOCOL_REVISION_PROPOSAL.md) | Bản nháp đề xuất ban đầu (09/12), các bước 4–8 (đã được PROTOCOL_STEP4_ONWARD thay) |
| `step03a_search.py`, `step03b_repos.py`, `step03b_sbom.py`, `step03c_lockfiles.py` | Bước 3 hiện hành |
| `step04_screen.py` … `step08_evaluate.py` | Bước 4–8; bước 4 cần sửa |
| `step09_lookup.py` | Tra cứu và `--verify` |
| `tests/unit/test_cve_reachability_pipeline.py` | 35 test của pipeline |
