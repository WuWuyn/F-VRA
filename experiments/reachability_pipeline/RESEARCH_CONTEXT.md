# Bối cảnh nghiên cứu benchmark reachability của PyShare

Tài liệu gom các quyết định và bằng chứng từ quá trình thiết kế benchmark, từ snapshot CVE đến cách chọn downstream và đánh giá reachability. Các số liệu khảo sát dùng để cân nhắc phương pháp thu thập. Protocol Step 2 theo dependency ở phần dưới đang được duyệt.

## 1. Mục tiêu và đơn vị phân tích

- **Exposure** là bằng chứng một profile của repo cài đúng artifact PyPI thuộc tập bị ảnh hưởng của CVE. Khóa ghép là `(CVE, distribution, version, artifact_sha256)`, gắn với commit, lockfile và môi trường cụ thể.
- **Structural reachability** là bằng chứng có đường gọi từ entry point đã khóa tới ít nhất một vulnerable function (VF) được xác minh trên đúng artifact. Điều kiện kích hoạt lỗi nằm ngoài phạm vi nhãn structural.
- **Đối chiếu SCA** dùng cùng snapshot advisory, tập repo, profile và định danh cảnh báo. Báo tỷ lệ cảnh báo có đường tới VF, số ca có bằng chứng `UNREACHABLE_IN_SCOPE` và số ca `UNKNOWN`. Khi đánh giá một quy tắc hạ ưu tiên, ghi riêng số ca tham chiếu `REACHABLE` mà quy tắc sẽ bỏ. So sánh với scanner cụ thể cần phiên bản scanner, database snapshot và kết quả gốc.
- **Hiệu năng và reuse** so PyShare, PyFlow và PyCG trên cùng source app, dependency, entry point, VF và ngân sách. Đo độ phủ cùng thời gian và RAM. Thí nghiệm reuse kiểm tra artifact tương thích giữa nhiều repo và số lần thực sự đọc hoặc dựng summary.

Mốc thảo luận ban đầu là 430 dòng đã ghép và ý tưởng pilot 40 query. Hướng thiết kế sau đó chuyển sang dựng danh mục có thể tái lập từ snapshot CVE/PyPI và bằng chứng của từng downstream. Phạm vi downstream đang hướng tới ứng dụng web hoặc HTTP API có chức năng thực tế. CLI-only, thư viện, template và demo cần được nhận diện ở khâu sàng dựa trên source và profile.

### Vì sao PyShare cần giữ đủ đích gọi

Usage Index ghi các symbol ngoài mà ứng dụng gọi. Với một API đã gọi, `S_i` mô tả đích đi tới trong phạm vi thư viện và `S_o` mô tả các symbol ngoài có thể được gọi tiếp. Engine nối các summary theo import root và tìm đường qua chuỗi thư viện. Với `obj.read()` có nhiều kiểu receiver, có thể đồng thời có một đích internal và một đích external. Mất cạnh external có thể làm mất đường duy nhất tới VF. Sửa lỗi này nằm trong lịch sử commit `f80dd740`. [Engine reachability](../../src/pyshare/reachability/engine.py)

## 2. Snapshot hiện có và tình trạng workspace

- Workspace chính là `artifacts/pipeline_runs/reachability/`. Seed là `data/pyshare_cve_vf_benchmark.jsonl`. Cutoff CVE và PyPI là **`2026-12-01T00:00:00Z`**, tức 07:00 ngày 01/12/2026 theo giờ Việt Nam. Seed lấy mẫu là **`pyshare-reachability-v1`**.
- CVE List V5 được khóa tại `cb2a395e06599a302b0e577d6916e470578cf2f8`. GitHub Reviewed Advisories được khóa tại `83a1ca29507ef72e55ee5737b30ee5e177e02229`. PyPI Simple Index có byte gốc và receipt theo từng distribution. [Manifest Step 1](../../artifacts/pipeline_runs/reachability/cves/manifest.json)
- Trong lần rà soát này, HEAD local của nhánh `experiment` là `b85cc74c`. Thư mục pipeline, change OpenSpec và test tích hợp vẫn nằm trong working tree. Runner của snapshot ghi Python **3.13.15**, requirements có hash và checkout ở trạng thái dirty. Khi tái lập cần lưu đúng byte mã pipeline cùng runner pins. [Runner](../../artifacts/pipeline_runs/reachability/runner/toolchain.json)

| Số liệu Step 1 | Giá trị |
|---|---:|
| Dòng seed đầu vào | 1.699 |
| Cặp CVE và distribution sau lọc CVE | 1.629 |
| Cặp có reviewed advisory PyPI | 1.605 |
| Distribution từ các cặp có claim | 370 |
| Distribution có ít nhất một file khớp dải ảnh hưởng | 367 |
| Cặp CVE và distribution có ít nhất một file khớp | 1.510 |
| Bộ ba CVE, distribution và version có file khớp | 175.001 |
| Dòng file PyPI bị ảnh hưởng, tính cả các file khác nhau của cùng version | 557.399 |

`binwalk`, `cinder` và `galaxy-app` có claim trong roster nhưng thiếu dòng file khớp trong snapshot. Dữ liệu giữ các ca này để audit. Có 24 distribution mang nhiều URL upstream gợi ý từ seed. Repo đổi tên hoặc có alias cần được quy về ID trước khi loại trường hợp tự khớp. [Báo cáo Step 1](../../artifacts/pipeline_runs/reachability/cves/collection-summary.json) · [CVE scope](../../artifacts/pipeline_runs/reachability/cves/cve_scope.jsonl) · [Gợi ý VF và upstream](../../artifacts/pipeline_runs/reachability/cves/vf_candidates.jsonl)

PyPI là nguồn distribution và artifact dùng để ghép advisory. pip, uv và Poetry đều có thể cung cấp bằng chứng của cùng artifact. Tên import cần đối chiếu với wheel khi dùng cho phân tích source, ví dụ distribution `pillow` cung cấp import `PIL`. Bằng chứng downstream nằm ở dependency tại đúng commit và profile, nên có thể ghép CVE từ advisory ngay cả khi dự án chưa nhắc tới mã CVE. [Tên distribution và import](https://packaging.python.org/en/latest/discussions/distribution-package-vs-import-package/)

**Trạng thái dữ liệu chính.** `cves/manifest.json` đã có. Discovery theo keyword cũ có **194 receipt** và chưa có manifest hoàn tất. Discovery có bộ lọc có **0 receipt**. Profile, cohort downstream, query, review và run benchmark chính chưa có manifest trong workspace này. Lần triển khai kết nối EDA với cohort chính đã qua 13 test pipeline trên fixture offline.

Một pilot riêng ngày 07/12/2026 khóa 5 cặp CVE và distribution, thu 3.095 dòng file PyPI bị ảnh hưởng. Sàng thử theo OpenDigger giữ một repo trong 15 ứng viên kiểm tra. Hai đầu vào CVE và activity của pilot được thu độc lập. Pilot đo khả năng lấy và replay bằng chứng, nên các số này ở trước bước ghép exposure. Luồng activity hiện là phương án đối chiếu hoặc replay lịch sử. [Pilot Step 1–2](../../artifacts/pipeline_runs/cve-downstream-live-pilot-2026-12-07/README.md)

## 3. Pipeline đang có trong code

| Bước | Xử lý hiện tại và đầu ra |
|---|---|
| **1 · CVE và PyPI** | `run_collection.ps1 -Step 1` gọi collector. Kiểm CVE công bố, alias CVE/GHSA, reviewed advisory PyPI, cutoff và dải version. Ghi `cve_scope.jsonl`, `affected_releases.jsonl`, `vf_candidates.jsonl`, audit và manifest. [Collector CVE](step01_cves.py) |
| **2a · Discovery** | `run_downstream_eda.ps1 -DiscoveryOnly` tạo truy vấn GitHub Repository Search từ tên package. Lưu raw pages, gộp theo `repo_id` và giữ mọi package keyword đã khớp. Đầu ra là `downstream-eda-filtered/discovery/` với danh sách repo, audit truy vấn và báo cáo. [Discovery và EDA](step02_eda.py) |
| **2b · Sàng EDA** | Duyệt tối đa **300 repo** đã gộp theo hash từ seed và repo ID. Xác minh metadata, default-branch SHA, tree SHA, độ mới của commit, file Python và sự hiện diện của manifest. Báo cáo ghi phân bố kích thước và ước lượng ngân sách theo cận dưới Wilson, với mục tiêu cấu hình 97 repo và trần đề xuất 2.500 lượt sàng. Trạng thái `ELIGIBLE_PROJECT` hiện phản ánh điều kiện cấu trúc repo. |
| **3 · Khóa cohort** | Nhập quota chính và development sau EDA. Chọn theo seed, nhóm development lấy từ các repo còn lại. `downstream/selection_plan.json` khóa seed, quota, repo ID, commit SHA, tree SHA và manifest đầu vào. Source archive lấy theo SHA. Manifest khai báo `primary_cohort = github_search_eda`. [Chọn cohort](step03_cohort.py) |
| **4 · Xác minh môi trường** | Nhận profile đã dựng, lệnh chạy, entry point, active lock, inventory và wheel. Đối chiếu lock tại SHA với inventory theo tên, version và hash. Có thể dùng uv, Poetry hoặc pip để chuẩn bị bằng chứng. Ghi profile, active lock và lý do thiếu bằng chứng. [Chuẩn hóa runtime](capture_runtime.py) · [Xác minh profile](step04_profiles.py) |
| **5 · Hiệu chuẩn** | Dùng cohort development tách biệt để đo AST, thời gian và RAM cho app, từng package và toàn môi trường. Ghi giới hạn và trial. [Hiệu chuẩn](step05_calibrate.py) |
| **6 · Exposure, VF và query** | Ghép inventory với artifact bị ảnh hưởng, ghi `LOCK_MATCH` cho ca có lock khớp và thiếu profile đã xác minh, bind VF trên wheel đúng phiên bản. Lấy mẫu query đủ điều kiện từ cohort chính, với trần cấu hình **97 query**. Phân tầng theo direct/transitive/unknown và một/nhiều VF. Xuất hàng đợi review và workload reuse. [Tạo query](step06_queries.py) |
| **7 · Nhãn tham chiếu** | Hai reviewer xác minh độc lập. Nhãn là `REACHABLE`, `UNREACHABLE_IN_SCOPE` hoặc `UNKNOWN`. Có thể dùng người thứ ba để phân xử. Ca unreachable cần bao phủ tất cả VF đã bind và biên lời gọi trong scope. [Review](step07_reviews.py) |
| **8 · Đánh giá** | Chạy analyzer với source và VF đã khóa, ghi kết quả, độ phủ, thời gian, RAM và cache. PyShare có các policy fresh, project-local, eager-shared và progressive-shared. Ca thiếu đường gọi, frontier chưa giải được, timeout hoặc thiếu VF được ghi `UNKNOWN` kèm lý do. [Đánh giá](step08_evaluate.py) |
| **9 · Tra cứu** | Tra bằng CVE, package/version, repo hay query ID. `--verify` kiểm chuỗi hash từ manifest. [Tra cứu](step09_lookup.py) |

Luồng đối chiếu riêng đã có phần ghép `(distribution, version)` khi nhận export deps.dev. Entry point đối chiếu yêu cầu branch head đã khóa từ activity. Phần này là ứng viên để tái sử dụng logic ghép version cho Step 2 chính. [Mã đối chiếu deps.dev](step03_comparison.py#L177)

### Chi tiết cần nhớ khi đọc kết quả hiện tại

- Discovery đang dùng bốn dấu hiệu README là `pip install <package>`, `uv add <package>`, `poetry add <package>` và link dự án PyPI. Qualifier hiện dùng là `language:Python is:public archived:false pushed:>=2026-11-24`. Dải tạo repo bắt đầu từ năm 1970, với cận trên kế thừa từ lượt cũ là `2026-12-07T04:01:15Z`. Mốc 1970 phục vụ chia dải truy vấn. Cửa sổ GitHub hiện lệch cutoff của snapshot CVE.
- `package_keywords` ghi nhận README khớp từ khóa. Kiểm tra version và source dependency trong manifest chưa nằm trong tuyến Discovery hiện tại. `template:false`, phân loại web app và loại CLI-only vẫn là các điều chỉnh đang bàn.
- **Điểm cần duyệt ở exposure.** Step 4 gắn metadata `artifact` trước kiểm tra Python/platform. Điều kiện ghi `EXPOSURE_CONFIRMED` ở Step 6 dựa trên khóa bốn trường và sự hiện diện của `artifact`. Do đó dòng `ARTIFACT_PYTHON_MISMATCH` hoặc `ARTIFACT_PLATFORM_MISMATCH` vẫn có thể được tính exposure, dù thiếu wheel đủ điều kiện để tạo query sẵn sàng review. Cần chốt cách tính các ca này trước khi dùng số exposure làm mẫu số. [Điều kiện xác minh artifact](step04_profiles.py#L308) · [Điều kiện ghép exposure](step06_queries.py#L348)

## 4. Khảo sát nguồn tìm downstream

Khảo sát ngày 07/12/2026 kiểm tra kết quả README cho năm package, một nhóm truy vấn REST Code Search theo file, và 4 repo công khai có SHA được pin riêng cho lần thử. Đây là các quan sát nhỏ về chất lượng bằng chứng và chi phí. Phản hồi của đợt khảo sát tách khỏi receipt của workspace benchmark.

| Package | Repo khớp README trong cửa sổ cũ | Ví dụ số file từ Code Search | Kiểm file mẫu |
|---|---:|---:|---|
| `aim` | 2 | 11.440 `pyproject.toml` | Một file khớp chuỗi ngoài trường dependency được parse. Một file khai báo trong nhóm hoặc extra. |
| `h11` | 0 | 51.584 `poetry.lock` | Hai file đầu đều có entry trong lock. |
| `django` | 1.319 | 392.192 `requirements.txt` | Hai file đầu có khai báo đọc được bằng parser. |
| `pyyaml` | 1.381 | 198.912 `pyproject.toml` | Hai file đầu có khai báo dependency. |
| `requests` | 3.861 | 1.966.080 `requirements.txt` | Hai file đầu có khai báo đọc được bằng parser. |

Hai cột đếm khác đơn vị và phạm vi. Repo README được lọc theo cửa sổ protocol cũ. File Code Search tới từ chỉ mục rộng hơn. Trong một probe trước đó, truy vấn README bằng từ `aim` đứng riêng báo 22.348 repo trong cùng cửa sổ. Cụm cài đặt hoặc link PyPI thu gọn tập đó còn 2. Ca `h11` cho thấy lockfile có thể cung cấp bằng chứng bắc cầu mà README bỏ sót. Kết quả text match cần được parse và kiểm nhóm dependency. `is:public` cho ra 0 kết quả khi thêm vào hai truy vấn REST Code Search kiểm chứng. Kiểm trạng thái public bằng metadata repo và dùng cú pháp API phù hợp. GitHub ghi trần 1.000 kết quả mỗi search, cùng rate limit 10 lượt/phút cho REST Code Search. Với 370 tên và bốn loại file, chỉ riêng trang đầu đã có 1.480 truy vấn. [REST Search](https://docs.github.com/en/rest/search/search#search-code) · [Cú pháp Code Search API](https://docs.github.com/en/search-github/searching-on-github/searching-code)

Khảo sát theo topic trong cửa sổ cũ, thêm `template:false`, báo 15.090 repo cho `fastapi` và 2.153 cho `django` trước gộp trùng. Đọc 7 manifest hoặc lockfile trên 4 repo đã pin SHA cho 7, 14, 2 và 2 tên package thuộc roster CVE tương ứng từng repo. Mẫu này cho thấy có thể ghép nhiều package trong một lần đọc file. Việc dựa toàn bộ vào topic vẫn tạo ra tập repo lớn và giới hạn độ phủ ở các repo được gắn nhãn.

`deps.dev GetDependents` trả số lượng package phụ thuộc. Bảng BigQuery `Dependents` cung cấp quan hệ theo version và độ sâu để export theo snapshot. `ecosyste.ms` trả được trang thử cho `django`, còn hai lượt với `h11` và `aim` timeout. Chưa có export BigQuery cho mẫu benchmark chính. [Bảng Dependents](https://docs.deps.dev/bigquery/v1/#dependents) · [API GetDependents](https://docs.deps.dev/api/v3alpha/#getdependents) · [API ecosyste.ms](https://repos.ecosyste.ms/docs/index.html)

## 5. Protocol Step 2 đang duyệt

### Chọn CVE và xác định scope

Đề xuất pilot **12 cặp CVE và distribution**, ba ca cho mỗi nhóm framework web/routing, HTTP/giao thức, template/parsing/serialization và ORM/driver dữ liệu. Cặp đủ điều kiện có CVE công bố trước cutoff, reviewed advisory PyPI có dải xử lý được, ít nhất một file bị ảnh hưởng có hash, và tham chiếu upstream để review VF. Khóa bảng phân loại package và bằng chứng. Mỗi CVE và mỗi distribution có tối đa một suất trong mẫu đầu.

Chia mỗi nhóm thành ba phần theo thứ tự ngày công bố, dùng thứ tự `SHA256(UTF-8("pyshare-reachability-v1|step2-cve|<CVE>|<distribution>"))` để lấy một ca từ mỗi phần. Nếu phần hết ca vì trùng, dùng ứng viên còn lại cùng nhóm theo hash. Ghi số thiếu nếu nhóm chưa đủ ba. Giữ CVE đã chọn trong báo cáo kể cả khi tìm được 0 downstream. Khóa mẫu trước khi xem kết quả analyzer. Báo cáo giữ cả ca thành công và phần mẫu thiếu kết quả.

Quota ba ca framework là đề xuất để tạo đa dạng. Kích thước và khả năng phân tích cần được kiểm trên **release artifact cụ thể**. Đây là điểm đang xem lại trước khi khóa mẫu chính. Nếu dùng nhóm stress cho framework lớn, đăng ký phạm vi và báo độ phủ riêng.

### Tìm downstream theo package và version với chi phí tăng dần

1. **Tạo bảng tra cứu** gồm các `(distribution, version)` duy nhất từ các file bị ảnh hưởng của mẫu CVE. Giữ mọi CVE liên kết. Phiên bản so theo chuẩn Python packaging và tên distribution được chuẩn hóa. [Chuẩn hóa tên package](https://packaging.python.org/en/latest/specifications/name-normalization/)
2. **Tra chỉ mục ngược theo lô.** Nguồn ưu tiên là `bigquery-public-data.deps_dev_v1.Dependents`. Khóa một `SnapshotAt` gần nhất trước cutoff trong dữ liệu PyPI có sẵn. Ghép `Name` và `Version` với bảng tra cứu, giữ `Dependent.Name`, `Dependent.Version`, `MinimumDepth` và provenance ánh xạ release sang repo nguồn. Quan hệ từ chỉ mục là bằng chứng ứng viên.
3. **Dò bổ sung với GitHub trên các CVE còn thiếu ứng viên.** Dùng tên distribution trong `pyproject.toml`, `requirements.txt`, `uv.lock` và `poetry.lock` qua cú pháp `"<package>" in:file filename:<filename>`. Nguồn này bổ sung repo có manifest nhưng chưa publish lên PyPI. Giữ exact queries, pages, giới hạn và lý do dừng. README hỗ trợ xác minh loại ứng dụng và cách chạy về sau.
4. **Gộp qua repo ID rồi khóa source.** Chuẩn hóa URL để hạn chế truy vấn lặp, đối chiếu ID khi có redirect hoặc rename. Giữ tất cả liên kết từ CVE, package, version, source và file bằng chứng. Tại SHA đã chọn, đọc tree và lấy blob manifest/lockfile cần thiết. Cache theo `(repo_id, commit_sha)` và hash blob. Một repo liên quan nhiều CVE chỉ cần đọc cùng snapshot một lần.
5. **Sàng bằng chứng trước chi phí tải cao.** Version cụ thể trong lock được ghép trực tiếp với tập release bị ảnh hưởng. Ràng buộc version giao với dải ảnh hưởng vẫn là ứng viên. Tải source archive cho các repo qua sàng có profile phù hợp và trong ngân sách. Với cây bị cắt hoặc archive nặng, lưu mức độ phủ và chi phí trước khi mở rộng lấy source. Inventory đã cài xác nhận hash artifact ở Step 4–6.

### Khóa thời gian, gộp trùng và license

- **Thời điểm quan sát** dùng chung cutoff của snapshot Step 1. Repo và revision phải có bằng chứng tồn tại trước cutoff. Ưu tiên ref hoặc head có bằng chứng lịch sử. Khi chỉ còn lịch sử hiện tại, lưu SHA đầu của default branch đã quan sát và đi ngược first parent tới commit đầu tiên có committer date trước cutoff. Ghi trạng thái khôi phục từ lịch sử và nguồn chứng cứ. Tuổi repo không dự đoán dependency ở commit đó. Điều kiện push gần đây của collector cũ cần xem lại cùng quy tắc chọn revision. [API lịch sử commit](https://docs.github.com/en/rest/commits/commits#list-commits)
- **Đơn vị gộp** ở danh mục snapshot là `(repo_id, commit_sha)`. Bảng bằng chứng còn giữ từng CVE, distribution, version, nguồn, manifest path và hash. Ca thiếu SHA, tree, lock hoặc bằng chứng version có lý do trong audit. Scope web app/API được kiểm bằng entry point, profile và route/handler tại SHA. Loại CLI-only, SDK, template/scaffold và tutorial/demo ở sàng scope.
- **License** lưu tại SHA cùng mã SPDX nếu nhận diện được, đường dẫn và hash tệp bằng chứng, hoặc trạng thái thiếu/chưa xác định. Chính sách phát hành được đề xuất là chia sẻ URL, SHA, nhãn và manifest tái lập. Source archive và trích đoạn chỉ được đưa vào bundle khi quyền tái phân phối đã được xác minh. Giữ repo và lý do thiếu bằng chứng license trong audit. [GitHub về cấp phép repo](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/licensing-a-repository)

### Giới hạn crawl và khả năng xây call graph

- **Duyệt luân phiên qua các CVE**, ưu tiên lock có version cụ thể, tiếp đến manifest có ràng buộc. Dùng seed để xếp ca cùng mức bằng chứng. Đặt trước mục tiêu ca và ngân sách request, thời gian, byte tải. Ví dụ pilot vận hành có thể đặt hai repo có bằng chứng version cho mỗi CVE, ưu tiên có cả trực tiếp và bắc cầu khi có bằng chứng. Quota cohort chính được quyết định sau báo cáo.
- **Đo kích thước theo artifact và profile.** Kiểm số file Python, byte source và AST theo hash của artifact thực tế. Tính app và toàn dependency closure của profile. Chọn ngưỡng thời gian và RAM từ cohort development trước khi xem kết quả reachability. App nhỏ vẫn có thể có closure lớn.
- **Báo đủ các lớp thất bại.** Tách source hoặc lock thiếu, môi trường chưa xác minh, ngoài giới hạn phân tích, graph thiếu VF và lời gọi unresolved. Đếm ứng viên mỗi nguồn, số repo duy nhất, số SHA khóa được, số lock khớp, số profile xác minh, số ca đủ scope graph và lý do dừng. Các ca vượt ngưỡng vẫn có chỗ trong báo cáo exposure và coverage.

## 6. Smoke test analyzer và ý nghĩa của tốc độ

Các lượt smoke source-only ngày 06/12 dùng ba ca đã khóa, gồm Starlette/FastAPI, Uvicorn/h11 và SQLAlchemy/PyMySQL. Thời gian ở lượt đầu gồm startup, import tool, dựng và truy vấn graph. Source đã được staging trước đó. Root discovery và mức bao phủ graph của các công cụ có khác biệt.

| Ca | Quan sát từ timing và graph |
|---|---|
| Starlette/FastAPI | Lượt đầu PyShare khoảng 3,97 giây, PyFlow 32,06 giây và PyCG timeout. Adapter PyCG với scope file đã khóa và giới hạn mới ghi khoảng 7,55 giây, có VF node và thiếu cạnh vào VF. |
| Uvicorn/h11 | Lượt đầu PyCG khoảng 1,23 giây và thiếu VF trong output. Khi đưa đầy đủ app và hai dependency roots vào adapter giới hạn, median khoảng 4,06 giây và có VF node, vẫn thiếu cạnh vào VF. |
| SQLAlchemy/PyMySQL | Lượt đầu PyCG khoảng 1,19 giây và thiếu VF trong output. Lượt seed scope đầy đủ gặp lỗi ở một adapter và timeout ở phép thử khác. PyShare và PyFlow cũng timeout ở lượt đầu. |

Các cấu hình này là chẩn đoán phạm vi và khả năng hội tụ. Khi báo hiệu năng benchmark, cần so chung scope, entry point, VF, budget và chính sách cache, đồng thời công bố VF presence và coverage đi cùng thời gian. [Timing lượt đầu](../../artifacts/pipeline_runs/source-only-smoke-2026-12-06/timings-final.json) · [PyCG scope đã khóa](../../artifacts/pipeline_runs/source-only-smoke-2026-12-06/timings-pycg-full-bounded.json) · [Probe import scope](../../artifacts/pipeline_runs/source-only-smoke-2026-12-06/timings-pycg-full-import-scope.json)

## 7. Nghiên cứu tham chiếu

| Nguồn | Điều cần đối chiếu khi research |
|---|---|
| **Bloat beneath Python’s Scales, FSE 2024** | Chọn danh mục GitHub từ Alfadel, rồi resolve dependency và dựng graph. Các mốc 2.224 → 2.215 → 1.644 → 1.302 phân biệt input, tải được, resolve được và dựng graph được. Phân tích CVE báo 816 cặp dự án và release, 26 có đường gọi tới vị trí lỗi và 62 chưa xác định. Dùng đơn vị cặp và độ phủ khi đối chiếu SCA. [Bloat, §2.2 và RQ2](https://dimitro.gr/assets/papers/DSSM24.pdf) |
| **Alfadel et al., EMSE 2023** | Nguồn danh mục 2.224 dự án GitHub Python dùng PyPI mà Bloat sử dụng lại. Xem tiêu chí chọn repo, đơn vị cảnh báo package/version và khác biệt với một cohort CVE-first. [Alfadel](https://das.encs.concordia.ca/pdf/Alfadel_EMSE2023.pdf) |
| **PyReach, APSEC 2025** | Chọn 15 CVE Python và 45 client projects. Dùng làm tham chiếu cho quy mô một tập CVE có chủ đích. Phần thảo luận trước ghi nhận số ca ở ma trận và số client cần đối chiếu lại với §IV trước khi so precision hoặc recall từng ca. [PyReach](https://ieeexplore.ieee.org/abstract/document/11396609) |
| **Wu et al., ICSE 2023 và VPSS, ASE 2025** | Wu hình thành 44.450 bộ ba CVE, upstream và downstream trong Maven. VPSS lấy mẫu 100 CVE, bổ sung version và lọc qua dependency, import, call graph. Các số giảm qua từng lớp là số ứng viên qua lọc. Tham chiếu cho CVE-first, ghép đúng version và báo funnel. [Wu](https://mingwen-cs.github.io/paper/ICSE-Ecosystem-Checked.pdf) · [VPSS](https://profile.wohin.me/static/papers/ase25.pdf) |
| **Out of Sight, Out of Mind?** | Phân tích các revision trong một cửa sổ commit cố định. Tham chiếu để phân biệt thời điểm quan sát dependency với ngày thu thập API và mức hoạt động gần đây. [Mô tả phương pháp](https://conf.researchr.org/details/icse-2022/icse-2022-journal-first-papers/34/Out-of-Sight-Out-of-Mind-How-Vulnerable-Dependencies-Affect-Open-Source-Projects) |
| **PyVul và VFFinder** | PyVul cho thấy giá trị của làm sạch nhãn hàm phía upstream. VFFinder cho thấy sai số xác định VF có thể thay đổi số cảnh báo downstream. Cần giữ VF đã xác minh theo release và ghi phần thiếu nhãn. [PyVul](https://arxiv.org/html/2509.04260v1) · [VFFinder](https://doi.org/10.1145/3691620.3695013) |
| **JAM và ReachCheck** | JAM là ví dụ đối chiếu cảnh báo trên cùng mẫu và kiểm TP/FP độc lập. ReachCheck là tham chiếu cho cách đo lợi ích của tóm tắt đường đi và ghép theo nhu cầu. Đọc kỹ mẫu số và phạm vi công cụ trước khi đối chiếu số liệu. [JAM](https://cs.au.dk/~amoeller/papers/jam/paper.pdf) · [ReachCheck](https://chengpeng-wang.github.io/publications/TOSEM2025.pdf) |

## 8. Những quyết định còn cần duyệt

1. **Câu hỏi và mẫu CVE.** Chốt pilot 12 ca, nhóm chức năng và cách báo ca không có ứng viên. Nếu cần phần stress framework, khóa tiêu chí kích thước và vai trò của nó trong báo cáo.
2. **Nguồn và chi phí.** Xác định export deps.dev trước cutoff có thể lấy được, phạm vi GitHub bổ sung, budget request và byte tải. Dùng báo cáo sau gộp trùng để đặt số repo sàng và quota cohort.
3. **Bằng chứng lịch sử.** Chốt cách nhận revision quan sát được tại mốc dữ liệu và revision khôi phục từ lịch sử. Giữ mốc cutoff, ref, commit, tree và hash input trong manifest.
4. **Định nghĩa confirm.** Chốt tiêu chí cho active lock, inventory, tương thích Python/platform, VF release binding và vị trí của các ca mismatch trong mẫu số SCA.
5. **Phát hành và tái lập.** Chốt phạm vi chia sẻ metadata, source và lockfile theo giấy phép. Lưu danh sách CVE đã lấy mẫu, seed, quy tắc xếp hạng, truy vấn hoặc snapshot nguồn, receipts, lý do loại và histogram độ phủ. Lưu cả mã nguồn pipeline và tool versions để replay.

Các entry point, cách replay và định dạng evidence của code hiện tại nằm trong [README của pipeline](README.md). Yêu cầu đã ghi cho luồng hiện hành nằm trong [OpenSpec](../../openspec/changes/build-cve-reachability-pipeline/specs/research/cve-reachability-pipeline/spec.md). Tài liệu này ghi lại bối cảnh và đề xuất. Lượt tổng hợp chỉ đọc tệp và artifact hiện có.
