# Dataset v16: mô tả từng bước theo từng file chạy

Mỗi mục ứng với một file trong `experiments/reachability_pipeline/`, theo đúng thứ tự chạy. Mỗi file có: việc nó làm, **bảng loại**, **thống kê mô tả dữ liệu ngay sau bước đó** và nhận xét.

Mốc quan sát: 00:00 UTC ngày 01/12/2026. Protocol được khóa vào workspace từ bước 1; các bước sau đọc lại bản đó. Mọi số do `describe_steps.py` đếm từ dữ liệu của workspace `reachability-v16`, trừ bước 5 (chạy thử trên v14) và quyết định về hàm lỗi (hồ sơ dựng ở v15, dùng lại cho v16).

> **Hàm lỗi và nhãn do agent review. Chưa có người duyệt từng nhãn.**

Cách đọc bảng phân bố: **trung vị** là giá trị đứng giữa; **95%** nghĩa là 95% số mẫu không vượt quá giá trị đó. "Cặp" là một CVE đi với một repo.

## Bản đồ các file

Bước 3a và 3b đếm CVE của những thư viện còn ít nhất một repo; phiên bản lỗi chưa được kiểm ở đó.

| File | Cặp hoặc query | Repo | CVE | Thư viện có lỗi |
|---|---:|---:|---:|---:|
| `step01_cves.py` | 1.627 |  | 1.627 | 374 |
| `step02_cve_sample.py` | 1.503 |  | 1.503 | 366 |
| `step03a_search.py` |  | 62.749 | 1.495 | 359 |
| `step03b_repos.py` |  | 3.546 | 1.363 | 312 |
| `step03b_sbom.py` | 15.573 | 1.623 | 1.204 | 276 |
| `step03c_lockfiles.py` | 1.899 | 466 | 345 | 111 |
| `step04_screen.py` | 1.574 | 409 | 320 | 106 |
| `step04_library.py` và `--freeze` | 1.363 | 371 | 315 | 105 |
| `step04b_pins.py` | 1.309 | 362 | 297 | 103 |
| `step04c_install.py` | 1.301 | 362 | 291 | 101 |
| `step06_queries.py` | 1.272 | 358 | 287 | 100 |
| `step07_agent.py` | 1.270 | 358 | 285 | 99 |

## `step01_cves.py`: gom CVE, advisory và bản phát hành

Đối chiếu bộ CVE-to-VF (1.697 nhóm; seed gốc có 1.699 dòng, bỏ 2 dòng không có hàm lỗi: `CVE-2015-0219::django`, `CVE-2023-46125::ethyca-fides`) với bản ghi CVE chính thức, advisory PyPI đã duyệt và chỉ mục tệp của PyPI. Mỗi dòng được quy về một CVE và một tên thư viện chuẩn.

|  |  |
|---|---|
| Cách chạy | `python -m experiments.reachability_pipeline.collection --step 1 --work artifacts/pipeline_runs/reachability-v16 --protocol artifacts/pipeline_runs/protocol-v16.json --offline` |
| Đầu vào | 1.697 nhóm CVE→hàm lỗi |
| Đầu ra | 1.627 cặp CVE–thư viện, danh sách phiên bản bị lỗi, hàm lỗi ứng viên |

### Bảng loại

Đơn vị: **dòng đầu vào**. Tỷ lệ tính trên số còn lại ngay trước điều kiện đó.

| Mã | Bị loại khi | Vì sao loại | Loại | Tỷ lệ | Còn lại |
|---|---|---|---:|---:|---:|
|  | Đầu vào |  |  |  | 1.697 |
| `SEED_CVE_UNRESOLVED` | Chỉ có mã GHSA hoặc PYSEC, không quy được về mã CVE | Không có định danh chung để đối chiếu | 60 | 3,5% | 1.637 |
| `CVE_PUBLICATION_UNVERIFIED` | Bản ghi CVE chưa công bố hoặc thiếu ngày công bố trước mốc | Không chứng minh được CVE đã có tại mốc | 10 | 0,6% | 1.627 |
| **Còn lại** |  |  | **70** | **4,1%** | **1.627** |

### Thống kê mô tả tại điểm này

**Quy mô**

| Đại lượng | Giá trị |
|---|---:|
| Cặp CVE–thư viện | 1.627 |
| CVE | 1.627 |
| Thư viện | 374 |
| Cặp có advisory đã duyệt | 1.603 |
| Cặp có tệp phát hành bị lỗi | 1.508 |
| Bộ ba CVE–thư viện–phiên bản | 174.904 |
| Dòng tệp phát hành bị lỗi | 557.241 |
| Hàm lỗi ứng viên | 2.704 |

**Phân bố**

| Đại lượng | Số mẫu | Nhỏ nhất | 25% | Trung vị | 75% | 95% | Lớn nhất | Trung bình |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CVE mỗi thư viện | 374 | 1 | 1 | 1 | 4 | 16 | 145 | 4,3 |
| Phiên bản bị lỗi mỗi cặp | 1.508 | 1 | 22 | 59 | 150 | 450 | 1.453 | 116,0 |
| Tệp phát hành mỗi cặp | 1.508 | 1 | 38 | 102 | 285 | 1.315 | 9.916 | 369,5 |
| Hàm lỗi ứng viên mỗi cặp | 1.626 | 1 | 1 | 1 | 2 | 5 | 30 | 1,7 |

**Năm của CVE**

| Năm | Số cặp | Tỷ lệ |
|---|---:|---:|
| 2026 | 411 | 25,3% |
| 2025 | 242 | 14,9% |
| 2024 | 240 | 14,8% |
| 2023 | 194 | 11,9% |
| 2022 | 96 | 5,9% |
| 2021 | 87 | 5,3% |
| 2020 | 64 | 3,9% |
| 2019 | 38 | 2,3% |
| 2018 | 37 | 2,3% |
| 2017 | 33 | 2,0% |

**Loại tệp phát hành**

| Loại | Số dòng | Tỷ lệ |
|---|---:|---:|
| Tệp cài (wheel) | 387.832 | 69,6% |
| Mã nguồn (sdist) | 169.409 | 30,4% |

**Bản ghi bị bỏ qua nhưng không làm mất dòng nào**

| Đại lượng | Giá trị |
|---|---:|
| Tệp PyPI không dùng được: tên sai chuẩn, không có ngày tải hoặc tải sau mốc | 3.695 |
| Phiên bản không xác định được có nằm trong khoảng bị lỗi không | 2.339 |

### Nhận xét

- 51 trong 60 dòng không quy được về CVE chỉ có mã GHSA; 9 dòng chỉ có mã PYSEC.
- CVE từ 2023 trở lại chiếm 66,8%, nên danh mục nghiêng về CVE mới.
- Một nửa số thư viện chỉ có 1 CVE, còn `django` có 145. Phân bố rất lệch.
- 1.164/1.626 cặp có đúng một hàm lỗi ứng viên.

## `step02_cve_sample.py`: khóa danh mục CVE

Giữ mọi cặp đủ bằng chứng, gắn nhóm điểm yếu theo CWE, mức nghiêm trọng và loại thư viện. Danh mục được khóa trước khi tìm ứng dụng. Không lấy mẫu.

|  |  |
|---|---|
| Cách chạy | `python -m experiments.reachability_pipeline.step02_cve_sample --work artifacts/pipeline_runs/reachability-v16` |
| Đầu vào | 1.627 cặp CVE–thư viện |
| Đầu ra | 1.503 cặp đủ điều kiện |

### Bảng loại

Đơn vị: **cặp CVE–thư viện**. Tỷ lệ tính trên số còn lại ngay trước điều kiện đó.

| Mã | Bị loại khi | Vì sao loại | Loại | Tỷ lệ | Còn lại |
|---|---|---|---:|---:|---:|
|  | Đầu vào |  |  |  | 1.627 |
| `NO_SUPPORTED_CLAIM` | Không có advisory PyPI đã duyệt kèm khoảng phiên bản | Không biết phiên bản nào bị lỗi | 24 | 1,5% | 1.603 |
| `NO_AFFECTED_FILE` | Không có tệp phát hành nào trong khoảng bị lỗi | Không có mã để phân tích | 95 | 5,9% | 1.508 |
| `NO_VF_CANDIDATE` | Không có hàm lỗi kèm tham chiếu bản vá | Không có đích để tìm đường gọi | 5 | 0,3% | 1.503 |
| **Còn lại** |  |  | **124** | **7,6%** | **1.503** |

### Thống kê mô tả tại điểm này

**Quy mô**

| Đại lượng | Giá trị |
|---|---:|
| CVE | 1.503 |
| Thư viện | 366 |
| Thư viện chỉ có một CVE | 195 |

**Loại điểm yếu theo mức nghiêm trọng**

| Nhóm | CRITICAL | HIGH | MODERATE | LOW | Tổng | Tỷ lệ |
|---|---:|---:|---:|---:|---:|---:|
| Khác | 52 | 145 | 156 | 52 | 405 | 26,9% |
| Chèn mã, dữ liệu | 81 | 114 | 150 | 11 | 356 | 23,7% |
| Kiểm soát truy cập | 39 | 107 | 84 | 22 | 252 | 16,8% |
| Xử lý đường dẫn | 32 | 81 | 54 | 6 | 173 | 11,5% |
| Tham chiếu ra ngoài | 10 | 52 | 78 | 9 | 149 | 9,9% |
| Tiêu tốn tài nguyên | 2 | 76 | 60 | 7 | 145 | 9,6% |
| Không có CWE | 6 | 7 | 8 | 2 | 23 | 1,5% |
| **Tổng** | 222 | 582 | 590 | 109 | 1.503 | 100% |

**Loại thư viện**

| Loại | Số CVE | Tỷ lệ |
|---|---:|---:|
| Web, HTTP | 702 | 46,7% |
| Khác | 663 | 44,1% |
| Không phân loại | 112 | 7,5% |
| Dữ liệu | 16 | 1,1% |
| Phân tích cú pháp, tuần tự hóa | 10 | 0,7% |

**10 thư viện có nhiều CVE nhất**

| Thư viện | Số CVE | Tỷ lệ |
|---|---:|---:|
| django | 140 | 9,3% |
| apache-airflow | 91 | 6,1% |
| mlflow | 47 | 3,1% |
| aiohttp | 31 | 2,1% |
| vllm | 31 | 2,1% |
| matrix-synapse | 29 | 1,9% |
| praisonai | 28 | 1,9% |
| salt | 28 | 1,9% |
| weblate | 24 | 1,6% |
| pyload-ng | 22 | 1,5% |

**Phân bố**

| Đại lượng | Số mẫu | Nhỏ nhất | 25% | Trung vị | 75% | 95% | Lớn nhất | Trung bình |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CVE mỗi thư viện | 366 | 1 | 1 | 1 | 4 | 14 | 140 | 4,1 |
| Hàm lỗi ứng viên mỗi CVE | 1.503 | 1 | 1 | 1 | 2 | 5 | 30 | 1,7 |

### Nhận xét

- Chỉ mất 7,6% số cặp. Lý do chính là PyPI không có tệp phát hành dùng được nào trong khoảng bị lỗi; 5 trong 95 cặp này thuộc Django.
- 53,5% số CVE ở mức HIGH hoặc CRITICAL.
- 10 thư viện đứng đầu chiếm 31,3% số CVE.

## `step03a_search.py`: tìm repo trên GitHub

Với mỗi thư viện, tìm tên của nó trong 5 loại tệp phụ thuộc bằng GitHub Code Search. Chỉ lấy trang đầu, tối đa 100 kết quả. Chưa tải tệp nào.

|  |  |
|---|---|
| Cách chạy | `python -m experiments.reachability_pipeline.step03a_search --work artifacts/pipeline_runs/reachability-v16 --fetch` |
| Đầu vào | 366 thư viện |
| Đầu ra | 107.524 kết quả, 62.749 repo |

### Bảng loại

Đơn vị: **kết quả tìm**. Tỷ lệ tính trên số còn lại ngay trước điều kiện đó.

| Mã | Bị loại khi | Vì sao loại | Loại | Tỷ lệ | Còn lại |
|---|---|---|---:|---:|---:|
|  | Đầu vào |  |  |  | 118.074 |
| `tên tệp, trùng` | Tên tệp sai mẫu (ví dụ `poetry.lock.bak`) hoặc tệp đã gặp | Không phải tệp phụ thuộc đang dùng, hoặc đã đếm | 9.917 | 8,4% | 108.157 |
| `upstream` | Repo của chính thư viện có lỗi | Cần ứng dụng dùng thư viện, không phải bản thân thư viện | 633 | 0,6% | 107.524 |
| **Còn lại** |  |  | **10.550** | **8,9%** | **107.524** |

### Thống kê mô tả tại điểm này

**Theo loại tệp**

| Loại tệp | Lượt tìm | Không có kết quả | Còn trang sau | Kết quả giữ lại | Repo |
|---|---:|---:|---:|---:|---:|
| `requirements.txt` | 505 | 65 | 261 | 29.768 | 19.801 |
| `pyproject.toml` | 505 | 68 | 239 | 27.327 | 20.270 |
| `poetry.lock` | 505 | 155 | 196 | 19.436 | 10.223 |
| `uv.lock` | 505 | 96 | 190 | 18.062 | 11.416 |
| `Pipfile.lock` | 505 | 260 | 111 | 12.931 | 7.098 |

**Quy mô**

| Đại lượng | Giá trị |
|---|---:|
| Repo khác nhau | 62.749 |
| Repo có ít nhất một tệp khóa | 28.634 |
| Repo chỉ có requirements hoặc pyproject | 34.115 |
| Thư viện có ít nhất một repo | 359 |
| CVE của các thư viện đó | 1.495 |

**Phân bố**

| Đại lượng | Số mẫu | Nhỏ nhất | 25% | Trung vị | 75% | 95% | Lớn nhất | Trung bình |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Repo mỗi thư viện | 359 | 1 | 66 | 260 | 455 | 555 | 740 | 264,2 |
| Thư viện tìm thấy mỗi repo | 62.749 | 1 | 1 | 1 | 1 | 4 | 65 | 1,5 |

**10 thư viện được nhiều repo nhắc tới nhất**

| Thư viện | Số repo | Tỷ lệ |
|---|---:|---:|
| python-multipart | 740 | 1,2% |
| lxml-html-clean | 710 | 1,1% |
| langchain-community | 692 | 1,1% |
| curl-cffi | 685 | 1,1% |
| yt-dlp | 680 | 1,1% |
| flask-cors | 677 | 1,1% |
| langchain-text-splitters | 673 | 1,1% |
| python-dotenv | 672 | 1,1% |
| python-jose | 665 | 1,1% |
| sentry-sdk | 664 | 1,1% |

### Nhận xét

- 997/2.525 lượt tìm (39,5%) còn kết quả ở trang sau. Vì vậy đây là mẫu thuận tiện, không phải toàn bộ GitHub.
- Số repo của các thư viện phổ biến bị chặn bởi giới hạn trang đầu, nên bảng trên không đo độ phổ biến thật.
- 45,6% số repo có tệp khóa, là nơi biết chắc phiên bản đang dùng.

## `step03b_repos.py`: lọc theo thông tin repo

Đọc thông tin repo qua GitHub GraphQL: mô tả, chủ đề, ngôn ngữ, kích thước, lịch sử commit. Áp 14 điều kiện theo thứ tự cố định.

|  |  |
|---|---|
| Cách chạy | `python -m experiments.reachability_pipeline.step03b_repos --work artifacts/pipeline_runs/reachability-v16 --fetch --workers 4` |
| Đầu vào | 62.749 repo |
| Đầu ra | 3.546 repo |

### Bảng loại

Đơn vị: **repo**. Tỷ lệ tính trên số còn lại ngay trước điều kiện đó.

| Mã | Bị loại khi | Vì sao loại | Loại | Tỷ lệ | Còn lại |
|---|---|---|---:|---:|---:|
|  | Đầu vào |  |  |  | 62.749 |
| `NO_METADATA` | GitHub không trả thông tin | Không kiểm được điều kiện nào | 7 | <0,1% | 62.742 |
| `NO_DESCRIPTION` | Không có mô tả | Không có căn cứ để biết repo làm gì | 17.021 | 27,1% | 45.721 |
| `NOT_SOURCE_REPOSITORY` | Private, fork, mirror hoặc template | Không phải dự án gốc | 441 | 1,0% | 45.280 |
| `ARCHIVED` | Đã lưu trữ | Không còn được duy trì | 1 | <0,1% | 45.279 |
| `CREATED_AFTER_CUTOFF` | Tạo sau mốc | Chưa tồn tại tại mốc | 83 | 0,2% | 45.196 |
| `NO_WEB_TERM` | Mô tả và chủ đề không có từ khóa web | Phạm vi là ứng dụng web, API, MCP | 32.942 | 72,9% | 12.254 |
| `NONAPP_TERM` | Có từ như `library`, `sdk`, `cli`, `tutorial`, `demo` | Nhiều khả năng không phải ứng dụng | 2.388 | 19,5% | 9.866 |
| `PYTHON_TOO_SMALL` | Mã Python dưới 30.000 byte | Quá nhỏ để là ứng dụng thật | 2.417 | 24,5% | 7.449 |
| `PYTHON_TOO_LARGE` | Mã Python trên 10.000.000 byte | Vượt quy mô phân tích | 232 | 3,1% | 7.217 |
| `PYTHON_SHARE_LOW` | Python dưới 25% mã nguồn | Phần chính viết bằng ngôn ngữ khác | 687 | 9,5% | 6.530 |
| `REPO_TOO_LARGE` | Repo trên 200 MiB | Vượt quy mô tải và lưu | 171 | 2,6% | 6.359 |
| `NO_COMMIT_BEFORE_CUTOFF` | Không có commit trước mốc | Không có bản mã để xét | 2 | <0,1% | 6.357 |
| `TOO_FEW_COMMITS` | Dưới 10 commit trước mốc | Nhiều khả năng là repo thử | 500 | 7,9% | 5.857 |
| `INACTIVE` | Không có commit trong 365 ngày trước mốc | Không còn hoạt động | 2.311 | 39,5% | 3.546 |
| **Còn lại** |  |  | **59.203** | **94,3%** | **3.546** |

### Thống kê mô tả tại điểm này

**Mỗi điều kiện loại bao nhiêu nếu xét riêng?** Một repo có thể vi phạm nhiều điều kiện, nên cột này lớn hơn bảng loại.

| Điều kiện | Vi phạm khi xét riêng | Trên số repo đã kiểm | Tỷ lệ |
|---|---:|---:|---:|
| `NO_WEB_TERM` | 50.141 | 62.742 | 79,9% |
| `NO_DESCRIPTION` | 17.021 | 62.742 | 27,1% |
| `PYTHON_TOO_SMALL` | 16.358 | 62.742 | 26,1% |
| `PYTHON_SHARE_LOW` | 10.751 | 62.742 | 17,1% |
| `NONAPP_TERM` | 9.740 | 62.742 | 15,5% |
| `REPO_TOO_LARGE` | 3.195 | 62.742 | 5,1% |
| `INACTIVE` | 2.571 | 6.359 | 40,4% |
| `PYTHON_TOO_LARGE` | 1.968 | 62.742 | 3,1% |
| `NOT_SOURCE_REPOSITORY` | 533 | 62.742 | 0,8% |
| `TOO_FEW_COMMITS` | 500 | 6.359 | 7,9% |
| `CREATED_AFTER_CUTOFF` | 147 | 62.742 | 0,2% |
| `ARCHIVED` | 5 | 62.742 | <0,1% |
| `NO_COMMIT_BEFORE_CUTOFF` | 2 | 6.359 | <0,1% |

**So sánh trước và sau khi lọc** (trung vị)

| Đại lượng | Trước khi lọc | Sau khi lọc |
|---|---:|---:|
| Sao | 4 | 13 |
| Mã Python (byte) | 117.856,5 | 371.145 |
| Tỷ lệ Python | 87,3% | 89,6% |
| Dung lượng (KiB) | 2.598 | 3.492 |

**Phân bố của repo còn lại**

| Đại lượng | Số mẫu | Nhỏ nhất | 25% | Trung vị | 75% | 95% | Lớn nhất | Trung bình |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Sao | 3.546 | 0 | 3 | 13 | 64 | 989 | 65.844 | 281,0 |
| Mã Python (byte) | 3.546 | 30.052 | 130.908 | 371.145 | 1.097.785 | 4.308.706 | 9.905.468 | 990.141,0 |
| Commit trước mốc | 3.546 | 10 | 76 | 233 | 739 | 3.442 | 34.381 | 797,6 |
| Commit trong 365 ngày | 3.546 | 1 | 17 | 54 | 169 | 747 | 15.865 | 181,2 |

**Năm tạo repo**

| Năm | Số repo | Tỷ lệ |
|---|---:|---:|
| 2026 | 1.063 | 30,0% |
| 2025 | 666 | 18,8% |
| 2024 | 291 | 8,2% |
| 2023 | 234 | 6,6% |
| 2022 | 173 | 4,9% |
| 2021 | 146 | 4,1% |
| 2020 | 189 | 5,3% |
| 2019 | 132 | 3,7% |

**10 từ khóa web hay gặp nhất**

| Từ khóa | Số repo | Tỷ lệ |
|---|---:|---:|
| api | 829 | 23,4% |
| server | 732 | 20,6% |
| django | 661 | 18,6% |
| fastapi | 540 | 15,2% |
| web | 538 | 15,2% |
| backend | 228 | 6,4% |
| flask | 213 | 6,0% |
| website | 167 | 4,7% |
| dashboard | 144 | 4,1% |
| rest-api | 113 | 3,2% |

### Nhận xét

- `NO_WEB_TERM` loại nhiều nhất (32.942 repo). Đây là lọc theo từ khóa nên có thể loại nhầm, ví dụ `Significant-Gravitas/AutoGPT`.
- Chỉ 5,7% số repo qua được bước này.
- Repo còn lại lớn hơn: trung vị mã Python tăng từ 117.856,5 lên 371.145 byte.

## `step03b_sbom.py`: lọc theo danh sách thành phần của GitHub

Đọc SBOM (danh sách thư viện mà GitHub ghi nhận) của từng repo. 1.266 repo không có SBOM **không bị loại**: chúng đi thẳng sang bước 3c.

|  |  |
|---|---|
| Cách chạy | `python -m experiments.reachability_pipeline.step03b_sbom --work artifacts/pipeline_runs/reachability-v16 --fetch` |
| Đầu vào | 3.546 repo, trong đó 2.280 có SBOM |
| Đầu ra | 357 repo đạt + 1.266 repo không có SBOM = 1.623 repo |

### Bảng loại

Đơn vị: **repo có SBOM**. Tỷ lệ tính trên số còn lại ngay trước điều kiện đó.

| Mã | Bị loại khi | Vì sao loại | Loại | Tỷ lệ | Còn lại |
|---|---|---|---:|---:|---:|
|  | Đầu vào |  |  |  | 2.280 |
| `NO_WEB_FRAMEWORK` | Không có framework web nào trong danh sách 15 framework | Không phải ứng dụng web | 382 | 16,8% | 1.898 |
| `NO_LOCK_MATCH` | Không khóa phiên bản nào bị lỗi | Không có CVE để hỏi | 1.541 | 81,2% | 357 |
| **Còn lại** |  |  | **1.923** | **84,3%** | **357** |

### Thống kê mô tả tại điểm này

**Phân bố trên repo có SBOM**

| Đại lượng | Số mẫu | Nhỏ nhất | 25% | Trung vị | 75% | 95% | Lớn nhất | Trung bình |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Thư viện PyPI mỗi repo | 2.280 | 0 | 27 | 65 | 107 | 197 | 1.566 | 77,4 |
| Thư viện có phiên bản cụ thể | 2.280 | 0 | 10 | 64 | 106 | 196 | 485 | 71,7 |
| CVE khớp phiên bản lỗi, ở repo đạt | 357 | 1 | 1 | 2 | 5 | 17 | 48 | 4,1 |

**Framework web, trên repo có SBOM**

| Framework | Số repo | Tỷ lệ |
|---|---:|---:|
| django | 770 | 33,8% |
| starlette | 610 | 26,8% |
| fastapi | 486 | 21,3% |
| djangorestframework | 442 | 19,4% |
| aiohttp | 418 | 18,3% |
| flask | 403 | 17,7% |
| tornado | 161 | 7,1% |
| streamlit | 49 | 2,1% |
| pyramid | 29 | 1,3% |
| litestar | 26 | 1,1% |

**Kết quả so phiên bản theo cặp CVE–repo**

| Kết quả | Số cặp | Tỷ lệ |
|---|---:|---:|
| Khóa phiên bản không lỗi | 14.555 | 57,7% |
| Không có trong SBOM | 4.658 | 18,5% |
| Không ghi phiên bản | 4.471 | 17,7% |
| Khóa đúng phiên bản lỗi | 1.532 | 6,1% |

### Nhận xét

- Trong các cặp, chỉ 6,1% khóa đúng phiên bản lỗi. Phần lớn repo dùng phiên bản đã vá hoặc không bị ảnh hưởng.
- 35,7% số repo không có SBOM. Nếu loại chúng ở đây thì mẫu sẽ lệch theo tính năng của GitHub, nên chúng được kiểm bằng tệp gốc.
- SBOM phản ánh repo lúc tìm, không phải tại mốc, nên bước 3c phải kiểm lại.

## `step03c_lockfiles.py`: kiểm tệp phụ thuộc tại commit trước mốc

Đọc tệp phụ thuộc tại commit cuối cùng trước 01/12/2026. Xác nhận repo khóa đúng phiên bản bị lỗi và phiên bản đó có hàm lỗi ứng viên.

|  |  |
|---|---|
| Cách chạy | `python -m experiments.reachability_pipeline.step03c_lockfiles --work artifacts/pipeline_runs/reachability-v16 --fetch --workers 4` |
| Đầu vào | 1.623 repo, 15.573 cặp CVE–repo |
| Đầu ra | 466 repo, 1.899 cặp |

### Bảng loại

Đơn vị: **cặp CVE–repo**. Tỷ lệ tính trên số còn lại ngay trước điều kiện đó.

| Mã | Bị loại khi | Vì sao loại | Loại | Tỷ lệ | Còn lại |
|---|---|---|---:|---:|---:|
|  | Đầu vào |  |  |  | 15.573 |
| `NOT_LOCKED_AT_CUTOFF` | Repo không khóa phiên bản bị lỗi tại commit đó | Không có bằng chứng ứng dụng dùng bản lỗi | 13.350 | 85,7% | 2.223 |
| `RELEASE_UNAVAILABLE` | Không đọc được bản phát hành | Không có mã để kiểm | 3 | 0,1% | 2.220 |
| `VF_NOT_PYTHON` | Hàm lỗi không phải mã Python | Ngoài phạm vi ngôn ngữ | 1 | <0,1% | 2.219 |
| `VF_NOT_IN_VERSION` | Phiên bản đã khóa không có hàm lỗi ứng viên | Không có đích trong phiên bản đó | 305 | 13,7% | 1.914 |
| `repo bị loại` | Cặp đạt nhưng repo không có framework web | Repo ngoài phạm vi | 15 | 0,8% | 1.899 |
| **Còn lại** |  |  | **13.674** | **87,8%** | **1.899** |

### Bảng loại theo repo

Đơn vị: **repo**. Tỷ lệ tính trên số còn lại ngay trước điều kiện đó.

| Mã | Bị loại khi | Vì sao loại | Loại | Tỷ lệ | Còn lại |
|---|---|---|---:|---:|---:|
|  | Đầu vào |  |  |  | 1.623 |
| `FILES_UNAVAILABLE` | Không đọc được tệp phụ thuộc | Không có bằng chứng phiên bản | 1 | 0,1% | 1.622 |
| `NO_WEB_FRAMEWORK` | Tệp phụ thuộc không có framework web | Không phải ứng dụng web | 182 | 11,2% | 1.440 |
| `NO_PASSING_PAIR` | Không còn cặp nào đạt ở bảng trên | Không có câu hỏi nào | 974 | 67,6% | 466 |
| **Còn lại** |  |  | **1.157** | **71,3%** | **466** |

### Thống kê mô tả tại điểm này

**Quy mô**

| Đại lượng | Giá trị |
|---|---:|
| Cặp CVE–repo | 1.899 |
| Repo | 466 |
| CVE | 345 |
| Thư viện có lỗi | 111 |
| Repo chỉ có một CVE | 217 |
| CVE chỉ có ở một repo | 137 |

**Mức tập trung**

| Đại lượng | Số mẫu | Nhỏ nhất | 25% | Trung vị | 75% | 95% | Lớn nhất | Trung bình |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CVE mỗi repo | 466 | 1 | 1 | 2 | 5 | 18 | 44 | 4,1 |
| Repo mỗi CVE | 345 | 1 | 1 | 2 | 9 | 19 | 29 | 5,5 |

**Mức nghiêm trọng**

| Mức | Số cặp | Tỷ lệ |
|---|---:|---:|
| CRITICAL | 82 | 4,3% |
| HIGH | 565 | 29,8% |
| MODERATE | 882 | 46,4% |
| LOW | 370 | 19,5% |

**Loại điểm yếu**

| Nhóm | Số cặp | Tỷ lệ |
|---|---:|---:|
| Khác | 569 | 30,0% |
| Tiêu tốn tài nguyên | 389 | 20,5% |
| Kiểm soát truy cập | 280 | 14,7% |
| Xử lý đường dẫn | 242 | 12,7% |
| Chèn mã, dữ liệu | 235 | 12,4% |
| Tham chiếu ra ngoài | 183 | 9,6% |
| Không có CWE | 1 | 0,1% |

**10 thư viện có nhiều cặp nhất**

| Thư viện | Số cặp | Tỷ lệ |
|---|---:|---:|
| django | 357 | 18,8% |
| aiohttp | 209 | 11,0% |
| authlib | 201 | 10,6% |
| pyjwt | 109 | 5,7% |
| werkzeug | 73 | 3,8% |
| python-multipart | 69 | 3,6% |
| flask-cors | 58 | 3,1% |
| fastmcp | 54 | 2,8% |
| strawberry-graphql | 40 | 2,1% |
| starlette | 35 | 1,8% |

**Quan hệ phụ thuộc**

| Loại | Số cặp | Tỷ lệ |
|---|---:|---:|
| Trực tiếp | 1.478 | 77,8% |
| Gián tiếp | 421 | 22,2% |

**Vai trò trong tệp phụ thuộc**

| Vai trò | Số cặp | Tỷ lệ |
|---|---:|---:|
| Chạy thật | 1.745 | 91,9% |
| Phát triển | 122 | 6,4% |
| Không rõ | 32 | 1,7% |

**Tệp phụ thuộc đã đọc**

| Loại tệp | Số tệp | Tỷ lệ |
|---|---:|---:|
| pyproject.toml | 1.393 | 37,0% |
| requirements.txt | 1.247 | 33,2% |
| uv.lock | 812 | 21,6% |
| poetry.lock | 181 | 4,8% |
| Pipfile | 65 | 1,7% |
| Pipfile.lock | 62 | 1,6% |

### Nhận xét

- `NOT_LOCKED_AT_CUTOFF` gồm 10.925 cặp không khớp phiên bản lỗi nào và 2.425 cặp chỉ khai báo khoảng phiên bản.
- Repo có SBOM đạt 83,2%, repo không có SBOM đạt 13,3%, vì nhóm đầu đã được lọc phiên bản trước.
- Số cặp giảm 87,8%. Đây là bước quyết định: từ "có nhắc tới thư viện" sang "thật sự khóa bản lỗi".

## `step04_screen.py`: tải mã nguồn và kiểm có phải ứng dụng không

Tải mã nguồn tại commit đã chọn, rồi tìm trong mã chỗ dựng ứng dụng web, API hoặc MCP server. Bỏ qua thư mục test, tài liệu và ví dụ. Đồng thời gắn cờ repo có dấu hiệu là thư viện.

|  |  |
|---|---|
| Cách chạy | `python -m experiments.reachability_pipeline.step04_screen --work artifacts/pipeline_runs/reachability-v16 --fetch --workers 4` |
| Đầu vào | 466 repo |
| Đầu ra | 409 repo, 1.574 cặp |

### Bảng loại

Đơn vị: **repo**. Tỷ lệ tính trên số còn lại ngay trước điều kiện đó.

| Mã | Bị loại khi | Vì sao loại | Loại | Tỷ lệ | Còn lại |
|---|---|---|---:|---:|---:|
|  | Đầu vào |  |  |  | 466 |
| `OUT_OF_SCOPE_APP_TYPE` | Không thấy mã dựng ứng dụng web, API hoặc MCP | Có cài framework nhưng không phải ứng dụng web | 57 | 12,2% | 409 |
| **Còn lại** |  |  | **57** | **12,2%** | **409** |

Theo cặp: 1.899 → 1.574, loại 325.

### Thống kê mô tả tại điểm này

**Framework tìm thấy trong mã**

| Framework | Số repo | Tỷ lệ |
|---|---:|---:|
| fastapi | 136 | 33,3% |
| django | 133 | 32,5% |
| mcp | 90 | 22,0% |
| flask | 72 | 17,6% |
| starlette | 13 | 3,2% |
| streamlit | 13 | 3,2% |
| litestar | 8 | 2,0% |
| gradio | 6 | 1,5% |
| aiohttp | 3 | 0,7% |
| bottle | 2 | 0,5% |
| sanic | 2 | 0,5% |
| tornado | 2 | 0,5% |
| cherrypy | 1 | 0,2% |
| pyramid | 1 | 0,2% |
| quart | 1 | 0,2% |

**MCP server**

| Nhóm | Số repo | Tỷ lệ |
|---|---:|---:|
| Không phải MCP server | 321 | 78,5% |
| MCP qua stdio | 50 | 12,2% |
| MCP qua http | 38 | 9,3% |

**Kích thước**

| Đại lượng | Số mẫu | Nhỏ nhất | 25% | Trung vị | 75% | 95% | Lớn nhất | Trung bình |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Mã Python (byte) | 409 | 30.477 | 139.132 | 306.694 | 965.565 | 3.859.413 | 9.181.949 | 872.952,9 |
| Tệp Python đã quét | 409 | 1 | 24 | 66 | 144 | 527 | 1.340 | 129,9 |
| Gói mã nguồn nén (byte) | 409 | 23.680 | 234.681 | 1.187.221 | 4.883.022 | 33.335.754 | 161.775.537 | 7.170.641,9 |

**Tháng của commit được chọn**

| Tháng | Số repo | Tỷ lệ |
|---|---:|---:|
| 2026-11 | 110 | 26,9% |
| 2026-10 | 56 | 13,7% |
| 2026-09 | 31 | 7,6% |
| 2026-08 | 24 | 5,9% |
| 2026-07 | 28 | 6,8% |
| 2026-06 | 29 | 7,1% |

**Dấu hiệu thư viện, chuyển sang bước sau**

| Dấu hiệu | Số repo | Tỷ lệ |
|---|---:|---:|
| Đã phát hành trên PyPI | 45 | 59,2% |
| Cả hai | 17 | 22,4% |
| Tên kiểu tiện ích mở rộng | 14 | 18,4% |

### Nhận xét

- Một repo có thể dùng nhiều framework, nên tổng tỷ lệ vượt 100%.
- 48,2% số repo có commit trong ba tháng cuối trước mốc, tức là đang được phát triển.
- 76 repo chưa bị loại ở đây; chúng cần đọc kỹ hơn ở `step04_library.py`.

## `step04_library.py`: phân loại ứng dụng hay thư viện

Agent đọc từng repo bị gắn cờ, chọn một trong ba nhãn và ghi bằng chứng. Sau đó có một lượt xác nhận.

|  |  |
|---|---|
| Cách chạy | `python -m experiments.reachability_pipeline.step04_library --work artifacts/pipeline_runs/reachability-v16 --agent agent_labels.csv --review review_v9.csv` |
| Đầu vào | 76 repo bị gắn cờ |
| Đầu ra | 43 ứng dụng được giữ |

### Bảng loại

Đơn vị: **repo bị gắn cờ**. Tỷ lệ tính trên số còn lại ngay trước điều kiện đó.

| Mã | Bị loại khi | Vì sao loại | Loại | Tỷ lệ | Còn lại |
|---|---|---|---:|---:|---:|
|  | Đầu vào |  |  |  | 76 |
| `OUT_OF_SCOPE_LIBRARY` | Là thư viện, ví dụ `sunscrapers/djoser` | Không có điểm vào riêng; ứng dụng khác mới gọi nó | 32 | 42,1% | 44 |
| `OUT_OF_SCOPE_APP_TYPE` | Loại khác: `serhiiur/FastAPI-Notes` là bộ ghi chú, đoạn mã mẫu | Không phải một ứng dụng | 1 | 2,3% | 43 |
| **Còn lại** |  |  | **33** | **43,4%** | **43** |

### Thống kê mô tả tại điểm này

**Dấu hiệu so với kết luận**

| Dấu hiệu | Ứng dụng | Thư viện | Khác | Tổng |
|---|---:|---:|---:|---:|
| Đã phát hành trên PyPI | 35 | 10 | 0 | 45 |
| Tên kiểu tiện ích mở rộng | 8 | 5 | 1 | 14 |
| Cả hai dấu hiệu | 0 | 17 | 0 | 17 |

**Lượt xác nhận**

| Đại lượng | Giá trị |
|---|---:|
| Nhãn giữ nguyên | 76 |
| Nhãn bị đổi | 0 |

### Nhận xét

- Có mặt trên PyPI không đủ để kết luận là thư viện: 35/45 repo chỉ có dấu hiệu này vẫn là ứng dụng.
- Có cả hai dấu hiệu thì cả 17 repo đều là thư viện.
- Người xác nhận nhìn thấy nhãn của agent, nên tỷ lệ giữ nguyên 100% không phải phép đo độc lập.

## `step04_screen.py --freeze`: khóa tập nghiên cứu

Ghép kết quả hai lượt trên, tách 5 repo làm tập phát triển để thử công cụ, rồi khóa tập chính. Chỉ lấy repo phát triển mà khi bỏ ra, mọi CVE vẫn còn trong tập chính.

|  |  |
|---|---|
| Cách chạy | `python -m experiments.reachability_pipeline.step04_screen --work artifacts/pipeline_runs/reachability-v16 --freeze` |
| Đầu vào | 409 repo, 1.574 cặp |
| Đầu ra | 371 repo chính, 1.363 cặp |

### Bảng loại

Đơn vị: **cặp CVE–repo**. Tỷ lệ tính trên số còn lại ngay trước điều kiện đó.

| Mã | Bị loại khi | Vì sao loại | Loại | Tỷ lệ | Còn lại |
|---|---|---|---:|---:|---:|
|  | Đầu vào |  |  |  | 1.574 |
| `OUT_OF_SCOPE_LIBRARY` | Thuộc 32 repo thư viện | Ngoài phạm vi | 204 | 13,0% | 1.370 |
| `OUT_OF_SCOPE_APP_TYPE` | Thuộc 1 repo loại khác | Ngoài phạm vi | 2 | 0,1% | 1.368 |
| `tập phát triển` | Thuộc 5 repo phát triển | Không dùng cùng dữ liệu để chỉnh và để đánh giá | 5 | 0,4% | 1.363 |
| **Còn lại** |  |  | **211** | **13,4%** | **1.363** |

### Thống kê mô tả tại điểm này

**Quy mô**

| Đại lượng | Giá trị |
|---|---:|
| Cặp CVE–repo | 1.363 |
| Repo | 371 |
| CVE | 315 |
| Thư viện có lỗi | 105 |
| Repo chỉ có một CVE | 181 |
| CVE chỉ có ở một repo | 136 |

**Mức tập trung**

| Đại lượng | Số mẫu | Nhỏ nhất | 25% | Trung vị | 75% | 95% | Lớn nhất | Trung bình |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CVE mỗi repo | 371 | 1 | 1 | 2 | 4 | 14 | 44 | 3,7 |
| Repo mỗi CVE | 315 | 1 | 1 | 2 | 6 | 15 | 29 | 4,3 |

**Mức nghiêm trọng**

| Mức | Số cặp | Tỷ lệ |
|---|---:|---:|
| CRITICAL | 74 | 5,4% |
| HIGH | 419 | 30,7% |
| MODERATE | 684 | 50,2% |
| LOW | 186 | 13,6% |

**Loại điểm yếu**

| Nhóm | Số cặp | Tỷ lệ |
|---|---:|---:|
| Khác | 390 | 28,6% |
| Tiêu tốn tài nguyên | 263 | 19,3% |
| Kiểm soát truy cập | 203 | 14,9% |
| Xử lý đường dẫn | 178 | 13,1% |
| Chèn mã, dữ liệu | 174 | 12,8% |
| Tham chiếu ra ngoài | 154 | 11,3% |
| Không có CWE | 1 | 0,1% |

**10 thư viện có nhiều cặp nhất**

| Thư viện | Số cặp | Tỷ lệ |
|---|---:|---:|
| authlib | 191 | 14,0% |
| django | 143 | 10,5% |
| aiohttp | 137 | 10,1% |
| pyjwt | 92 | 6,7% |
| python-multipart | 64 | 4,7% |
| fastmcp | 54 | 4,0% |
| werkzeug | 54 | 4,0% |
| flask-cors | 48 | 3,5% |
| social-auth-app-django | 30 | 2,2% |
| starlette | 30 | 2,2% |

**Framework**

| Framework | Số repo | Tỷ lệ |
|---|---:|---:|
| fastapi | 128 | 34,5% |
| django | 115 | 31,0% |
| mcp | 84 | 22,6% |
| flask | 63 | 17,0% |
| streamlit | 13 | 3,5% |
| starlette | 10 | 2,7% |
| litestar | 7 | 1,9% |
| gradio | 6 | 1,6% |

**Quan hệ phụ thuộc**

| Loại | Số cặp | Tỷ lệ |
|---|---:|---:|
| Trực tiếp | 1.045 | 76,7% |
| Gián tiếp | 318 | 23,3% |

### Nhận xét

- So với cuối bước 3c, mất 30 CVE vì chúng chỉ xuất hiện ở repo bị loại.
- Đây là tập nghiên cứu chính thức. Từ đây không thêm repo hay CVE nào nữa.

## `step04b_pins.py`: xác định phiên bản thật sự được cài

Đọc tệp khóa và tính những thư viện có hiệu lực trên máy đích Linux x86-64 với đúng bản Python của repo. Repo không có tệp khóa thì giữ các phiên bản đã ghi và giải phần còn lại theo ngày mốc.

|  |  |
|---|---|
| Cách chạy | `python -m experiments.reachability_pipeline.step04b_pins --work artifacts/pipeline_runs/reachability-v16` |
| Đầu vào | 376 repo (gồm 5 repo phát triển), 1.363 cặp chính |
| Đầu ra | 1.309 cặp chính |

### Bảng loại

Đơn vị: **cặp CVE–repo**. Tỷ lệ tính trên số còn lại ngay trước điều kiện đó.

| Mã | Bị loại khi | Vì sao loại | Loại | Tỷ lệ | Còn lại |
|---|---|---|---:|---:|---:|
|  | Đầu vào |  |  |  | 1.363 |
| `VERSION_DIFFERS` | Môi trường dùng phiên bản khác bản lỗi đã ghi ở bước 3c | Bản lỗi chỉ nằm ở tệp phụ | 49 | 3,6% | 1.314 |
| `NOT_ACTIVE` | Thư viện không có trong môi trường đích | Ứng dụng không cài nó trên Linux | 5 | 0,4% | 1.309 |
| **Còn lại** |  |  | **54** | **4,0%** | **1.309** |

### Thống kê mô tả tại điểm này

**Các cặp còn lại**

| Đại lượng | Giá trị |
|---|---:|
| Phiên bản lấy thẳng từ tệp khóa (`ACTIVE`) | 1.126 |
| Phiên bản đã ghi, phần còn lại phải giải (`PINNED_FOR_RESOLUTION`) | 183 |
| Repo còn ít nhất một cặp | 362 |
| CVE | 297 |

**Nguồn phiên bản, trên 376 repo**

| Tệp | Số repo | Tỷ lệ |
|---|---:|---:|
| uv.lock | 187 | 49,7% |
| poetry.lock | 81 | 21,5% |
| requirements.txt | 71 | 18,9% |
| Pipfile.lock | 30 | 8,0% |
| pyproject.toml | 7 | 1,9% |

**Bản Python đã chọn**

| Python | Số repo | Tỷ lệ |
|---|---:|---:|
| 3.8 | 5 | 1,3% |
| 3.9 | 8 | 2,1% |
| 3.10 | 18 | 4,8% |
| 3.11 | 31 | 8,2% |
| 3.12 | 249 | 66,2% |
| 3.13 | 34 | 9,0% |
| 3.14 | 31 | 8,2% |

**Cách chọn bản Python**

| Cách | Số repo | Tỷ lệ |
|---|---:|---:|
| Theo khoảng repo cho phép | 189 | 50,3% |
| Repo ghi rõ | 120 | 31,9% |
| Mặc định 3.12 | 66 | 17,6% |
| Bản có sẵn nhiều tệp cài nhất | 1 | 0,3% |

**Kích thước môi trường của repo có tệp khóa**

| Đại lượng | Số mẫu | Nhỏ nhất | 25% | Trung vị | 75% | 95% | Lớn nhất | Trung bình |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Thư viện có hiệu lực mỗi repo | 298 | 0 | 61 | 84 | 117 | 209 | 377 | 96,2 |

### Nhận xét

- 49 cặp `VERSION_DIFFERS` tập trung ở 10 repo; `openparty/openparty` chiếm 15.
- 298/376 repo có tệp khóa dùng được, nên phiên bản của phần lớn repo là chắc chắn.

## `step04c_install.py`: cài môi trường

Cài toàn bộ thư viện của từng repo trong container Linux, chỉ dùng bản phát hành trước mốc và đối chiếu mã băm với tệp khóa. Không có tệp cài phù hợp thì thử dựng từ mã nguồn.

|  |  |
|---|---|
| Cách chạy | `python -m experiments.reachability_pipeline.step04c_install --work artifacts/pipeline_runs/reachability-v16 --run` |
| Đầu vào | 376 repo, 1.309 cặp chính |
| Đầu ra | 1.301 cặp, mỗi cặp thành một query |

### Bảng loại

Đơn vị: **cặp CVE–repo**. Tỷ lệ tính trên số còn lại ngay trước điều kiện đó.

| Mã | Bị loại khi | Vì sao loại | Loại | Tỷ lệ | Còn lại |
|---|---|---|---:|---:|---:|
|  | Đầu vào |  |  |  | 1.309 |
| `ENV_INCOMPLETE` | Không cài được chính thư viện có lỗi | Môi trường không có mã chứa hàm lỗi | 8 | 0,6% | 1.301 |
| **Còn lại** |  |  | **8** | **0,6%** | **1.301** |

### Thống kê mô tả tại điểm này

**Kết quả cài theo repo**

| Kết quả | Số repo | Tỷ lệ |
|---|---:|---:|
| Cài đủ | 224 | 59,6% |
| Thiếu một phần | 151 | 40,2% |
| Không có gì để cài | 1 | 0,3% |

**Lý do thiếu thư viện**

| Lý do | Số lượt | Tỷ lệ |
|---|---:|---:|
| Không có tệp cài hợp với máy đích | 337 | 64,6% |
| Không lấy từ PyPI | 61 | 11,7% |
| Chỉ có mã nguồn | 54 | 10,3% |
| Tệp phát hành không còn | 48 | 9,2% |
| Không có trong tệp khóa | 17 | 3,3% |
| Mã băm không khớp tệp khóa | 5 | 1,0% |

**Phân bố theo repo**

| Đại lượng | Số mẫu | Nhỏ nhất | 25% | Trung vị | 75% | 95% | Lớn nhất | Trung bình |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Thư viện cài được | 376 | 0 | 59 | 81 | 116 | 206 | 375 | 93,5 |
| Thư viện thiếu | 376 | 0 | 0 | 0 | 1 | 7 | 92 | 1,4 |
| Thời gian cài (giây) | 376 | 5 | 60 | 180 | 320 | 1.028 | 2.919 | 279,8 |

**Chi phí**

| Đại lượng | Giá trị |
|---|---:|
| Lượt cài thư viện | 35.140 |
| Lượt lấy lại từ kho chung | 28.518 |
| Tải về (GiB) | 33,2 |
| Nếu không dùng kho chung (GiB) | 122,3 |
| Giờ cài | 29,2 |
| Giờ dựng từ mã nguồn | 9,9 |
| Dựng được / dựng lỗi | 780 / 382 |

### Nhận xét

- Các cặp bị loại: `Eugeny/tabby-web` (twisted, 5 CVE); `thiagopena/djangoSIGE` (lxml, 2 CVE); `KoljaB/Linguflex` (llama-cpp-python, 1 CVE).
- Thiếu thư viện **khác** không làm mất cặp. 151 repo thiếu một phần vẫn được giữ và gắn cờ.
- Dùng kho chung giúp giảm lượng tải từ 122,3 xuống 33,2 GiB.

## `step04_profiles.py`: tìm điểm vào và khóa phạm vi phân tích

Quét mã để tìm các hàm mà framework hoặc người dùng kích hoạt, cả trong ứng dụng lẫn trong thư viện mà ứng dụng đăng ký. Đồng thời kiểm từng thư viện đã cài với PyPI.

|  |  |
|---|---|
| Cách chạy | `python -m experiments.reachability_pipeline.step04_profiles --work artifacts/pipeline_runs/reachability-v16` |
| Đầu vào | 376 repo |
| Đầu ra | 43.466 điểm vào trong ứng dụng và thư viện |

### Bảng loại

Bước này **không loại**; nó chỉ ghi trạng thái. Việc loại diễn ra ở `step06_queries.py`.

| Trạng thái của 371 repo chính | Ý nghĩa | Xử lý | Repo |
|---|---|---|---:|
| `SCOPE_VERIFIED` | Bình thường | Giữ | 345 |
| `SOURCE_PATH_COLLISION` | Hai thư viện ghi cùng một tệp với nội dung khác nhau | Giữ, gắn cờ | 23 |
| `NO_ENTRY_POINT` | Không có điểm vào | Loại ở bước 6 | 3 |

### Thống kê mô tả tại điểm này

**Lượt phát hiện điểm vào theo loại**. Một hàm có thể được phát hiện ở nhiều loại, nên tổng lớn hơn số điểm vào.

| Loại | Trong ứng dụng | Trong thư viện | Tổng |
|---|---:|---:|---:|
| Route web, view | 18.370 | 13.986 | 32.356 |
| Hook, middleware | 1.091 | 4.920 | 6.011 |
| Khối `__main__`, lệnh khai báo | 2.627 | 268 | 2.895 |
| Công cụ, handler MCP | 1.756 | 0 | 1.756 |
| Lệnh CLI | 485 | 1 | 486 |

**Phân bố theo repo**

| Đại lượng | Số mẫu | Nhỏ nhất | 25% | Trung vị | 75% | 95% | Lớn nhất | Trung bình |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Điểm vào | 376 | 0 | 24 | 63,5 | 139 | 461 | 928 | 115,6 |
| Trong đó ở thư viện | 376 | 0 | 1 | 8,5 | 48 | 165 | 851 | 51 |
| Nút cây cú pháp của ứng dụng | 376 | 3.187 | 17.087 | 36.003,5 | 105.425 | 402.586 | 1.087.452 | 97.815,2 |
| Thư viện trong phạm vi | 376 | 0 | 59 | 81 | 116 | 206 | 375 | 93,5 |

**Kiểm từng lượt thư viện với PyPI**

| Kết quả | Số lượt | Tỷ lệ |
|---|---:|---:|
| Khớp | 35.131 | >99,9% |
| Không đưa được mã vào phạm vi | 5 | <0,1% |
| Tệp cài không hợp bản Python | 4 | <0,1% |

### Nhận xét

- 298/376 repo có điểm vào nằm trong thư viện, nhiều nhất từ `django` (7.390) và `wagtail` (6.930).
- Ứng dụng được bật từ dòng lệnh ngoài mã, như `uvicorn main:app`, không được tính là điểm vào.

## `step05_calibrate.py`: thử giới hạn chạy công cụ

Chạy thử PyShare trên 5 repo phát triển để biết mức thời gian và bộ nhớ hợp lý. Bước này chạy trên dữ liệu thử `v14`, chưa khóa trong v16.

|  |  |
|---|---|
| Cách chạy | `python -m experiments.reachability_pipeline.step05_calibrate --work artifacts/pipeline_runs/reachability-v14-caltry --worker-hours 0.5 --scheduled-slots 1 --memory-mib 16384` |
| Đầu vào | 5 repo phát triển |
| Đầu ra | 484 phép đo |

### Bảng loại

**Không loại query nào.** Ứng dụng lớn hoặc chạy quá giờ vẫn nằm trong benchmark.

### Thống kê mô tả tại điểm này

**Kết quả đo theo đơn vị**

| Đơn vị | Xong | Hết bộ nhớ | Hết giờ | Tổng |
|---|---:|---:|---:|---:|
| Ứng dụng | 5 | 0 | 0 | 5 |
| Một thư viện | 469 | 2 | 3 | 474 |
| Cả môi trường | 3 | 2 | 0 | 5 |

**Phép đo đã xong**

| Đại lượng | Số mẫu | Nhỏ nhất | 25% | Trung vị | 75% | 95% | Lớn nhất | Trung bình |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Thời gian (giây) | 477 | 1,2 | 1,3 | 1,6 | 2,7 | 23 | 496 | 8,7 |
| Bộ nhớ đỉnh (MiB) | 477 | 77 | 79 | 84 | 105 | 240 | 8.739 | 184,1 |

### Nhận xét

- Các repo này không nằm trong benchmark, nên việc chỉnh giới hạn không dùng dữ liệu đánh giá.

## `step06_vf_map.py`: gắn hàm lỗi vào đúng phiên bản (agent review)

Chương trình so hàm lỗi ứng viên với mã của từng phiên bản đã cài và dựng hồ sơ. Agent đọc bản vá và mã, rồi quyết định hàm nào là chỗ lỗi. Chương trình kiểm lại hàm đó tồn tại và duy nhất.

|  |  |
|---|---|
| Cách chạy | `python -m experiments.reachability_pipeline.step06_vf_map --work artifacts/pipeline_runs/reachability-v15 --out artifacts/pipeline_runs/vf-review-v15 --packets` |
| Đầu vào | 291 hồ sơ CVE–thư viện |
| Đầu ra | 848 quyết định theo phiên bản |

### Bảng loại

Đơn vị: **trường hợp CVE–phiên bản**. Tỷ lệ tính trên số còn lại ngay trước điều kiện đó.

| Mã | Bị loại khi | Vì sao loại | Loại | Tỷ lệ | Còn lại |
|---|---|---|---:|---:|---:|
|  | Đầu vào |  |  |  | 848 |
| `UNSURE, không có hàm` | Agent không chỉ ra được hàm nào | Không có đích để tìm đường | 10 | 1,2% | 838 |
| `ABSENT` | Phiên bản không chứa đoạn mã lỗi | Không có lỗi để hỏi | 4 | 0,5% | 834 |
| **Còn lại** |  |  | **14** | **1,7%** | **834** |

### Thống kê mô tả tại điểm này

**Chương trình so khớp và quyết định của agent**

| Chương trình | `CONFIRMED` | `REMAPPED` | `UNSURE` | `ABSENT` | Tổng |
|---|---:|---:|---:|---:|---:|
| Khớp đủ | 745 | 6 | 17 | 4 | 772 |
| Khớp một phần | 10 | 43 | 2 | 0 | 55 |
| Không khớp | 0 | 18 | 3 | 0 | 21 |
| **Tổng** | 755 | 67 | 22 | 4 | 848 |

**Phân bố**

| Đại lượng | Số mẫu | Nhỏ nhất | 25% | Trung vị | 75% | 95% | Lớn nhất | Trung bình |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Phiên bản mỗi hồ sơ | 291 | 1 | 1 | 2 | 4 | 8 | 19 | 2,9 |
| Hàm lỗi mỗi phiên bản | 834 | 1 | 1 | 1 | 2 | 3 | 10 | 1,4 |

**10 thư viện có nhiều trường hợp nhất**

| Thư viện | Số trường hợp | Tỷ lệ |
|---|---:|---:|
| aiohttp | 119 | 14,0% |
| django | 111 | 13,1% |
| authlib | 104 | 12,3% |
| fastmcp | 33 | 3,9% |
| werkzeug | 33 | 3,9% |
| pyjwt | 27 | 3,2% |
| strawberry-graphql | 24 | 2,8% |
| flask-cors | 20 | 2,4% |
| nicegui | 20 | 2,4% |
| django-allauth | 19 | 2,2% |

### Nhận xét

- Khi chương trình khớp đủ, agent giữ nguyên 745/772 trường hợp. Khi khớp một phần hoặc không khớp, agent đổi sang hàm khác ở 61 trường hợp.
- Agent ghi nghi ngờ về chú thích gốc ở 216 dòng, thuộc 81 hồ sơ.
- Chưa có người duyệt các quyết định này.

## `step06_queries.py`: tạo query

Ghép cặp CVE–repo, thư viện đã cài, hàm lỗi và điểm vào thành query. Mọi query đủ điều kiện đều được đưa đi gán nhãn.

|  |  |
|---|---|
| Cách chạy | `python -m experiments.reachability_pipeline.step06_queries --work artifacts/pipeline_runs/reachability-v16 --vf-bindings vf-bindings.jsonl` |
| Đầu vào | 1.301 query |
| Đầu ra | 1.272 query sẵn sàng |

### Bảng loại

Đơn vị: **query**. Tỷ lệ tính trên số còn lại ngay trước điều kiện đó.

| Mã | Bị loại khi | Vì sao loại | Loại | Tỷ lệ | Còn lại |
|---|---|---|---:|---:|---:|
|  | Đầu vào |  |  |  | 1.301 |
| `VF_BINDING_MISSING` | Không gắn được hàm lỗi vào phiên bản đã cài | Không có đích | 12 | 0,9% | 1.289 |
| `NO_ENTRY_POINT` | Ứng dụng không có điểm vào | Không có nơi bắt đầu | 10 | 0,8% | 1.279 |
| `VF_ABSENT_IN_RELEASE` | Phiên bản đã cài không chứa đoạn lỗi | Không có lỗi để hỏi | 7 | 0,5% | 1.272 |
| **Còn lại** |  |  | **29** | **2,2%** | **1.272** |

### Thống kê mô tả tại điểm này

**Quy mô**

| Đại lượng | Giá trị |
|---|---:|
| Cặp CVE–repo | 1.272 |
| Repo | 358 |
| CVE | 287 |
| Thư viện có lỗi | 100 |
| Repo chỉ có một CVE | 177 |
| CVE chỉ có ở một repo | 112 |

**Mức tập trung**

| Đại lượng | Số mẫu | Nhỏ nhất | 25% | Trung vị | 75% | 95% | Lớn nhất | Trung bình |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| CVE mỗi repo | 358 | 1 | 1 | 2 | 4 | 13 | 33 | 3,5 |
| Repo mỗi CVE | 287 | 1 | 1 | 2 | 6 | 16 | 29 | 4,4 |

**Mức nghiêm trọng**

| Mức | Số cặp | Tỷ lệ |
|---|---:|---:|
| CRITICAL | 70 | 5,5% |
| HIGH | 389 | 30,6% |
| MODERATE | 638 | 50,2% |
| LOW | 175 | 13,8% |

**Loại điểm yếu**

| Nhóm | Số cặp | Tỷ lệ |
|---|---:|---:|
| Khác | 370 | 29,1% |
| Tiêu tốn tài nguyên | 246 | 19,3% |
| Kiểm soát truy cập | 188 | 14,8% |
| Chèn mã, dữ liệu | 162 | 12,7% |
| Xử lý đường dẫn | 158 | 12,4% |
| Tham chiếu ra ngoài | 148 | 11,6% |

**10 thư viện có nhiều cặp nhất**

| Thư viện | Số cặp | Tỷ lệ |
|---|---:|---:|
| authlib | 187 | 14,7% |
| aiohttp | 130 | 10,2% |
| django | 114 | 9,0% |
| pyjwt | 92 | 7,2% |
| python-multipart | 59 | 4,6% |
| fastmcp | 54 | 4,2% |
| flask-cors | 45 | 3,5% |
| werkzeug | 44 | 3,5% |
| starlette | 30 | 2,4% |
| social-auth-app-django | 28 | 2,2% |

**Quan hệ phụ thuộc**

| Loại | Số query | Tỷ lệ |
|---|---:|---:|
| Trực tiếp | 960 | 75,5% |
| Gián tiếp | 312 | 24,5% |

**Số hàm lỗi phải xét**

| Số hàm | Số query | Tỷ lệ |
|---|---:|---:|
| 1 | 925 | 72,7% |
| 2 | 262 | 20,6% |
| 3–5 | 82 | 6,4% |
| 6–10 | 3 | 0,2% |

**Phân bố**

| Đại lượng | Số mẫu | Nhỏ nhất | 25% | Trung vị | 75% | 95% | Lớn nhất | Trung bình |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Điểm vào mỗi query | 1.272 | 1 | 24 | 61 | 122 | 503 | 928 | 109,2 |
| Hàm lỗi mỗi query | 1.272 | 1 | 1 | 1 | 2 | 3 | 10 | 1,4 |

### Nhận xét

- Tập query v16 được dựng lại khi đóng băng dữ liệu đánh giá, vì bước 6 chưa khóa chính thức: 123 query của các repo trùng đường dẫn được đưa vào thay vì bị loại.
- Tổng số cặp (hàm lỗi, query) phải xét là 1.782.

## `step07_agent.py`: gán nhãn (agent review)

Agent đi ngược từ hàm lỗi, tìm người gọi từng bước tới khi gặp điểm vào hoặc hết người gọi. Chương trình kiểm từng hàm, từng dòng gọi, và kiểm nhãn âm đã xét hết hàm lỗi.

|  |  |
|---|---|
| Cách chạy | `python -m experiments.reachability_pipeline.step07_agent --work artifacts/pipeline_runs/reachability-v16 --packets --all` |
| Đầu vào | 1.272 query |
| Đầu ra | 1.270 query có nhãn |

### Bảng loại

Đơn vị: **query**. Tỷ lệ tính trên số còn lại ngay trước điều kiện đó.

| Mã | Bị loại khi | Vì sao loại | Loại | Tỷ lệ | Còn lại |
|---|---|---|---:|---:|---:|
|  | Đầu vào |  |  |  | 1.272 |
| `OUT_OF_SCOPE_PYTHON2` | Mọi đường gọi ứng viên đi qua mã ứng dụng Python 2 | Chỉ xét mã đọc được theo Python 3 | 2 | 0,2% | 1.270 |
| **Còn lại** |  |  | **2** | **0,2%** | **1.270** |

### Thống kê mô tả tại điểm này

**Nhãn**

| Nhãn | Số query | Tỷ lệ |
|---|---:|---:|
| Không tới được | 790 | 62,2% |
| Tới được | 480 | 37,8% |

**Theo quan hệ phụ thuộc**

| Loại | Query | Tới được | Không tới được | Tỷ lệ tới được |
|---|---:|---:|---:|---:|
| Trực tiếp | 958 | 434 | 524 | 45,3% |
| Gián tiếp | 312 | 46 | 266 | 14,7% |

**Theo mức nghiêm trọng**

| Mức | Query | Tới được | Không tới được | Tỷ lệ tới được |
|---|---:|---:|---:|---:|
| CRITICAL | 70 | 27 | 43 | 38,6% |
| HIGH | 388 | 159 | 229 | 41,0% |
| MODERATE | 637 | 237 | 400 | 37,2% |
| LOW | 175 | 57 | 118 | 32,6% |

**Theo loại điểm yếu**

| Nhóm | Query | Tới được | Không tới được | Tỷ lệ tới được |
|---|---:|---:|---:|---:|
| Khác | 370 | 148 | 222 | 40,0% |
| Tiêu tốn tài nguyên | 245 | 120 | 125 | 49,0% |
| Kiểm soát truy cập | 188 | 89 | 99 | 47,3% |
| Chèn mã, dữ liệu | 161 | 44 | 117 | 27,3% |
| Xử lý đường dẫn | 158 | 51 | 107 | 32,3% |
| Tham chiếu ra ngoài | 148 | 28 | 120 | 18,9% |

**10 thư viện có nhiều query nhất**

| Thư viện | Query | Tới được | Không tới được | Tỷ lệ tới được |
|---|---:|---:|---:|---:|
| authlib | 187 | 43 | 144 | 23,0% |
| aiohttp | 130 | 52 | 78 | 40,0% |
| django | 114 | 62 | 52 | 54,4% |
| pyjwt | 92 | 20 | 72 | 21,7% |
| python-multipart | 59 | 33 | 26 | 55,9% |
| fastmcp | 54 | 0 | 54 | 0,0% |
| flask-cors | 45 | 30 | 15 | 66,7% |
| werkzeug | 44 | 24 | 20 | 54,5% |
| starlette | 30 | 25 | 5 | 83,3% |
| social-auth-app-django | 28 | 21 | 7 | 75,0% |

**Độ dài bằng chứng**

| Đại lượng | Số mẫu | Nhỏ nhất | 25% | Trung vị | 75% | 95% | Lớn nhất | Trung bình |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Số lời gọi trên đường tới được | 480 | 0 | 4 | 8 | 15 | 25 | 39 | 9,7 |
| Số bước gián tiếp trên đường | 480 | 0 | 0 | 1 | 5 | 15 | 21 | 3,2 |
| Số nhánh đã xét ở nhãn không tới được | 790 | 2 | 5 | 6 | 7 | 10 | 15 | 6,2 |

**Độ dài đường gọi**

| Số lời gọi | Số đường | Tỷ lệ |
|---|---:|---:|
| 0 (điểm vào chính là hàm lỗi) | 42 | 8,8% |
| 1–3 | 74 | 15,4% |
| 4–7 | 120 | 25,0% |
| 8–15 | 133 | 27,7% |
| 16–25 | 99 | 20,6% |
| trên 25 | 12 | 2,5% |

**Cờ cần chú ý**

| Đại lượng | Giá trị |
|---|---:|
| Đường có bước gián tiếp | 308 |
| Đường đi ra ngoài phần truy ngược từ hàm lỗi | 90 |
| Nhãn âm nhưng có đường bắt đầu ở nơi luật không coi là điểm vào | 61 |
| Hàm lỗi do agent chưa chắc | 15 |
| Advisory còn nhắc hàm lỗi khác | 12 |
| Đường giữ từ v15, chỉ chương trình kiểm lại | 339 |

### Nhận xét

- Thư viện trực tiếp tới được 45,3%, thư viện gián tiếp chỉ 14,7%.
- 790 query có cài bản lỗi nhưng không có đường gọi tới hàm lỗi. Nếu nhãn đúng, đây là phần mà công cụ chỉ so phiên bản sẽ báo thừa.
- Thư viện có từ 20 query trở lên mà không query nào tới được: `fastmcp` (54), `django-allauth` (23). Nên ưu tiên khi có người duyệt.
- Một agent khác gán lại 40 query mà không biết nhãn cũ: khớp 39. Con số này đo độ ổn định, không đo độ đúng.

## `build_dataset.py`: đóng gói dataset

Ghép mọi đầu ra thành bảng, kiểm chéo từng nhãn với query, tính thống kê và tạo tệp zip. Không sửa nhãn nào.

|  |  |
|---|---|
| Cách chạy | `python -m experiments.reachability_pipeline.build_dataset --out <thư mục trống> --zip <tên>.zip` |
| Đầu vào | 1.270 query có nhãn |
| Đầu ra | Gói dataset và `excluded_queries.csv` |

### Bảng loại

Không loại thêm. Script dừng nếu có nhãn không khớp bằng chứng.

### Thống kê mô tả tại điểm này

**Dataset cuối**

| Đại lượng | Giá trị |
|---|---:|
| Query | 1.270 |
| Ứng dụng | 358 |
| CVE | 285 |
| Thư viện có lỗi | 99 |
| Tới được / không tới được | 480 / 790 |
| Query bị loại, có ghi log | 31 |
| Điểm vào | 41.523 |
| Lượt thư viện trong các môi trường | 33.577 |

**Ứng dụng trong dataset cuối**

| Đại lượng | Số mẫu | Nhỏ nhất | 25% | Trung vị | 75% | 95% | Lớn nhất | Trung bình |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Sao GitHub | 358 | 0 | 4 | 14 | 68 | 1.077 | 27.731 | 266,0 |
| Mã Python (byte) | 358 | 30.477 | 140.293 | 313.018 | 940.754 | 4.297.514 | 9.181.949 | 889.484,9 |
| Thư viện đã cài | 358 | 3 | 59 | 81 | 116 | 209 | 375 | 93,8 |
| Query mỗi ứng dụng | 358 | 1 | 1 | 2 | 4 | 13 | 33 | 3,5 |

## Các file không tham gia tạo benchmark

Chúng chỉ phục vụ đo công cụ hoặc tra cứu, nên không có bảng loại.

| File | Việc nó làm | Ghi chú |
|---|---|---|
| `tools/run_scanners.py` | Bước 4.5: chạy công cụ SCA | Đã chạy trên v15, không chạy trên v16 |
| `step08_*.py`, `tools/pyshare_*.py` | Chạy và chấm PyShare, PyFlow, PyCG | Dùng benchmark, không sửa benchmark |
| `step09_lookup.py` | Tra cứu một CVE hoặc kiểm lại dữ liệu đã khóa |  |
| `export_outputs.py` | Xuất đầu ra từng bước thành CSV | Kết quả ở `results/reachability-v16/` |
