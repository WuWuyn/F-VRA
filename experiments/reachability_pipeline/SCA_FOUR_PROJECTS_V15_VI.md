# Đối chiếu bốn công cụ SCA trên 376 repo v15

**Chốt lúc 18:08 ngày 13/12/2026, giờ Việt Nam.** Đã có biên nhận cho Snyk và Semgrep trên 376/376 repo, gồm các lượt chạy lại.

## 1. Đầu vào và đơn vị đếm

Dùng cùng 371 repo chính và 5 repo phát triển. Mỗi repo gắn với đúng commit và SHA-256 của archive từ bước 4.1. Đã xác minh cả 376 archive và giải nén 228.142 tệp thường. Một cảnh báo được tính một lần cho mỗi bộ **repo, distribution PyPI, phiên bản và CVE**. Tên và phiên bản được chuẩn hóa theo Python Packaging. CVE và GHSA được đối chiếu với đúng distribution của danh mục 1.503 CVE. [Cohort](../../artifacts/pipeline_runs/sca-four-v15-20261213/cohort.json) · [Biên nhận nguồn](../../artifacts/pipeline_runs/sca-four-v15-20261213/source-receipts.json)

## 2. Phạm vi từng công cụ

| Công cụ | Repo có thành phần Python | Repo có cảnh báo nghiên cứu | Bộ cảnh báo | CVE khác nhau |
|---|---:|---:|---:|---:|
| OSV-Scanner | 371 | 371 | 10.352 | 509 |
| pip-audit | 373 | 371 | 9.914 | 488 |
| Semgrep Supply Chain | 371 | 368 | 9.806 | 489 |
| Snyk Open Source | 222 | 220 | 4.491 | 365 |

Trong các đầu ra đã thu, hợp bốn công cụ có **11.142** bộ cảnh báo, giao cả bốn có **3.742**. Có **220 repo** mà cả bốn công cụ đều cho thấy ít nhất một thành phần Python. Bảng sau chỉ tính các repo ấy. Hai công cụ có thể đọc các tệp hoặc các phiên bản khác nhau trong cùng một repo.

| Công cụ | Bộ cảnh báo trên tập repo chung | Bộ chỉ công cụ này báo trên tập repo chung |
|---|---:|---:|
| OSV-Scanner | 6.456 | 286 |
| pip-audit | 6.173 | 53 |
| Semgrep Supply Chain | 6.045 | 0 |
| Snyk Open Source | 4.444 | 589 |

Trên tập repo chung, hợp có **7.118** bộ và giao cả bốn có **3.742** bộ. Các số này đo sự đồng thuận giữa đầu ra của scanner. Việc đánh giá đúng, sai hoặc bỏ sót còn cần nhãn độc lập.

## 3. Phần giao theo từng cặp

| Công cụ A | Công cụ B | Repo cả hai có thành phần Python | Cả hai báo, mọi repo đã có đầu ra | Cả hai báo, tập repo chung của bốn công cụ |
|---|---|---:|---:|---:|
| OSV-Scanner | pip-audit | 368 | 9.716 | 6.100 |
| OSV-Scanner | Semgrep Supply Chain | 370 | 9.735 | 6.026 |
| OSV-Scanner | Snyk Open Source | 220 | 3.844 | 3.844 |
| pip-audit | Semgrep Supply Chain | 368 | 9.563 | 5.975 |
| pip-audit | Snyk Open Source | 222 | 3.850 | 3.806 |
| Semgrep Supply Chain | Snyk Open Source | 221 | 3.844 | 3.801 |

### Độ phủ ngoài phạm vi 1.503 CVE

Mỗi ô là số repo mà đầu ra cho thấy ít nhất một thành phần thuộc hệ sinh thái tương ứng. Một repo đa ngôn ngữ có thể xuất hiện ở nhiều dòng. Dấu gạch ngang biểu thị hệ sinh thái nằm ngoài phạm vi của phép đo pip-audit.

| Hệ sinh thái | OSV-Scanner | pip-audit | Semgrep Supply Chain | Snyk Open Source |
|---|---:|---:|---:|---:|
| PyPI | 371 | 373 | 371 | 222 |
| Maven | 1 | — | 0 | 0 |
| Pub | 1 | — | 1 | 0 |
| RubyGems | 1 | — | 1 | 1 |
| crates.io | 3 | — | 3 | 0 |
| npm | 122 | — | 117 | 112 |
| Chưa xác định | 1 | — | 0 | 0 |

## 4. Repo thiếu dữ liệu và cảnh báo phân tích

| Trạng thái của repo | Snyk | Semgrep |
|---|---:|---:|
| Có thành phần Python | 222 | 371 |
| Chỉ có thành phần của hệ sinh thái khác | 49 | 1 |
| Có output nhưng chưa thấy thành phần | 2 | 4 |
| CLI báo thiếu manifest hỗ trợ | 86 | 0 |
| Lỗi quét | 17 | 0 |
| Thiếu JSON đọc được, kể cả hết giờ | 0 | 0 |
| Chưa có biên nhận | 0 | 0 |

Semgrep ghi chẩn đoán trong JSON ở 83 repo và có subproject chưa giải được ở 47 repo. Snyk có phần tử báo lỗi ở 196 repo. Một repo có thể đồng thời có kết quả hợp lệ ở một tệp và có lỗi ở tệp khác. Ô trống ở cột số cảnh báo trong CSV biểu thị thiếu bằng chứng về thành phần Python. [CSV từng repo](../../artifacts/pipeline_runs/sca-four-v15-20261213/projects.csv) · [Tổng theo cohort](../../artifacts/pipeline_runs/sca-four-v15-20261213/summary.json)

Đã kiểm tra các tệp Python bị Snyk bỏ sót ở **376/376 repo**. Trong 432 tệp requirements hoặc Pipfile gốc được chạy lại, 249 tệp cho kết quả có dependency Python, bổ sung **1.838** bộ cảnh báo vào bảng so sánh. Mỗi lượt dùng pip 26.3.1 để đọc metadata wheel, và truyền `--allow-missing` cho bộ phân tích Python của Snyk.

**Bổ sung cho uv.** Dùng uv 0.9.29 để xuất requirements từ lockfile ở chế độ frozen, offline, bao gồm các nhóm và extras. Chỉ giữ phiên bản có cả trong bản xuất và trong các wheel của repo ở bước 4.3. Snyk đã đọc được dependency trên đầu vào chuyển đổi ở **180 repo**, với **1.081** bộ cảnh báo khớp đúng pin đã xuất. Trong đó **858** bộ bổ sung cho kết quả trên tệp gốc. Nếu cộng cả phép chuyển đổi, Snyk phủ **356 repo Python** và **5.349** bộ cảnh báo. Khi đó có 352 repo cả bốn công cụ đọc được thành phần Python và **4.511** bộ cảnh báo cả bốn cùng thấy. Các bảng bốn công cụ ở trên chỉ dùng đầu vào gốc của Snyk. [Lệnh chạy lại](../../artifacts/pipeline_runs/sca-four-v15-20261213/snyk_retry.py)

## 5. Quy trình quét

1. **OSV-Scanner 2.2.3.** Đọc lại JSON của lần quét đệ quy toàn bộ snapshot với `--no-ignore --no-resolve`. Kiểm lại 10.352 bộ cảnh báo trong danh mục nghiên cứu.
2. **pip-audit 2.10.1.** Đọc lại kết quả kiểm các cặp package và phiên bản được ghim chính xác trong manifest hoặc lockfile Python của toàn dự án. Ghép kết quả về từng repo. Kiểm lại 9.914 bộ và 9.716 bộ trùng với OSV. [Báo cáo hai công cụ](SCA_FULL_PROJECTS_2026-12-13_VI.md)
3. **Snyk Open Source 1.1307.4.** Chạy `snyk test --all-projects --dev` trên các manifest khai báo được runner nhận diện ở mọi độ sâu. Với Python, cung cấp metadata của wheel đã cài ở bước 4.3 và dùng Python 3.12, pip và Pipenv. Dùng `--skip-unresolved=true` cho dependency mà môi trường này không giải được. Dữ liệu dependency được gửi tới Snyk. Phạm vi chịu ảnh hưởng của danh sách tệp được staging, các trình quản lý gói được CLI hỗ trợ và phiên bản Python. Script xây dựng như `setup.py` và Gradle nằm ngoài danh sách staging. Giới hạn 600 giây cho mỗi lệnh test. [Runner Snyk](../../artifacts/pipeline_runs/sca-four-v15-20261213/snyk_test.py) · [Định dạng Python được Snyk hỗ trợ](https://docs.snyk.io/supported-languages/supported-languages-list/python/snyk-cli-for-python)
   Trong 376 repo có 194 repo chứa ít nhất một `uv.lock`. Khi thử trực tiếp một lockfile cùng `pyproject.toml` gốc và uv 0.9.29, CLI của lần đo trả `Could not detect package manager for file: uv.lock`. Một repo dùng uv vẫn có thể có kết quả Snyk từ requirements hoặc một lockfile khác. [Điều kiện hỗ trợ uv của Snyk](https://docs.snyk.io/supported-languages/supported-languages-list/python/support-for-uv)
4. **Semgrep Supply Chain 1.168.0.** Chạy một lần độc lập từ thư mục gốc của từng snapshot. CLI xác thực để lấy cấu hình và rule. `ci --supply-chain --dry-run --metrics=off` giữ findings và JSON trên máy. Lượt đầu dùng một job cho mỗi repo, giới hạn 900 giây cho mỗi lệnh. Đã chạy lại 1 repo bằng ba job với ngân sách 1.800 giây, trong đó 1 repo đã trả kết quả. Tệp được xét còn phụ thuộc bộ lọc của Semgrep. [Runner Semgrep](../../artifacts/pipeline_runs/sca-four-v15-20261213/sem_local.py)
   Snyk dùng dịch vụ advisory tại thời điểm quét. Semgrep lấy rule theo cấu hình tài khoản ở từng lượt chạy. Kết quả thô được giữ trên máy. Hai công cụ này không cung cấp cho phép đo một snapshot advisory có thể khóa về ngày cutoff của mã nguồn.
5. **Đối chiếu.** Khử trùng lặp theo bốn trường, rồi tính hợp, giao, độ phủ theo repo và các phần chỉ một công cụ báo. [Mã đối chiếu](../../artifacts/pipeline_runs/sca-four-v15-20261213/compare.py)

## 6. Tín hiệu reachability từ Semgrep

Trong các bộ cảnh báo nghiên cứu của Semgrep, **453** có ít nhất một finding mà rule reachability trả `reachable=true`. **6.459** có rule reachability nhưng chưa có finding dương. **2.894** chỉ có cảnh báo dependency từ các rule khác. Bước đánh giá đường gọi từ điểm vào của ứng dụng đến đúng hàm lỗi trên artifact đã cài là một phép đo riêng. [Kết quả thử trên tập phát triển](MEASUREMENTS_2026-12-13_VI.md)
