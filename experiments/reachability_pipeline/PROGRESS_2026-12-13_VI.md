# Tiến độ benchmark CVE reachability đến ngày 13/12/2026

**Cập nhật sau thời điểm chốt bảng tiến độ.** Bước 4.5 đã đo xong với OSV-Scanner và pip-audit trên inventory v15. Trên 1.300 cặp chính có trạng thái cài `COMPLETE`, hai công cụ lần lượt báo 1.300 và 1.260 cặp. Các bảng bên dưới giữ mốc bàn giao trước đợt đo. [Báo cáo phép đo tiếp theo](MEASUREMENTS_2026-12-13_VI.md)

Phép đo toàn dự án dùng cùng 376 commit cho OSV-Scanner, pip-audit, Semgrep Supply Chain và Snyk Open Source. Báo cáo ghi số repo từng công cụ đọc được dependency Python, cảnh báo trùng sau chuẩn hóa và tín hiệu reachability của Semgrep. [Đối chiếu bốn công cụ SCA](SCA_FOUR_PROJECTS_V15_VI.md)

**Bước 1 đến hết 4.4 đã khóa trong `reachability-v15`.** Bước 3b đã chạy trên đầy đủ 62.749 repo. Bước 5 có phép đo thử. Bước 6 có tập query với ánh xạ hàm tạm. Bước 7 có 97 phiếu agent trong pilot và 1.134 phiếu nháp trong đợt mở rộng. Chưa có bộ nhãn tham chiếu đã phân xử hoặc kết quả so sánh chính thức của bước 8.

Số liệu dưới đây được đọc từ các báo cáo JSON và đếm lại từ các dòng dữ liệu trong workspace. Đã tính SHA-256 của **37/37 tệp đầu ra khai báo trong 12 manifest v15**, tất cả đều khớp. Hash tương ứng trong manifest v14 cũng trùng cho cả 37 tệp. Phép kiểm này bao phủ đầu ra của các stage. Tài liệu dùng mốc quan sát dữ liệu là **00:00 UTC ngày 01/12/2026**, tương đương **07:00 giờ Việt Nam**. [Workspace v15](../../artifacts/pipeline_runs/reachability-v15) · [Bản lưu trong Git cho bước 1–3c](results/reachability-v8/README.md)

| Mốc | Số liệu tại thời điểm báo cáo | Trạng thái |
|---|---|---|
| 1–2. Khóa tập CVE | 1.503 CVE thuộc 366 package | Đã khóa |
| 3a–3c. Tìm và xác minh downstream | 1.899 cặp CVE–repo, 466 repo, 345 CVE | Đã khóa |
| 4.1. Khóa tập ứng dụng | 371 repo chính với 1.363 cặp, thêm 5 repo phát triển với 5 cặp | Đã khóa |
| 4.2–4.4. Kiểm môi trường và scope | Trong 359 scope chính đủ điều kiện, 1.257 cặp có trạng thái cài `COMPLETE`, phủ 351 repo và 288 CVE | Đếm từ profile v15 |
| 4.5. Đối chiếu scanner SCA trên cohort này | Chưa có stage kết quả | Dự kiến |
| 5. Hiệu chỉnh | 484 phép đo trên 5 repo phát triển | Có kết quả trong workspace thử |
| 6. Xác minh VF và lấy mẫu | 848 dòng cần duyệt theo bản phát hành. Tập tạm có 1.240 query sẵn sàng cho agent đọc | Chưa khóa |
| 7. Lập nhãn tham chiếu | Pilot 97 query. Đợt mở rộng có phiếu nháp cho 1.134/1.240 query | Chưa có nhãn tham chiếu đã khóa |
| 8. So sánh công cụ | Chưa có run đánh giá chính trong v15 | Chưa có số cuối |

## Bước 1 · Từ seed CVE→VF đến cặp CVE–package

| Điều kiện | Loại | Còn lại |
|---|---:|---:|
| Dòng seed đầu vào | | 1.699 |
| Mã trong dòng không quy được về CVE | 60 | 1.639 |
| Dòng không xác minh được ngày công bố qua bất kỳ alias nào | 10 | 1.629 dòng |
| Sau khi chuẩn hóa và gộp theo CVE–package | | 1.629 cặp trên 374 package |
| Cặp thiếu advisory PyPI đã duyệt | 24 | **1.605 cặp có khoảng phiên bản bị ảnh hưởng** |

Audit ghi 11 dòng gặp vấn đề ngày công bố, trong đó một dòng vẫn được giữ nhờ alias khác. Số dòng giữ và số cặp cuối tình cờ bằng nhau. Có năm cặp được gộp từ hai dòng seed mỗi cặp. Ở chiều ngược lại, ba dòng đóng góp cho hai cặp mỗi dòng và một dòng đóng góp cho ba cặp. Đầu ra chi tiết gồm **175.001 bộ ba CVE–package–phiên bản**, **557.399 dòng tệp phát hành** và **2.704 dòng VF ứng viên**. VF là hàm được chú thích có liên quan đến lỗi. [Tóm tắt thu thập](../../artifacts/pipeline_runs/reachability-v15/cves/collection-summary.json) · [Manifest và các bảng nguồn](../../artifacts/pipeline_runs/reachability-v15/cves/manifest.json)

## Bước 2 · Khóa danh mục trước khi tìm repo

| Điều kiện | Loại | Còn lại |
|---|---:|---:|
| Cặp đưa vào | | 1.629 |
| Thiếu advisory với khoảng phiên bản được hỗ trợ | 24 | 1.605 |
| Thiếu tệp phát hành bị ảnh hưởng tại cutoff | 95 | 1.510 |
| Thiếu VF ứng viên kèm tham chiếu upstream | 7 | **1.503** |

| Phân bố của 1.503 CVE | Số lượng |
|---|---|
| Mức nghiêm trọng | CRITICAL 222 · HIGH 582 · MODERATE 590 · LOW 109 |
| Nhóm CWE | Injection 356 · kiểm soát truy cập 252 · phân giải đường dẫn 173 · tham chiếu ngoài 149 · tiêu thụ tài nguyên 145 · khác 405 · thiếu CWE 23 |
| Loại package | Web/HTTP 702 · khác 663 · thiếu classifier 112 · dữ liệu 16 · phân tích cú pháp hoặc tuần tự hóa 10 |
| Package có nhiều CVE nhất | Django 140 · Apache Airflow 91 · MLflow 47 · aiohttp 31 · vLLM 31 |

Tổng cộng có 366 package. Hash đầu ra bắt đầu bằng `36828d5c3566` cho report và `dcbb9eeff9f1` cho frame. [Báo cáo phân bố](../../artifacts/pipeline_runs/reachability-v15/cve_sample/report.json)

## Bước 3a · Tìm repo có nhắc đến package

Đã tìm đủ 366/366 package trên 5 loại tệp phụ thuộc, gồm **2.525 lượt thành công**. Có 644 lượt trả về 0 kết quả và 997 lượt có thêm kết quả ngoài trang đầu. Trong 997 lượt đó, requirements chiếm 261, pyproject 239, Poetry 196, uv 190 và Pipfile 111. Chỉ mục phản ánh thời điểm tìm ngày 09/12, sau cutoff 8 ngày. Vì thế bước 3c phải kiểm lại tệp ở commit lịch sử.

| Điều kiện | Loại | Còn lại |
|---|---:|---:|
| Kết quả GitHub trả về | | 118.074 |
| Tên tệp ngoài mẫu hoặc kết quả trùng | 9.917 | 108.157 |
| Kết quả trỏ về upstream của chính package | 633 | **107.524** |
| Trong số giữ lại | | 85.319 kết quả tại thư mục gốc, 74.896 tệp khác nhau theo repo và blob |
| Gộp theo repo | | **62.749 repo** |

| Loại tệp | Kết quả hợp lệ trước lọc upstream | Repo khác nhau sau lọc upstream |
|---|---:|---:|
| requirements | 29.922 | 19.801 |
| pyproject | 27.766 | 20.270 |
| poetry.lock | 19.439 | 10.223 |
| uv.lock | 18.097 | 11.416 |
| Pipfile.lock | 12.933 | 7.098 |

Một repo có thể xuất hiện ở nhiều dòng. Có 28.634 repo có ít nhất một lockfile và 34.115 repo chỉ xuất hiện qua requirements hoặc pyproject. Trong 366 package, 3 package không có kết quả và 4 package chỉ khớp upstream. Còn **359 package và 1.495/1.503 CVE** có ít nhất một repo ứng viên. Sàng theo trang đầu của GitHub tạo mẫu thuận tiện và có thể bỏ sót ứng dụng. [Báo cáo tìm kiếm](../../artifacts/pipeline_runs/reachability-v15/search/report.json) · [Manifest dữ liệu hit và query](../../artifacts/pipeline_runs/reachability-v15/search/manifest.json)

## Bước 3b · Sàng metadata và SBOM

Đã chạy cả hai lượt. Lượt metadata đọc thông tin repo trước, sau đó kiểm lịch sử commit cho những repo còn lại.

| Quy tắc metadata, theo thứ tự áp dụng | Repo bị loại | Repo còn lại |
|---|---:|---:|
| Đầu vào | | 62.749 |
| Thiếu metadata | 7 | 62.742 |
| Thiếu mô tả | 17.021 | 45.721 |
| Private, fork, mirror hoặc template | 441 | 45.280 |
| Đã archive | 1 | 45.279 |
| Tạo sau cutoff | 83 | 45.196 |
| Thiếu từ khóa web | 32.942 | 12.254 |
| Có dấu hiệu thuộc loại dự án ngoài phạm vi | 2.388 | 9.866 |
| Python dưới 30.000 byte | 2.417 | 7.449 |
| Python trên 10.000.000 byte | 232 | 7.217 |
| Python dưới 25% tổng byte | 687 | 6.530 |
| Repo vượt 200 MiB | 171 | 6.359 |
| Thiếu commit trước cutoff | 2 | 6.357 |
| Dưới 10 commit trước cutoff | 500 | 5.857 |
| Thiếu commit trong 365 ngày trước cutoff | 2.311 | **3.546** |

Trong 3.546 repo, **1.266 thiếu SBOM** (bảng kê thành phần phần mềm) và được chuyển thẳng sang 3c để đọc tệp. Trong **2.280 có SBOM**, loại 382 do thiếu framework web, tiếp đó loại 1.541 do thiếu phiên bản khóa khớp. Còn **357 repo qua đường SBOM**. Tổng đầu vào bước 3c là **357 + 1.266 = 1.623 repo**. [Phễu metadata](../../artifacts/pipeline_runs/reachability-v15/repos/report.json) · [Phễu SBOM](../../artifacts/pipeline_runs/reachability-v15/sbom/report.json)

## Bước 3c · Kiểm tệp tại commit trước cutoff

Đã đọc 3.760 tệp phụ thuộc. Trong đó 3.647 tệp đọc đủ qua GraphQL, 113 tệp bị cắt đã được đọc lại qua REST.

| Điều kiện ở cấp repo | Loại | Còn lại |
|---|---:|---:|
| Đầu vào | | 1.623 |
| Không đọc được tệp phụ thuộc | 1 | 1.622 |
| Không có framework web trong các tệp | 182 | 1.440 |
| Không còn cặp CVE–repo nào đạt | 974 | **466 repo** |

| Điều kiện ở cấp cặp CVE–repo | Loại | Còn lại |
|---|---:|---:|
| Cặp ứng viên | | 15.573 |
| Không khóa phiên bản bị ảnh hưởng tại cutoff | 13.350 | 2.223 |
| Không đọc được bản phát hành | 3 | 2.220 |
| VF ngoài mã Python | 1 | 2.219 |
| VF vắng mặt trên phiên bản đã khóa | 305 | 1.914 |
| Cặp đạt nhưng repo chứa cặp trượt điều kiện cấp repo | 15 | **1.899 cặp** |

**466 repo gồm 297 có SBOM và 169 thiếu SBOM**. Kết quả phủ 345 CVE, 111 package. Có 1.478 cặp dependency trực tiếp và 421 cặp bắc cầu. Bằng chứng VF ở bước này gồm 1.845 cặp khớp tên đầy đủ và 54 cặp mới khớp tên trong cùng tệp. Có 208 CVE xuất hiện ở ít nhất hai repo. Trong thứ tự đã xếp, 90 repo đầu đủ để phủ 345 CVE, và cả 466 repo được chuyển sang bước 4. [Phễu và độ phủ](../../artifacts/pipeline_runs/reachability-v15/lockfiles/report.json)

## Bước 4.1 · Sàng mã ứng dụng, duyệt thư viện và khóa cohort

| Quyết định | Thay đổi | Repo còn lại |
|---|---:|---:|
| Repo đã qua 3c, thu archive tại commit đã chọn | | 466 |
| Sàng mã nguồn, ngoài loại ứng dụng nghiên cứu | −57 | 409 |
| Trong 76 repo gắn cờ, kết luận là thư viện | −32 | 377 |
| Trong 76 repo gắn cờ, kết luận thuộc loại khác | −1 | **376** |
| Tách tập phát triển để hiệu chỉnh | 5 sang tập phát triển | **371 repo chính** |

76 phiếu gồm 43 ứng dụng, 32 thư viện và 1 repo loại khác. Người duyệt thấy trước nhãn agent và giữ nguyên cả 76. Hệ số đồng thuận 1,0 ở bảng này đo việc người duyệt giữ hay sửa nhãn gợi ý. Bước 7 có thiết kế đọc độc lập riêng. Dữ liệu archive ở bước sàng chiếm 2,86 GiB.

**Tập chính có 1.363 cặp trên 371 repo, phủ 315 CVE**, giảm 30 CVE so với cuối 3c. Trong tập chính có 419 cặp thuộc repo MCP và 9 CVE chỉ xuất hiện trong nhóm MCP. Năm repo phát triển đóng góp 5 cặp, nên các bảng cài đặt ở bước tiếp theo có mẫu số **1.368 cặp**. [Sàng repo](../../artifacts/pipeline_runs/reachability-v15/screen/report.json) · [Duyệt thư viện](../../artifacts/pipeline_runs/reachability-v15/library/report.json) · [Cohort đã khóa](../../artifacts/pipeline_runs/reachability-v15/downstream/report.json)

## Bước 4.2 · Xác định pin hoạt động trên Linux x86-64

298 repo có lockfile sử dụng được, gồm 187 uv, 81 Poetry, 30 Pipfile. 78 repo cần giải lại phần dependency tại cutoff, đầu vào gồm 71 requirements và 7 pyproject.

| Trạng thái cặp sau khi xét môi trường | Tập chính | Tập phát triển | Tổng |
|---|---:|---:|---:|
| `ACTIVE`, đúng phiên bản có hiệu lực | 1.126 | 4 | 1.130 |
| `PINNED_FOR_RESOLUTION`, giữ pin để giải môi trường | 183 | 1 | 184 |
| `VERSION_DIFFERS`, phiên bản hoạt động khác pin đã ghi ở 3c | 49 | 0 | 49 |
| `NOT_ACTIVE`, dependency không hoạt động trên đích | 5 | 0 | 5 |
| **Tổng** | **1.363** | **5** | **1.368** |

Như vậy **1.314 cặp** được chọn ở cấp cấu hình, gồm 1.309 cặp chính và 5 cặp phát triển. Cần xem thêm kết quả cài ở 4.3. [Báo cáo pin](../../artifacts/pipeline_runs/reachability-v15/pins/report.json)

## Bước 4.3 · Dựng môi trường và kiểm kết quả cài

| Đại lượng | Kết quả |
|---|---|
| Phạm vi cài của 376 repo | 300 theo lát cắt dependency · 25 toàn bộ theo kế hoạch · 51 toàn bộ do thiếu thông tin cạnh dependency |
| Kết quả ở cấp repo | 308 cài đủ phần được yêu cầu · 60 cài một phần · 8 không có gói để cài |
| Số lượt package theo môi trường đã chọn | 7.488 lượt được xét, 6.986 lượt cài được |
| 78 repo cần giải môi trường | 56 giải được · 22 chỉ giữ được các pin cụ thể |
| 1.314 cặp được cấu hình chọn | 1.305 `COMPLETE` · 9 `ENV_INCOMPLETE` |
| Riêng 1.309 cặp của tập chính | **1.300 `COMPLETE` · 9 `ENV_INCOMPLETE`** |

Một repo cài thiếu package trung gian vẫn có thể cài được đúng package đích của một cặp. Vì vậy phải đọc trạng thái theo cặp khi đếm exposure. Trường tổng hợp mang tên `pairs_installed_on_target` đếm cả 1.314 cặp được chọn, trong đó có 9 cặp thiếu môi trường. [Báo cáo cài](../../artifacts/pipeline_runs/reachability-v15/install/report.json) · [Từng cặp trong từng repo](../../artifacts/pipeline_runs/reachability-v15/install/projects.jsonl)

## Bước 4.4 · Kiểm scope và entry point

v15 có **376 profile**, gồm 367 `SCOPE_VERIFIED`, 6 `NO_ENTRY_POINT` và 3 `SOURCE_PATH_COLLISION`. Có 21.583 điểm vào sau gộp và 50 mục chưa phân giải. Các lượt phát hiện theo loại gồm web 17.474, main 1.989, MCP 1.756 và CLI 441. Các lượt phát hiện có thể quy về cùng điểm vào. Ở cấp package, 6.983/6.986 lượt được xác minh, 2 lệch phiên bản Python của artifact và 1 có mã nguồn không dùng được trong scope.

| Giao điều kiện trên tập chính | Scope | Cặp được cấu hình chọn | Trong đó cài `COMPLETE` |
|---|---:|---:|---:|
| Tất cả profile chính | 371 | 1.309 | 1.300 |
| Scope có trạng thái `SCOPE_VERIFIED` | 362 | 1.270 | 1.261 |
| Scope có thêm điều kiện mọi package đều `VERIFIED` | **359** | **1.264** | **1.257** |

**Đính chính mẫu số của báo cáo trước.** 1.264 cặp trên 351 repo và 293 CVE là số cấu hình đích chọn trong 359 scope đủ điều kiện. Trong số đó có 7 cặp `ENV_INCOMPLETE`. Sau kiểm tra cài đặt, còn **1.257 cặp trên 351 repo và 288 CVE**. Các cặp này còn cần xác minh VF trước khi gán nhãn reachability. [Báo cáo profile](../../artifacts/pipeline_runs/reachability-v15/profiles/report.json) · [Các dòng profile dùng để đối chiếu](../../artifacts/pipeline_runs/reachability-v15/profiles/runtime_profiles.jsonl)

**Các lần thử chính sách điểm vào sau v15.** Cả ba tệp preview đều có 376 repo. Số repo có ít nhất một điểm vào trong package tăng qua từng lần, và còn 4 repo thiếu mọi điểm vào ở mỗi preview. Những số này chưa được niêm phong vào một workspace kế tiếp.

| Tệp preview ngày 12/12 | Điểm vào trong app | Điểm vào trong package | Repo có điểm vào trong package |
|---|---:|---:|---:|
| Bản đầu | 22.253 | 7.773 | 109 |
| Hậu tố `b` | 22.953 | 8.269 | 121 |
| Hậu tố `c` | **23.021** | **10.383** | **128** |

Tệp `c` ghi tổng 33.404 điểm vào theo repo. Sự thay đổi tập điểm vào ảnh hưởng trực tiếp đến các phiếu review lập theo phiên bản trước. [Preview đầu](../../artifacts/pipeline_runs/path-review-v15/entrypoints-2026-12-12.jsonl) · [Preview b](../../artifacts/pipeline_runs/path-review-v15/entrypoints-2026-12-12b.jsonl) · [Preview c](../../artifacts/pipeline_runs/path-review-v15/entrypoints-2026-12-12c.jsonl)

## Bước 4.5 và bước 5 · Đối chiếu SCA và hiệu chỉnh analyzer

**4.5.** Chưa có stage đối chiếu kết quả scanner SCA trên cohort mới trong v15. Các số sàng SBOM tại 3b chỉ cho biết repo nào đi tiếp.

**5.** Workspace thử `reachability-v14-caltry` đã ghi **484 phép đo** trên 5 repo phát triển. Có 5 phép đo app, 474 phép đo package và 5 phép đo toàn môi trường. **477 hoàn tất, 4 chạm giới hạn RAM, 3 hết giờ.** Tệp `limits.json` của lần thử ghi 1.800 giây và 16 GiB. Ngưỡng kích thước thu được là 404.300 nút AST cho app, 3.102.432 cho package và 10.461.712 cho môi trường. Phương án 900 giây và 12 GB trong nhật ký là đề xuất sau khi xem số đo. Chưa có stage `calibration` trong v15. Còn phải chốt ngân sách và tham số hội tụ khi dùng chính sách điểm vào mới. [Giới hạn của phép đo thử](../../artifacts/pipeline_runs/reachability-v14-caltry/calibration/limits.json) · [484 phép đo](../../artifacts/pipeline_runs/reachability-v14-caltry/calibration/trials.jsonl) · [Nhật ký quyết định](HANDOFF.md)

## Bước 6 · Ánh xạ VF và tạo query tạm

| Mốc | Số liệu đọc trực tiếp |
|---|---|
| Hồ sơ ánh xạ | 291 nhóm CVE–package, 848 dòng phiên bản/artifact |
| So khớp tự động trước duyệt | 772 khớp đủ · 55 khớp một phần · 21 không khớp |
| Đề xuất của agent | 755 `CONFIRMED` · 67 `REMAPPED` · 4 `ABSENT` · 22 `UNSURE` |
| Phiếu VF | 826 dòng có quyết định điền sẵn, 22 dòng để trống quyết định. Cả 848 dòng còn trống cột người duyệt |
| Query tạo bằng binding tạm | 1.301 query trên 362 repo và 291 CVE |
| Query đủ điều kiện đọc trong lần thử | **1.240 query trên 350 repo và 286 CVE** |
| 61 query còn lại | 22 xung đột đường dẫn nguồn · 16 thiếu điểm vào · 12 thiếu binding · 7 VF vắng mặt trên bản phát hành · 4 thiếu mã nguồn dependency |

Con số 1.301 trong lần tạo query tạm cao hơn 1.300 cặp chính có `environment=COMPLETE` ở bước 4.3 đúng một cặp. Đối chiếu theo repo và CVE cho thấy 1.300 cặp trùng nhau. Với cặp còn lại, profile ghi phiên bản pin dự kiến cài không hoàn tất, trong khi bước 6 ghép một phiên bản bị ảnh hưởng khác có trong inventory của cùng repo. Đó là điểm cần chốt khi khóa quy tắc phiên bản và mẫu số chính thức.

| Tầng lấy mẫu | Query có thể chọn | Query vào pilot |
|---|---:|---:|
| Trực tiếp, một VF | 708 | 53 |
| Trực tiếp, nhiều VF | 225 | 18 |
| Bắc cầu, một VF | 192 | 16 |
| Bắc cầu, nhiều VF | 115 | 10 |
| **Tổng** | **1.240** | **97** |

Mẫu 97 phủ **75 repo và 63 CVE**. Có 89 query trong ngưỡng kích thước hiệu chỉnh và 8 query vượt ngưỡng. [Bảng duyệt VF](../../artifacts/pipeline_runs/vf-review-v15/vf-review-sheet.csv) · [Query tạm](../../artifacts/pipeline_runs/vf-review-v15/provisional/queries/queries.jsonl) · [Phân bổ mẫu](../../artifacts/pipeline_runs/vf-review-v15/provisional/queries/sample_quotas.jsonl)

## Bước 7 · Tiến độ đọc và gán nhãn đường gọi

| Đợt đọc | Phạm vi | Trạng thái hiện tại |
|---|---|---|
| Pilot | 97 query | 97 phiếu agent gồm 13 `REACHABLE`, 83 `UNREACHABLE_IN_SCOPE`, 1 `UNKNOWN`. Có 21 phiếu ghi chú tình huống ngoài scope. Cả 97 dòng còn trống cột người duyệt. |
| Đợt mở rộng | 1.240 bộ hồ sơ, bao gồm các query trong khung pilot | Có **1.134/1.240 tệp quyết định hiện hành (91,5%)**. Còn **106** hồ sơ chưa có `decision.json`. Trong 1.134 tệp có 255 nhãn dương, 866 nhãn âm trong scope, 13 chưa xác định. |

Số 1.134 chỉ đếm `decision.json` một lần trong thư mục từng query. Có thêm 180 bản lưu `decision.v1.json` và 57 bản lưu `decision.v2.json`. Chúng là lịch sử chỉnh sửa. Khi đối chiếu định danh với hồ sơ chứa phiếu, 389 tệp ghi đủ ID 64 ký tự, 745 tệp ghi tiền tố 16 ký tự khớp với ID của hồ sơ. Mức **91,5%** đo tiến độ có tệp nháp. Chưa có stage `reviews` chứa hai đánh giá độc lập và kết quả phân xử. Số phiếu hai đợt không cộng dồn, và phân bố nhãn của agent chưa dùng để tính tỷ lệ reachability của nghiên cứu. [Phiếu pilot](../../artifacts/pipeline_runs/path-review-v15/path-review-sheet.csv) · [Hồ sơ đợt mở rộng](../../artifacts/pipeline_runs/path-review-all/queries) · [Quy tắc nhận nhãn tham chiếu](step07_reviews.py)

## Bước 8 · Đánh giá PyShare, PyFlow, PyCG và tái sử dụng

Đã có mã chạy so sánh các backend, ghi lý do khi công cụ chưa kết luận được và đo chi phí cache. Nhật ký ghi đã thử việc nhận điểm vào nằm trong package trên một scope. Workspace v15 chưa có manifest cho một run đánh giá chính thức. Vì vậy **chưa có tỷ lệ reachability cuối, độ chính xác, độ phủ hay mức tiết kiệm nhờ tái sử dụng** để báo cáo cho toàn bộ benchmark.

Mốc kế tiếp để chuyển số thử thành kết quả nghiên cứu là khóa tập điểm vào cùng cấu hình analyzer, xác nhận bảng VF và quy tắc phiên bản, rồi khóa mẫu query. Khi người duyệt đã hoàn tất phiếu độc lập và phân xử bất đồng trên cùng phạm vi, bước 8 mới có nhãn tham chiếu để so sánh các công cụ. [Runner bước 8](step08_evaluate.py) · [Tình trạng workspace v15](../../artifacts/pipeline_runs/reachability-v15)
