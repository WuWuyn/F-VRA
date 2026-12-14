# Protocol xây dựng và đánh giá benchmark CVE reachability của PyShare

**Mốc đối chiếu: 13/12/2026.** Protocol trả lời câu hỏi sau cho một ứng dụng Python tại một commit và một môi trường cụ thể: **từ những điểm vào được chấp nhận, có đường gọi trong mã nguồn tới ít nhất một hàm liên quan đến CVE trong đúng bản package đã cài hay không?** Kết quả mô tả khả năng đi tới hàm theo cấu trúc chương trình. Để kết luận lỗi đã xảy ra khi chạy còn cần bằng chứng về dữ liệu đầu vào, trạng thái và điều kiện kích hoạt.

Tài liệu theo pipeline trong thư mục này. **v8** là bản có báo cáo được lưu trong Git cho bước 1–3c. **v15** là workspace đã niêm phong đến bước 4.4. **Chính sách điểm vào ngày 12/12** và cách giới hạn tập query theo các cặp của bước 3c nằm trong mã đang phát triển cho lần chạy kế tiếp. Chữ “v15” chỉ phiên bản workspace. Các tệp YAML trong thư mục protocol của nghiên cứu trước có hệ phiên bản riêng. [Cấu hình đang phát triển](protocol.json) · [Báo cáo bước 1–3c](RUN_REPORT_reachability-v8.md) · [Nhật ký thay đổi và pilot](HANDOFF.md)

## 1. Câu hỏi nghiên cứu và đơn vị đo

| Câu hỏi | So sánh hoặc đại lượng cần đo | Bằng chứng cần có |
|---|---|---|
| RQ1. Bao nhiêu cặp CVE–ứng dụng có đường tới hàm liên quan? | Phân bố nhãn tham chiếu trong tập query được lấy mẫu, kèm độ phủ và mẫu số | Query đủ điều kiện, tầng lấy mẫu, nhãn đã review |
| RQ2. PyShare, PyFlow và PyCG tìm được những đường nào so với người đọc mã? | Kết quả từng công cụ trên cùng query, số ca bỏ ngỏ, thời gian và bộ nhớ | Cùng mã nguồn, điểm vào, tập hàm đích và ngân sách |
| RQ3. Kết luận nhạy thế nào với cách chọn hàm đích? | Mức thay đổi kết luận khi thay tập VF, với cùng ứng dụng và môi trường | Các phương án gắn VF có nguồn gốc rõ ràng. Đây là câu hỏi nghiên cứu, chưa có kết quả chính thức trong v15 |
| RQ4. Tái sử dụng phân tích package giữa các dự án giúp được bao nhiêu? | Số lần dựng và đọc lại summary, tổng thời gian kể cả dựng trước, dung lượng cache | Các scope thực sự dùng chung artifact tương thích và workload có thứ tự cố định |

Ba đơn vị xuất hiện ở các bước khác nhau. **Cặp CVE–distribution** mô tả phía thư viện, trong đó distribution là tên gói phát hành trên PyPI. **Cặp CVE–repo** là đơn vị tuyển ứng dụng vào nghiên cứu. **Query** là đơn vị đem review hoặc chạy công cụ. Query gắn snapshot ứng dụng, môi trường, phạm vi mã nguồn, CVE và định danh package tạo từ tên, phiên bản và hash artifact. Một CVE có thể sinh nhiều query. Nhiều query cùng repo có thể chia sẻ hầu hết mã nguồn. [Bối cảnh nghiên cứu](HANDOFF.md) · [Cách tạo query và mẫu](step06_queries.py)

## 2. Từ CVE đến danh mục package cần khảo sát — bước 1 và 2

1. **Chốt thời điểm quan sát.** Cutoff là 00:00 UTC ngày 01/12/2026, tức 07:00 cùng ngày ở Việt Nam. Dùng cùng mốc khi chọn bản ghi CVE, advisory đã duyệt, tệp phát hành PyPI và commit ứng dụng. Chuỗi cố định dùng để xếp hạng bằng hash là `pyshare-reachability-v1`.
2. **Đối chiếu seed CVE→VF.** Kiểm tra trạng thái CVE và thời điểm công bố. Ghép bản ghi với advisory PyPI đã duyệt, chuẩn hóa tên distribution và đọc các khoảng phiên bản bị ảnh hưởng mà collector hỗ trợ. Một tên dùng trong lệnh import có thể khác tên distribution.
3. **Lập danh mục tệp phát hành.** Với từng khoảng phiên bản, tìm những tệp PyPI phù hợp đã có tại cutoff. Giữ phiên bản, nhận dạng tệp và hash. Cùng một phiên bản có thể có nhiều wheel cho các nền tảng khác nhau và một bản phân phối mã nguồn (sdist).
4. **Khóa khung CVE trước khi tìm ứng dụng.** Giữ mọi cặp có CVE hợp lệ, advisory đủ bằng chứng, ít nhất một tệp bị ảnh hưởng có hash và một VF ứng viên có tham chiếu upstream. Ghi lý do cho cặp dừng. Phân nhóm theo CWE trong catalog 5.0, mức nghiêm trọng và loại package để mô tả tập dữ liệu. Bước này giữ toàn bộ cặp đạt điều kiện.

Từ 1.699 dòng seed, còn 1.629 cặp sau lọc CVE. Trong đó 1.605 cặp có advisory phù hợp, 1.510 có tệp phát hành khớp và 1.503 có cả VF ứng viên. Khung đầu vào cho downstream gồm **1.503 CVE thuộc 366 distribution**. VF ứng viên ở đây là chỉ dẫn để tra cứu. Bước 6 mới xác minh vị trí hàm trên artifact của từng query. [Quy tắc chọn cặp](step02_cve_sample.py) · [Phễu bước 1–2](RUN_REPORT_reachability-v8.md)

## 3. Chọn ứng dụng và xác nhận cặp tại cutoff — bước 3a đến 3c

| Bước | Cách thực hiện | Kết quả của bản v8 |
|---|---|---|
| 3a. Tìm ứng viên | Tìm tên distribution trong các tệp khai báo dependency và lockfile như requirements, pyproject, Poetry, uv và Pipenv. Gộp repo trùng theo định danh, loại fork và chính repo upstream. | 62.852 repo được tìm thấy, 62.749 repo chuyển sang sàng lọc |
| 3b. Sàng metadata | Xét mô tả và dấu hiệu ứng dụng web, trạng thái công khai và hoạt động. Lượng mã Python từ 30.000 đến 10.000.000 byte và chiếm ít nhất 25%. Repo tối đa 200 MiB, có ít nhất 10 commit trước cutoff và ít nhất một commit trong 365 ngày trước đó. | 3.546 repo qua bộ lọc metadata |
| 3b. Đọc SBOM | SBOM là danh mục thành phần phụ thuộc. Khi có SBOM, kiểm dấu hiệu framework và phiên bản bị ảnh hưởng. Repo thiếu SBOM đi tiếp để kiểm bằng tệp nguồn. Trên 150 package được gắn cờ môi trường lớn. | 357 repo qua kiểm SBOM và 1.266 repo thiếu SBOM, tổng cộng 1.623 repo vào 3c |
| 3c. Kiểm chứng lịch sử | Đọc lại tệp phụ thuộc tại commit trước cutoff. Kiểm phiên bản khóa, dấu hiệu framework, bản phát hành có thể đọc và sự hiện diện của VF Python ứng viên trên phiên bản đó. Ghi loại dependency trực tiếp hoặc bắc cầu khi xác định được. | 1.899 cặp trong 466 repo đạt điều kiện, bao phủ 345 CVE và 111 package |

Hai mẫu số dễ bị nhầm ở bước 3c. Trong 15.573 cặp ban đầu, **1.914** qua kiểm ở cấp cặp. Sau khi giao với tập repo qua kiểm ở cấp ứng dụng, còn **1.899**. Các repo này được xếp thứ tự theo số CVE mới mà mỗi repo bổ sung vào độ phủ. Bước 4 tiếp nhận toàn bộ repo đạt, nên 97 trong cấu hình không phải số repo dừng ở bước này. [Báo cáo phễu theo repo và theo cặp](RUN_REPORT_reachability-v8.md)

Nguồn tìm kiếm có thiên lệch quan sát. Trong 2.525 truy vấn Code Search, 997 truy vấn có thêm kết quả ngoài trang đầu đã thu. Thứ tự trả về, cách đặt tên tệp và dấu hiệu web trong metadata đều ảnh hưởng khả năng một repo được chọn. Vì vậy tỷ lệ RQ1 phải ghi rõ khung ứng dụng được nghiên cứu. [Báo cáo tìm kiếm](RUN_REPORT_reachability-v8.md)

## 4. Khóa ứng dụng, môi trường và điểm vào — bước 4

### 4.1. Xác định ứng dụng và tách tập phát triển

Chụp archive tại commit đã xác nhận ở 3c, giữ định danh commit và cây nguồn. Kiểm tra mã chạy có dựng ứng dụng web, API hoặc máy chủ MCP. Mã trong test và ví dụ có thể dựng một server chỉ để kiểm thử nên cần xét vị trí và vai trò của nó. Với MCP, ghi thêm transport để có thể phân tích riêng các server dùng stdio.

Repo phân phối trên PyPI vẫn có thể là một dịch vụ triển khai được. Tín hiệu PyPI hoặc tên giống extension đưa repo vào danh sách cần phân loại. Quy trình triển khai cho bước này dùng nhãn sơ bộ của agent, sau đó người duyệt xác nhận hoặc sửa với lý do. `APPLICATION` được giữ, `LIBRARY` và `OTHER` được thống kê theo lý do rời cohort. Tiếp theo chọn 5 repo phát triển theo thứ hạng có seed, ưu tiên đa dạng framework và bảo toàn độ phủ CVE trong tập chính. Năm repo này dùng để hiệu chỉnh công cụ và hướng dẫn review. v15 có **371 repo chính, 5 repo phát triển và 1.363 cặp CVE–repo trong tập chính**, bao phủ 315 CVE ở thời điểm khóa cohort. [Phân loại ứng dụng](step04_library.py) · [Quy trình khóa cohort](step04_screen.py) · [Báo cáo cohort v15 trên máy này](../../artifacts/pipeline_runs/reachability-v15/downstream/report.json)

### 4.2. Xác định những package hoạt động trên môi trường đích

Đích là Linux x86-64. Với lockfile, xuất phát từ dependency của dự án và xét các điều kiện môi trường của Python, hệ điều hành, nhóm dependency và extra. Một phiên bản nằm trong file khóa vẫn có thể chỉ dành cho nền tảng khác. Nếu repo khai báo rõ phiên bản Python được hỗ trợ bởi pipeline, giữ lựa chọn đó. Với khai báo dạng khoảng, ưu tiên phiên bản cài được nhiều cặp nghiên cứu nhất, rồi xét độ phủ wheel tương thích. Danh sách đang cấu hình trải từ Python 3.8 đến 3.14. Repo thiếu lockfile đầy đủ giữ bằng chứng pin sẵn có và ghi nguồn của phần phải giải lại tại cutoff. Cặp mà cấu hình đích không chọn được bản bị ảnh hưởng mang trạng thái `NOT_INSTALLED_ON_TARGET`. [Quy tắc chọn pin và Python](step04b_pins.py)

### 4.3. Khôi phục môi trường và kiểm artifact

- **Chọn phạm vi cài.** Với đồ thị dependency có cạnh, lấy các package đích và lần ngược các cạnh tới những package phụ thuộc vào chúng. Lát cắt này giữ các tầng trung gian có khả năng dẫn từ app tới package đích. Năm repo phát triển và 20 repo chính chọn theo seed được cài toàn bộ để phục vụ đối chiếu. Repo thiếu thông tin cạnh dùng chế độ `FULL_NO_EDGES`.
- **Khôi phục phiên bản và tệp.** Phần cần giải lại dùng giới hạn ngày phát hành tại cutoff. Khi các ràng buộc xung đột có thể chỉ phục hồi được các pin cụ thể, ghi là `PINS_ONLY`. Chọn wheel đúng phiên bản, tag nền tảng và hash trong lock nếu có. Với sdist đủ điều kiện, dựng wheel trong container đích và lưu nguồn gốc bản dựng.
- **Kiểm kê sau cài.** Đối chiếu inventory với pin, hash và nguồn artifact. Ghi riêng package đích thiếu, package trung gian thiếu, lỗi build, thời gian và cache. v15 ghi 300 repo ở chế độ lát cắt, 25 cài toàn bộ theo kế hoạch và 51 cài toàn bộ do thiếu cạnh. Trong 376 repo, 308 cài đủ phần được yêu cầu, 60 cài một phần và 8 có trạng thái `NOTHING_TO_INSTALL`.

Lát cắt dựa trên quan hệ phụ thuộc khai báo. Callback qua một package ngoài lát cắt hoặc import động có thể làm mất bằng chứng đường gọi. So sánh cùng repo ở chế độ lát cắt và toàn bộ là phép kiểm độ nhạy được thiết kế cho sai lệch này. Trên v15 mới có dữ liệu môi trường để đối chiếu. [Quy tắc dựng môi trường](step04c_install.py) · [Báo cáo cài đặt v15 trên máy này](../../artifacts/pipeline_runs/reachability-v15/install/report.json)

### 4.4. Khóa phạm vi mã nguồn và điểm vào

Một *scope* gồm mã ứng dụng tại commit đã chọn, mã package đã kiểm được và tập điểm vào (root). Điểm vào là nơi protocol cho phép bắt đầu đường gọi. Ví dụ, framework có thể gọi handler mà ứng dụng đã đăng ký, dù mã ứng dụng không có câu lệnh gọi trực tiếp handler đó. Đây là lý do việc chọn root có thể đổi nhãn cho cùng một CVE và phiên bản package.

| Phiên bản | Quy tắc và bằng chứng |
|---|---|
| Workspace v15 đã khóa | Các nhóm `main`, `cli`, `web`, `mcp` có tổng cộng 21.583 điểm vào. Trong 376 profile có 367 `SCOPE_VERIFIED`, 6 `NO_ENTRY_POINT` và 3 `SOURCE_PATH_COLLISION`. Hai trạng thái sau cho biết lý do chưa dựng được phạm vi dùng để đánh giá. |
| Chính sách ngày 12/12 trong cây mã hiện tại | Bổ sung hook, middleware và route đăng ký bằng lời gọi. Cho phép root nằm trong package khi có bằng chứng app đăng ký hoặc đưa thành phần đó vào cấu hình chạy. Ví dụ là view thuộc URLconf được app include. Preview đầu trên 376 repo ghi 22.253 điểm vào trong app và 7.773 root trong package. Tệp preview hậu tố `c` ghi lần lượt 23.021 và 10.383. Các phép đo thử này nằm ngoài manifest v15. |

Khi tìm điểm vào, bỏ các thư mục test, tài liệu, ví dụ, tutorial và benchmark theo đúng danh sách trong chính sách. Khi đo kích thước app, vẫn tính cây nguồn mà analyzer phải nạp. Ghi số file Python không parse được, đồng thời giữ lý do xác minh thất bại nếu một VF nằm trong file đó. [Chính sách điểm vào](../protocol/entrypoint-policy.md) · [Profile v15 trên máy này](../../artifacts/pipeline_runs/reachability-v15/profiles/report.json) · [Nhật ký phép đo thử](HANDOFF.md)

**Bước 4.5.** Đo SCA trên hai phạm vi. Đối với inventory đã cài, ghép cảnh báo với đúng package và phiên bản của profile. Đối với toàn dự án, đưa cùng commit của mỗi repo cho các scanner, kể cả các thư mục con, rồi ghi nhận những tệp mà từng công cụ có thể đọc. Lưu phiên bản scanner, thời điểm tra advisory, snapshot database nếu có, kết quả gốc và mã thoát. Đối chiếu bốn công cụ theo bộ repo–distribution–phiên bản–CVE, báo cả số repo có dữ liệu Python và phần giao trên tập repo chung. Với Semgrep, ghi riêng tín hiệu reachability của rule để đối chiếu với kết quả analyzer ở các bước sau. [Phép đo inventory](MEASUREMENTS_2026-12-13_VI.md) · [Phép đo toàn dự án](SCA_FOUR_PROJECTS_V15_VI.md)

## 5. Hiệu chỉnh ngân sách — bước 5

Trên tập phát triển, đo ba đơn vị riêng: mã ứng dụng, từng package và toàn scope. Kích thước được đo bằng số nút cây cú pháp trừu tượng (AST). Mỗi lần thử ghi trạng thái hoàn tất, thời gian, đỉnh bộ nhớ của cây tiến trình và việc công cụ nhận đủ root. Với từng đơn vị, sắp tăng theo số nút AST. Ngưỡng là kích thước cuối của dãy liên tục từ nhỏ nhất mà tất cả phép thử đều đạt ngân sách. Khi một kích thước có nhiều phép thử, tất cả phải đạt để đi tiếp. Cách này tránh lấy một ca lớn chạy thành công làm chuẩn cho những ca nhỏ hơn đã thất bại. [Mã hiệu chỉnh](step05_calibrate.py)

Trong chế độ `size_caps: label`, query giữ nhãn `WITHIN_CALIBRATION`, `OVER_CALIBRATION` hoặc `UNCALIBRATED`. Một scope lớn vẫn có thể được người đọc mã gán nhãn. Nếu công cụ hết giờ hoặc bộ nhớ, lần chạy ghi trạng thái tương ứng. Pilot từng đề xuất 900 giây và 12 GB. Cấu hình hiện ghi độ sâu 25, PyFlow 50.000 vòng và PyCG 256 vòng. Ngân sách và mức hội tụ còn cần chốt trước khi công bố phép so sánh chính. [Cấu hình và lý do chọn tham số](protocol.json) · [Nhật ký hiệu chỉnh](HANDOFF.md)

## 6. Xác nhận exposure, khóa VF và lấy mẫu query — bước 6

1. **Giới hạn tập nghiên cứu.** Chế độ mới `queries.universe = study_pairs` chỉ xét các cặp CVE–repo đã qua 3c, với đúng distribution. Nếu inventory còn chứa một artifact liên quan đến CVE ngoài tập đã đăng ký, ghi `OUTSIDE_STUDY_PAIRS` để kiểm toán. Quy tắc này giữ mẫu số RQ1 nhất quán với cách đã chọn ứng dụng.
2. **Xác nhận exposure.** Ghép inventory với bộ khóa CVE, distribution, version và SHA-256 của artifact bị ảnh hưởng. Dòng lock khớp, artifact khớp nhưng chưa tương thích và exposure đã xác nhận là ba mức bằng chứng khác nhau. Ngay cả khi exposure đã xác nhận, query vẫn có thể chờ xác minh hàm đích.
3. **Gắn VF vào đúng bản phát hành.** So ứng viên và bản sửa với mã trong wheel đang xét. `CONFIRMED` giữ ánh xạ đã kiểm, `REMAPPED` ghi hàm hoặc vị trí đã hiệu chỉnh, `ABSENT` ghi bằng chứng mục tiêu vắng mặt trên bản này. Mã kiểm lại tập đích và tạo anchor cho từng VF. Một ánh xạ dở dang mang trạng thái như `VF_SET_PARTIAL` hoặc `VF_VERIFICATION_FAILED`. Ca còn nghi vấn trên phiếu duyệt tiếp tục chờ xử lý.
4. **Đóng gói query.** Ghi snapshot, scope, CVE, package, điểm vào và tất cả VF đã xác minh. Query thành `READY_FOR_REVIEW` khi scope đủ điều kiện và tập VF đã gắn đầy đủ. Ví dụ, repo có một wheel bị ảnh hưởng và hai VF ứng viên, nhưng mới xác minh được một VF, vẫn cần hoàn thành ánh xạ trước khi chọn query.
5. **Lấy mẫu trong tập chính.** Chia tầng theo loại dependency (trực tiếp, bắc cầu hoặc chưa rõ) và số VF (một hoặc nhiều). Nếu ngân sách cho phép, cấp tối đa hai suất ban đầu mỗi tầng, chia phần còn lại theo quy mô chưa lấy bằng phương pháp phần dư lớn nhất. Trong từng tầng chọn theo thứ hạng hash có seed. Lưu số query trong tầng, số đã chọn và trọng số bằng tỷ số hai số này.

Giá trị **97 query** bắt nguồn từ phép tính cỡ mẫu cho một tỷ lệ với giả định quan sát độc lập, mức tin cậy 95%, sai số 10 điểm phần trăm và tỷ lệ giả định 0,5. Nhiều query có thể thuộc cùng repo. Do đó 97 là ngân sách pilot, chưa bảo đảm sai số ấy cho nghiên cứu chính. Trần số query mỗi repo hiện để `null`. Trong pilot gắn VF có 848 trường hợp theo phiên bản, trong đó agent đề xuất 755 `CONFIRMED`, 67 `REMAPPED`, 4 `ABSENT` và 22 còn nghi vấn. Đây là kết quả chuẩn bị phiếu duyệt. [Tạo query và chia tầng](step06_queries.py) · [Công cụ soạn ánh xạ VF](step06_vf_map.py) · [Đề xuất cỡ mẫu](PROTOCOL_REVISION_PROPOSAL.md)

## 7. Lập nhãn tham chiếu độc lập — bước 7

Mỗi người duyệt nhận cùng query đã khóa, đọc mã trong đúng scope, nộp định danh, quyết định, lý do và bằng chứng. **Một đường hợp lệ đủ cho nhãn dương. Nhãn âm cần bao quát mọi VF và mọi nhánh còn có thể dẫn đến chúng trong phạm vi đã định.**

| Nhãn | Điều kiện chấp nhận |
|---|---|
| `REACHABLE` | Có đường bắt đầu ở một root đã khóa và kết thúc đúng một VF anchor của query. Phiếu ghi đường gọi và bằng chứng để kiểm từng bước. |
| `UNREACHABLE_IN_SCOPE` | Đã xét đủ mọi VF. Người duyệt ghi nhận đã khép kín các nhánh cần xét trong scope và cung cấp bằng chứng. Kết luận chỉ có nghĩa với tập root, mã nguồn và artifact đã khóa. |
| `UNKNOWN` | Bằng chứng chưa đủ cho hai kết luận trên. Chẳng hạn có callback động chưa phân giải được. Ghi điểm còn bỏ ngỏ để người khác có thể xem lại. |

Hai người nộp phiếu độc lập. Hai quyết định trùng nhau tạo `AGREED`. Nếu bất đồng, giữ cả hai phiếu và cần một người phân xử riêng để tạo `ADJUDICATED`. Thiếu phiếu là `PENDING_REVIEW`. Bất đồng chưa xử lý là `DISAGREEMENT`. Khi báo cáo phải phân biệt query còn chờ với query đã duyệt và kết luận `UNKNOWN`. Pilot do agent thực hiện trên 97 query dùng binding tạm và chính sách root cũ. Những ca có ghi chú ngoài scope đã dẫn tới sửa chính sách ngày 12/12. Tỷ lệ nhãn trong pilot không dùng làm kết quả RQ1. [Bộ kiểm tra phiếu và quy tắc phân xử](step07_reviews.py) · [Nhật ký pilot](HANDOFF.md)

## 8. So sánh công cụ, chi phí và độ phủ — bước 8

Chạy PyShare, PyFlow và PyCG trên cùng danh sách query với mã app, mã package, root, VF và ngân sách tương ứng. Ghi riêng thời gian chuẩn bị mã nguồn, thời gian worker, tổng thời gian, đỉnh bộ nhớ, trạng thái và lý do. **Runner hiện trả `REACHABLE` khi tìm thấy VF và trả `UNKNOWN` cho các trường hợp còn lại.** Các lý do gồm root chưa khớp, bộ giải chạm giới hạn, thiếu VF trong đồ thị, đường qua package chưa nối được với app, nhánh chưa phân giải và `NO_PATH_OBSERVED`. Nhãn âm của người duyệt đòi hỏi bằng chứng chặt hơn. [Logic quyết định và tổng hợp](step08_evaluate.py)

Khi đọc bảng đối chiếu, trước hết ghi số query được chọn, số đã review, số có nhãn tham chiếu xác định và số lần chạy hoàn tất. Trong các query tham chiếu dương, công cụ tìm lại được bao nhiêu? Trong các dự đoán dương có tham chiếu xác định, bao nhiêu dự đoán được người duyệt xác nhận? Ghi số lần công cụ trả `UNKNOWN` bên cạnh. Nếu ước lượng tỷ lệ cho toàn khung query, dùng thông tin tầng lấy mẫu và nêu cách xử lý các query cùng repo. Bảng `reference_outcomes` hiện là số **lần chạy** trên các nhãn tham chiếu xác định. Khi có nhiều lần lặp, cần tổng hợp về đúng đơn vị query trước khi diễn giải tỷ lệ. [Đầu ra đánh giá](step08_evaluate.py) · [Trọng số lấy mẫu](step06_queries.py)

Với RQ4, PyShare có bốn chính sách: `fresh` tính mới, `project-local` tái sử dụng trong cùng dự án, `eager-shared` dựng trước summary dùng chung, `progressive-shared` tạo khi gặp rồi dùng lại. Kiểm workload có package tương thích dùng chung giữa các repo, giữ thứ tự chạy, đếm lượt dựng và đọc thật, cộng chi phí dựng trước vào tổng thời gian và ghi dung lượng cache. Nếu workload thiếu điều kiện đo reuse, trạng thái là `NOT_ESTIMABLE`. [Runner so sánh cache](step08_evaluate.py)

## 9. Trạng thái có thể trích dẫn và cách kiểm tra lại

| Mốc | Kết quả có thể trích dẫn | Mẫu số có ý nghĩa gì? |
|---|---|---|
| Khóa CVE | 1.503 CVE, 366 distribution | Khung tìm downstream sau khi kiểm advisory, artifact và VF ứng viên |
| Kết thúc bước 3c | 1.899 cặp, 466 repo, 345 CVE | Có bằng chứng pin và VF Python sơ bộ ở revision đã chọn |
| Khóa cohort trên v15 | 1.363 cặp chính, 371 repo chính, 315 CVE, thêm 5 repo phát triển | Sau sàng ứng dụng, trước xác minh môi trường và scope |
| Profile v15 | 376 profile, 367 scope xác minh được trên cả hai cohort | Kết quả dựng phạm vi với chính sách root cũ |
| Giao các điều kiện trong tập chính v15 | 1.264 cặp được cấu hình đích chọn, 351 repo, 293 CVE | Trong 359 scope đủ điều kiện, kiểm thêm trạng thái cài của từng cặp cho kết quả 1.257 `COMPLETE` trên 351 repo và 288 CVE, cùng 7 `ENV_INCOMPLETE`. [Phễu đã đối chiếu](PROGRESS_2026-12-13_VI.md) |
| Nhãn tham chiếu và kết quả analyzer chính | Chưa có stage chính thức trong workspace v15 | Cần khóa hiệu chỉnh, binding, mẫu query và review trước khi kết luận RQ1–RQ4 |

Để truy xuất nguồn gốc, đi từ báo cáo tới `manifest.json` của stage, rồi theo `stage_id`, tham chiếu đầu vào và hash tới tệp gốc. Khi đổi protocol hoặc chính sách root, tạo workspace phiên bản mới. Chuỗi manifest cho phép xác định một bảng kết quả dùng phiên bản nào. Máy có workspace v15 đầy đủ có thể kiểm tra tệp bằng lệnh chỉ đọc dưới đây từ thư mục gốc repo. [Báo cáo v8 lưu trong Git](results/reachability-v8/README.md) · [Quy tắc replay](README.md) · [Nhật ký v15 và các mốc sau đó](HANDOFF.md)

```powershell
python -m experiments.reachability_pipeline.step09_lookup --work artifacts/pipeline_runs/reachability-v15 --verify
```
