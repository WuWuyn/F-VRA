# Kế hoạch triển khai PyShare và các baseline

Bản đề xuất ngày 14/12/2026, chưa khóa vào `protocol.json`. Các số đo khảo sát lấy từ lượt chạy ngoài repo, với engine đã vá ba điểm chậm. Máy đo có 16 luồng CPU và 32 GB RAM, và chạy nhiều tiến trình cùng lúc.

## 1. Mục tiêu

Trên cùng ứng dụng, điểm vào, mã package và hàm lỗi (VF), trả lời ba câu hỏi:

1. PyShare tìm đúng và sót bao nhiêu đường gọi so với các baseline?
2. Mỗi thành phần của lớp nối đóng góp bao nhiêu?
3. Dùng lại bản tóm tắt package giữa các repo tiết kiệm bao nhiêu thời gian?

**Đơn vị chấm** là một query: một CVE trên một repo, với đúng phiên bản package. Tập hiện có gồm 1.240 query, 350 repo, 286 CVE. Số này có thể đổi sau khi khóa lại điểm vào và VF.

## 2. Những gì phải khóa trước

| Đầu vào | Hiện trạng | Việc cần làm |
|---|---|---|
| Điểm vào | PyShare đang nhận tập cũ, nhãn dùng preview `c` | Khóa preview `c` làm tập duy nhất, gồm cả điểm vào trong package |
| VF | 848 dòng chưa có người duyệt, 22 dòng chưa có quyết định | Duyệt xong trước khi chốt nhãn đường gọi |
| Nhãn đường gọi | 1.240 nhãn nháp, trong đó 15 `UNKNOWN` | Duyệt theo mục 7 |
| Quy tắc cấu hình mặc định và lời gọi ngược của thư viện chuẩn | Chưa thống nhất | Chốt một quy tắc, áp dụng cho mọi query |

Tạo workspace mới cho bộ đầu vào này. Giữ nguyên v15 và các kết quả cũ để đối chiếu.

## 3. Phương pháp PyShare

| Bước | Sản phẩm | Số lần chạy |
|---|---|---|
| P1. Tóm tắt package | Cạnh gọi bên trong và đi ra ngoài package, danh sách lời gọi chưa phân giải | 1 lần mỗi wheel trong phạm vi dựng, tách theo bản Python nếu cần |
| P2. Đồ thị ứng dụng | Cạnh gọi từ điểm vào, danh sách API package được dùng | 1 lần mỗi repo |
| P3. Nối | Đồ thị liên package của repo | 1 lần mỗi repo và mỗi cấu hình |
| P4. Truy vấn | Kết quả, đường gọi, lý do | 1 lần mỗi query và mỗi cấu hình |

Khóa lưu bản tóm tắt gồm hash của wheel, phiên bản Python, hash engine và tham số phân tích. Khi mã ứng dụng che file của package, hoặc hai wheel trùng file, phải build riêng cho repo đó.

### Phạm vi wheel cần dựng

Với mỗi repo, chỉ dựng package chứa VF và các package phụ thuộc vào nó, trực tiếp hoặc bắc cầu. Quan hệ phụ thuộc đọc từ `Requires-Dist` của các wheel đã cài, giữ cả phụ thuộc tùy chọn (extra) và phụ thuộc có điều kiện môi trường. Package đã cài nhưng không dẫn tới package chứa VF thì không dựng.

| Phạm vi, trên 350 repo có query | Wheel khác nhau | Nút AST |
|---|---:|---:|
| Toàn bộ wheel đã cài | 3.397 | 346,6 triệu |
| **Phạm vi chính** | **721** | **87,5 triệu** |
| Trong đó, wheel chứa VF | 298 | |
| Phần thêm để kiểm tra cách cắt | 1.155 | 110,8 triệu |

- Nếu tách theo bản Python đầy đủ (như 3.9.25), 721 wheel thành 854 lượt dựng. Cần kiểm tra engine có phụ thuộc bản Python không trước khi chốt khóa lưu.
- Các số này tính ngày 14/12/2026 từ tập query tạm. Phải tính lại và lưu danh sách wheel theo repo sau khi khóa query.
- PyShare, PyCG và PyFlow phải nhận cùng phạm vi package của mỗi repo. Từ đây, "toàn scope" nghĩa là mã ứng dụng cộng phạm vi này.

**Kiểm tra cách cắt.** Cây phụ thuộc không thấy lời gọi qua callback, plugin hoặc import động khi package không khai báo phụ thuộc. Vì vậy:

1. Trên 5 repo phát triển, vốn cài ở chế độ toàn bộ (3 repo còn thiếu một số package), so kết quả PyShare giữa phạm vi cắt và toàn bộ wheel. Dùng kết quả này để chốt quy tắc cắt.
2. Đối chiếu các đường gọi trong nhãn đã duyệt, đếm số đường đi qua package ngoài phạm vi cắt.
3. Trên 19 repo đánh giá cài ở chế độ toàn bộ (40 query), so lại hai phạm vi và báo số đường bị mất. Không đổi quy tắc cắt theo kết quả này.

### Các cấu hình cần chạy

| Mã | Cấu hình | Vai trò |
|---|---|---|
| S0 | Chỉ nối theo tên đã phân giải | Nền của PyShare |
| S1 | S0 + suy luận kiểu đối tượng và callback | Đo riêng thành phần này |
| S2 | S0 + ràng buộc theo import | Đo riêng thành phần này |
| S3 | Kết hợp cả hai | **Cấu hình chính đề xuất** |
| S4 | Mở rộng theo tên hàm | Mốc tham chiếu có độ phủ cao, không phải kết quả chính |

Bốn cấu hình cũ phải được viết lại để chạy trên bản tóm tắt từng package. Runner hiện tại gộp cả scope thành một đồ thị, nên không dùng cho kết quả chính. Cấu hình chính phải được chốt trên tập phát triển, trước khi chạy tập đánh giá.

## 4. Baseline

| Mã | Baseline | Cách chạy | Trả lời điều gì |
|---|---|---|---|
| B0 | SCA: OSV-Scanner, pip-audit | Dùng lại kết quả đã có, không chạy lại | Mức cảnh báo khi không xét đường gọi |
| B1 | Package có được ứng dụng gọi không | Tính từ P2 | Một quy tắc rất đơn giản đã tốt tới đâu |
| B2 | PyCG 0.0.8 | Toàn scope, **1 lần mỗi repo** | So với công cụ dựng đồ thị gọi phổ biến |
| B3 | PyFlow, trần 50.000 vòng lặp | Toàn scope, **1 lần mỗi repo** | So với phân tích có ngữ cảnh |
| B4 | Semgrep Supply Chain | Dùng lại tín hiệu reachability đã có | So với công cụ thương mại, báo ở bảng riêng |

- Bước 8 hiện chạy PyFlow và PyCG lại cho **từng query**. Đồ thị của hai công cụ này không phụ thuộc VF, nên dựng một lần rồi chấm mọi query của repo.
- **PyCG:** trong 79 query đã thử có 48 lỗi và 31 lần hết giờ. Báo bản gốc như hiện trạng. Nếu sửa lỗi đọc tham số mặc định và giới hạn đệ quy, báo thêm dưới tên "PyCG đã vá" và công bố bản vá.
- **PyFlow:** trong 80 query đã thử, trung bình 39 giây mỗi query và không lần nào hết giờ. Lượt chưa hội tụ phải được ghi nhận riêng.
- **Semgrep:** công cụ này dùng quy tắc và đích riêng, nên không gộp chung vào bảng chính.

## 5. Ngân sách

| Phần chạy | Thời gian | RAM | Căn cứ |
|---|---:|---:|---|
| Một package (P1) | 900 giây | 10 GiB | Trong 268 package đã khảo sát, 267 cái xong, lâu nhất 519 giây; pandas cần 7,3 GiB |
| Đồ thị ứng dụng (P2) | 120 giây | 2 GiB | Lâu nhất 35 giây trên 70 repo |
| Nối và truy vấn (P3, P4) | 120 giây mỗi cấu hình | 4 GiB | Tạm đặt, chốt ở giai đoạn 3 |
| Baseline toàn scope (B2, B3) | 900 giây mỗi repo | 10 GiB | Tạm đặt, chốt ở giai đoạn 3 |

Không loại package theo kích thước. Trong khảo sát chỉ tensorflow vượt 10 GiB, và package này nằm ngoài phạm vi chính. Phạm vi chính có 12 wheel từ 1 triệu nút trở lên, trong đó 5 wheel từ 2 triệu nút. Phần kiểm tra cách cắt có thêm 19 wheel từ 1 triệu nút trở lên.

**Giữ so sánh công bằng.** PyShare có ngân sách theo package, còn baseline có ngân sách theo repo. Vì vậy phải báo thêm:

- tổng thời gian PyShare khi **không** dùng lại bản tóm tắt, cộng đủ mọi package trong phạm vi dựng của repo;
- kết quả PyShare khi tổng thời gian mỗi repo cũng bị chặn ở 900 giây;
- chi phí khi dùng lại bản tóm tắt, trong một bảng riêng.

## 6. Cách ghi kết quả

| Kết quả | Điều kiện |
|---|---|
| `REACHABLE` | Có đường từ điểm vào tới VF, kể cả khi một package khác bị lỗi |
| `NO_PATH` | Không thấy đường, và mọi phần liên quan đã build đủ |
| `UNKNOWN` | Không thấy đường, đồng thời package chứa VF hoặc package trên biên tìm kiếm bị lỗi; hoặc đồ thị ứng dụng hay baseline bị lỗi |

`NO_PATH` là dự đoán âm của công cụ trong phạm vi đã dựng, không phải bằng chứng an toàn. Mã bước 8 hiện gộp trường hợp này vào `UNKNOWN` và cần tách ra.

Mỗi dòng kết quả phải có: query, cấu hình, kết quả, đường gọi, lý do, package bị lỗi, thời gian, RAM, hash đầu vào và hash engine. Không chỉ lưu số tổng như các lượt trước.

**Chỉ số chính**

- Số TP, FP, FN, TN và `UNKNOWN`.
- Độ chính xác (precision) và độ phủ (recall). Báo recall theo hai cách: bỏ `UNKNOWN` ra ngoài, và tính `UNKNOWN` là sót.
- Tỷ lệ query có kết luận, thời gian, RAM đỉnh.
- Khoảng tin cậy bằng bootstrap **theo repo**, vì các query cùng repo không độc lập.
- Query có nhãn tham chiếu `UNKNOWN` được báo riêng, không tính vào đúng/sai.

## 7. Nhãn và tách tập

- **Tập phát triển:** bộ 873 cũ và 5 repo phát triển. Dùng để sửa engine, chọn quy tắc nối và chốt ngân sách.
- **Tập đánh giá:** 350 repo. Không chỉnh engine theo kết quả trên tập này.
- Có 1 repo nằm ở cả hai tập. Loại repo này khỏi tập phát triển.
- **Cần công bố:** các lượt chẩn đoán trước đã xem kết quả PyShare trên 90 scope ngẫu nhiên và 12 scope đầu của tập đánh giá. Các thay đổi rút ra từ đó phải giới hạn ở lỗi đo, tốc độ và đầu vào.

**Duyệt nhãn đề xuất:** duyệt toàn bộ nhãn nháp `REACHABLE` (280) và `UNKNOWN` (15), cộng một mẫu ngẫu nhiên 200 trong 945 nhãn âm. Tổng cộng 495 query. Mẫu phải được rút trước khi xem kết quả công cụ. Khi tính chỉ số, mỗi nhãn âm trong mẫu có trọng số 945/200. Hai người đọc độc lập và một người phân xử bất đồng, theo [step07_reviews.py](step07_reviews.py).

## 8. Các giai đoạn và điều kiện đi tiếp

| Giai đoạn | Việc làm | Điều kiện đi tiếp |
|---|---|---|
| **1. Sửa phép đo** | Khóa điểm vào chung, sửa mã lý do, lưu từng query, tách `NO_PATH`, chạy baseline 1 lần mỗi repo | Kết quả chạy theo lô trùng với chạy từng query trên 10 scope nhỏ |
| **2. Engine** | Đưa ba tối ưu vào repo; so engine cũ và mới trên khoảng 10 package | Bản tóm tắt giữ nguyên nội dung sau tối ưu; chốt được một engine; biết engine có phụ thuộc bản Python không |
| **3. Chạy thử** | Viết S0–S4 trên bản tóm tắt; chạy đủ phương pháp và baseline trên tập phát triển | Chốt cấu hình chính, quy tắc cắt và ngân sách, rồi khóa mã |
| **4. Build package** | Tóm tắt 721 wheel của phạm vi chính, rồi 1.155 wheel để kiểm tra cách cắt | Có trạng thái cho 100% wheel, mọi lỗi có lý do |
| **5. Chạy chính thức** | PyShare S0–S4 và B1–B3 trên 350 repo | Đủ kết quả cho mọi cặp query–cấu hình |
| **6. Chấm và báo cáo** | Ghép với nhãn đã duyệt, tính chỉ số, phân loại ca sót và báo nhầm | Chạy lại từ kết quả thô cho cùng bảng số |

Việc duyệt VF và nhãn đường gọi có thể làm song song với giai đoạn 1–4, nhưng phải xong trước giai đoạn 6.

### So engine ở giai đoạn 2

Bộ 873 cũ dùng dữ kiện package từ engine dựa trên PyFlow, trần 50.000 vòng lặp mỗi package. Engine hiện tại nhanh hơn nhưng còn thiếu đường, ví dụ `QuerySet.get` → `SQLCompiler.execute_sql` trong Django.

So trên cùng phiên bản của click, aiohttp, Django và khoảng 7 package khác **thuộc tập phát triển**. Đo thời gian, RAM, số cạnh sau khi chuẩn hóa cùng một cách, và số đường gọi đã biết được tìm lại. Chỉ chọn engine cũ khi nó tìm thêm được đường gọi rõ rệt mà vẫn nằm trong ngân sách.

## 9. Ước tính thời gian máy

| Phần chạy | Ước tính | Độ chắc chắn |
|---|---:|---|
| Tóm tắt 721 wheel, 4 tiến trình | Khoảng 0,5–1 giờ | Thấp, lấy ước tính 2–4 giờ cho 3.397 wheel rồi chia theo số nút AST |
| Tóm tắt thêm 1.155 wheel để kiểm tra cách cắt | Khoảng 0,6–1,3 giờ | Thấp, cùng cách tính |
| Đồ thị ứng dụng, 350 repo | dưới 30 phút | Khá |
| Nối và truy vấn 5 cấu hình | Chưa biết | Cần giai đoạn 3 |
| PyCG và PyFlow, 3 tiến trình | Tối đa khoảng 58 giờ | Trường hợp xấu nhất, khi mọi repo đều dùng hết 900 giây |

Package lớn (từ 1 triệu nút AST trở lên) chạy từng cái một, song song với tối đa 3 package nhỏ. Với baseline, 3 tiến trình chỉ phù hợp khi RAM thực tế thấp hơn trần. Nếu nhiều repo chạm 10 GiB thì giảm còn 2.

Mọi lượt chạy phải lưu tiến độ theo từng đơn vị (wheel hoặc repo), để dừng và chạy tiếp được mà không làm lại phần đã xong.

## 10. Rủi ro chính

| Rủi ro | Cách xử lý |
|---|---|
| PyCG lỗi trên phần lớn repo | Báo tỷ lệ chạy được; thêm bản đã vá và so trên phần query mà mọi công cụ đều chạy được |
| Lớp nối tăng độ phủ nhưng báo nhầm nhiều | Chọn cấu hình trên tập phát triển; báo cả S0–S4 |
| Đổi VF làm đổi nhãn | Khóa VF trước, kiểm lại các nhãn bị ảnh hưởng |
| Đổi engine làm mất hiệu lực bản tóm tắt | Khóa engine ở cuối giai đoạn 3, trước khi build wheel |
| Cắt theo cây phụ thuộc làm mất đường gọi | Chốt quy tắc trên tập phát triển; báo số đường bị mất trên 19 repo cài ở chế độ toàn bộ |
| Một vài repo chi phối kết quả | Báo thêm trung bình theo repo và khoảng tin cậy theo repo |

## 11. Các điểm cần quyết định

1. Đường gọi qua cấu hình mặc định và lời gọi ngược của asyncio có được tính là `REACHABLE` không.
2. Duyệt 495 query như đề xuất, hay duyệt cả 1.240.
3. Ai là hai người đọc độc lập và ai là người phân xử.
