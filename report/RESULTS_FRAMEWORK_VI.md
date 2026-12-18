# Khung nội dung cho phần VI. Results (bản có diễn giải)

Mục tiêu: mỗi mục không dừng ở việc đọc số. Mỗi mục phải trả lời được ba câu: *thấy gì*, *so với cái gì thì khác bao nhiêu*, và *vì sao lại như vậy*. Phần "vì sao" phải dựa trên dữ liệu đã kiểm (một phép đếm, một phép tách nhóm, hoặc một ca cụ thể), không dựa trên suy đoán.

## A. Khuôn cho mỗi mục con

Mỗi mục con viết thành 3–4 đoạn văn (không gạch đầu dòng), theo thứ tự:

| Bước | Nội dung | Ví dụ câu mở |
|---|---|---|
| 1. Câu hỏi | Mục này kiểm tra điều gì, dùng bảng hay hình nào | "To see whether …, Table N compares …" |
| 2. Mô tả | Con số chính, đọc theo hàng hoặc theo cột; nêu nhóm và xu hướng, không lặp lại cả bảng | "The four SCA tools form one group: …" |
| 3. So sánh | Chênh lệch giữa công cụ hoặc giữa điều kiện, kèm số đếm cụ thể | "F-VRA improves F1 by 9.6 points over the best SCA tool (64.9 against 55.3), …" |
| 4. Giải thích | Cơ chế đứng sau chênh lệch, có bằng chứng: tách nhóm, đếm, hoặc một ca minh họa | "The difference comes from …: of the 38 queries …" |
| 5. Hệ quả | Kết quả này có nghĩa gì cho người dùng hoặc cho mục sau | "This means that …; Section X examines …" |

Quy ước chung:
- Mọi so sánh đều nêu cả hướng và độ lớn ("+33 điểm F1", "2,6 lần"), không chỉ nói "tốt hơn".
- Chênh lệch nhỏ (vài chục query) thì nói rõ là nhỏ, không diễn giải quá mức.
- Mỗi giải thích nên kèm một con số kiểm chứng. Giải thích chưa kiểm thì không đưa vào Results; để dành cho Discussion và ghi là giả thuyết.
- Ca minh họa (case example) viết ngắn, 3–5 dòng, có tên package và hàm, đặt sau phần giải thích.

## B. Khung chi tiết

Cột "Trạng thái": **có** = số liệu đã có trong `results/` hoặc `data/`; **cần tính** = phân tích mới, cần chạy thêm.

### Mở đầu chương (1 đoạn)

Nhắc lại dữ liệu (1.270 query, 358 ứng dụng, 480 tới được) và cách chấm điểm (không trả lời tính là không phát hiện). Bổ sung một câu hướng dẫn đọc: ba nhóm công cụ và ba câu hỏi nghiên cứu sẽ được so sánh theo cùng một khung.

### 1. RQ1: Effectiveness

| Mục | Câu hỏi diễn giải | Bảng / hình | Phân tích so sánh cần viết | Trạng thái |
|---|---|---|---|---|
| 1.1 Overall detection | F-VRA đứng ở đâu so với hai cách tiếp cận cũ? | Table 1, Fig. 6 | Chia công cụ thành 3 nhóm: so khớp phiên bản (SCA), call graph, và F-VRA. Mỗi nhóm có một điểm hoạt động (precision, recall). Nêu chênh lệch F1 của F-VRA với công cụ tốt nhất của từng nhóm, nêu bằng số đếm. Diễn giải FP thành gánh nặng thực tế: 788 cảnh báo không tới được trên 1.264. | có |
| | Các công cụ có tìm ra cùng các query không? | Bảng hoặc hình mới: phần giao của tập TP | TP của PyFlow và PyCG nằm trọn trong TP của F-VRA. Thêm: F-VRA tìm được bao nhiêu query mà import check bỏ sót, và ngược lại. | một phần có; bảng giao đầy đủ: **cần tính** |
| | Kết quả có đều giữa các ứng dụng không? | Hình mới: phân bố recall theo ứng dụng | Tỷ lệ ứng dụng mà F-VRA tìm đủ, tìm một phần hoặc không tìm được query tới được nào. Kiểm tra xem kết quả có bị vài ứng dụng lớn chi phối không. | **cần tính** |
| 1.2 Failures of the call-graph tools | Recall thấp của baseline là do chạy hỏng hay do phân tích yếu? | Table 2, 3 | Tách hai nguyên nhân: không chạy xong (PyCG chỉ xong 1/3 ứng dụng) và chạy xong nhưng vẫn bỏ sót (trên tập PyFlow chạy xong: 24,0% so với 52,0%). Kết luận: khoảng cách còn lại khi baseline chạy xong là do cách giải lời gọi. | có |
| 1.3 What makes a path hard to find | Đặc điểm nào của đường đi làm giảm recall, và giảm khác nhau ra sao giữa các công cụ? | Table 4, Fig. 7 | So sánh *độ dốc*: recall giảm bao nhiêu điểm từ 0 lên ≥4 lời gọi ngầm ở mỗi công cụ (F-VRA 84→21, PyFlow 49→0). Direct và transitive: F-VRA không giảm, N giảm từ 28,8 xuống 4,3. | có |
| | Kết quả có phụ thuộc vào vài package lớn không? | Bảng mới: recall và precision theo package (authlib, aiohttp, django, pyjwt, còn lại) và theo framework web | Ba package đầu chiếm 34% query. Cần cho thấy kết quả không chỉ do chúng. | **cần tính** |
| | Môi trường thiếu có ảnh hưởng không? | 1 câu hoặc 1 dòng bảng | `environment_incomplete`: 51,5% so với 47,7% recall. | có |
| | | Ca minh họa | Một đường đúng đi qua middleware hoặc callback, có ghi loại từng bước. | **cần chọn ca** |
| 1.4 Missed paths and false positives | Vì sao F-VRA bỏ sót, vì sao báo sai? | Table 8, Fig. 8 (cột phải), Fig. 12(b)(c) | Phân biệt lỗi do phạm vi (35,5%) và lỗi do phân tích. Trong lỗi do phân tích: ngầm so với tường minh, ở ứng dụng so với ở package. FP: 8/16 là near miss (13% so với 1,1%). | có (phân loại cơ chế là thô, nên kiểm tay một mẫu) |
| | | Ca minh họa | Một ca bỏ sót ở `self.app` của ASGI; một ca FP near miss (urllib3). | **cần chọn ca** |
| 1.5 Evidence | Đường đi F-VRA trả về có dùng được để kiểm tra không? | Fig. 12(a) | So witness với đường tham chiếu: trung vị 4 so với 5 lời gọi; 92% kết thúc ở cùng hàm. Loại bước: 72% witness có ít nhất một bước suy từ giá trị. | có |
| 1.6 F-VRA as a filter for SCA alerts | Dùng F-VRA sau SCA thì được gì, mất gì? | Table 5, Fig. 8, 9, *và chuyển Fig. 16 (review effort) từ Discussion sang đây* | Hiệu quả giống nhau cho cả 4 công cụ SCA (giữ khoảng 20%, precision 93–95%). Đổi sang công sức người duyệt: số cảnh báo cần xem để tìm một nửa số cảnh báo tới được (257 so với 601–633). Theo mức độ nghiêm trọng: critical mất nhiều nhất. | có |
| 1.7 Design choice: T1 against S1 | Call graph dựng sẵn cho package thêm được gì? | Table 6 (phần T1/S1), Fig. 10 | T1 ⊂ S1; 27 FP và 11 TP thêm vào, cả 38 đều đi qua cạnh dựng sẵn; 20/27 qua một cạnh. Viết như một thí nghiệm kiểm chứng lựa chọn thiết kế ở Approach mục 3. | có |
| | | Ca minh họa | Cạnh Elasticsearch transport → aiohttp: vì sao cạnh này đúng với package nhưng sai với các ứng dụng này. | có (cần trích 1 đường cụ thể) |
| 1.8 Other configurations | Đoán theo tên đổi precision lấy recall ra sao? | Table 6 (các dòng còn lại), Fig. 10 | Đọc theo hai trục: bật/tắt suy luận giá trị, và phạm vi đoán theo tên (không / imported / all). Mỗi bước nới rộng thêm bao nhiêu TP và bao nhiêu FP (tỷ lệ FP thêm trên mỗi TP thêm). | có (tỷ lệ cận biên: **cần tính**, chỉ là phép trừ) |
| 1.9 Ablation | Mỗi cơ chế góp bao nhiêu? | Table 7, Fig. 11 | Xếp hạng đóng góp; phân biệt cơ chế chỉ thêm TP (đối số qua package, framework rules: 0 FP) và cơ chế thêm cả FP (kiểu khai báo). C1 không đổi gì: hợp nhất giá trị của mọi nơi gọi không làm mất độ chính xác. | có |
| Finding 1 | | | | |

Thứ tự mới của RQ1 đi từ *kết quả tổng* (1.1–1.2), sang *khi nào thành công và thất bại* (1.3–1.5), rồi *dùng trong thực tế* (1.6), và cuối cùng *vì sao thiết kế này* (1.7–1.9). Hiện tại phần lỗi (1.7 cũ) nằm sau ablation. Chuyển lên ngay sau 1.3 để phần giải thích "khó ở đâu" và "sai ở đâu" đi liền nhau.

### 2. RQ2: Cost and Reuse

| Mục | Câu hỏi diễn giải | Bảng / hình | Phân tích so sánh cần viết | Trạng thái |
|---|---|---|---|---|
| 2.1 Analysis time | F-VRA nhanh hơn bao nhiêu, và thời gian đi vào đâu? | Table 9, Fig. 13 | Tỷ lệ so với PyFlow và PyCG ở trung vị và ở p95. Chia thời gian của F-VRA: trích facts package 0,45 h, facts ứng dụng, linking 0,11 h. | có |
| | Thời gian tăng theo cái gì? | Hình hoặc 1 câu: tương quan thời gian với số hàm tới được và với số package | Kiểm câu "tăng theo lượng code tới được, không theo số package" bằng hệ số tương quan Spearman. | **cần tính** |
| 2.2 Reuse of package facts | Dùng lại được bao nhiêu, và lợi ích tăng thế nào khi có thêm ứng dụng? | Table 10, Fig. 14 | So ba mức: phạm vi cắt (30%), môi trường đầy đủ (77%), mô phỏng 899 lock file (82%). Nêu các release được dùng lại nhiều nhất (ví dụ các package nền như urllib3, certifi). | một phần có; danh sách release dùng lại nhiều nhất: **cần tính** |
| 2.3 Analysed scope | Mở rộng phạm vi có đáng không? | Table 11, Fig. 17 (chuyển từ Discussion, tùy chọn) | Chi phí và lợi ích: 15 lần số package, 9 lần thời gian, +0,6 điểm F1, thêm 8/90 đường, mất 17 câu trả lời. | có |
| Finding 2 | | | | |

### 3. RQ3: Localization and Its Effect on Reachability

| Mục | Câu hỏi diễn giải | Bảng / hình | Phân tích so sánh cần viết | Trạng thái |
|---|---|---|---|---|
| 3.1 Localization accuracy | F-VRA định vị tốt hơn cách truy xuất đơn lẻ bao nhiêu, có và không có patch? | Table 12, Fig. 15(a) | So hai chế độ và hai baseline. Tách vai trò hai giai đoạn: pool (thiếu hàm đúng 23% so với 7%) và xếp hạng LLM (+23,8 điểm khi không có patch, −8,4 điểm khi có patch). | có |
| | | Ca minh họa | Một CVE mà LLM đẩy hàm đúng xuống khi có patch. | **cần chọn ca** |
| 3.2 Effect on reachability | Dùng hàm định vị tự động thay cho hàm tham chiếu thì mất gì? | Table 13, Fig. 15(b), *Fig. 18 (chuyển từ Discussion)* | Đánh đổi theo K: K = 1 giữ precision nhưng mất recall, vì hàm hạng 1 thường không có trong bản cài (70–74 query). K = 3–5 lấy lại recall nhưng tăng FP. Định vị tốt hơn không có nghĩa là reachability tốt hơn (−3,3 điểm ở top 3). | có |
| | Vì sao top-1 hay vắng trong bản cài? | 1–2 câu với số đếm | Hàm hạng 1 thuộc phiên bản đã vá hoặc thuộc file không được cài. | **cần tính** (tách nguyên nhân của 70–74 query) |
| Finding 3 | | | | |

## C. Danh sách phân tích mới, theo mức ưu tiên

| Ưu tiên | Phân tích | Dùng ở | Công sức |
|---|---|---|---|
| 1 | Recall và precision theo package và theo framework web | 1.3 | thấp: tách nhóm trên `cases` |
| 1 | Bảng giao các tập TP giữa các công cụ | 1.1 | thấp |
| 1 | Bốn ca minh họa (đường đúng, bỏ sót, FP near miss, cạnh S1 sai) | 1.3, 1.4, 1.7 | trung bình: chọn ca và đọc đường đi |
| 2 | Phân bố recall theo ứng dụng | 1.1 | thấp |
| 2 | Số TP và FP thêm ở mỗi bước nới rộng cấu hình | 1.8 | rất thấp |
| 3 | Tương quan thời gian với số hàm tới được | 2.1 | thấp |
| 3 | Release được dùng lại nhiều nhất | 2.2 | thấp |
| 3 | Nguyên nhân hàm hạng 1 không có trong bản cài | 3.2 | trung bình |

## D. Thay đổi đi kèm

- **Nhãn bảng** (đã làm trong `RESULTS_EN.md`): mỗi chú thích bảng giờ tự giải thích được, không cần đọc phần văn. Cụ thể:
  - Thống nhất cột "Discordant (A / B)" ở mọi bảng so sánh theo cặp.
  - "No ans." đổi thành "No answer".
  - Table 6 đổi cột "Name guess" thành "Name fallback", ghi rõ giá trị (imported, all, tail), và sửa mô tả của N đúng với code (`native_tail`).
  - Table 7 đổi "Gain of T1" thành "ΔF1".
  - Table 12 đổi D_LEX, D_SEM thành tên dễ hiểu, và ghi định nghĩa Full-set Recall@5 đúng với code (mọi hàm tham chiếu nằm trong top 5).
  - Bản cũ lưu ở `C:\Users\lwh4i\AppData\Local\Temp\claude\s\167202484277\scratchpad\RESULTS_EN.before-labels.md`.
- **Chuyển hình từ Discussion sang Results** (đề xuất): Fig. 16 (công sức duyệt cảnh báo) sang 1.6, Fig. 18 (số hàm đích K) sang 3.2. Hai hình này là kết quả đo, không phải thảo luận. Discussion khi đó chỉ trích lại.
- **Bỏ khoảng tin cậy 95% và kiểm định** (đã làm): bảng, văn và hình không còn khoảng bootstrap; McNemar cũng đã bỏ; so sánh chỉ dùng số đếm.
- **Đánh số lại** bảng và hình sau khi chốt khung.
