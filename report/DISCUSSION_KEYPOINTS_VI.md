# Keypoints cho VI. Discussion (theo khung 6 mục trong ver_2)

Căn cứ: `IMRAD_Report7_FinalReport_ver_2.docx` (Results V.1–V.2, Literature Review II.2–II.4, Fig. 32–34) và các phân tích RQ2 mới (`results/rq2_errors.json`, `results/rq2_absent.json`).

## Quy ước chung

- Mỗi mục đi theo một mạch:
  1. **Luận điểm** (1 câu).
  2. **Bằng chứng**: dẫn lại 1–3 con số, không chép lại bảng.
  3. **Diễn giải** vì sao.
  4. **Đối chiếu tài liệu**.
  5. **Giới hạn** của luận điểm.
- Discussion không đưa số mới. Các số RQ2 mới (đánh dấu ★) phải được đưa vào Results 2.2 trước.
- Ý chưa đo thì ghi rõ là hệ quả thiết kế hoặc giả thuyết.

## Đoạn mở đầu (không heading, 3–4 câu)

- Kết quả ủng hộ lựa chọn thiết kế trung tâm: giữ facts của package theo release, và giải lời gọi bằng giá trị mà ứng dụng cung cấp.
- Lựa chọn này cho precision ngang call-graph tool với chi phí nhỏ hơn hai bậc độ lớn.
- Giới hạn chính là recall: khoảng một nửa số query reachable bị bỏ sót, tập trung ở lời gọi ngầm của framework và đường ra ngoài scope.
- Các mục dưới đây bàn: cách dùng kết quả (1), vì sao thiết kế hoạt động (2), còn thiếu gì (3), quy mô (4), và ghép với localization (5).

---

## 1. Prioritizing Rather Than Suppressing SCA Alerts

**Luận điểm:** Reachability nên dùng để **xếp thứ tự** cảnh báo SCA, không dùng để **đóng** cảnh báo. Khi dùng như vậy, thước đo phù hợp không phải F1.

1. **Hai câu hỏi khác nhau.**
   - Cảnh báo SCA nói rằng release đã cài nằm trong khoảng ảnh hưởng của advisory.
   - Reachability nói rằng một entry point có gọi được hàm lỗi hay không.
   - Hai loại kết quả bổ sung cho nhau chứ không thay thế nhau.
   - Có thể nối với [4] (Wu et al., Maven): nghiên cứu này cũng cho thấy phần lớn phụ thuộc có lỗ hổng không bị ứng dụng dùng tới phần code lỗi. Trên tập của ta, chỉ 37–39% cảnh báo SCA là reachable. Chỉ nêu xu hướng, không trích số của [4] nếu chưa kiểm.
2. **Vì sao severity không dự báo được reachability.**
   - Bằng chứng: tỷ lệ cảnh báo reachable gần như như nhau ở mọi mức severity (33–41%). Sau 253 cảnh báo đầu, thứ tự theo severity tìm được 21% số reachable, thứ tự ngẫu nhiên tìm được 20% (Fig. 32).
   - Diễn giải: severity (CVSS) là thuộc tính của *lỗ hổng*, đo tác hại nếu bị khai thác. Reachability là thuộc tính của *cách ứng dụng dùng package*. Hai đại lượng được xác định bởi hai yếu tố độc lập, nên không có lý do để chúng tương quan.
   - Giới hạn: kết luận chỉ đúng trên tập dữ liệu này. Tập lệch về CVE 2025–2026 và về web framework.
3. **Thứ tự "có path trước".**
   - Một nửa số cảnh báo reachable được tìm thấy sau 257 cảnh báo, so với 601 (theo severity) và 633 (ngẫu nhiên).
   - Thứ tự đề xuất là kết hợp: cảnh báo có path trước, phần còn lại theo severity.
4. **Vì sao không được đóng cảnh báo không có path.**
   - 1.011 cảnh báo không có path vẫn chứa 239 cảnh báo reachable (≈50%).
   - Recall thấp hơn ở CVE critical/high (39–41%) so với moderate/low (56–58%). Đóng cảnh báo vì vậy sẽ bỏ sót nhiều nhất đúng ở các lỗ hổng nặng nhất.
   - Nguyên nhân của chênh lệch theo severity chưa được phân tích. Chỉ nêu hệ quả, không giải thích.
5. **Vì sao F1 không phải thước đo vận hành.**
   - Đội bảo mật quan tâm hai đại lượng:
     - precision của nhóm được duyệt trước (đo công sức lãng phí): 94%;
     - phần reachable bị hoãn sang sau (đo mức phơi nhiễm bị trì hoãn): 50%.
   - F1 gộp hai đại lượng này với trọng số bằng nhau và phụ thuộc vào tỷ lệ nền. Một công cụ có F1 thấp hơn vẫn có thể hữu ích hơn cho việc sắp thứ tự.
   - Gợi ý thêm: đánh giá theo đường cong "tìm được bao nhiêu sau k cảnh báo" như Fig. 32.
6. **Witness giúp duyệt nhanh.**
   - Trung vị 4 bước, mỗi bước có file:dòng, 92% kết thúc ở đúng hàm lỗi của nhãn.
   - Nhờ vậy chi phí xác minh một cảnh báo được xếp lên đầu là thấp. Đây là điều kiện để cách dùng "xếp thứ tự" khả thi.

---

## 2. Application-Context Resolution vs. Prebuilt Call Graphs

**Luận điểm:** Phần có thể dùng lại giữa các ứng dụng là **facts** (định nghĩa, phép gán, biểu thức gọi chưa giải), không phải **cạnh gọi**. Lời gọi bên trong package phải được giải trong ngữ cảnh ứng dụng.

1. **Nguyên lý.**
   - Facts chỉ phụ thuộc vào nội dung của release, nên tính một lần và dùng lại được.
   - Đích của nhiều lời gọi trong thư viện lại do bên gọi quyết định: callback được truyền vào, đối tượng do ứng dụng tạo, lớp con do ứng dụng định nghĩa, backend được cấu hình [30], [38], [40].
   - Vì vậy facts được giữ ở dạng biểu thức chưa giải, và việc giải được hoãn tới bước linking.
2. **Bằng chứng trực tiếp: T1 so với S1** (cùng facts, cùng linker; S1 thêm cạnh dựng sẵn của từng package).
   - S1 tìm được mọi đường T1 tìm được, thêm 11 TP và 27 FP. Cả 38 khác biệt đều đi qua cạnh dựng sẵn.
   - 20/27 FP đi qua cùng một cạnh: Elasticsearch transport → aiohttp. Cạnh này đúng với package khi package được cấu hình dùng aiohttp, nhưng sai với các ứng dụng không cấu hình như vậy.
   - Ngược lại, cho giá trị đối số đi qua biên package thêm 24 TP mà không thêm FP nào. Transitive: F-VRA tìm được 26/46 đường, N chỉ 2/46.
3. **So với nhóm whole-program (PyCG [30], PyFlow [38]).**
   - Cả ba có precision tương đương. Khác biệt nằm ở chi phí và độ bền.
   - Trên chính tập ứng dụng mà baseline chạy xong, F-VRA vẫn có F1 cao hơn: 64,9 so với 38,7 (PyFlow) và 54,4 (PyCG). Khoảng cách vì vậy không chỉ do baseline chạy lỗi (Fig. 33).
   - Các kiểu hỏng của whole-program:
     - chi phí tăng theo cả môi trường;
     - một file lỗi cú pháp dừng cả ứng dụng (PyCG: 16 trường hợp);
     - timeout (PyFlow: 23 ứng dụng);
     - không giữ lại gì cho ứng dụng sau.
   - **JARVIS** (Huang et al.): xây call graph lấy ứng dụng làm trung tâm và theo yêu cầu, gần với bước linking của F-VRA ở điểm chỉ phân tích phần ứng dụng chạm tới. Nhưng JARVIS không dùng lại kết quả giữa các ứng dụng. *Chưa có trong References và chưa được chạy so sánh*, nên chỉ đối chiếu về thiết kế, không đưa số.
4. **So với nhóm ghép call graph theo package** (Drosos et al. [2], Frankenstein [46]).
   - Cả hai lưu một call graph cho mỗi package rồi ghép lại cho từng ứng dụng. Một cạnh trong graph đó được coi là đúng với *mọi* bên gọi.
   - Frankenstein làm được việc này trong Java nhờ kiểu tĩnh và cây lớp (CHA). Python thiếu thông tin đó.
   - Hệ quả là graph dựng sẵn hoặc bỏ cạnh, hoặc đoán cạnh:
     - bỏ cạnh: S0 chỉ đạt 23,1% recall;
     - đoán cạnh: S1 thêm FP như ở ý 2.
5. **So với Jam / Nielsen et al. [32].**
   - Đây là cách làm gần nhất: tóm tắt từng module rồi liên kết cho từng ứng dụng (summary-then-link), trên Node.js.
   - **Lưu ý:** Jam chính là công cụ của Nielsen et al. [32]. Trong Methodology, "Jam [ref]" nên đổi thành [32], và trong mục này không nên tách Jam và [32] thành hai hướng khác nhau.
   - Đóng góp của F-VRA là đưa mô hình này sang Python. Việc này cần thêm suy luận giá trị cho receiver, callback, decorator và luật framework. Ablation cho thấy riêng suy luận giá trị đóng góp 35,4 điểm F1.
   - Có thể nhắc ReachCheck [41] và LibAlchemy [50]: cùng tinh thần lưu tóm tắt bất biến của thư viện, nhưng khác ở loại thông tin được lưu (reachability hay dependence).
6. **Context-insensitive là đủ.**
   - C1 (tối đa 16 context mỗi hàm) cho kết quả giống hệt T1.
   - Diễn giải: với câu hỏi cấu trúc "có đường hay không", gộp giá trị từ mọi bên gọi không làm mất đường nào, cũng không tạo đường sai trên tập này.
   - Đối lập với PyFlow, dùng 1-call-site context. Giới hạn: kết luận chỉ đúng với tập dữ liệu và với câu hỏi cấu trúc.

---

## 3. Remaining Gaps in Recall and Precision

**Luận điểm:** Recall bị giới hạn chủ yếu bởi **dispatch ngầm của framework**, precision bởi **điều kiện nhánh**. Trong ba hướng cải thiện, mô hình hoá quy ước framework là hướng duy nhất tăng TP mà không thêm FP.

1. **Thiếu recall.**
   - Khoảng 1/3 số lần bỏ sót là do scope.
   - Trong 156 lần còn lại: 82 đứt ở lời gọi ngầm, 74 ở lời gọi tường minh; 91 trong code package, 65 trong code ứng dụng.
   - Các cơ chế hay gặp: chuỗi middleware ASGI qua `self.app` (23), handler tra từ registry/settings, callback chạy bởi thread/scheduler/event loop.
2. **Nối với tài liệu về recall của call graph** (Sui et al. [36], Helm et al. [37]).
   - Các nghiên cứu này đo recall theo *từng cạnh*. Kết quả của ta cho thấy ở mức *đường đi*, chỉ một cạnh ngầm bị thiếu cũng đủ làm mất cả đường.
   - Bằng chứng: recall của F-VRA giảm từ 84% (không có lời gọi ngầm) xuống 21% (≥4 lời gọi ngầm).
   - Đánh giá theo cạnh vì vậy đánh giá thấp tác động của các cạnh ngầm hiếm nhưng quan trọng.
3. **Thiếu precision.**
   - 8/16 FP là near miss: đường có thật nhưng dừng ở một điều kiện ứng dụng không bao giờ thoả. Ví dụ Gradio `attach_oauth` khi ứng dụng không dùng OAuth.
   - T1 báo path cho 13% near miss, so với 1,1% ở các query unreachable khác.
   - Đây là lỗi dự kiến của phân tích cấu trúc. Các hướng có xét điều kiện như CPVRA [31] và PyReach [34] có thể cắt bớt, đổi lại chi phí cao hơn.
4. **So sánh ba hướng cải thiện** (nên có một bảng nhỏ hoặc một đoạn so sánh):

   | Hướng | Bằng chứng | Kết luận |
   |---|---|---|
   | Mô hình hoá quy ước framework | luật framework hiện có: +12 TP, 0 FP | an toàn; đây là hướng nên đầu tư |
   | Đoán theo tên | T1 → T3-3: +20 TP, +17 FP; F1 +2,0 nhưng FP gấp đôi | khoảng 1 FP cho mỗi TP, làm mất độ tin của path |
   | Mở rộng scope | +6 TP, +5 FP, chỉ cứu 8/90 đường ra ngoài slice, ×9 thời gian | phần lớn đường vẫn vướng lời gọi ngầm |

5. **Kết luận của mục.**
   - Cải thiện recall nên tập trung vào luật dispatch của framework: ASGI middleware, registry, event loop.
   - Cải thiện precision nên đi theo hướng cắt đường bằng cấu hình và hằng số của ứng dụng.
   - Ghi chú: Semgrep rules có 23 TP mà F-VRA bỏ sót. Rule viết tay theo từng CVE bổ sung được cho phân tích tổng quát.

---

## 4. Cost, Reuse, and Scope at Scale

**Luận điểm:** Lợi ích của fact store tăng theo số ứng dụng dùng chung stack. Slice là scope mặc định hợp lý.

1. **Chi phí nằm ở đâu.**
   - Trích facts chiếm 0,45 h trong tổng 0,61 h. Linking chỉ mất 0,25 s ở trung vị.
   - Thời gian linking theo lượng code tới được (ρ = 0,88) hơn là theo số package (ρ = 0,64).
   - Hàm ý: phần đắt nhất là phần dùng lại được.
2. **Dùng lại tăng theo quy mô.**
   - Trên slice, 30% lượt dùng package được lấy từ store. Trên toàn môi trường, 77%.
   - Mô phỏng 899 lock file: 73% sau 350 ứng dụng, 82% sau 899. Thời gian trích giảm 62–74%.
   - Bối cảnh hưởng lợi nhất là tổ chức có nhiều service trên cùng một stack. Trong CI, một service mới hoặc một lần cập nhật dependency chỉ cần trích các release mới, rồi chạy linking.
3. **Chia sẻ fact store giữa các tổ chức** (*hệ quả thiết kế, chưa đo*).
   - Facts chỉ phụ thuộc vào nội dung release và được kiểm bằng digest. Về nguyên tắc, chúng có thể được trích một lần và phân phối như chính các wheel.
   - Ghi kèm hai điều kiện: cần tin cậy nguồn phân phối facts, và định dạng facts phải gắn với phiên bản của trình trích.
   - Nối với Frankenstein [46] và LibAlchemy [50], vốn cũng nhắm tới việc lưu bền kết quả phân tích thư viện.
4. **Khuyến nghị scope: slice làm mặc định.**
   - So với slice, toàn môi trường nạp 15 lần số package, tốn 9 lần thời gian và chỉ thêm 0,6 điểm F1 (65,5 so với 64,9). Đổi lại có thêm 5 FP, và 3 ứng dụng vượt giới hạn 4 GB làm 17 query mất câu trả lời.
   - Bộ nhớ tăng vì linking nạp facts của cả package ngay khi chạm hàm đầu tiên của package đó.
   - Đề xuất: dùng slice, và chỉ mở thêm các package framework làm nhiệm vụ dispatch request của ứng dụng.
5. **Giới hạn của các con số.**
   - Thời gian là wall-clock, đo trên một máy có chạy việc khác.
   - Đơn vị đếm dùng lại là wheel hoặc (distribution, version), nên các tỷ lệ trên là cận dưới.

---

## 5. Coupling Localization and Reachability Analysis

**Luận điểm:** Chất lượng localization và chất lượng reachability liên quan với nhau nhưng không tương đương. Số mục tiêu K điều khiển precision–recall, còn kết quả dùng mục tiêu tự động phải được báo kèm nguồn gốc.

1. **K là núm điều chỉnh** (Fig. 34).
   - K = 1 giữ precision ≈93% nhưng mất khoảng 10 điểm recall.
   - K = 3 khi không có patch cho F1 63,8, chỉ thấp hơn hàm tham chiếu 1,5 điểm.
   - K = 5 hạ precision xuống 72–74%.
   - Chọn K theo mục đích: xếp thứ tự cần độ tin của path nên dùng K nhỏ; sàng lọc rộng nên dùng K = 3–5.
2. **"Reachable với mục tiêu tự động" không có nghĩa là "chạm đúng hàm lỗi"** ★
   - 22–38% số TP khi dùng hàm định vị chỉ tới được qua một hàm *không phải* hàm tham chiếu. Verdict đúng, nhưng không vì đúng lý do.
   - FP thêm vào phần lớn đi qua hàm ở module khác với hàm lỗi. Khoảng 1/3 trong số đó là **hàm lỗi của một CVE khác** trong cùng package, ví dụ `django.core.signing.get_cookie_signer`.
   - Diễn giải: bộ định vị chọn những hàm liên quan đến chủ đề của CVE, mà ứng dụng thường gọi.
3. **Định vị tốt hơn không có nghĩa là reachability tốt hơn.**
   - Khi có patch, localization tốt hơn ở mọi hạng. Nhưng top 3 lại cho F1 reachability thấp hơn: 60,5 so với 63,8, với 60 FP so với 47.
   - Đối chiếu: VFArchē [24], VFFinder [25] và VFCFinder [27] chỉ đánh giá bằng chỉ số xếp hạng (Hit@K, MRR). Kết quả của ta cho thấy cần thêm đánh giá ở hạ nguồn.
4. **Định vị trên bản đã cài** ★
   - Hàm top 1 không có trong bản cài ở 70–74 query. Hai nguyên nhân:
     - hàm nằm trong thư mục không được đóng gói vào wheel (`examples/`, `benchmark/`, `docs/`): 34–49 query;
     - lệch phiên bản giữa snapshot upstream và bản đã cài: 21–40 query.
   - Chỉ 18 trong số này làm đổi verdict, nên đây là vấn đề thứ yếu, nhưng sửa được rẻ.
   - Đề xuất: lọc theo danh sách file của wheel, ánh xạ hàm upstream sang bản đã cài, hoặc xếp hạng trực tiếp trên bản đã cài.
5. **Provenance trong báo cáo kết quả.**
   - Mỗi bản ghi reachability nên ghi: mục tiêu lấy từ đâu (tham chiếu, patch, hay LLM top-K), hạng của mục tiêu, và tên hàm *thực sự* tới được.
   - Nhờ vậy người duyệt kiểm được mục tiêu và đường đi một cách tách biệt.
6. **Kịch bản chưa có patch** (CVE công bố trước bản vá).
   - Top 3 không có patch cho F1 gần với hàm tham chiếu. Có thể dùng để sàng lọc sớm, nhưng phải chấp nhận precision thấp hơn (83% so với 94%).

---

## 6. Implications for Practice and Research (3 đoạn, không sub-heading)

**Đoạn 1 – Người dùng / đội bảo mật**
- Chạy reachability sau SCA để xếp thứ tự, không để đóng cảnh báo. Cảnh báo không có path vẫn giữ trong hàng đợi, sắp theo severity.
- Đọc witness để xác nhận từng cảnh báo được xếp lên đầu.
- Theo dõi precision của nhóm duyệt trước và phần reachable bị hoãn, thay vì F1.
- Khi mục tiêu đến từ localization tự động, kiểm tên hàm thực sự tới được.

**Đoạn 2 – Người xây dựng công cụ**
- Lưu facts theo release, không lưu call graph theo package.
- Giữ phân tích context-insensitive.
- Đầu tư mô hình dispatch của framework thay cho đoán theo tên hoặc mở rộng scope.
- Nạp facts theo module thay vì theo cả package để giảm bộ nhớ.
- Định vị hàm lỗi trên bản đã cài, và xuất provenance của mục tiêu.

**Đoạn 3 – Nhà nghiên cứu**
- Ca khó là đường dài đi qua nhiều lời gọi ngầm; các call-graph tool hiện có cho Python hiếm khi tới được.
- Nên đánh giá recall ở mức đường đi, không chỉ mức cạnh.
- Nên đánh giá localization ở hạ nguồn, không chỉ bằng Hit@K.
- Cần dataset có nhãn unreachable được chứng minh rõ hơn, nhiều miền ứng dụng hơn, và so sánh với các hướng có xét điều kiện (CPVRA, PyReach) và application-centered (JARVIS).

---

## Việc cần sửa trước hoặc cùng lúc khi viết

1. Trong văn Discussion của ver_2, "Fig. 16/17/18" phải là Fig. 32/33/34. "Table 5" (tỷ lệ reachable theo severity) không tồn tại; Table 5 hiện là bảng cấu hình. Cần thêm bảng này vào Results 1.1, hoặc nêu số trong văn.
2. Chú thích Fig. 33 và Table 12 còn chữ "CPU"; đổi thành elapsed (wall-clock).
3. Thêm reference cho **JARVIS**. Đổi "Jam [ref]" thành [32].
4. Đưa các số ★ (phân tích E1–E3, TP qua hàm không phải hàm tham chiếu, nguyên nhân top 1 vắng) vào Results 2.1 và 2.2 trước khi Discussion dẫn lại.
5. Conclusion vẫn ghi "three research questions"; đổi thành hai.
