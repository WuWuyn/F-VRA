# Outline chi tiết bài báo F-VRA (IMRaD, khung Springer)

Mỗi mục gồm: ý chính cần viết theo thứ tự đoạn văn, và hình/bảng đi kèm. Số liệu của benchmark lấy từ gói v16 (`artifacts/datasets/pyshare-reachability-v16`). Mục 4 chỉ ghi các phân tích cần có; số liệu kết quả điền sau.

---

## Abstract
- Bối cảnh: SCA cảnh báo theo phiên bản, không cho biết ứng dụng có gọi tới hàm lỗi hay không.
- Khoảng trống: phân tích toàn chương trình (PyCG, PyFlow) chậm, dễ hỏng, và phân tích lại cùng một thư viện cho mỗi ứng dụng.
- Phương pháp: quy trình 4 giai đoạn. F-VRA trích facts một lần cho mỗi tệp phát hành và nối theo nhu cầu cho từng ứng dụng.
- Dữ liệu: benchmark CVE-to-VF và benchmark reachability hạ nguồn.
- Kết quả chính: một câu cho mỗi RQ (điền sau).
- Ý nghĩa: dùng để ưu tiên cảnh báo, chưa đủ để tự động bỏ cảnh báo.

## 1 Introduction
1. **SCA và giới hạn của nó.**
   - Tái sử dụng mã nguồn mở kéo theo rủi ro chuỗi cung ứng.
   - SCA so tên và phiên bản với cơ sở dữ liệu lỗ hổng.
   - Có thư viện lỗi không có nghĩa là ứng dụng gọi tới mã lỗi.
   - Fig. 1 (slide 4): nhiều dự án cùng dùng một bản urllib3 có lỗi qua các đường phụ thuộc khác nhau.
2. **Reachability theo hàm.**
   - Câu hỏi: từ điểm vào của ứng dụng có đường gọi tới hàm lỗi không, kể cả qua phụ thuộc gián tiếp.
   - Đường gọi là chứng cứ cấu trúc, không phải chứng cứ khai thác được.
   - Không thấy đường gọi chưa chứng minh là không tới được.
   - Fig. 2 (slide 8): ví dụ mã minh họa.
3. **Khó khăn với Python.**
   - Dispatch động, hàm là giá trị, callback, decorator.
   - Framework gọi hộ handler (route, middleware, signal).
   - Thuộc tính sinh lúc chạy.
4. **Giới hạn của phân tích toàn chương trình.**
   - PyCG và PyFlow phân tích ứng dụng cùng toàn bộ thư viện như một chương trình.
   - Chi phí tăng theo kích thước môi trường; một tệp lỗi làm hỏng cả ứng dụng.
   - Cùng một bản thư viện bị phân tích lại cho mỗi ứng dụng, dù nhiều ứng dụng dùng chung.
5. **Khoảng trống nghiên cứu.**
   - Cần cách tách phần phân tích dùng chung được khỏi phần phụ thuộc ứng dụng mà vẫn giữ kết quả đúng.
   - Chất lượng định vị hàm lỗi ảnh hưởng trực tiếp tới kết luận reachability, nhưng ít được đo.
6. **Câu hỏi nghiên cứu.**
   - RQ1: F-VRA phát hiện các trường hợp tới được chính xác đến đâu so với SCA và phân tích toàn chương trình, và lọc cảnh báo SCA được bao nhiêu?
   - RQ2: chia sẻ facts theo tệp phát hành và nối theo nhu cầu tiết kiệm bao nhiêu chi phí, có giữ nguyên kết quả không?
   - RQ3: định vị hàm lỗi từ chứng cứ CVE chính xác đến đâu, và dùng hàm do máy chọn thay hàm tham chiếu làm kết quả reachability thay đổi thế nào?
7. **Đóng góp.**
   - (i) Quy trình nghiên cứu và phương pháp phân tích F-VRA: facts theo tệp phát hành, nối theo nhu cầu, đường chứng cứ.
   - (ii) Hai benchmark liên kết, có đường gọi, frontier và giao thức loại trừ công khai.
   - (iii) Đánh giá thực nghiệm so với SCA, PyCG, PyFlow và Semgrep, kèm phân tích lỗi.
   - (iv) Phân tích ảnh hưởng của định vị hàm lỗi tới reachability.
8. **Bố cục bài.**

## 2 Related Work
Mở đầu: phân loại bốn hướng nghiên cứu. Fig. 3 (slide 10, taxonomy).

### 2.1 Vulnerability Grounding and Vulnerable-Function Localization
- Advisory thường thiếu commit sửa lỗi; các công trình tìm commit sửa lỗi (VFCFinder).
- Hàm bị patch sửa thường được coi là hàm lỗi, nhưng có nhiễu (refactor) và có thể thiếu hàm.
- Hướng dùng ngữ nghĩa và LLM: VFArchē (có và không có patch), Dunlap et al.; PoC làm chứng cứ hành vi.
- Chất lượng nhãn ở mức hàm: PyVul làm sạch nhãn bằng LLM.
- Vị trí của bài: định vị hàm lỗi là một giai đoạn riêng, và bài đo ảnh hưởng của nó tới kết luận reachability.

### 2.2 Program Connectivity Modeling
- Mức package: đồ thị phụ thuộc từ manifest không cho biết chức năng nào được dùng (Präzi, Drosos et al.).
- Call graph cho Python: PyCG, JARVIS, PyAnalyzer, HeaderGen, PoTo; mỗi công trình có đánh đổi riêng giữa độ chính xác và khả năng mở rộng.
- Ghép theo package: FASTEN, VulTracer, call graph module cho Node.js. Các công trình này ghép đồ thị đã dựng sẵn, nên khó xử lý callback và receiver phụ thuộc ngữ cảnh.
- Liên ngôn ngữ (PyXray) nằm ngoài phạm vi bài.
- Vị trí của bài: F-VRA không ghép đồ thị dựng sẵn mà ghép facts cú pháp, và quyết định đích của lời gọi lúc nối.

### 2.3 Vulnerability Impact Qualification
- Thang chứng cứ: có trong môi trường → được dùng → tới được hàm lỗi → kích hoạt được → khai thác được.
- Ponta et al. (Eclipse Steady), Wu et al. (Maven), Ruan et al.
- Kiểm tra điều kiện đường đi (CPVRA), kiểm chứng bằng chạy thử.
- Công cụ thương mại: Semgrep Supply Chain dùng luật mẫu viết tay.
- Vị trí của bài: reachability cấu trúc là mức trung gian; đường gọi là chứng cứ để ưu tiên cảnh báo.

### 2.4 Scalable and Reusable Program Analysis
- Cache đồ thị theo package (Frankenstein), tóm tắt thư viện (ReachCheck, LibAlchemy).
- Phân tích theo nhu cầu và phân tích gia tăng (Stein et al., Razafintsialonina et al.).
- Hiệu quả tùy mức hạt của phần dùng chung và điều kiện tương thích.
- Vị trí của bài: dùng chung facts không phụ thuộc ngữ cảnh gọi (khóa SHA-256), phần phụ thuộc ngữ cảnh luôn tính lại.

**Cuối mục 2:** Table 1 (slide 15) so sánh các hướng và nêu khoảng trống của bài.

## 3 Research Methodology

### 3.1 Research Framework
- Bốn giai đoạn: (1) thu thập dữ liệu, (2) xử lý và gán nhãn, (3) phân tích bằng F-VRA, (4) đánh giá.
- Liên kết giữa giai đoạn và câu hỏi nghiên cứu:
  - Benchmark CVE-to-VF phục vụ RQ3.
  - Benchmark hạ nguồn phục vụ RQ1 và RQ2.
  - RQ3 dùng cả hai benchmark khi thay hàm đích.
- Nguyên tắc chung:
  - Mốc quan sát cố định (00:00 UTC, 01/12/2026).
  - Đầu ra của mỗi bước được khóa bằng SHA-256.
  - Nhãn được giữ tách khỏi đầu ra của công cụ.
- Fig. 4 (slide 18): khung nghiên cứu. Cần sửa RQ cho khớp thứ tự mới và đổi chữ "agreement" thành "detection".

### 3.2 Data Collection

**3.2.1 Vulnerability Records and Patches**
- Nguồn: OSV, GHSA, NVD (CWE, CVSS); snapshot ngày 15/06/2026 gồm 25.752 bản ghi.
- Gộp alias (CVE, GHSA, PYSEC) thành nhóm advisory–package.
- Phạm vi: package web và backend; còn 3.314 nhóm.
- Thu thập chứng cứ: repo nguồn, bản trước bản sửa, patch, PR, PoC.

**3.2.2 Downstream Applications and Dependency Environments**
- Khóa danh mục CVE trước khi tìm ứng dụng, để việc chọn CVE không phụ thuộc repo nào dễ tìm.
  - 1.697 nhóm của bộ CVE-to-VF (mục 3.3.1) → 1.503 CVE, 366 package. Seed gốc có 1.699 dòng; 2 dòng không có hàm lỗi bị bỏ từ đầu.
  - Điều kiện giữ: quy được về CVE, có ngày công bố, có advisory PyPI với khoảng phiên bản, có tệp phát hành bị ảnh hưởng, có hàm ứng viên.
- Tìm repo GitHub có nhắc package trong 5 loại tệp phụ thuộc: 62.749 repo.
- Lọc theo thông tin repo, còn 3.546 repo. Các tiêu chí:
  - Có mô tả; không phải private, fork, mirror hay template; chưa lưu trữ; tạo trước mốc.
  - Có dấu hiệu web; không phải bài tập, demo hay thư viện.
  - Mã Python từ 30 KB đến 10 MB, chiếm ít nhất 25%; repo không quá 200 MiB.
  - Có ít nhất 10 commit trước mốc và có commit trong 365 ngày trước mốc.
- Kiểm qua SBOM và đọc lại tệp phụ thuộc tại commit cuối trước mốc: còn 466 repo, 1.899 cặp CVE–repo.
- Bảng phễu chọn lọc: Table 2.

### 3.3 Data Processing and Annotation

**3.3.1 CVE-to-VF Benchmark**
- Ứng viên hàm từ patch; bản ghi chỉ dùng làm đầu vào cho người gán nhãn, không phải nhãn.
- Hai người gán nhãn độc lập, trọng tài khi bất đồng. Vai trò: `root_cause_vf` và `vulnerable_usage_site`.
- Kết quả: 1.697 nhóm, 398 package, 2.890 hàm lỗi. Phân bố theo loại ánh xạ, theo chứng cứ và theo vai trò.
- Fig. 5 (slide 22): quy trình và thành phần dataset. Fig. 6 (slide 23): bản ghi mẫu.

**3.3.2 Downstream Reachability Benchmark**
- **Sàng lọc ứng dụng:** giữ ứng dụng, bỏ thư viện, còn 376 repo; tách 5 repo làm tập phát triển.
- **Phiên bản thật sự được cài:** giải điều kiện cho Linux x86-64, còn 1.309 cặp.
- **Dựng môi trường:** cài trong container, chỉ dùng bản phát hành trước mốc, đối chiếu mã băm; còn 1.301 query.
- **Điểm vào:** route, view, lệnh CLI, `main`, công cụ MCP, hook, middleware và handler trong thư viện do ứng dụng kích hoạt; bỏ thư mục test, tài liệu, ví dụ. Kết quả 43.466 điểm vào.
- **Gắn hàm lỗi vào từng phiên bản:** agent đọc patch và mã của từng phiên bản, quyết định `CONFIRMED`, `REMAPPED`, `ABSENT` hoặc `UNSURE`; chương trình kiểm lại; còn 1.272 query.
- **Gán nhãn:**
  - Agent đi ngược từ hàm lỗi tới điểm vào.
  - Nhãn dương có đường gọi, mỗi bước ghi tệp và dòng.
  - Nhãn âm có frontier ghi từng nhánh dừng ở đâu và vì sao.
  - Bước gián tiếp (framework gọi hộ, callback) được đánh dấu.
  - Luật chung: chỉ xét cấu trúc mã; phải có liên kết thật; cùng tình huống thì cùng nhãn.
- **Kiểm tra chất lượng:**
  - Chương trình kiểm mọi quyết định: 0 lỗi.
  - Một agent khác gán lại mù 40 query: khớp 39/40.
  - Không có nhãn trái nhau trong cùng repo và cùng nhóm hàm lỗi.
- **Loại trừ:** 31 query, có mã lý do. Kết quả 1.270 query, 358 ứng dụng, 285 CVE, 480 tới được.
- **Hai lần gán nhãn:** lần đầu gán trên phần truy ngược, dùng làm nhãn đánh giá chính; lần sau gán trên toàn môi trường, dùng cho phân tích độ nhạy.
- **Đặc điểm của benchmark:** phân bố theo trực tiếp và gián tiếp, độ dài đường gọi, số bước gián tiếp; các query cùng repo không độc lập.
- Table 3: thống kê benchmark. Listing (Appendix A): bản ghi mẫu curl-cffi ← yfinance.

### 3.4 Analysis Method: F-VRA
Fig. 7 (slide 19): kiến trúc. Phải sửa khối "PyFlow" và "fragment store" cho khớp cách F-VRA đang chạy.

**3.4.1 Vulnerable-Function Localization**
- Chuẩn bị ngữ cảnh: mô tả CVE, CWE (tùy chọn), patch (tùy chọn).
- Chọn ứng viên: theo patch nếu có, theo mô tả (BM25 và embedding) trên danh mục hàm của bản có lỗi; tối đa 100 ứng viên.
- Xếp hạng bằng so sánh cặp với LLM; lấy top-K làm hàm đích.
- Hai chế độ: có patch và không có patch.

**3.4.2 Per-Release Syntax Facts**
- Trích từ cây cú pháp của từng tệp trong mỗi tệp phát hành:
  - Module, import, lớp và lớp cha.
  - Hàm cùng tham số, giá trị mặc định, kiểu khai báo và decorator.
  - Biến cục bộ, giá trị trả về, gán thuộc tính, lời gọi và đối số.
- Biểu diễn giá trị bằng một ngôn ngữ biểu thức nhỏ: tên toàn cục, tham số, biến cục bộ, kết quả lời gọi, kiểu khai báo, thuộc tính, hợp các khả năng, chuỗi chứa tên module, không biết.
- Giới hạn: mỗi biến giữ tối đa 6 khả năng; độ sâu biểu thức tối đa 8.
- Tệp không phân tích được thì bỏ qua riêng tệp đó.
- Facts được định danh bằng SHA-256 của tệp phát hành và phiên bản định dạng facts.

**3.4.3 On-Demand Call Graph Linking**
- Bắt đầu từ các điểm vào, xử lý theo hàng đợi; facts của một package chỉ được nạp khi đường gọi chạm tới nó.
- Ở mỗi lời gọi, tính tập giá trị có thể của biểu thức gọi: hàm, phương thức gắn receiver, lớp, đối tượng, module.
- Các luật phân giải đích:
  - Tên qua import.
  - Receiver có kiểu suy được.
  - Giá trị truyền qua tham số (không phân biệt ngữ cảnh).
  - Kiểu khai báo: thử tối đa 8 lớp con.
  - Hàm khởi tạo và `__call__`.
  - Decorator, property.
  - Callback của thư viện chuẩn.
  - Đối tượng request của framework, cấu hình mặc định của Django.
- Tập giá trị vượt 60 phần tử thì coi là không biết; lời gọi không phân giải được ghi lại kèm lý do.
- Giới hạn chạy: 120 giây cho một ứng dụng.
- Cấu hình chính chỉ dùng facts. Các biến thể khác thêm cạnh từ call graph dựng sẵn cho từng package (S) hoặc thêm luật khớp cùng tên (N, S3, T3) để so sánh.

**3.4.4 Analysis Sharing**
- **Dùng chung:** facts của từng tệp phát hành, vì chúng không phụ thuộc ứng dụng gọi.
- **Tính lại cho từng ứng dụng:** điểm vào, suy luận kiểu, nối lời gọi, đường gọi.
- **Điều kiện nhất quán:** kết quả khi dùng chung phải bằng kết quả tính từ đầu với cùng đầu vào và cấu hình.
- **Phạm vi phân tích:** toàn bộ thư viện đã cài, hoặc lát cắt gồm package chứa hàm lỗi và các package phụ thuộc vào nó.

**3.4.5 Reachability Assessment**
- Gắn hàm lỗi vào bản phát hành đã cài theo tên đầy đủ, tệp và dòng.
- Ba kết luận:
  - REACHABLE kèm đường chứng cứ, mỗi bước ghi dòng và loại cạnh.
  - NO_PATH khi đã duyệt xong mà không tới hàm lỗi.
  - UNKNOWN khi quá thời gian, quá bộ nhớ hoặc chưa dựng được.
- Diễn giải: tới được về mặt cấu trúc, không phải khai thác được.

### 3.5 Experimental Design

**3.5.1 Baselines and Configurations**
- **Mức phụ thuộc:** bốn công cụ SCA (OSV-Scanner, pip-audit, Semgrep Supply Chain, Snyk); kiểm tra package có được import.
- **Mức đồ thị gọi:** PyCG 0.0.8, PyFlow, Semgrep reachability.
- **Các biến thể F-VRA:**
  - N (khớp tên), S1, S3-5, T3-3.
  - C1 (có ngữ cảnh).
  - 6 bản ablation, mỗi bản bỏ một thành phần.
- **Định vị hàm lỗi:** lexical, semantic, F-VRA có patch, F-VRA không patch, và tập hàm bị patch sửa.
- **Điều kiện so sánh:** mọi công cụ nhận cùng mã, cùng điểm vào, cùng hàm đích, cùng phạm vi.
- **Chọn cấu hình chính:** trên tập phát triển (5 repo, 806 query), theo quy tắc nêu trước: F1 cao nhất; nếu kém dưới 1 điểm thì chọn cấu hình ít báo sai hơn.
- Table 4: các cấu hình F-VRA. Table 5 (Table 7 cũ): các công cụ so sánh.

**3.5.2 Evaluation Metrics**
- **RQ1:**
  - Precision, Recall, F1; UNKNOWN tính là bỏ sót và có bảng đếm riêng.
  - Với lọc cảnh báo SCA: precision của nhóm được ưu tiên và tỷ lệ cảnh báo thật sự tới được bị đẩy xuống nhóm sau.
- **RQ2:**
  - Giờ CPU cộng dồn; thời gian một ứng dụng (trung vị, phân vị 95).
  - Số lượt phân tích package tránh được.
  - Mức trùng khớp khi tính lại facts và khi đổi phạm vi.
- **RQ3:** Hit@K, Recall@K, Full-Set Recall@K, MRR@20 (Fig: slide 28); thay đổi của F1 reachability khi thay hàm đích.
- **Thống kê:**
  - Khoảng tin cậy 95% bằng bootstrap 2.000 lần, lấy mẫu theo ứng dụng (theo package với định vị).
  - Kiểm định McNemar cho so sánh cặp.
  - Báo riêng kết quả trên các ứng dụng mà baseline chạy xong.

**3.5.3 Experimental Environment**
- Table 6: phần cứng, hệ điều hành, phiên bản, giới hạn thời gian và bộ nhớ, tham số hội tụ, cache, thứ tự chạy.

## 4 Experimental Results

### 4.1 Reachability Effectiveness (RQ1)
- Mô tả khối lượng đánh giá (số query, nhãn, phân bố).
- Kết quả tổng của mọi công cụ: Table 7 (TP, FN, UNK, TN, FP, P, R, F1 kèm CI); Fig. 8: thanh chồng 100% kết quả.
- So sánh cặp với F-VRA, kèm kết quả trên các ứng dụng mà baseline chạy xong: Table 8.
- Mức bổ trợ giữa các công cụ: Fig. 9 (biểu đồ vành khuyên).
- Kết quả theo nhóm (trực tiếp và gián tiếp, package lớn): Table 9.
- Lọc cảnh báo SCA: Table 10 và Fig. 10 (luồng cảnh báo).
- Đóng góp của từng thành phần (ablation, C1): Table 11.
- Phân tích lỗi:
  - Table 12 phân loại bỏ sót và báo sai theo cơ chế.
  - Ví dụ cụ thể (authlib, Django).
  - Fig. 11: độ dài đường × số bước gián tiếp.
  - Theo mức nghiêm trọng.
- Độ nhạy với nhãn: Table 13.
- **Finding 1.**

### 4.2 Analysis Cost and Sharing (RQ2)
- Chi phí so với phân tích toàn chương trình: Table 14.
- Tác dụng của chia sẻ và cách tăng theo số ứng dụng: Fig. 12.
- Phạm vi toàn môi trường so với lát cắt.
- Độ bền khi gặp lỗi phân tích: các nhóm lỗi của PyCG, quá hạn.
- Tính nhất quán của facts dùng chung.
- **Finding 2.**

### 4.3 Localization Uncertainty and Downstream Impact (RQ3)
- Chất lượng định vị: Table 15; Fig. 13 (đường theo K).
- Chỗ làm mất hàm đúng trong xếp hạng: Fig. 14.
- Ảnh hưởng khi thay hàm đích: Fig. 15; đánh đổi theo số hàm đích.
- **Finding 3.**

## 5 Discussion
- **5.1 Reachability Evidence in Alert Triage.**
  - Ưu tiên cảnh báo, không bỏ cảnh báo.
  - Chỉ số phù hợp cho đội bảo mật thay cho F1.
  - Kết hợp với mức nghiêm trọng.
- **5.2 Framework-Mediated and Dynamic Calls.**
  - Nguồn bỏ sót chính.
  - Mô hình hóa framework là hướng cải tiến trực tiếp nhất; tăng độ nhạy ngữ cảnh không giúp.
- **5.3 Sharing, Scope and the Limits of Whole-Program Analysis.**
  - Lợi ích chính đến từ việc tách facts và nối theo nhu cầu.
  - Lợi ích của chia sẻ tăng theo mức trùng thư viện.
  - Đánh đổi khi chọn phạm vi.
- **5.4 Uncertainty in Vulnerable-Function Identification.**
  - Định vị tốt hơn chưa chắc reachability tốt hơn.
  - Nên báo cáo hàm thực sự chạm tới cùng đường gọi.

## 6 Threats to Validity
- **6.1 Internal:**
  - Nhãn và ánh xạ hàm lỗi do agent làm, chưa người duyệt.
  - Cùng nhóm xây cả công cụ lẫn benchmark.
  - Cấu hình chốt trên tập phát triển.
  - Ablation và phân tích lỗi làm sau khi đã thấy kết quả.
- **6.2 Construct:**
  - Tới được về cấu trúc không có nghĩa là khai thác được.
  - Nhãn âm chỉ đúng trong phạm vi đã xét.
  - Quy ước điểm vào ảnh hưởng tới nhãn.
  - UNKNOWN được tính là bỏ sót.
- **6.3 External:**
  - Chỉ ứng dụng web và backend công khai trên GitHub.
  - Chỉ mã Python 3; không theo vào extension native.
  - CVE tập trung vào vài package và vào năm 2025–2026.
- **6.4 Conclusion:**
  - Các query không độc lập.
  - McNemar chưa tính theo cụm.
  - Mỗi cấu hình chỉ chạy một lần, trên một máy.

## 7 Conclusion
- Tóm tắt câu trả lời cho ba RQ.
- Hàm ý thực tiễn cho SCA.
- Hướng tiếp theo: mô hình framework, người duyệt nhãn, chứng cứ cho nhãn âm, đánh giá trên môi trường cài đầy đủ.

## Appendix
- **A. Downstream benchmark:** từ điển dữ liệu (`queries.csv`, `labels.jsonl`) và bản ghi mẫu đầy đủ.
- **B. CVE-to-VF benchmark:** từ điển dữ liệu và nhãn (Table A.3, A.4 hiện có).
- **C. Exclusion protocol:** mã lý do và số bị loại ở từng bước.
- **D. Kết quả đầy đủ** của mọi cấu hình.
- **E. Lệnh chạy lại.**
