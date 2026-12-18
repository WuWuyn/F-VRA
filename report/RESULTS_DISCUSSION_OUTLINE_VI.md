# Khung nội dung cho V. Results và VI. Discussion (theo 2 RQ mới)

Căn cứ: bản `IMRAD_Report7_FinalReport.docx` (RQ1a/b/c, RQ2a/b ở mục I.3), các bản nháp `RESULTS_EN.md`, `DISCUSSION_EN.md`, và số liệu v16 (`eval/slice-2`, T1).

Trạng thái: **có** = số liệu đã có trong `results/` hoặc bản nháp; **cần tính** = phân tích mới; **chuyển** = đã có nhưng đang nằm sai chỗ.

## 0. Nguyên tắc chia Results và Discussion

| | Results | Discussion |
|---|---|---|
| Nội dung | Con số đo được, so sánh trên cùng tập query, và giải thích **đã kiểm bằng số đếm hoặc ca cụ thể** | Diễn giải, ý nghĩa, đối chiếu với nghiên cứu trước, giả thuyết chưa kiểm, khuyến nghị |
| Cách tổ chức | Theo RQ và sub-RQ (1 mục = 1 sub-RQ) | Theo chủ đề xuyên suốt nhiều RQ |
| Kết thúc mục | 1 đoạn "Answer to RQ1a/…" | Hàm ý cho người dùng, người làm công cụ, nhà nghiên cứu |

Khuôn mỗi mục con trong Results (viết thành đoạn văn): câu hỏi của mục → con số chính → so sánh có hướng và độ lớn → cơ chế giải thích có số kiểm chứng → ca minh họa ngắn (nếu có) → nối sang mục sau.

---

# V. Experimental Results

### Mở đầu chương (1–2 đoạn) — có
- Dữ liệu: 1.270 query, 358 ứng dụng, 480 reachable / 790 unreachable; 285 CVE.
- Quy tắc chấm: không trả lời (timeout, lỗi, OOM, không có rule, không quét) = không phát hiện.
- Cấu hình chính T1, phạm vi phân tích (slice: ứng dụng + package lỗi + các package phụ thuộc nó).
- Cách đọc: mỗi sub-RQ được trả lời bằng (i) điểm tổng, (ii) so sánh từng query, (iii) tách theo đặc điểm.

## 1. RQ1 — What determines the effectiveness of function-level reachability?

### 1.1 RQ1a — What does F-VRA add over SCA and call-graph tools?

| Mục | Nội dung cần nêu | Bảng/Hình | Trạng thái |
|---|---|---|---|
| 1.1.1 Overall detection | 3 nhóm công cụ và điểm hoạt động: SCA (recall ≥97%, precision 37–39%), path-based (PyCG 7,1%, PyFlow 19,0% recall; Semgrep rules 89,6% precision nhưng 413 query không có rule), F-VRA (93,7 / 49,6 / 64,9). Chênh F1 với công cụ tốt nhất mỗi nhóm. Diễn giải FP thành gánh nặng: 788/1.264 cảnh báo OSV không tới được. | Table 9, Fig. 27 | có |
| 1.1.2 Overlap of detected queries | TP của PyCG, PyFlow nằm trọn trong TP của F-VRA; 146 query chỉ F-VRA tìm; Semgrep rules có 23 TP riêng; 219 reachable không công cụ path-based nào tìm. Import check: 160 TP F-VRA bỏ sót nhưng lẫn với 372 FP. | bảng giao TP (nhỏ) | có (extra.json) |
| 1.1.3 Consistency across applications | Ứng dụng tìm đủ / một phần / không tìm (69/26/83 trên 178); FP tập trung (348 ứng dụng không có FP); bỏ 10 ứng dụng lớn nhất vẫn ra F1 60,3. | 1 đoạn, có thể 1 hình nhỏ | có |
| 1.1.4 Completion of the call-graph tools | Tách "chạy không xong" với "chạy xong nhưng bỏ sót": PyCG xong 1/3 (53 IndexError, 16 lỗi cú pháp), PyFlow 23 timeout (203 query). Trên tập baseline chạy xong, F-VRA vẫn hơn (ví dụ 24,0 so với 52,0 recall ở tập PyFlow xong). Kết luận: khoảng cách là do cách giải lời gọi, không chỉ do lỗi chạy. | Table (completed subset) | có |
| 1.1.5 Witness evidence | Thứ SCA không có: đường đi kiểm chứng được. 238 witness, trung vị 4 bước, 92% kết thúc ở cùng VF với nhãn; 72% có ít nhất một bước suy từ giá trị; mỗi bước có file:dòng. Ca Django `MemoryFileUploadHandler`. | Fig. 29(a) | có |
| 1.1.6 F-VRA on top of SCA alerts | Giống nhau cho cả 4 SCA: giữ ~1/5 cảnh báo, precision 93,5–95,2%. Công sức duyệt: tìm 1/2 cảnh báo reachable sau 257 cảnh báo, so với 601 (severity) và 633 (ngẫu nhiên). Cái giá: 239 reachable nằm ngoài nhóm có path; mất nhiều hơn ở critical/high (59–61%). | Table 11, Fig. 28 (Sankey), **Fig. review-effort (chuyển từ Discussion)** | có / chuyển |
| Answer to RQ1a | 1 đoạn. | | |

### 1.2 RQ1b — What does reusing package facts change in cost and precision?

Mục này phải trả lời **cả hai vế**: chi phí (thời gian, dùng lại) và precision (dùng lại *facts* so với dùng lại *call graph dựng sẵn* của package). Bản docx hiện chỉ có vế chi phí (đang nằm ở "2.2" dưới RQ1); vế precision (T1 vs S1) đang nằm trong `RESULTS_EN.md` §1.7 và Discussion.

| Mục | Nội dung cần nêu | Bảng/Hình | Trạng thái |
|---|---|---|---|
| 1.2.1 Analysis time | Thời gian **wall-clock** (không phải CPU) mỗi ứng dụng: F-VRA 1,4 s từ đầu, 0,25 s khi đã có facts; so PyFlow/PyCG ở trung vị và p90; tổng 0,61 h so với 16,8 h và 32,3 h; báo cả tập chạy xong của baseline. Thời gian đi vào đâu: trích facts 0,45 h, linking 0,11 h. Linking theo lượng code tới được (ρ = 0,88) hơn là số package (ρ = 0,64). | Table 12, Fig. 30 | có (sửa nhãn CPU → elapsed) |
| 1.2.2 Reuse of package facts | Ba mức: slice 30% lượt dùng lấy từ store; môi trường đầy đủ 77%; mô phỏng 899 lock file: 73% sau 350 ứng dụng, 82% sau 899, giảm 62–74% thời gian trích. 3.365/7.845 release dùng bởi ≥2 ứng dụng. Ghi đơn vị đếm (wheel sha256; (distribution, version) trong mô phỏng) → cận dưới. | Table reuse, Fig. reuse curve | có |
| 1.2.3 Reusing facts vs reusing package call graphs (precision) | T1 so với S1 (cùng facts, cùng linker, S1 thêm cạnh dựng sẵn): S1 ⊇ T1, +11 TP, +27 FP; cả 38 khác biệt đi qua cạnh dựng sẵn; 20/27 FP qua một cạnh Elasticsearch transport → aiohttp. Ý chính: cạnh đúng với package nhưng sai với ứng dụng không cấu hình như vậy. | Table configs (dòng T1/S1), Fig. | có / chuyển |
| 1.2.4 Analysed scope | Slice so với toàn môi trường: 15× package, 9× thời gian, +0,6 F1; thêm 8/90 đường ra ngoài slice, +6 TP, +5 FP; 17 query mất trả lời do 3 ứng dụng vượt 4 GB. | Table scope | có |
| Answer to RQ1b | 1 đoạn: dùng lại facts giảm chi phí hai bậc độ lớn và không mất precision; dùng lại call graph thì có hại cho precision. | | |

### 1.3 RQ1c — What breaks the paths to vulnerable functions, and what creates false ones?

| Mục | Nội dung cần nêu | Bảng/Hình | Trạng thái |
|---|---|---|---|
| 1.3.1 Path properties and recall | Recall theo độ dài đường, số lời gọi ngầm, direct/transitive, đường ra ngoài scope (90), severity. So **độ dốc** giữa các công cụ: F-VRA 84→21% (0 → ≥4 lời gọi ngầm), PyFlow 49→0, N 61→0,7. Transitive: F-VRA 56,5%, N 2/46, import check 15%. Theo package/framework để kiểm không bị vài package chi phối. | Table 10, Fig. | có (theo package: extra.json) |
| 1.3.2 Where missed paths break | Với mỗi FN, bước đầu tiên T1 không đi theo: 1/3 do scope; còn 156: 82 ngầm / 74 tường minh; 91 trong package / 65 trong ứng dụng. Cơ chế: ASGI middleware `self.app` (23), registry/settings, callback của thread/scheduler/event loop, `__await__`… Ca CORSMiddleware/Starlette. Ghi rõ phân loại cơ chế dựa trên từ khoá ghi chú, chạy lại 400 s. | Fig. 28 (cột phải), Fig. 29(b) | có |
| 1.3.3 Which mechanisms keep paths connected | Ablation: bỏ value inference mất 35,4 F1; callback/decorator 9,5; binding tham số 8,3; giá trị qua biên package 4,6 (0 FP); framework rules 2,2 (0 FP); kiểu khai báo −0,3; C1 không đổi gì. Tách cơ chế chỉ thêm TP và cơ chế thêm cả FP. | Table ablation, Fig. | có |
| 1.3.4 Sources of false paths | 16 FP ở 10 ứng dụng: 8 near miss (đường dừng ở điều kiện ứng dụng không thoả; T1 báo path cho 13% near miss so với 1,1% unreachable khác); 6/16 từ một ứng dụng; ca Gradio `attach_oauth`. Các nguồn FP khi nới cấu hình: name fallback (~1 FP cho mỗi TP: T1→T3-3 +20 TP/+17 FP), cạnh dựng sẵn (dẫn lại 1.2.3). | Fig. 29(c), Table configs | có |
| Answer to RQ1c | 1 đoạn: đường gãy chủ yếu ở dispatch ngầm của framework và ở scope; đường sai chủ yếu do bỏ qua điều kiện, và do các cơ chế đoán theo tên / cạnh dựng sẵn nếu bật. | | |

## 2. RQ2 — What changes in the verdicts when vulnerable functions are localized instead of given?

### 2.1 RQ2a — What limits localization, with and without the patch?

| Mục | Nội dung cần nêu | Bảng/Hình | Trạng thái |
|---|---|---|---|
| 2.1.1 Localization accuracy | 1.672 case (giải thích 25 case bị loại). So 2 chế độ với D_LEX (tVSM — **không ghi BM25**) và D_SEM: Hit@1 43,6 / 54,4 so với 20,9 / 17,6; khoảng cách lớn nhất ở đầu bảng xếp hạng; Recall@K < Hit@K vì trung bình 1,9 VF/case. | Table 13, Fig. 31(a) | có (sửa nhãn) |
| 2.1.2 Retrieval vs ranking | Giới hạn theo giai đoạn: không patch → 23% case không có VF trong pool (giới hạn ở truy xuất); LLM ranking +23,8 điểm Hit@1 (19,8→43,6). Có patch → chỉ 7% thiếu trong pool; ranking **làm giảm** Hit@1 (62,7→54,4) vì đảo thứ tự của patch tracker. Ca minh họa một CVE bị đẩy xuống. | Fig. 31(a) | có; ca minh họa **cần chọn** |
| 2.1.3 Upstream snapshot vs installed release | Hàm định vị lấy từ repo upstream tại commit lỗi cuối, không từ bản đã cài: top-1 không tồn tại trong bản cài ở 70–74 query. Tách nguyên nhân: file không được phân phối trong wheel, hàm đổi tên/chưa có ở phiên bản cài, hàm thuộc package khác. | 1 bảng nhỏ | **cần tính** |
| 2.1.4 (tuỳ chọn) Case characteristics | Hit@K theo số VF tham chiếu, độ dài mô tả CVE, kích thước package, nhóm CWE. Chỉ đưa vào nếu có xu hướng rõ. | | **cần tính** |
| Answer to RQ2a | 1 đoạn: không patch → giới hạn ở truy xuất; có patch → giới hạn ở xếp hạng; cả hai → lệch phiên bản. | | |

### 2.2 RQ2b — Which localization errors change a verdict, and in which direction?

| Mục | Nội dung cần nêu | Bảng/Hình | Trạng thái |
|---|---|---|---|
| 2.2.1 Aggregate effect of the target choice | 1.236 query (457 reachable), T1 600 s. K = 1 giữ precision ~93% nhưng mất ~10 điểm recall; K = 3–5 lấy lại recall, precision 72–83%. ΔF1 tốt nhất: patch hidden top 3 (−1,5). Functions changed by fix: −1,5, +32 FP. | Table 14, **Fig. K-curve (chuyển từ Discussion)** | có / chuyển |
| 2.2.2 Per-query verdict changes | Patch hidden top 3: 48 query chỉ đúng với VF tham chiếu, 24 chỉ đúng với VF định vị; trong 48: 38 FP thêm, 10 TP mất. Làm tương tự cho patch present top 3 và top 1. | bảng chuyển trạng thái (reference verdict × localized verdict) | một phần có; các chế độ khác **cần tính** |
| 2.2.3 Error types and their direction | Phân loại lỗi định vị trên từng query có verdict đổi: (E1) không mục tiêu nào có trong bản cài → reachable thành không phát hiện; (E2) có VF đúng nhưng không phải VF nằm trên đường của ứng dụng → mất TP; (E3) hàm không lỗi mà ứng dụng gọi được → thêm FP (dự kiến chiếm đa số); (E4) có lỗi nhưng verdict không đổi (VF đúng khác vẫn tới được, hoặc cả hai đều không tới được). Bảng: loại lỗi × hướng × số query, cho top 1/3/5 × hai chế độ. | Table mới | **cần tính** (ưu tiên cao: đây là lõi của RQ2b) |
| 2.2.4 Better ranking ≠ better reachability | Patch present định vị tốt hơn nhưng top 3 cho F1 thấp hơn (60,5 so với 63,8) do nhiều FP hơn (60 so với 47). Giải thích bằng E3 ở 2.2.3. | | có |
| Answer to RQ2b | 1 đoạn: số mục tiêu điều khiển precision–recall; lỗi làm đổi verdict chủ yếu theo hướng thêm FP; độ chính xác xếp hạng không đủ để dự đoán chất lượng reachability. | | |

---

# VI. Discussion

| Mục | Nội dung cần nêu | Nguồn |
|---|---|---|
| 1. Summary of findings | Bảng 1 dòng / sub-RQ: câu trả lời và bằng chứng chính (5 dòng: RQ1a, 1b, 1c, 2a, 2b). Không lặp số chi tiết. | DISCUSSION_EN §1 (đổi từ 3 RQ sang 2 RQ + sub-RQ) |
| 2. Reachability as evidence for triage, not for closing alerts | Cảnh báo SCA và kết quả reachability trả lời hai câu hỏi khác nhau. Severity không dự báo reachability trên tập này (33–41% ở mọi mức). Dùng để **xếp thứ tự**, không đóng cảnh báo; chỉ số phù hợp là precision của nhóm duyệt trước và phần reachable bị hoãn, không phải F1. Critical/high bị bỏ sót nhiều hơn → càng không nên đóng. | Results 1.1.6 |
| 3. Resolving package calls in the application context | Vì sao lưu facts mà không lưu call graph: điều kiện gọi phụ thuộc giá trị ứng dụng truyền vào (backend HTTP, handler, callback). Context-insensitive là đủ trên tập này. **Đối chiếu nghiên cứu trước**: whole-program (PyCG, PyFlow) và cách ghép call graph theo package [32], [38]; vì sao kết quả của ta khác. | Results 1.2.3, 1.3.3 |
| 4. Where the remaining recall and precision lie | Recall: dispatch ngầm của framework, không phải scope. So ba hướng: mô hình framework (framework rules +12 path, 0 FP), đoán theo tên (~1 FP/TP), mở scope (+0,6 F1, ×9 chi phí) → khuyến nghị mô hình framework. Precision: near miss → cần cắt đường theo điều kiện/cấu hình. Đối chiếu tài liệu về đặc tính động của Python [30], [40]. | Results 1.3, 1.2.4 |
| 5. Cost and reuse at scale | Lợi ích tăng theo số ứng dụng (77–82%), phù hợp tổ chức có nhiều service chung stack; facts theo release nên về nguyên tắc chia sẻ được giữa tổ chức (chưa đo — ghi là hệ quả thiết kế). Vì sao whole-program dễ hỏng (một file lỗi dừng cả ứng dụng, không giữ lại gì). Lưu ý: thời gian là wall-clock trên một máy. | Results 1.2 |
| 6. Coupling between localization and reachability | Số mục tiêu là "núm" precision–recall; đánh giá localization chỉ bằng Hit@K (như VFDetector, VFFinder) không đủ để biết ảnh hưởng hạ nguồn. Kết quả reachability với mục tiêu tự động phải ghi nguồn mục tiêu và tên hàm thực sự tới được. Nên định vị trên bản đã cài (release-aware). Kịch bản chưa có patch (công bố trước bản vá): top 3 không patch gần với VF tham chiếu. | Results 2.1, 2.2 |
| 7. Implications | Người dùng (xếp cảnh báo, đọc witness, không đóng cảnh báo thiếu path); người làm công cụ (facts thay call graph, context-insensitive, đầu tư mô hình framework, localization theo bản cài); nhà nghiên cứu (đường dài, nhiều lời gọi ngầm là ca khó; cần đánh giá localization theo hạ nguồn). | |

Threats to Validity và Conclusion giữ ở mục VII, VIII (đổi các câu "three research questions" → hai RQ).

---

# Việc cần làm kèm theo

**Sửa cấu trúc trong docx**
1. Heading Results hiện lệch: "RQ1: Reachability Effectiveness" → "2.2 Analysis time…" → "2. RQ2…". Đánh số lại theo khung trên (1.1–1.3, 2.1–2.2).
2. Experimental Design vẫn ghi "To address RQ3" → RQ2. Conclusion ghi "three research questions" → two.
3. Tham chiếu bảng/hình trong văn không khớp chú thích (ví dụ "Table 1 and Fig. 6" thay vì Table 9 / Fig. 27). Đánh số lại sau khi chốt khung.
4. Table 12 và văn "CPU seconds" → "elapsed (wall-clock) seconds".
5. Table 13: "Lexical retrieval (BM25)" → tVSM.
6. Chuyển Fig. review-effort sang Results 1.1.6, Fig. K-curve sang Results 2.2.1; Discussion chỉ dẫn lại.
7. Đưa T1 vs S1 (1.2.3) và ablation (1.3.3) từ bản nháp `RESULTS_EN.md` vào docx; hiện docx chỉ nhắc chúng trong Discussion.

**Phân tích mới, theo ưu tiên**

| Ưu tiên | Phân tích | Dùng ở |
|---|---|---|
| 1 | Phân loại lỗi định vị × hướng thay đổi verdict (E1–E4), cho top 1/3/5 × hai chế độ | 2.2.2, 2.2.3 |
| 1 | Nguyên nhân 70–74 query có top-1 không tồn tại trong bản cài | 2.1.3 |
| 2 | Ca minh họa: CVE bị LLM đẩy xuống khi có patch | 2.1.2 |
| 3 | Hit@K theo đặc điểm case | 2.1.4 (tuỳ chọn) |

---

# Kết quả hai phân tích mới cho RQ2 (18/12)

Script: `rq2_errors.py` → `results/rq2_errors.json`; `rq2_absent.py` → `results/rq2_absent.json`. Cả hai đọc `data/reached_v16.json` (T1, slice, 600 s); không chạy lại T1. 1.236 query, 457 reachable. Đã đối chiếu với Table 14: patch hidden top 3 cho TP 236, FP 47, 48/24 query đổi — khớp.

## A. Lỗi định vị × hướng thay đổi verdict (RQ2b, mục 2.2.2–2.2.3)

Định nghĩa trên từng query, so với cùng query dùng hàm tham chiếu:
- **E1** không mục tiêu nào có trong code đã cài → verdict dương mất.
- **E2a** mục tiêu có hàm tham chiếu, nhưng không phải hàm ứng dụng gọi tới → dương mất.
- **E2b** mục tiêu không có hàm tham chiếu nào → dương mất.
- **E3** một mục tiêu không phải hàm tham chiếu tới được → thêm dương (FP nếu nhãn unreachable).
- **Đúng vì lý do khác**: verdict vẫn REACHABLE nhưng chỉ qua hàm không phải hàm tham chiếu.

| Mục tiêu | Mất dương: E1 / E2a / E2b | Thêm dương E3: FP / TP | Giữ dương qua hàm khác (reachable) | TP qua hàm không tham chiếu / tổng TP |
|---|---|---|---|---|
| Changed by the fix | 7 / 0 / 2 | 33 / 15 | 3 | 18 / 236 |
| Patch present, top 1 | 17 / 10 / 30 | 7 / 1 | 48 | 49 / 183 |
| Patch present, top 3 | 5 / 4 / 11 | 49 / 10 | 39 | 49 / 224 |
| Patch present, top 5 | 5 / 3 / 6 | 84 / 27 | 37 | 64 / 246 |
| Patch hidden, top 1 | 18 / 7 / 37 | 7 / 1 | 67 | 68 / 178 |
| Patch hidden, top 3 | 4 / 4 / 9 | 38 / 17 | 52 | 69 / 236 |
| Patch hidden, top 5 | 4 / 4 / 6 | 77 / 29 | 40 | 69 / 250 |

(Cột "Mất dương" gồm cả query nhãn unreachable, tức mất một FP; ví dụ patch hidden top 3: 10 TP mất + 7 FP mất.)

Điều rút ra:
1. **Hướng phụ thuộc K.** Với top 1, lỗi chủ yếu làm *mất* dương (62 query), và nguyên nhân lớn nhất là E2b — hàm hạng 1 không phải hàm lỗi (37), không phải E1 (18). Từ top 3 trở lên, lỗi chủ yếu *thêm* FP (E3: 38–84), còn số dương mất giảm xuống 14–20.
2. **E1 ít ảnh hưởng tới verdict.** Trong 74 query patch hidden có top 1 vắng trong bản cài, chỉ 18 đổi verdict; 56 query còn lại vốn đã âm với hàm tham chiếu.
3. **FP thêm vào đến từ đâu (top 3).** 32/38 (hidden) và 41/49 (present) FP đi qua hàm ở *module khác* với hàm tham chiếu, không phải hàm cùng lớp. Ngoài ra 11/38 (hidden) và 18/49 (present) hàm gây FP là **hàm lỗi của một CVE khác** trong cùng package. Ví dụ `aiohttp.http_parser.HeadersParser.parse_headers` và `django.core.signing.get_cookie_signer` (7 FP ở chế độ có patch). Bộ định vị chọn hàm liên quan đến chủ đề của CVE, mà ứng dụng thường gọi.
4. **Verdict đúng chưa chắc vì đúng lý do.** Với hàm định vị, 22–38% TP tới được chỉ qua hàm không phải hàm tham chiếu (patch hidden top 1: 68/178; top 3: 69/236). F1 ở mức verdict vì vậy đánh giá cao chất lượng thật. Đây là bằng chứng cho khuyến nghị ở Discussion 6: kết quả phải ghi tên hàm thực sự tới được.
5. **Patch present top 3 kém hơn patch hidden top 3** chủ yếu vì E3: 49 so với 38 FP. Trong đó hàm lỗi của CVE khác góp 18 so với 11.

## B. Vì sao hàm top 1 không có trong bản cài (RQ2a, mục 2.1.3)

| Chế độ | Query | Root không được cài | Module có, hàm không có | Tên khác nhau |
|---|---:|---:|---:|---:|
| Patch present | 70 | 49 | 21 | 16 |
| Patch hidden | 74 | 34 | 40 | 19 |

Không có trường hợp "root được cài nhưng module không có trong wheel".
- **Root không được cài**: hàm nằm trong thư mục của repo upstream mà không được đóng gói, ví dụ `examples.` (9 query), `benchmark.` (16–18), `docs.`, `noxfile`. Riêng `atproto_mcp._atproto…` (18 query, chế độ có patch) là ví dụ trong repo fastmcp. Lỗi này có thể lọc bằng danh sách file của wheel.
- **Module có, hàm không có**: lệch phiên bản giữa snapshot upstream (commit lỗi cuối) và bản đã cài. Ví dụ `fastmcp.cli.apps_dev._fetch_app_bridge_bundle_sync` (18 query) và `weasyprint.urls.URLFetcher.fetch` (11 query): hàm có ở bản mới, không có ở bản ứng dụng cài.
- Số query tập trung vào ít tên: 16–19 tên khác nhau. Hai tên đầu chiếm khoảng 40% số query, vì cùng một CVE xuất hiện ở nhiều ứng dụng.

Lưu ý khi viết: phân loại "module có, hàm không có" chưa tách đổi tên với thêm/xoá; chưa đối chiếu changelog từng package.
