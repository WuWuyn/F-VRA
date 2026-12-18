# Nguồn gốc các kết quả trong IMRAD_Report7_FinalReport_ver_2.docx

Tài liệu này trả lời câu hỏi: mỗi con số trong mục V (Experimental Results) được tạo ra bởi phương pháp nào, chạy với cấu hình gì, trên dữ liệu nào, và được đếm ra sao. Mọi khẳng định ở đây đã được đối chiếu với code và với các file kết quả đã đóng băng; chỗ nào bài viết đang mô tả khác với code thì được đánh dấu **[LỆCH]**.

Không có gì được chạy lại để viết tài liệu này, trừ một phép tính đọc thời gian từ các file kết quả (mục 4).

---

## 0. Dữ liệu và lần chạy chung

| Thành phần | Giá trị thật |
|---|---|
| Dataset | `artifacts/datasets/pyshare-reachability-v16`: 1.270 query (480 REACHABLE, 790 không), 358 ứng dụng, 285 CVE |
| Nhãn dùng để chấm | cột `label` của `queries.csv` trong dataset v16 (`results_v16.py:44-47`). Query là dương khi `label == "REACHABLE"` |
| Lần chạy | `artifacts/pipeline_runs/evaluation-v16-20261214` |
| Kho facts | `artifacts/pipeline_runs/pyshare-build/facts-7/` (định dạng `facts-7`, `tools/pyshare_facts.py`) |
| Script tính bảng | `experiments/pyshare_evaluation/final_report/results_v16.py` (Table 8–11, số liệu RQ1 và chi phí), `results_extra_v16.py` (các con số mô tả thêm trong lời văn) |

**Phạm vi phân tích chính ("slice").** Với mỗi ứng dụng, tập package được phân tích gồm: package chứa hàm lỗi của các query của ứng dụng đó, cộng với mọi package đã cài mà phụ thuộc (trực tiếp hoặc bắc cầu) vào chúng. Tập này được tính bằng bao đóng trên metadata phụ thuộc của wheel (`tools/build_reachability.py:174-186`). F-VRA, PyCG và PyFlow đều nhận đúng tập này. Kết quả chính nằm ở `eval/slice-2`.

**Phạm vi "whole environment"** (đoạn so sánh slice và toàn môi trường ở mục 2.2 của Results) nằm ở `eval/final`. Run này dùng các project được dựng với `--merge` (`tools/pyshare_eval.py:78-80`): giữ nguyên phiên bản chính xác cho slice và cho các package có entry point, nhưng **các bản phát hành X.Y.\* của mọi package khác được gộp thành một bản dựng chung**. **[LỆCH]** Bài gọi đây là "the whole installed environments"; thực chất là toàn môi trường với phiên bản đã được gộp theo X.Y.

**Tập điểm bắt đầu.** Gồm `entry_points` cộng `package_roots` (các handler của thư viện mà ứng dụng kích hoạt), lấy từ `evaluation-v16-20261214/inputs/entrypoints.jsonl`. Tập này giống nhau cho F-VRA, PyCG và PyFlow (`tools/pyshare_eval.py:136`, `tools/pyshare_baselines.py:95`).

**Hàm mục tiêu của query (RQ1).** Tên đầy đủ của các hàm trong `vf_anchors` của query, lấy từ `inputs/queries.jsonl` (`tools/pyshare_eval.py:64`).

**Quy tắc chấm.** TP = query dương được trả lời REACHABLE; FP = query âm được trả lời REACHABLE. FN = query dương được trả lời bất cứ gì khác REACHABLE, kể cả UNKNOWN, lỗi, timeout, không có rule, không được quét (`results_v16.py:94-103`). Precision, recall và F1 được tính trên tổng toàn bộ query (micro-average), không lấy trung bình theo ứng dụng.

---

## 1. Table 8 – Detection results on 1,270 queries

### 1.1 Bốn công cụ SCA (OSV-Scanner, pip-audit, Semgrep SC dependency, Snyk)

- **Không chạy lại.** Các lần quét lấy từ `artifacts/pipeline_runs/sca-coverage-v15`, là các lần quét đã làm trên cùng tập package đã ghim cho cả bốn công cụ. `tools/sca_baseline.py --labels v16` gộp các lần quét đó thành `experiments/pyshare_evaluation/sca-v16/query_alerts.csv`.
- **Một query được coi là "ALERT" cho một công cụ** khi công cụ báo đúng CVE đó, hoặc một alias đã được xác minh của nó (GHSA ↔ CVE, lấy từ `cve_sample` và `cve_scope` của reachability-v15), cho đúng repository, tên distribution và version (đều đã chuẩn hoá theo `packaging`).
- `NOT_SCANNED` (môi trường không được quét) được tính là không trả lời. Đây là 4 query dương và 2 query âm trong cột "No answer" của mỗi công cụ.
- **[LỆCH nhỏ]** Các lần quét được làm trên môi trường của đợt v15, rồi áp sang query v16. Bài không nói điều này.

### 1.2 Import check (B1)

- Một query được trả lời REACHABLE khi **bất kỳ module nào của ứng dụng** có câu `import` mà phần đầu (import root) trùng với import root của một hàm mục tiêu. Ngược lại, câu trả lời là NO_PATH (`tools/pyshare_eval.py:127-132`).
- Phép kiểm tra chỉ đọc danh sách import trong facts của ứng dụng. Danh sách này gồm cả import nằm bên trong hàm. Phép kiểm tra không xét câu import có nằm trên đường thực thi hay không, và không đọc code của package.
- Bài mô tả B1 là "classifying a vulnerability query as reachable when the corresponding vulnerable package is imported by the application source code". Mô tả này khớp, nhưng nên ghi rõ đơn vị so khớp là import root (ví dụ `jwt` chứ không phải `pyjwt`).

### 1.3 Semgrep SC (reachability rules)

- **Không chạy lại.** Kết quả đọc từ các báo cáo Semgrep Supply Chain trong `artifacts/pipeline_runs/sca-four-v15-20261213/semgrep` (hoặc `semgrep-retry`), bằng `tools/pyshare_semgrep.py`.
- Với mỗi finding thuộc hệ PyPI có khoá khớp query (repo, distribution, version, CVE hoặc alias):
  - nếu finding có `reachability_rule == true` và `reachable == true`, câu trả lời là **REACHABLE**;
  - nếu finding có rule reachability nhưng `reachable` không phải `true`, câu trả lời là **NO_PATH**;
  - nếu không có rule, hoặc Semgrep không báo CVE đó, hoặc không có báo cáo, câu trả lời là **UNKNOWN** (lý do `NO_REACHABILITY_RULE`, `NOT_REPORTED` hoặc `NO_REPORT`).
- Rule của Semgrep tìm một cách dùng package có rủi ro **trong code của ứng dụng**, không tìm đường gọi tới hàm lỗi. Vì vậy hàng này được báo riêng.
- **[LỆCH nhỏ]** Giống 1.1, các báo cáo này là của đợt quét v15.

### 1.4 PyCG và PyFlow

Script: `tools/pyshare_baselines.py`. Kết quả nằm ở `eval/baselines/{pycg,pyflow}`.

- **Đầu vào:**
  - mã nguồn được dựng lại (stage) gồm ứng dụng và các wheel của slice, theo đúng cách đã dùng khi gán nhãn (`first_wins=True`);
  - file gốc là `root_files` của ứng dụng;
  - entry point là `entry_points` ∪ `package_roots`;
  - mục tiêu là cùng các hàm `vf_anchors` mà F-VRA nhận.
- **Cách chạy:** dựng một call graph cho mỗi repository bằng `pyshare.evaluation.reachability_worker`, trong một môi trường Python riêng cho baseline. Giới hạn số vòng lặp: PyCG 256, PyFlow 50.000.
- **Hai chỉnh sửa trên công cụ:**
  - PyCG từ chối tên module dạng `"app."`, vì tên này làm PyCG phân tích lại package mãi không dừng (`:36-50`);
  - PyFlow bỏ qua các entry point không có trong mã được dựng, vì nếu gặp một tên lạ PyFlow sẽ từ chối toàn bộ lần chạy (`:51-65`).
- **Giới hạn tài nguyên:** 600 giây CPU (tính cả tiến trình con) hoặc 1.800 giây wall-clock, và 10 GiB bộ nhớ.
- **Cách trả lời** (`:144-159`):
  - REACHABLE nếu có đường từ một entry point khớp tới một mục tiêu trong call graph;
  - UNKNOWN nếu lần chạy không xong (timeout, lỗi, vượt bộ nhớ), không khớp được entry point nào, hoặc solver không hội tụ;
  - NO_PATH trong các trường hợp còn lại.
- Bảng "Completed / Timeout / Error / Memory limit" đếm trường `status` của từng repository (`results_v16.py:176-183`).

### 1.5 F-VRA (T1)

Script: `tools/pyshare_eval.py run --set eval --slice --tag slice-2 --configs T1,…` (`run_slice.py`). Linking nằm trong `tools/pyshare_link.py`, cấu hình `T1`.

- **Cấu hình T1:**
  - `typed=True`: dùng giá trị của receiver, tham số, thuộc tính và kiểu khai báo;
  - `resolved=False`: **không dùng bất kỳ cạnh nào của call graph package dựng sẵn**, chỉ dùng facts;
  - `fallback=None`: không đoán theo tên method;
  - `native_tail=False`;
  - các luật framework được bật.
- **Tham số:** 120 giây cho linking; 4 GiB bộ nhớ (tiến trình bị dừng sau 2×120+60 giây wall-clock); 60 giá trị cho mỗi biểu thức; tối đa 8 lớp con; tối đa 300.000 hàm.
- **Quyết định:** theo `answer()` (`tools/pyshare_eval.py:146-161`), đúng như mục 2.3 của Methodology.

### 1.6 Các con số đi kèm trong lời văn

- **Phần chồng lấp giữa các công cụ** (91/34 query của PyFlow/PyCG đều nằm trong số T1 tìm được; T1 tìm được 146 query mà cả hai không tìm được; 261 query được ít nhất một công cụ tìm ra; 219 query không công cụ nào tìm ra): so tập TP của từng công cụ trên cùng 480 query dương (`results_v16.py:200-207`, `results_extra_v16.py`).
- **Theo ứng dụng** (178 ứng dụng có query dương; con số 69/26/83; bỏ 10 ứng dụng lớn nhất): `results_extra_v16.py`.

---

## 2. Table 9 – Recall by property of the reference path

- **Recall** = tỉ lệ query dương trong nhóm được trả lời REACHABLE (`results_v16.py:231-246`).
- **Thuộc tính của nhóm** lấy từ `queries.csv` của dataset, tức là đặc điểm của **đường tham chiếu do người gán nhãn tìm ra**, không phải đường do công cụ tìm:
  - `dependency_type` (direct/transitive);
  - `path_calls`, chia nhóm 0–1, 2–3, 4–6, 7–9, ≥10;
  - `implicit_calls`, chia nhóm 0, 1, 2–3, ≥4;
  - `path_in_slice` (đường có nằm trọn trong slice không);
  - `severity`.
- **Cột S1:**
  - S1 = `typed=True`, `resolved=True`: cùng bộ linker với T1, nhưng **cộng thêm các cạnh của call graph package dựng sẵn**;
  - call graph dựng sẵn do PyShare `LibraryAnalyzer` tạo, lưu ở `pyshare-build/<engine>/graphs/`;
  - chỉ dùng cạnh nội bộ, và cạnh ra ngoài có loại khác `potential_pattern` (`tools/pyshare_link.py:139-160`).
- **Cột N:**
  - N = `typed=False`, `resolved=True`, `native_tail=True`: chỉ dùng cạnh của graph dựng sẵn và các lời gọi giải được theo tên;
  - khi một tên ngoài package không giải được, N lấy **mọi hàm trong package đó có cùng phần đuôi tên** (`tail()`, `tools/pyshare_link.py:643-654`).
- **[LỆCH]** Lời văn gọi N là "resolves calls by their names only". Mô tả này thiếu phần dự phòng theo đuôi tên, vốn là cơ chế cho N thêm cạnh. Table 4 của Experimental Design thì mô tả đúng cơ chế này.
- **[LỆCH]** Lời văn ghi "Table 4 and Fig. 7" nhưng bảng thực tế là Table 9.

---

## 3. Phân tích các query bị bỏ sót và FP (Fig. 22, Fig. 23)

### 3.1 Nơi T1 làm mất đường

- `tools/pyshare_tables_v16.py misses` tạo ra `misses.json`.
- Với mỗi query dương mà T1 bỏ sót và có đường tham chiếu, script **chạy lại T1 trên project đó với hạn 400 giây** (run chính chỉ có 120 giây). Sau đó nó đi ngược đường tham chiếu, tìm hàm xa nhất mà linking đã tới được, và ghi lại cạnh kế tiếp: loại cạnh (lời gọi tường minh hay ngầm), file và ghi chú của người gán nhãn (`:56-78`).
- Các nhóm đầu tiên được phân loại bằng mã, theo thứ tự (`results_v16.py:356-377`):
  - "no answer" (UNKNOWN);
  - đường tham chiếu đi ra khỏi slice (`path_in_slice == False`);
  - gãy ngay tại entry point;
  - đi tới hàm cuối nhưng khác mục tiêu;
  - gãy trong code của ứng dụng hoặc của package, ở lời gọi tường minh hoặc ngầm. Code ứng dụng được nhận ra khi đường dẫn file bắt đầu bằng `app/`.
- **[LỆCH, cần ghi rõ]** Các "cơ chế" (middleware/ASGI 23, registry 20+16, callback 14, async 10, …) **không do phân tích tĩnh xác định**. Chúng được gán bằng **so khớp từ khoá trên ghi chú tự do của người gán nhãn**, theo danh sách trong `results_v16.py:340-353`; luật đầu tiên khớp sẽ thắng. Bài viết là "the labeller's notes … point to a few recurring mechanisms", tức là đúng ý, nhưng nên nói rõ việc phân loại là tự động theo từ khoá.

### 3.2 Đặc điểm của các FP

- `near_miss` và `vf_concern` là cột của `queries.csv`, do người gán nhãn ghi.
- Các con số 16 FP, 10 ứng dụng, 8 near miss, và 61 near miss trên tổng 790 query âm đến từ `results_v16.py:248-254, 381-386`.

### 3.3 Các bước của đường chứng minh (Fig. 23a)

- Mỗi bước lấy nhãn `why` mà linker ghi khi tới hàm đó lần đầu: `entry`, `name`, `receiver`, `constructor`, `callback`, `property`, `decorator`.
- Một bước được tính là "suy ra" khi nhãn thuộc {receiver, constructor, callback, property, decorator}.
- Độ dài đường chứng minh tính bằng số bước trừ 1. Một đường được coi là "cùng hàm đích với đường tham chiếu" khi bước cuối trùng `target_vf` (`results_v16.py:389-403`).

---

## 4. Table 10 – SCA alerts before and after filtering

- **Alert** = query mà công cụ SCA trả lời ALERT. **Alerts kept** = các alert mà T1 trả lời REACHABLE (chính sách "keep REACHABLE only", `results_v16.py:257-281`).
- **Precision after** = tỉ lệ dương trong số alert được giữ.
- **Reachable alerts removed** = số query dương có alert nhưng T1 không trả lời REACHABLE.
- Các con số theo mức nghiêm trọng (59–61% bị mất, precision 73% với critical) dùng hợp của bốn công cụ ("any SCA tool").
- **Thứ tự rà soát** (ngẫu nhiên 95, theo severity 102, các alert có đường đứng trước 237; 257/601/633 alert để tìm ra một nửa):
  - đây là phép mô phỏng trên chính 1.264 alert;
  - thứ tự ngẫu nhiên lấy theo giá trị kỳ vọng;
  - thứ tự severity xếp theo mức của advisory;
  - kết quả ở `results/discussion.json` và hình `figures/discussion/d1-review-effort.png`.
- **[LỆCH]** Lời văn ghi "Table 7 and Fig. 10" nhưng bảng là Table 10.

---

## 5. Table 11 – Thời gian theo ứng dụng

**[LỆCH QUAN TRỌNG]** Bài viết gọi là "CPU seconds" và mục Experimental Design viết "All reported execution-time measurements represent CPU time aggregated across the corresponding analysis processes". **Code không đo như vậy.**

| Dòng của bảng | Con số thật sự là | Nguồn |
|---|---|---|
| F-VRA, facts stored | **wall-clock** (`time.perf_counter`) của bước nạp project và mục tiêu (`load_seconds`) cộng bước linking (`seconds`), trong tiến trình của T1 | `results_v16.py:418`, `tools/pyshare_eval.py:117-145` |
| F-VRA, from scratch | dòng trên + wall-clock trích facts của ứng dụng + tổng wall-clock trích facts của **mỗi wheel trong slice của ứng dụng** (lấy từ `facts_seconds.json`, đo lại riêng bằng `tools/pyshare_facts_cost.py --jobs 4`) | `results_v16.py:415-422` |
| PyFlow, PyCG | `total_seconds`, là **wall-clock của cả lần chạy, gồm cả bước dựng mã nguồn (stage)**, không phải `cpu_seconds` | `results_v16.py:425-426`, `tools/pyshare_baselines.py:130` |

Kiểm tra trên chính các file kết quả:

| Công cụ | Trung vị wall-clock (bảng đang dùng) | Tổng (giờ) | Trung vị CPU đã đo | Tổng CPU (giờ) |
|---|---:|---:|---:|---:|
| PyFlow | 106,5 s | 16,8 | 222,1 s | 9,6 |
| PyCG | 199,1 s | 32,3 | 600,0 s | 27,2 |

Cần chọn một trong hai cách sửa:
1. Đổi nhãn trong bài thành "wall-clock seconds per application", và sửa câu trong Experimental Design. Các con số giữ nguyên.
2. Thay cột của PyCG/PyFlow bằng `cpu_seconds`. Khi đó F-VRA vẫn đang đo wall-clock, nên hai bên lại không cùng thước đo.

Cách 1 là cách trung thực, ít phải sửa nhất.

**Lưu ý thêm về "from scratch":**
- Thời gian trích facts của mỗi wheel được **cộng vào mọi ứng dụng dùng wheel đó**, nên dòng này là chi phí khi mỗi ứng dụng được phân tích riêng, không có kho.
- Con số 0,45 giờ trong lời văn (tổng thời gian trích facts) cũng tính theo cách này. Nếu mỗi wheel chỉ trích một lần thì là 0,35 giờ (đoạn reuse đã nêu).

**Tương quan linking** (ρ = 0,88 với số hàm tới được, 0,64 với số package nạp): Spearman giữa `seconds` của T1 với `functions` và `packages_loaded` trên 358 ứng dụng (`results_extra_v16.py`).

**Mức dùng lại facts** (30% trong slice, ba phần tư trong toàn môi trường; 7.845 bản phát hành; 3.365 bản được ≥2 ứng dụng dùng):
- Đếm các lần một wheel được dùng trên các ứng dụng của v16 (`results_v16.py:442-451`).
- Đơn vị đếm là **wheel (sha256)**, không phải import root theo digest như phần phương pháp mô tả. Với toàn môi trường, wheel lấy từ project đã gộp X.Y (`--merge`).

**Mô phỏng 899 lock file** (`reuse_scale.py` → `data/reuse_scale.json`):
- Mô phỏng dùng các lock file (`uv.lock`, `poetry.lock`, `Pipfile.lock`) của các repository được sàng lọc cho v16. Script không tải thêm gì.
- Đơn vị là **(distribution, version)**, không phải digest nội dung. Script ghi rằng vì vậy kết quả là cận dưới của mức chia sẻ.
- Thời gian trích lấy từ `facts_seconds.json` nếu bản đó đã được đo. Nếu chưa, script dùng trung vị của các phiên bản khác của cùng distribution, và nếu vẫn chưa có thì dùng trung vị chung.
- **[LỆCH]** Docstring của script nói "1,623 repositories screened", còn bài nói "899 real lock files". Đã kiểm tra trong `data/reuse_scale.json`: 899 là số repository **có lock file dùng được** trong 1.623 repository đó. Bài nên nói rõ điểm này. Ngoài ra, ở toàn môi trường chỉ có 3.326 trên 7.845 bản phát hành đã được đo thời gian trích facts, nên các con số giờ ở phạm vi toàn môi trường chỉ tính trên phần đã đo.

**Đoạn so sánh slice với toàn môi trường** (15 lần số package, 9 lần thời gian, +0,6 F1, 8/90 đường ra ngoài slice, 17 query mất câu trả lời do 3 ứng dụng chạm giới hạn 4 GB):
- Số liệu lấy từ `results/rq2_scope.csv`, so `eval/slice-2/T1` với `eval/final/T1`.
- Xem lưu ý ở mục 0: run `final` dùng phiên bản đã gộp X.Y.

---

## 6. Table 12 và Table 13 (localization)

### 6.1 Chạy ở đâu

- Mỗi phương pháp được khởi chạy qua `run_vf_mode` (`src/pyshare/evaluation/vf_experiment.py:546`). Hàm này gọi `rq3.localize_case` (`:700`).
- Đầu vào: `experiments/vf/inputs/vf-input-aa79242b904b7c68/`. Đầu ra: `output-rq3/machine-00{1..6}-of-006-vf-cross-machine-v1.zip`.
- Phần chạy được chia cho sáu máy. Mô hình được ghi trong metadata là `qwen3-coder` (nhiệt độ 0, tối đa 3 lần thử lại) và `bge-m3`.
- Trình dựng đầu vào **cấm các trường CWE ở mọi chế độ**, và cấm các trường bản vá ở mọi chế độ trừ patch-present (`vf_experiment.py:364`). Các file đầu vào không có trường CWE nào.

### 6.2 Từng hàng của Table 12

**"Lexical retrieval (BM25)" = D_LEX. Đây KHÔNG phải BM25.**
- Thuật toán là tVSM theo VFDetector (`rq3.py:377`, `localization/retrieval/tvsm.py:38-71`):
  - trọng số log(1+tf) × log((N+1)/(df+1));
  - điểm là độ tương đồng cosine, nhân với một hệ số thưởng độ dài tối đa 10%.
- Văn bản của mỗi hàm gồm qualname, docstring và mã nguồn. Tên kiểu camelCase/snake_case được tách thành từ, và stop word bị bỏ.
- Truy vấn chỉ là mô tả CVE.

**"Semantic retrieval (embedding)" = D_SEM** (`rq3.py:386-445`).
- LLM trích ra JSON gồm năm khoá: attack_vector, root_cause, component, vulnerability_type, affected_behavior. Truy vấn chỉ dùng **mô tả + attack_vector + root_cause**.
- Mỗi hàm được nhúng bằng bge-m3 từ văn bản: qualname + đường dẫn file + tên các lời gọi + decorator + docstring + mã nguồn, cắt ở 4.000 ký tự. Tên các hàm gọi tới hàm đó và được hàm đó gọi (tìm theo tên trong cùng snapshot) được nối vào cuối văn bản.
- Điểm là một độ tương đồng cosine duy nhất. Không có điểm riêng cho "ngữ cảnh gọi".
- Với hàm dài, phần ngữ cảnh gọi bị cắt mất.

**"F-VRA, patch hidden" = P_DUAL_HIDDEN** (`rq3.py:528-545`).
- Truy vấn = chỉ mô tả CVE (`_expanded_query`, `rq3.py:256`: không có CWE nên trả về nguyên mô tả).
- BM25 dùng k1 = 1,5, b = 0,75, trên văn bản thân hàm + qualname + docstring.
- Embedding dùng bge-m3.
- RRF: trọng số BM25 0,45, embedding 0,55, k = 60; chỉ những hàm có điểm BM25 > 0 mới được xếp hạng BM25 (`retrieval/candidates.py:56-84`).
- Pool = 100 hàm đứng đầu theo RRF.
- Sau đó là xếp hạng cặp (bên dưới).

**"F-VRA, patch present" = P_DUAL_PRESENT** (`rq3.py:471-526`).
- Patch tracker (`localization/code/tracker.py:157-310`, độ sâu 2, không dùng type engine). Các hạt giống gồm:
  - hàm chứa dòng bị đổi, ở phía cũ hoặc phía mới (dòng phía mới được so với snapshot lỗi);
  - hàm được nêu ở header của hunk;
  - hàm có tên trùng một lời gọi bị đổi (bỏ qua các tên phổ biến và các tên có hơn 25 hàm trùng);
  - hàm tham chiếu biến toàn cục, import hoặc ký hiệu bị đổi.
- Mở rộng theo chiều rộng 2 bước, qua hàm gọi và hàm được gọi (giải theo tên), cộng các hàm "cùng dữ liệu" trong cùng file hoặc cùng class.
- Pool = các ứng viên của tracker trước, theo thứ tự chèn, cắt ở 100; nếu còn chỗ thì lấp bằng thứ tự RRF. Với các bản vá lớn, cả pool có thể đến từ tracker.
- **Lưu ý:** thứ tự chèn của tracker phụ thuộc một phần vào thứ tự của Python `set`, nên có thể khác nhau giữa các lần chạy nếu `PYTHONHASHSEED` không được cố định. Agent không kiểm được hạt giống này.

**Xếp hạng cặp, dùng chung cho cả hai chế độ** (`rq3.py:313-330`, `ranking/methods/pairwise.py`).
- **8 vòng Swiss:**
  - ứng viên được sắp theo (điểm thắng, điểm truy xuất), rồi các cặp liền kề được so với nhau;
  - không tránh việc hai hàm gặp lại nhau;
  - điểm gốc (điểm truy xuất + thưởng bằng chứng min(0,5; 0,1·số bằng chứng)) chỉ dùng để phá hoà.
- **20 hàm đứng đầu đấu vòng tròn** (190 cặp).
  - **Điểm của các vòng Swiss bị bỏ.**
  - Thứ hạng cuối = số trận thắng trong vòng tròn chia cho mức cao nhất; nếu bằng điểm thì xếp theo id hàm.
  - **Đầu ra chỉ có 20 hàm**, nên Hit@20 nghĩa là "nằm trong nhóm chung kết".
- **Prompt và cách đọc kết quả:**
  - prompt gồm mô tả CVE, rồi với mỗi bên: tên, `file:dòng` và tối đa 2.200 ký tự mã nguồn;
  - mô hình trả lời A/B/TIE; TIE hoặc câu trả lời không đọc được tính 0,5;
  - mỗi cặp chỉ hỏi một lần, theo thứ tự id đã sắp, và được lưu đệm.

**P_MODIFIED** ("Functions changed by the fix" ở Table 13).
- `rq3.py:446-465` có định nghĩa P_MODIFIED nhưng **không được chạy**. Danh sách dùng trong bài được tính lại trong `localization.py:85-99`.
- Đó là các hàm của snapshot lỗi có khoảng dòng giao với `old_lines ∪ old_hunk_lines`. **Khoảng hunk phía cũ gồm cả các dòng ngữ cảnh**, không chỉ các dòng bị sửa.

### 6.3 Cách chấm Table 12

- `localization.py` đọc các dòng có trạng thái `complete` của từng chế độ từ sáu file zip, rồi ghi ra `data/ranks.json.gz`. `localization_stats.py` tính các chỉ số từ file đó.
- **Tập case** = giao của bốn chế độ: 1.672 case. D_LEX và D_SEM mỗi chế độ có 1.694 case hoàn tất; P_DUAL có 1.672. Tập này gồm 394 package và 3.120 hàm tham chiếu (trung bình 1,87 hàm mỗi case).
- **Hàm tham chiếu** được khử trùng theo (file, tên); nếu một hàm có nhiều vai trò thì giữ vai trò root_cause.
- **Quy tắc khớp** (`same`, `localization.py:30-36`):
  - đường dẫn file phải bằng nhau, sau khi đổi `\` thành `/` và bỏ tiền tố `./`;
  - **và** tên nhãn phải bằng qualname, bằng tên có module, bằng `<đường dẫn file đổi thành tên module>.<qualname>`, hoặc kết thúc bằng `.` + tên có module.
- Đây là **bộ khớp đã sửa**. Bộ khớp gốc của repo (`vf_metrics._matches`, `rq3._prediction_matches`) bỏ sót các hàm của package nằm dưới `src/`. Nếu dùng bộ khớp gốc, Hit@1 của patch present là 43,6 thay vì 54,4, và của D_LEX là 15,4 thay vì 20,9.
- Hit@K = tỉ lệ case có ít nhất một hàm tham chiếu trong top K. Recall@K = tỉ lệ hàm tham chiếu của case nằm trong top K, lấy trung bình theo case. MRR@20 = trung bình của 1/hạng của hàm đúng đầu tiên, tính 0 nếu không có hàm đúng nào trong top 20.
- Các con số đi kèm trong lời văn:
  - Hit@1 theo **thứ tự của pool trước khi xếp cặp** là 19,8% (hidden) và 62,7% (present);
  - tỉ lệ case **không có hàm đúng nào trong pool** là 23,1% (hidden) và 6,6% (present); bài làm tròn 6,6% thành "7%".

### 6.4 Table 13

- **Script:** `targets.py` và `targets_stats.py` (`PYSHARE_DATASET=v16`), trên phạm vi slice.
- **Cách chạy:** `targets.py` chạy lại T1 với 600 giây cho mỗi ứng dụng (run chính chỉ có 120 giây). Agent đã đối chiếu: câu trả lời với hàm tham chiếu khác 0 query so với `eval/slice-2/T1`.
- **Hàm mục tiêu của từng hàng:**
  - Reference = `vf_anchors` của query;
  - Patch present/hidden top K = K hàm đầu trong 20 hàm xếp cuối;
  - Changed by the fix = danh sách P_MODIFIED ở trên.

  Các danh sách được nối với query theo khoá (CVE, tên package đã chuẩn hoá).
- **"Not in installed code"** = không chuỗi mục tiêu nào trùng **chính xác** một tên hàm trong code đã cài. Tên module chỉ được cắt tới `src/`, nên với các cấu trúc thư mục khác, hoặc khi hàm bị đổi tên ở bản đã cài, mục tiêu sẽ rơi vào trường hợp này. **Trường hợp này được tính là không phát hiện** (FN nếu query dương), không tính là UNKNOWN.
- **Vì sao 1.236 query:**
  - trước khi lọc có 1.272 query; script bỏ các query có nhãn UNKNOWN và các query thiếu danh sách cho ít nhất một hàng;
  - còn lại 1.236 query, gồm 457 dương và 779 âm;
  - 34 query không có bảng xếp hạng (xem phân tích 25 case bị loại khỏi RQ3 trước đó).
- **[LỆCH nhỏ]** Docstring của `targets.py` và `targets_stats.py` vẫn ghi "v15 / 350 repositories", nhưng dữ liệu thực tế là v16.

---

## 7. Các điểm lệch giữa bài viết và phương pháp thật (tổng hợp)

### 7.1 Methodology và Experimental Design

1. **Thời gian là wall-clock, không phải CPU** (mục 5). Đây là điểm lệch lớn nhất. Câu "All reported execution-time measurements represent CPU time…" và tiêu đề Table 11 "CPU seconds" đều sai so với code.
2. **"Whole environment"** = toàn môi trường đã gộp các bản phát hành X.Y.\* (`--merge`), không phải đúng từng phiên bản đã cài (mục 0).
3. **Đơn vị dùng lại**: phần phương pháp nói facts được lưu và dùng lại theo import root với digest nội dung. Các con số dùng lại trong Results thì đếm theo wheel (sha256) trong corpus, và theo (distribution, version) trong mô phỏng lock file (mục 5). Cả hai cách đếm đều cho cận dưới của mức chia sẻ thật khi khoá theo nội dung, nhưng bài nên nói rõ.
4. **Thứ tự quyết định** ở mục 2.3 của Methodology lệch nhẹ so với code:
   - code xét REACHABLE trước;
   - rồi UNKNOWN nếu không tìm thấy entry point nào;
   - rồi NO_PATH nếu package không được cài;
   - rồi UNKNOWN nếu thiếu hàm mục tiêu hoặc linking dừng ở giới hạn;
   - cuối cùng là NO_PATH.

   Bài thì gộp mọi trường hợp UNKNOWN vào một câu, đặt trước trường hợp "not installed".
5. **Mục Evaluation Metrics vẫn còn** bootstrap 95% CI và McNemar, dù Results đã bỏ cả hai. Cần xoá hai đoạn cuối của mục 3.
6. **Đánh số RQ không thống nhất**:
   - Methodology viết "For RQ2, the targets are the top-K functions…", tức là đã gộp thành hai RQ;
   - Experimental Design vẫn ghi "To address RQ3";
   - Methodology mục 2.3 ghi "(or the reference functions, in RQ1 and RQ2)".
7. **Đánh số bảng/hình trong lời văn Results** không khớp chú thích. Ví dụ "Table 1 and Fig. 6" thay vì Table 8/Fig. 21; "Table 4 and Fig. 7" thay vì Table 9; "Table 7 and Fig. 10" thay vì Table 10; "Table 10 and Fig. 13" thay vì Table 11; "Table 13 and Fig. 15(a)" thay vì Table 12; "Table 14" thay vì Table 13.
8. **Mô tả cấu hình N** trong Results ("names only") thiếu phần dự phòng theo đuôi tên (mục 2).
9. **Phân loại cơ chế của các query bị bỏ sót** được làm bằng so khớp từ khoá trên ghi chú của người gán nhãn (mục 3.1). Ngoài ra, việc tìm "điểm gãy" chạy lại T1 với hạn 400 giây chứ không phải 120 giây.
10. **Các lần quét SCA và báo cáo Semgrep** được làm ở đợt v15 rồi áp sang query v16 (mục 1.1, 1.3).
11. **Table 7** ghi "Release-level fact construction: maximum 900 seconds and 10 GiB per release", và câu "3,399 out of 3,400 releases…". Giới hạn này thuộc bước `wheels`, bước dựng **call graph** cho N/S0–S4. T1 chỉ cần facts, và thời gian facts được đo riêng (`pyshare_facts_cost.py`). Mình chưa kiểm được con số 3.399/3.400.

### 7.2 Localization

12. **Nhãn "Lexical retrieval (BM25)" trong Table 12 sai.** Hàng này là D_LEX theo tVSM. BM25 chỉ là một thành phần trong RRF của F-VRA. Câu "term-weighted vector space" ở Experimental Design thì đúng.
13. **Không có CWE trong truy vấn ở bất kỳ chế độ nào.** Methodology §2.1 viết "The query text is the CVE description, extended with the description of its CWE when one is given". Trong lần chạy này, trình dựng đầu vào cấm trường CWE, nên truy vấn chỉ là mô tả CVE.
14. **D_SEM** chỉ dùng attack_vector và root_cause. Ngữ cảnh gọi là tên các hàm được nối vào văn bản rồi nhúng chung, không phải một độ tương đồng riêng.
15. **Thứ hạng cuối** chỉ lấy từ vòng tròn giữa 20 hàm chung kết, và đầu ra chỉ có 20 hàm. Bài viết "The 20 best then play every other finalist" là đúng, nhưng nên nói thêm rằng điểm của các vòng Swiss bị bỏ và chỉ có 20 hàm được trả về.
16. **P_MODIFIED** không phải "functions whose pre-fix source-code lines are modified". Nó gồm cả các hàm chỉ giao với **dòng ngữ cảnh** của hunk.
17. **Bộ khớp dùng để chấm** là bộ khớp đã sửa trong `localization.py`. Mục Evaluation Metrics mô tả "source-file path and normalized qualified function name … removing the module prefix derived from the source-file path", gần đúng, nhưng nên ghi đúng quy tắc ở mục 6.3.
18. **Mục Evaluation Metrics** hứa Full-Set Recall@K và set recall cho P_MODIFIED, nhưng Table 12 không có hai chỉ số này.
19. **Table 13** chạy T1 với 600 giây thay vì 120 giây. Kết quả với hàm tham chiếu không đổi (0 khác biệt), nhưng bài nên nói rõ.

---

## 8. Việc cần sửa trong bài, theo mức độ

**Đã sửa ngày 17/12 trong các bản nháp `.md`** (bản docx ver_2 chưa sửa; bản sao trước khi sửa nằm ở scratchpad):
- Năm lỗi nội dung (1), (2), (5), (12), (13) đã được sửa trong `RESULTS_EN.md`, `EXPERIMENTAL_DESIGN_EN.md` và `DISCUSSION_EN.md`.
- Nhãn trục và chú thích có chữ "CPU" đã đổi thành "elapsed" ở `results_figures.py`, `discussion_figures.py`, `research_framework_*.py` và `build_results_docx.py`. Các hình tương ứng đã được vẽ lại.
- Riêng `build_chapters.py` và `build_docx.py` vẫn còn chữ "CPU". Hai script này dựng các bản docx cũ của v15, nên mình không sửa.

**Đã sửa thêm (lần 2, 17/12), trong các file `.md`:**
- (3) Đơn vị đếm dùng lại: Results §2.2 thêm câu ghi rằng trong evaluation đơn vị là wheel (sha256), trong mô phỏng là (distribution, version), và cả hai đều cho cận dưới.
- (8) Mô tả N trong Results §1.3 thêm cơ chế dự phòng theo đuôi tên.
- (9) Results §1.4 thêm hai ý: chạy lại 400 giây để tìm điểm gãy, và việc phân nhóm cơ chế làm bằng từ khoá nên chỉ là gần đúng.
- (10) Experimental Design ghi rằng các lần quét SCA được làm một lần trước đợt gán nhãn cuối, so khớp cả alias, và 6 query không được quét tính là không trả lời.
- (11) Table W tách làm hai dòng:
  - dựng call graph và facts (dùng cho N và S0–S4): 900 giây, 10 GiB;
  - chỉ trích facts (thứ T1 cần): không đặt giới hạn; 4.211 đơn vị, không đơn vị nào lỗi, lâu nhất 54 giây.
- B1 ghi rõ đơn vị so khớp là import root, tính mọi câu import ở bất kỳ đâu trong module.
- (14) Viết lại mô tả D_LEX (tVSM) và D_SEM, theo đúng các trường được dùng.
- (15) Ghi rõ thứ hạng cuối chỉ lấy từ vòng tròn của 20 hàm chung kết, và đầu ra có 20 hàm.
- (16) P_MODIFIED tính cả dòng ngữ cảnh của hunk.
- (17) Viết quy tắc khớp tên đúng như trong `localization.py`.
- (18) Bỏ Full-Set Recall và "set recall của P_MODIFIED" khỏi Metrics, rồi liệt kê đúng các chỉ số có trong bảng.
- (19) Results §3.2 ghi hạn 600 giây, câu trả lời với hàm tham chiếu không đổi, và cách tính các query mà mục tiêu không có trong code đã cài.
- (4) Thứ tự quyết định đã đúng trong `APPROACH_EN.md` bản mới (mục 2.1 và 6).

---

## 9. Sửa trong file docx ver_2 (làm tay trong Word)

Các bản `.md` tự khớp số bảng và hình với nhau. Bản docx đã đánh số lại bảng và hình, và bỏ bớt một số bảng, nên lời văn trong docx trỏ sai. Dưới đây là các chỗ cần thay, theo thứ tự xuất hiện trong mục V của docx.

| Chỗ trong docx | Đang ghi | Thay bằng |
|---|---|---|
| RQ1, đoạn đầu | "Table 1 and Fig. 6 compare F-VRA…" | "Table 8 and Fig. 21 compare F-VRA…" |
| RQ1, đoạn về F-VRA | "Fig. 6 shows the same contrast" | "Fig. 21 shows the same contrast" |
| Đoạn về false positive tập trung | "(Section 1.4)" | trỏ tới đoạn "False positives" trong cùng mục |
| Đầu bảng completed/timeout | bảng chưa có tiêu đề | thêm "Table X. Outcome of the analysis per application." rồi đánh số lại |
| Đoạn trước Table 9 | "Table 4 and Fig. 7 break recall down…" | "Table 9 breaks recall down…" (Fig. 7 không có trong docx) |
| Đoạn trước Table 9 | "two variants, which adds precomputed package call graphs, and N, which resolves calls by their names only" | "two variants: S1, which adds precomputed package call graphs, and N, which follows only the calls the package graphs resolve by name and, when a name cannot be resolved, takes the functions of the named package whose names end in the same way" |
| Đoạn về severity | "in line with the lower recall for these CVEs in Table 4" | "… in Table 9" |
| Đoạn misses | "The right-hand column of Fig. 8 …, and Fig. 9(b) groups…" | "Fig. 22 …, and Fig. 23(b) groups…" |
| Đoạn cơ chế | "(Fig. 9(b))" | "(Fig. 23(b))" |
| Đoạn FP | "(Fig. 9(c))" | "(Fig. 23(c))" |
| Đoạn witness | "Fig. 9(a) shows how the steps…" | "Fig. 23(a) shows how the steps…" |
| Đoạn SCA filter | "Table 7 and Fig. 10 apply F-VRA…" và "Fig. 8 follows the same queries" | "Table 10 applies F-VRA…" và "Fig. 22 follows the same queries" |
| Thời gian | "Table 10 and Fig. 13 give the CPU time per application" | "Table 11 and Fig. 24 give the elapsed time per application" (lấy nguyên đoạn đã sửa trong `RESULTS_EN.md` §2.1) |
| Tiêu đề Table 11 | "CPU seconds per application" | "Elapsed seconds per application" |
| Tiêu đề Figure 24 | "CPU time per application" | "Elapsed time per application" (dùng hình `r7-cost.png` mới) |
| Đoạn thời gian | "(Fig. 13)", "0.61 CPU hours" | "(Fig. 24)", "0.61 hours" |
| Đoạn reuse | "(Fig. 14)" | bỏ, vì hình mô phỏng không có trong docx; hoặc thêm hình `reuse-scale.png` |
| Đoạn so sánh scope | "Packages loaded and CPU seconds are medians…" | bảng so sánh slice và toàn môi trường không có trong docx: thêm Table 12 của `RESULTS_EN.md`, hoặc bỏ câu đầu đoạn |
| Kết luận RQ2 | "1.4 CPU seconds" | "1.4 seconds" |
| Localization | "Table 13 and Fig. 15(a) report…" | "Table 12 and Fig. 25(a) report…" |
| Tiêu đề Table 12 | hàng "Lexical retrieval (BM25)" | "Lexical retrieval (tVSM)" |
| Đoạn localization | "Fig. 15(a) shows where…" | "Fig. 25(a) shows where…" |
| Downstream | "(Table 14, Fig. 15(b))" | "(Table 13, Fig. 25(b))" |

**Khác ngoài mục V của docx:**
- **Methodology** "The query text is the CVE description, extended with the description of its CWE" → "The query text is the CVE description; CWE text is not used in our runs."
- **Methodology** "For RQ2, the targets are the top-K…" và Experimental Design "To address RQ3": docx đang gộp thành hai RQ, nên đổi "RQ3" thành "RQ2" ở Experimental Design. Câu "(or the reference functions, in RQ1 and RQ2)" ở Methodology §2.3 đổi thành "(or the reference functions, in RQ1)".
- **Experimental Design §3 Evaluation Metrics:**
  - bỏ hai đoạn cuối (cluster bootstrap và McNemar);
  - bỏ Full-Set Recall;
  - sửa câu "Computational cost is measured…" thành elapsed time.

  Có thể chép nguyên các đoạn tương ứng từ `EXPERIMENTAL_DESIGN_EN.md`.
- **Experimental Design §4:** câu "All reported execution-time measurements represent CPU time aggregated…" thay bằng câu đã sửa trong `EXPERIMENTAL_DESIGN_EN.md`. Table 7 tách dòng "Release-level fact construction" như Table W.
- **Mô tả D_LEX, D_SEM, P_MODIFIED và xếp hạng cặp** trong Experimental Design: chép các đoạn mới từ `EXPERIMENTAL_DESIGN_EN.md` §1.

**Sai về nội dung, phải sửa:**
- (1) Thời gian là wall-clock, không phải CPU;
- (12) Nhãn BM25 trong Table 12;
- (13) Không có CWE trong truy vấn;
- (2) "Whole environment" thật ra là bản đã gộp X.Y;
- (5) Bỏ bootstrap và McNemar khỏi Evaluation Metrics.

**Mô tả thiếu, nên bổ sung một câu:** (3), (8), (9), (10), (14), (15), (16), (17), (19).

**Biên tập:** (6) đánh số RQ; (7) đánh số bảng và hình; (18) các chỉ số đã hứa nhưng không báo cáo; (11) giới hạn 900 giây thuộc bước dựng graph, không phải bước facts.
