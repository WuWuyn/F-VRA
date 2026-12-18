# F-VRA: khung phương pháp chi tiết và các đóng góp (đọc từ mã nguồn)

Hình duy nhất: `figures/framework/fvra-method.png`, vẽ bằng `fvra_figure.py` (khổ ngang, đen trắng, Times). Hình gồm ba khối:

| Khối | Nội dung | Lấy từ mã |
|---|---|---|
| (A) Localization | Truy vấn, BM25 + embedding, RRF, patch tracker, pool ≤ 100, Swiss + chung kết, LLM so cặp, binding → $T_q$ | `evaluation/rq3.py`, `retrieval/candidates.py`, `code/tracker.py`, `ranking/methods/pairwise.py`, `vf_experiment.py:697` |
| (B) Release facts | Tách import root, khóa SHA-256, store $\mathcal{K}$ (hit/miss), các bản ghi và grammar facts-7 | `tools/build_reachability.py` (`root_groups`, `group_key`), `tools/pyshare_facts.py` |
| (C) Linking + decision | Worklist, process, evaluate, call rule, status, quyết định $\delta(q)$ | `tools/pyshare_link.py` (`CONFIGS["T1"]`), `tools/pyshare_eval.py` |

Hình chỉ giữ luồng và công thức chính. Các chi tiết đã bỏ khỏi hình (luật đánh giá trên miền giá trị $\mathcal{V}$, grammar facts-7 đầy đủ, prompt của LLM, các giới hạn WIDE/HEIRS/120 s/300k) được liệt kê ở §1 để đưa vào văn bản hoặc Appendix.

Hình A (research framework, `research-framework-landscape.png`) giữ nguyên. Các chấm đen ❶–❹ trên hình là các đóng góp ở §2. Ở dưới, B1/B2/B3 là khối (A)/(B)/(C) của hình, B0 là cả hình.

---

## 1. Các điểm đã kiểm tra trong mã (để mô tả cho đúng)

**Định vị (B1).**
- Câu truy vấn là $q_c = d_c \oplus$ "CWE: …" (hàm `_expanded_query`).
- Hàm RRF: $s(f)=0.45/(60+r_{lex})+0.55/(60+r_{sem})$, sau đó chia cho giá trị lớn nhất. Hạng lexical chỉ được tính khi BM25 > 0.
- Khi có patch:
  - Tracker sinh tập $S_0$ từ dòng thay đổi, hunk scope, tên được gọi trong phần thay đổi, và symbol bị thay đổi (bỏ qua tên có fan-out lớn).
  - Tập này được mở rộng qua caller, callee và data peer với độ sâu ≤ 2.
  - Trong P_DUAL, `use_type_engine=False`, tức là không dùng JARVIS.
- Pool có tối đa 100 hàm (`candidate_limit=100`).
- Xếp hạng:
  - Thứ tự ban đầu là $s(f)+\min(0.5,\ 0.1|\mathrm{ev}(f)|)$.
  - Chạy 8 vòng Swiss, mỗi vòng ghép các cặp đứng cạnh nhau theo điểm.
  - 20 hàm vào chung kết đấu vòng tròn và được chuẩn hóa theo max.
  - LLM trả lời A, B hoặc TIE tương ứng 1, 0, ½.
  - Không có fallback tất định (`_strict_pairwise`).

**Facts (B2).**
- Khóa: $k(r)=\mathrm{SHA256}(\mathrm{stem}(r)\,\|\,\langle \text{path}_i,\mathrm{SHA256}(\text{bytes}_i)\rangle)$, tính theo **import root**, không theo cả file wheel.
- Hệ quả: hai release có cùng mã nguồn ở một import root sẽ dùng chung facts, kể cả khi các file wheel khác nhau.
- Chỉ trích facts khi khóa chưa có trong store; `facts_of_source` và `write_facts` đều kiểm tra `is_file()` trước.
- Biểu thức ký hiệu tuân theo grammar facts-7, với tối đa 6 lựa chọn cho mỗi tên và độ sâu ≤ 8. File không parse được sẽ bị bỏ qua và ghi vào `skipped`.
- Ứng dụng $s_p$ cũng được trích facts nhưng không chia sẻ.

**Liên kết (B3).**
- T1 = `typed=True, fallback=None, native_tail=False, resolved=False`, nghĩa là T1 **không** đọc call graph của package. Đây là lý do slide cũ về "PyFlow fragment hit/miss" chỉ đúng cho S1.
- Facts của một import root chỉ được nạp khi một tên thuộc root đó được cần đến lần đầu (`ensure`).
- Worklist và fixpoint tăng dần:
  - Khi một tập giá trị lớn lên, các reader của nó chạy lại.
  - Tập có hơn 60 phần tử được coi là unknown.
  - Mỗi lớp được thế bởi tối đa 8 lớp con.
  - Giới hạn: 120 s và 300.000 hàm.
- Thân module được chạy "silent" (tối đa 400 site), chỉ để thu đối số của constructor.
- Phân tích không phân biệt luồng và không phân biệt ngữ cảnh (C1 bổ sung ngữ cảnh). Phân tích không sound, nên kết quả có ba giá trị, kèm danh sách open call $O$ và witness $W_q$.
- Quyết định, theo đúng thứ tự trong `pyshare_eval.py`:
  1. REACHABLE nếu có target nằm trong $R_p$.
  2. UNKNOWN nếu không có entry point.
  3. NO_PATH nếu package chưa được cài.
  4. UNKNOWN nếu target không có trong graph, hoặc status ≠ DONE.
  5. Còn lại là NO_PATH.

  Hình B3 đã gộp ba nhánh phụ cho gọn. Phần văn bản nên liệt kê đủ.

---

## 2. Các đóng góp (ký hiệu ❶–❹ trên hình)

**❶ Facts ký hiệu, độc lập với ứng dụng (B2, B3b).**
- Hiện trạng: các hệ thống tái sử dụng phân tích cho hệ sinh thái thường lưu **call graph đã resolve** cho từng package rồi ghép lại (stitching).
- F-VRA thay vào đó lưu **biểu thức chưa resolve**: tham số, kiểu khai báo, thuộc tính, lời gọi, và chuỗi tên import.
- Các biểu thức này chỉ được giải khi đặt vào ngữ cảnh của ứng dụng cụ thể. Nhờ vậy, callback, decorator, kiểu do ứng dụng truyền vào và lớp con của ứng dụng vẫn được giải đúng, đúng những trường hợp mà graph đã resolve sẵn bỏ sót.
- Bằng chứng nên đưa ra: ablation A-callback, A-declared, A-params, A-cross.

**❷ Chia sẻ theo nội dung ở mức import root (B2).**
- Khóa SHA-256 trên nội dung nguồn giúp mỗi import root chỉ phân tích một lần cho toàn bộ tập dữ liệu, kể cả giữa các phiên bản hoặc bản build khác nhau có cùng mã.
- Chi phí cho mỗi ứng dụng chỉ gồm: trích facts của $s_p$ cộng với phần liên kết.
- Bằng chứng: `facts_seconds.json` (memory: chi phí của T1 chỉ tính từ facts), tỷ lệ hit và số root dùng chung.

**❸ Liên kết theo nhu cầu, có giới hạn, và trả về bằng chứng (B3a).**
- Chỉ nạp các package mà luồng gọi thực sự chạm đến.
- Có giới hạn rõ ràng: WIDE=60, HEIRS=8, 120 s, 300k.
- Kết quả ba giá trị kèm witness và open call, nên UNKNOWN là trạng thái trung thực chứ không bị đoán thành NO_PATH.
- Đề xuất **gộp ý cũ ❺ vào ❸**, vì "evidence-carrying verdict" là thuộc tính của chính bộ liên kết.

**❹ Nối CVE → VF → reachability (B0, B1).**
- Định vị VF tự động là đầu vào của reachability, nên toàn bộ pipeline chạy được khi chưa có VF nhãn tay.
- Đo bằng ΔF1 giữa target $\hat V^K_c$ và $V^*_q$ (RQ3).
- Lưu ý: đóng góp nằm ở **việc tích hợp và đánh giá**, không phải ở chính kỹ thuật RRF hay pairwise ranking. Các kỹ thuật này là kỹ thuật đã có, nên mô tả là "adopt".

### Câu cần thận trọng khi viết
- Chưa kiểm chứng related work (FASTEN/Präzi, Frankenstein, JARVIS, PyCG, Eclipse Steady). Các claim "khác với X" cần trích dẫn đúng trước khi nộp.
- Không viết "sound". Nên viết "best-effort, unsound by design; unresolved calls are reported".
- Kết quả §4 vẫn dùng v15. Mô tả phương pháp không phụ thuộc phiên bản dữ liệu, nhưng các con số minh họa cần lấy từ cùng một phiên bản.

---

## 3. Đoạn văn mẫu cho §3.4 (tiếng Anh)

> F-VRA answers a query $q=(p,c,x)$ — does application $p$ reach a vulnerable function of CVE $c$ in its installed release $x$ — with three components (Fig. B). Localization $L$ maps the advisory to a ranked list $\hat V^K_c$ of functions of $x$ (Fig. B, block A). Release facts $\Sigma(r)$ record, for every import root $r$ of an installed release, the unresolved symbolic values that flow into parameters, attributes and call sites; they are stored under a key derived from the root's source content, so each root is analysed once for the whole corpus (Fig. B, block B). Linking $\Phi$ evaluates these values in the context of one application, starting from its entry points and loading a root only when one of its names is first needed (Fig. B, block C). It returns the reached set $R_p$, a caller map $\pi$ from which a witness path is read back, the calls it could not resolve, and a status. A query is REACHABLE when $T_q\cap R_p\neq\emptyset$, UNKNOWN when the analysis did not finish, and NO_PATH otherwise.

(Viết thêm ba đoạn con cho B1–B3, dựa vào §1 ở trên.)
