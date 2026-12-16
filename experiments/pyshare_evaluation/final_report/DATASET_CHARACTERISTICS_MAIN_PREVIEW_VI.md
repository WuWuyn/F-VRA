# Bản xem thử: 3.3.4 Dataset Characteristics (thân bài)

> Thân bài gồm 2 bảng và 1 hình, khoảng 1 trang. Mọi thứ khác chuyển xuống Appendix (danh sách cuối file).
> Số liệu lấy từ gói v16. Hình được tạo bằng `dataset_main_preview.py` và lưu tại `figures/dataset/main-dataset.png`.

---

### 3.3.4 Dataset Characteristics

Table 1 summarises the two datasets. The CVE-to-VF dataset covers 1,697 CVE–package groups across 398 packages and maps them to 3,198 vulnerable functions. Of these groups, 96.8% are verified against the fix patch. The downstream reachability dataset pairs 358 applications with 285 CVEs in 99 packages, which gives 1,270 labelled queries. Of these, 480 (37.8%) are reachable and 790 are unreachable within the analysed scope. A further 31 candidate queries were excluded, each with a recorded reason.

**Table 1.** Overview of the two datasets.

| Property | CVE-to-VF dataset | Downstream reachability dataset |
|---|---|---|
| Unit | CVE–package group | Application–CVE query |
| Units | 1,697 | 1,270 (31 excluded) |
| CVEs / packages | 1,697 / 398 | 285 / 99 (302 versions) |
| Repositories | 407 package repositories | 358 applications |
| Vulnerable functions | 3,198 (2,229 root cause, 969 usage site) | 375 distinct, 1,176 release bindings |
| Entry points | – | 41,523 |
| Label | VF set with role, mapping type and evidence | 480 reachable / 790 unreachable in scope |
| Label evidence | Fix patch (1,643), advisory, PoC or maintainer (53), unrecorded (1) | Call path (reachable) or explored frontier (unreachable) |

The applications vary widely in size (Table 2). The median application has 306 KB of Python code, installs 81 packages and exposes 64 entry points. The largest exceeds one million AST nodes. Every analysis therefore links the application to a sizeable installed environment, not just to the vulnerable package. The CVEs are recent: 85.3% were published in 2024 or later, which limits the risk that the subjects were seen during the pre-training of the LLM used for localization. The CVEs cover 101 distinct CWEs, with path traversal, uncontrolled resource consumption and cross-site scripting the most frequent. Queries concentrate on popular web packages. The ten most frequent packages account for 61.7% of queries, and authlib alone for 187. Section 6 discusses the threat this concentration poses to external validity.

**Table 2.** Characteristics of the applications and CVEs in the downstream reachability dataset.

| Attribute | Median [P25, P75] | Max |
|---|---:|---:|
| *Applications (n = 358)* | | |
| Python code (KB) | 306 [137, 917] | 8,967 |
| AST nodes | 36,004 [17,133, 99,062] | 1,087,452 |
| Installed packages | 81 [59, 116] | 375 |
| Entry points | 64 [26, 136] | 928 |
| Queries per application | 2 [1, 4] | 33 |
| *CVEs (n = 285)* | | |
| Queries per CVE | 2 [1, 6] | 29 |
| Severity (critical / high / moderate / low) | 19 / 110 / 119 / 37 | |
| Publication year | 2018–2026; 85.3% in 2024 or later | |
| Most frequent CWEs | CWE-22 (28), CWE-770 (26), CWE-79 (23), CWE-400 (22), CWE-444 (14) | 101 distinct |

Fig. 1 shows the two properties of the downstream dataset that bear directly on the research questions. The label balance differs by dependency type (Fig. 1a). 45.3% of queries on direct dependencies are reachable, compared with 14.7% on transitive dependencies, so the dataset tests both outcomes in both strata. The reachable queries require long and indirect paths (Fig. 1b). The median reference path has 8 calls (P25 4, P75 15; maximum 39). 64.2% of the paths contain at least one implicit step, such as a framework dispatch, a decorator or a dynamic call, and implicit steps make up 33.5% of all steps. An analysis that follows only explicit call edges would therefore miss most of the reachable queries. This motivates the design of F-VRA in Section 3.4.

![Fig. 1](figures/dataset/main-dataset.png)

**Fig. 1.** Downstream reachability dataset. (a) Label distribution by dependency type. (b) Length of the reference path of the 480 reachable queries, stacked by the number of implicit steps (framework dispatch, decorators, dynamic calls) on the path.

---

## Chuyển xuống Appendix

| Appendix | Nội dung (đã có hình hoặc bảng) |
|---|---|
| A.1 CVE-to-VF dataset | Hình d1: năm công bố, số VF mỗi nhóm, 3 donut về mapping type, evidence và role |
| A.2 Thành phần downstream | Hình d2: các donut về nhãn, loại entry point, môi trường cài đặt; top 10 package |
| A.3 Nhãn theo tầng | Table B đầy đủ: depth, severity, weakness, loại ứng dụng. Chú thích về depth unknown (38 chỉ khai báo dev, 46 lockfile không có đồ thị) |
| A.4 Ứng dụng | Hình d3: Lorenz và các histogram kích thước, kèm framework và phiên bản Python |
| A.5 Đường tham chiếu | Hình d4b về số package mà đường đi qua; Table E |

## Ghi chú cho bạn

- Câu về rủi ro LLM đã thấy CVE trong lúc pre-training chỉ đúng nếu ngày cutoff của model localization sớm hơn phần lớn CVE. Cần kiểm tra ngày cutoff của model đã dùng trước khi giữ câu này.
- Danh sách từng repo và từng CVE nằm trong `repositories.csv`, `cves.csv` và `queries.csv` của gói dữ liệu. Thân bài chỉ cần một câu ở mục Data Availability.
- Bảng 2 chỉ có thống kê CVE của downstream dataset, vì nguồn của CVE-to-VF dataset không có trường severity và CWE.
