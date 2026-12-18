# 3.3.4 Dataset Characteristics: bảng và hình

Mục này dùng 3 bảng và 4 hình. Tất cả được tạo bằng `dataset_figures.py` và chỉ đọc từ dữ liệu đã phát hành: gói v16 trong `artifacts/datasets/pyshare-reachability-v16` cho downstream dataset, và ground truth 1.697 nhóm cho CVE-to-VF dataset.

## Cách chọn dạng trình bày

| Thành phần | Nội dung | Dạng và lý do |
|---|---|---|
| Table 1 | Tổng quan hai dataset | **Bảng**: các thuộc tính khác loại nhau (số đếm, loại nhãn, chứng cứ), không vẽ được trên cùng một trục |
| Fig. 1 | CVE-to-VF dataset | **Cột** cho năm công bố và số hàm mỗi nhóm, vì đó là phân bố trên trục có thứ tự. **Vành khuyên** cho loại ánh xạ, chứng cứ và vai trò, vì mỗi cái chỉ có 2–3 phần của một tổng |
| Fig. 2 | Thành phần downstream dataset | **Vành khuyên** cho nhãn, loại điểm vào, mức cài đặt môi trường. **Thanh chồng** cho 10 package nhiều query nhất, để thấy dữ liệu tập trung và tỷ lệ reachable khác nhau giữa các package |
| Table 2 | Tỷ lệ reachable theo nhóm | **Bảng**: người đọc cần số chính xác để đối chiếu với kết quả theo nhóm ở mục 4 |
| Fig. 3 và Table 3 | Mức tập trung của query; đặc điểm ứng dụng | **Đường Lorenz** cho mức tập trung. **Histogram trên thang log** cho các thuộc tính lệch phải. Bảng ghi phân vị để báo cáo chính xác |
| Fig. 4 | Đường gọi tham chiếu | **Histogram chồng** theo số bước gián tiếp; **cột** cho số ranh giới package đi qua |

Đã bỏ khỏi lần trước, vì trùng lặp hoặc ít giá trị:
- Biểu đồ thanh nhãn theo nhóm: trùng với Table 2.
- Bảng điểm vào: đã chuyển thành Fig. 2b.
- Bảng đường gọi: các số chính đưa vào lời văn (xem dưới).
- Bảng thành phần CVE-to-VF: trùng với Fig. 1c–e.

Số liệu cho lời văn đi kèm Fig. 4:
- Trung vị 8 lời gọi mỗi đường [P25 4, P75 15], dài nhất 39.
- 308/480 đường (64.2%) có ít nhất một bước gián tiếp; bước gián tiếp chiếm 33.5% tổng số bước.
- 390 đường nằm trong lát cắt phụ thuộc, 90 đường đi ra ngoài.
- Lời gọi đầu tiên nằm trong mã ứng dụng ở 302 đường, trong mã package ở 136 đường; ở 42 đường, chính điểm vào là hàm lỗi.

Lưu ý:
- Fig. 1c gộp 7 nhóm `patch_variant_duplicate` vào "Single VF".
- 3.198 hàm được đếm theo (nhóm, hàm); bản Springer cũ ghi 2.890. Bài cần thống nhất một cách đếm.
- Mục 4 hiện dùng tập đánh giá v15 (1.240 query), không phải 1.270 query của v16.

---

## Table 1. Overview of the two datasets

| Property | CVE-to-VF dataset | Downstream reachability dataset |
|---|---|---|
| Unit of analysis | CVE–package group | Application–CVE query |
| Units | 1,697 groups | 1,270 queries |
| CVEs | 1,697 | 285 |
| Affected packages | 398 | 99 (302 versions) |
| Source repositories / applications | 407 package repositories | 358 applications |
| Vulnerable functions | 3,198 (2,229 root cause, 969 usage site) | 1,176 release bindings (375 distinct names) |
| Entry points | – | 41,523 |
| Installed environment | – | 33,577 package rows, 10,533 distinct artifacts |
| Label | Verified VF set with role, mapping type and evidence | REACHABLE 480 / UNREACHABLE_IN_SCOPE 790 |
| Label evidence | Fix patch, advisory, PoC or maintainer | Call path (positive) or frontier (negative) |
| Excluded | – | 31 queries, with reason codes |

![Fig. 1](figures/dataset/d1-cve-to-vf.png)

*Fig. 1. Characteristics of the CVE-to-VF dataset: (a) CVE groups by publication year, (b) verified vulnerable functions per group, (c) mapping type, (d) ground-truth evidence and (e) role of the vulnerable functions. Patch-variant duplicates (7 groups) are counted as single VF.*


![Fig. 2](figures/dataset/d2-downstream-composition.png)

*Fig. 2. Composition of the downstream reachability dataset: (a) labels, (b) kinds of entry points, (c) completeness of the installed environments, and (d) the ten affected packages with the most queries.*


## Table 2. Label distribution of the downstream dataset by stratum

| Stratum | Group | Queries | Reachable | Reachable (%) |
|---|---|---:|---:|---:|
| Dependency | Direct | 958 | 434 | 45.3 |
|  | Transitive | 312 | 46 | 14.7 |
| Depth | Depth 1 | 914 | 413 | 45.2 |
|  | Depth 2 | 227 | 38 | 16.7 |
|  | Depth 3 | 45 | 7 | 15.6 |
|  | Depth unknown | 84 | 22 | 26.2 |
| Severity | Critical | 70 | 27 | 38.6 |
|  | High | 388 | 159 | 41.0 |
|  | Moderate | 637 | 237 | 37.2 |
|  | Low | 175 | 57 | 32.6 |
| Weakness | Other weakness | 370 | 148 | 40.0 |
|  | Resource consumption | 245 | 120 | 49.0 |
|  | Access control | 188 | 89 | 47.3 |
|  | Injection | 161 | 44 | 27.3 |
|  | Path resolution | 158 | 51 | 32.3 |
|  | External reference | 148 | 28 | 18.9 |
| Application | MCP server | 412 | 85 | 20.6 |
|  | Other application | 858 | 395 | 46.0 |
| **All** | | **1,270** | **480** | **37.8** |

![Fig. 3](figures/dataset/d3-concentration-applications.png)

*Fig. 3. (a) Concentration of queries over applications, CVEs and packages; the dashed line is an equal share. (b–e) Distribution of application size, installed packages and entry points on a log scale; dashed lines mark the median.*


## Table 3. Applications of the downstream dataset (n = 358)

| Attribute | Min | P25 | Median | P75 | P95 | Max |
|---|---:|---:|---:|---:|---:|---:|
| Python code (KB) | 30 | 137 | 306 | 917 | 3,898 | 8,967 |
| AST nodes | 3,187 | 17,133 | 36,004 | 99,062 | 365,186 | 1,087,452 |
| Installed packages | 3 | 59 | 81 | 116 | 206 | 375 |
| Packages in the dependency slice | 1 | 1 | 2 | 4 | 23 | 102 |
| Entry points | 1 | 26 | 64 | 136 | 444 | 928 |
| Queries per application | 1 | 1 | 2 | 4 | 12 | 33 |
| GitHub stars | 0 | 4 | 14 | 68 | 965 | 27,731 |

Frameworks: fastapi 122, django 111, mcp 82, flask 61, streamlit 11, starlette 10; MCP servers 80. Python versions: 3.12 233, 3.13 34, 3.11 31, 3.14 29, 3.10 18, 3.9 8, 3.8 5. Environments fully installed 213, partially 145.

![Fig. 4](figures/dataset/d4-reference-paths.png)

*Fig. 4. Reference paths of the 480 reachable queries: (a) path length in calls, shaded by the number of implicit (framework- or callback-mediated) steps; (b) number of package boundaries crossed.*

