# Báo cáo quá trình: workspace `reachability-v4` (đến hết bước SBOM)

> **Đã được thay thế** bởi [RUN_REPORT_reachability-v8.md](RUN_REPORT_reachability-v8.md). Báo cáo này chỉ giữ để tra lịch sử quyết định.

Ngày chạy: 2026-12-09. Số liệu đọc trực tiếp từ `artifacts/pipeline_runs/reachability-v4`. Bước 1, 2 và 3a chạy lại offline trên v4 với protocol mới, khớp từng byte với `reachability-v3` (xem [RUN_REPORT_reachability-v3.md](RUN_REPORT_reachability-v3.md) cho số liệu các bước này: 1.503 CVE trên 366 package; 62.749 repo ứng viên từ Code Search).

Commit mã nguồn: `5e4fcb56` (bước 3b viết lại và bước SBOM), `15549d33` và `19d6f837` (xử lý phản hồi GraphQL rỗng). Ngưỡng ghi trong `protocol.json`, khối `repo_screen` và `sbom`, kèm lý do và nguồn trích dẫn, commit trước khi chạy.

Bước 3b chạy theo đúng danh sách từ khóa trong protocol. Việc `learning` và `learn` loại cả một số web app (399 repo bị loại chỉ vì hai từ này) được giữ nguyên như một phần của thiết kế lọc chặt, ưu tiên độ chính xác hơn độ phủ.

## Bước 3b: lọc theo metadata repo (GraphQL)

**Hai lượt:**
- Lượt nhẹ: 100 repo mỗi request, cho cả 62.749 repo. Lấy cờ, ngày tạo, dung lượng, ngôn ngữ, mô tả, topics.
- Lượt nặng: 25 repo mỗi request, chỉ cho repo qua lượt nhẹ. Lấy lịch sử commit tại cutoff.

**Chi phí:** 684 request lượt nhẹ (628 lô cộng các lô chia nhỏ khi timeout) và 230 request lượt nặng. Có 28 request phải chia đôi (504, hoặc 200 với thân rỗng).

| Tầng | Điều kiện | Bị loại | **Còn lại** |
|---|---|---:|---:|
| 0 | Đầu vào từ 3a | | **62.749** |
| 1 | Không còn metadata (repo bị xóa hoặc đổi quyền) | −7 | 62.742 |
| 1 | **Không có mô tả** | −17.021 | **45.721** |
| 2 | Private, fork, mirror hoặc template | −441 | 45.280 |
| 2 | Bị archive | −1 | 45.279 |
| 2 | Tạo sau cutoff | −83 | 45.196 |
| 3 | **Không có từ khóa web** trong mô tả hoặc topics | −32.942 | **12.254** |
| 3 | Có từ khóa "không phải ứng dụng" | −2.388 | 9.866 |
| 4 | Python < 30 KB | −2.417 | 7.449 |
| 4 | Python > 2 MB | −948 | 6.501 |
| 4 | Python < 25% số byte | −667 | 5.834 |
| 4 | Dung lượng > 200 MB | −86 | **5.748** |
| 5 | Không có commit trước cutoff | −2 | 5.746 |
| 5 | < 20 commit trước cutoff | −851 | 4.895 |
| 5 | **Không có commit trong 90 ngày trước cutoff** | −3.019 | **1.876** |

Mỗi điều kiện một mình loại (tầng 1–4 tính trên 62.742 repo có metadata; tầng 5 tính trên 5.748 repo qua lượt nhẹ):

| Điều kiện | Loại khi đứng một mình |
|---|---:|
| Không có từ khóa web | 50.141 (80%) |
| Không có mô tả | 17.021 (27%) |
| Python < 30 KB | 16.358 (26%) |
| Python < 25% số byte | 10.751 (17%) |
| Có từ khóa "không phải ứng dụng" | 9.740 (16%) |
| Python > 2 MB | 7.288 (12%) |
| Dung lượng > 200 MB | 3.195 (5%) |
| Private, fork, mirror hoặc template | 533 |
| Tạo sau cutoff | 147 |
| Bị archive | 5 |
| Không có commit trong 90 ngày *(trên 5.748)* | 3.694 (64%) |
| < 20 commit *(trên 5.748)* | 851 (15%) |

Phân bố của 1.876 repo qua bước 3b:

| | p5 | p25 | Trung vị | p75 | p95 |
|---|---:|---:|---:|---:|---:|
| Byte Python | 49 KB | 142 KB | 356 KB | 795 KB | 1,63 MB |
| Commit trước cutoff | 33 | 108 | 284 | 809 | 3.022 |
| Commit trong 90 ngày | 1 | 6 | 20 | 53 | 199 |
| Số sao | 0 | 3 | 14 | 69 | 1.022 |

## Bước SBOM: lọc theo dependency graph

Mỗi repo 1 request tới `GET /repos/{owner}/{repo}/dependency-graph/sbom`, 0,65 giây mỗi request (giới hạn GitHub 100 request mỗi phút).

| Tầng 6 | Điều kiện | Bị loại | **Còn lại** |
|---|---|---:|---:|
| | Đầu vào từ 3b | | **1.876** |
| | Không lấy được SBOM (404: dependency graph tắt hoặc chưa có) | −544 | 1.332 |
| | Không có web framework trong phụ thuộc | −230 | 1.102 |
| | > 150 package PyPI | −119 | 983 |
| | **Không khóa đúng phiên bản lỗi của CVE nào** | −831 | **152** |

Mỗi điều kiện một mình loại (trên 1.332 repo có SBOM): không khóa đúng phiên bản lỗi 1.145; không có web framework 230; > 150 package 119.

Mức khớp của mọi cặp (CVE, repo) trong 1.332 SBOM:

| Mức | Số cặp |
|---|---:|
| Khóa đúng phiên bản lỗi (`LOCK_MATCH`) | 691 |
| Khóa phiên bản không lỗi (`NO_MATCH`) | 9.088 |
| Khai báo nhưng không khóa phiên bản (`UNPINNED`) | 2.787 |
| Package không có trong SBOM (`NOT_IN_SBOM`) | 2.623 |

## Kết quả sau bước SBOM

| | Số lượng |
|---|---:|
| **Repo còn lại** | **152** |
| **Cặp (CVE, repo) khóa đúng phiên bản lỗi** | **556** |
| **CVE có ít nhất 1 repo** | **250/1.503** |
| Package có ít nhất 1 repo | 74/366 |
| Package chỉ có đúng 1 repo | 26 |
| Số repo mỗi CVE | Q1 1 · trung vị 2 · Q3 3 · nhiều nhất 13 |
| Số CVE mỗi repo | Q1 1 · trung vị 2 · Q3 3,75 |
| Số package PyPI mỗi repo | Q1 53 · trung vị 79 · Q3 103 |

| Chia theo | CVE có repo |
|---|---|
| Mức nghiêm trọng | CRITICAL 14 · HIGH 86 · MODERATE 118 · LOW 32 |
| Nhóm CWE | khác 83 · injection 48 · resource consumption 43 · access control 31 · path resolution 26 · external reference 19 |
| Package nhiều cặp nhất | django 128 · aiohttp 56 · apache-airflow 23 · werkzeug 22 · authlib 22 · django-allauth 19 · flask-cors 18 · social-auth-app-django 18 · fastmcp 17 · pyjwt 12 |

Web framework trong 1.332 SBOM: django 468 · starlette 336 · djangorestframework 263 · fastapi 235 · flask 233 · aiohttp 224 · tornado 95 · pyramid 23 · streamlit 23 · litestar 13 · quart 13 · bottle 10 · gradio 6 · sanic 6 · falcon 2.

## Ghi chú cho bước sau

- 544/1.876 repo (29%) không có SBOM vì dependency graph tắt hoặc chưa được tạo.
- SBOM là dữ liệu hiện tại (2026-12-09), không phải tại cutoff (2026-12-01). Bước 3c đọc lại lockfile tại commit cuối trước cutoff cho 152 repo, trước khi tải source.
