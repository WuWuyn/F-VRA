# Báo cáo quá trình: workspace `reachability-v3` (đến hết bước 3a)

> **Đã được thay thế** bởi [RUN_REPORT_reachability-v8.md](RUN_REPORT_reachability-v8.md). Báo cáo này chỉ giữ để tra lịch sử quyết định.

Ngày lập: 2026-12-09. Số liệu đọc trực tiếp từ dữ liệu đã khóa trong `artifacts/pipeline_runs/reachability-v3`. Bước 1, 2 và 3a đã xong và có số cuối. Bước 3b chưa chạy, đang chờ duyệt cách làm.

Commit mã nguồn liên quan: `3bbd7abb` (bước 3a, 3b), cùng commit chỉnh kích thước lô GraphQL xuống 25 repo.

Mã định danh stage (`stage_id`):

| Stage | stage_id |
|---|---|
| cves | `e82b187b27d49e21365eed4ca9b2d5b2e4d074aece456f412ce1514e112abe09` |
| cve_sample | `58f442e65fd7ed378ccb734aba66cb625256d4f66cdad7ebf6602267328bcb25` |
| search | `76261cc0512e9dc7929157432a7d83441378d273835e1eb5bc2c942389ad5102` |

## Bước 1: từ seed CVE→VF đến cặp (CVE, package)

Chạy lại offline trên v3 với protocol mới cho kết quả giống hệt `reachability-main` (`advisory_revision` `83a1ca29…`, CVE List `cb2a395e…`).

| | Số lượng |
|---|---:|
| Dòng trong seed `cve-to-vf.jsonl` | **1.699** |
| − Mã trong seed không quy về được CVE (chỉ có GHSA/PYSEC) | −60 |
| − CVE không xác minh được ngày công bố | −10 (thêm 1 dòng thuộc nhóm này nhưng vẫn vào được qua một alias khác; tổng 11 dòng audit) |
| **Dòng seed được giữ** | **1.629** |
| **Cặp (CVE, package) sau bước 1** | **1.629**, trên 374 package |
| − Không có advisory đã kiểm duyệt trên PyPI | −24 |
| Cặp có khoảng phiên bản lỗi đã kiểm chứng | **1.605** |

Ghi chú:
- 5 cặp được gộp từ 2 dòng seed trùng nhau, ví dụ `PYSEC-2019-80` và `CVE-2019-12781` cùng chỉ một lỗi của Django.
- 4 dòng seed tách thành 2 CVE alias, ví dụ zope và parlai.

Sản phẩm phụ:
- 175.001 cặp (CVE, package, phiên bản bị lỗi), gồm 557.399 file phát hành trên PyPI.
- 2.704 hàm lỗi (VF) ứng viên.

## Bước 2: khóa tập CVE (lấy toàn bộ, không chọn mẫu)

Khớp từng byte với lần chạy trước: `report.json` `36828d5c…`, `frame.jsonl` `dcbb9eef…`.

| | Số lượng |
|---|---:|
| Cặp đưa vào bước 2 | 1.629 |
| − Không có file phát hành bị lỗi nào trên PyPI | −95 |
| − Không có advisory đã kiểm duyệt | −24 |
| − Không có VF kèm tham chiếu bản sửa upstream | −7 |
| **Tập CVE cuối cùng** | **1.503 CVE trên 366 package** |

| Chia theo | |
|---|---|
| Mức nghiêm trọng | CRITICAL 222 · HIGH 582 · MODERATE 590 · LOW 109 |
| Nhóm CWE (MITRE CWE v5.0, view 1000) | injection 356 · access control 252 · path resolution 173 · external reference 149 · resource consumption 145 · khác 405 · không có CWE 23 |
| Loại package (PyPI classifier) | web/HTTP 702 · khác 663 · không có classifier 112 · data 16 · parsing 10 |
| Package nhiều CVE nhất | Django 140 · Airflow 91 · MLflow 47 · aiohttp 31 · vLLM 31 |

Mức nghiêm trọng, nhóm CWE và loại package chỉ dùng để chia kết quả khi báo cáo, không dùng để chọn hay loại CVE.

## Bước 3a: tìm repo bằng GitHub Code Search (chỉ tìm, không tải file)

**Cách tìm:**
- Với mỗi package, tìm `"<tên>" <bộ lọc loại file>` trên 5 loại file: requirements.txt, pyproject.toml, poetry.lock, uv.lock, Pipfile.lock.
- Tên package có dấu `-` thì tìm thêm cách viết bằng `_`.
- Mỗi lượt lấy trang đầu, tối đa 100 kết quả, theo thứ tự "khớp nhất" của GitHub, cách nhau 6,5 giây (giới hạn 10 lượt mỗi phút).
- Chỉ giữ file có tên khớp đúng mẫu `name_pattern` của từng loại.

### Lượt tìm

| | Số lượng |
|---|---:|
| Package đã tìm | **366/366** |
| Lượt tìm | **2.525** (505 cho mỗi loại file), tất cả thành công |
| Lượt tìm có hơn 100 kết quả (chỉ lấy trang đầu) | **997** |
| ↳ requirements / pyproject / poetry.lock / uv.lock / Pipfile.lock | 261 / 239 / 196 / 190 / 111 |
| Lượt tìm không có kết quả nào | 644 |
| Lượt tìm GitHub báo "kết quả chưa đầy đủ" | 0 |

### Từ kết quả tìm đến repo

| | Số lượng |
|---|---:|
| Kết quả GitHub trả về | 118.074 |
| − Tên file không đúng mẫu (ví dụ `poetry.lock.bak`) hoặc trùng (package, repo, đường dẫn) | −9.917 |
| **Kết quả hợp lệ** | **108.157** |
| ↳ requirements / pyproject / poetry.lock / uv.lock / Pipfile.lock | 29.922 / 27.766 / 19.439 / 18.097 / 12.933 |
| − Fork | 0 (Code Search tự loại fork) |
| − Repo upstream của chính package đó (ở 201 package) | −633 |
| **Kết quả giữ lại** | **107.524** |
| ↳ file nằm ở thư mục gốc của repo | 85.319 (79%) |
| File khác nhau, tính theo (repo, blob) | **74.896** |
| **Repo khác nhau, là đầu vào của bước 3b** | **62.749** |

### Repo chia theo loại file

| Loại file | Số repo |
|---|---:|
| pyproject.toml | 20.270 |
| requirements.txt | 19.801 |
| uv.lock | 11.416 |
| poetry.lock | 10.223 |
| Pipfile.lock | 7.098 |
| **Repo có ít nhất một lockfile** (poetry, uv hoặc Pipfile) | **28.634** |
| Repo chỉ có requirements hoặc pyproject | 34.115 |

Chỉ lockfile mới cho biết chắc phiên bản được cài. Requirements và pyproject cũng có thể ghim cứng `==`, nhưng thường chỉ ghi một khoảng phiên bản.

### Phân bố

| | |
|---|---|
| Số kết quả mỗi package | nhỏ nhất 0 · Q1 83 · trung vị 307,5 · Q3 485 · lớn nhất 774 |
| Package nhiều kết quả nhất | lxml-html-clean 774 · python-multipart 761 · llama-index 751 · curl-cffi 740 · flask-cors 733 |
| Số package mỗi repo dùng | 1 package: 49.118 · 2: 7.487 · 3: 2.646 · 4: 1.233 · 5: 767 · 6 trở lên (nhiều nhất 65): 1.498 |

### Package và CVE không tìm được repo

| | Số lượng |
|---|---:|
| Package không có kết quả nào | 3: kallithea, modoboa-dmarc, vncauthproxy |
| Package chỉ có kết quả là repo upstream của chính nó | 4: assemblyline-service-client, docassemble-webapp, document-merge-service, gakido |
| **CVE mà package có ít nhất 1 repo ứng viên** | **1.495/1.503** (mất 8 CVE) |

### Giới hạn của bước 3a, cần ghi trong bài báo

- **Lấy mẫu thuận tiện trong từng package.** 997/2.525 lượt tìm có hơn 100 kết quả. Với những lượt này chỉ lấy được 100 kết quả đầu theo thứ tự của GitHub, không phải toàn bộ.
- **Index tại thời điểm tìm.** Code Search phản ánh index lúc tìm (2026-12-09), không phải tại cutoff 2026-12-01. Vì vậy phiên bản phải được đọc lại tại commit trước cutoff ở bước sau.
- **Chưa xác định phiên bản.** Tên package xuất hiện trong file chưa chắc là đang khóa đúng phiên bản bị lỗi; điều này chỉ biết sau khi đọc file ở bước 3c.

## Lịch sử thay đổi cách làm (để ghi vào phần phương pháp)

1. Cách làm ban đầu của bước 3 là tìm rồi tải và đọc mọi file tìm được. Ước tính khoảng 75.000 file, mất khoảng 16 giờ ở giới hạn 5.000 request mỗi giờ. Lượt chạy này dừng ở package 256/366 vì khối lượng quá lớn.
2. Cách làm được thay bằng: tìm trước, không tải (3a), rồi lấy metadata repo để lọc rẻ (3b), rồi mới đọc lockfile tại commit trước cutoff (3c) cho các repo qua lọc.
3. Bước 3a gửi lại đúng các truy vấn cũ, nên dùng lại được các trang tìm kiếm đã lưu. Bước 1–2 được chạy lại offline trong workspace mới vì protocol thay đổi.
4. Bước 3b: thử truy vấn GraphQL trên repo thật cho thấy hỏi 100 repo mỗi lần thì timeout (502), 50 repo thì thành công 1/2 lần, 25 repo thì luôn thành công (khoảng 5 giây, cost 1). Kích thước lô được đặt là 25.

## Bước 3b: đề xuất, chưa chạy

**Nguồn thông tin:** GitHub GraphQL, hỏi theo `node_id` có sẵn trong kết quả Code Search.

| Thông tin | Trường GraphQL | Thời điểm của dữ liệu | Hạn chế |
|---|---|---|---|
| Fork, mirror, template, private | `isFork`, `isMirror`, `isTemplate`, `isPrivate` | Hôm nay | Gần như không đổi theo thời gian |
| Bị archive | `isArchived` | **Hôm nay**, không phải tại cutoff | Repo archive sau cutoff vẫn bị tính là archive |
| Ngày tạo | `createdAt` | Cố định | Không có |
| Commit cuối trước cutoff (dùng để ghim) | `history(until: cutoff, first: 1)` | Tại cutoff | Theo nhánh chính hiện tại; ngày commit có thể bị sửa tay |
| Tổng commit trước cutoff | `history(until).totalCount` | Tại cutoff | Như trên; đây là phần truy vấn nặng |
| Số commit trong 90 ngày trước cutoff | `history(since, until).totalCount` | Tại cutoff | Như trên |
| Ngôn ngữ chính, số byte mỗi ngôn ngữ | `primaryLanguage`, `languages` | **Hôm nay** | Thống kê theo cách GitHub nhận diện ngôn ngữ, đã bỏ code vendor. Web app có nhiều template có thể bị gắn ngôn ngữ chính là HTML (ví dụ `pycontw/pycon.tw`, một backend Django) |
| Dung lượng | `diskUsage` | Hôm nay | Tính cả lịch sử git |
| Số sao, số fork | `stargazerCount`, `forkCount` | Hôm nay | Chỉ ghi lại, không dùng để lọc |
| Mô tả, topics | `description`, `repositoryTopics` | **Hôm nay** | Chủ repo tự viết và thường để trống |

GraphQL không có số người đóng góp (contributor). Muốn có thì phải gọi REST riêng cho từng repo, rất tốn, nên đề xuất không dùng.

**Cách lọc phễu**, chia ba loại điều kiện:

- **A. Điều kiện bắt buộc do thiết kế** (không có ngưỡng nào để chọn):
  1. Có metadata (repo còn tồn tại).
  2. Không phải fork, mirror, template hay private.
  3. Tạo trước cutoff.
  4. Có commit trên nhánh chính trước cutoff.
- **B. Điều kiện có ngưỡng**, lấy theo Kalliamvakou et al. (MSR 2014), Munaiah et al. (EMSE 2017) và Dabic et al. (MSR 2021), và báo cáo thêm độ nhạy:
  5. Có commit trong 90 ngày trước cutoff.
  6. Tỷ lệ byte Python ≥ X%, hoặc Python nằm trong 3 ngôn ngữ lớn nhất, thay vì đòi ngôn ngữ chính là Python.
  7. Tổng commit trước cutoff ≥ N.
  8. Không bị archive (chỉ có trạng thái hôm nay; ghi là hạn chế).
- **C. Có phải web app không: không quyết định bằng metadata.**
  - Từ khóa web và từ khóa "không phải ứng dụng" trong mô tả hoặc topics chỉ dùng để báo cáo, hoặc làm phép kiểm tra độ nhạy.
  - Điều kiện web thật nằm ở bước sau: lockfile có web framework (3c), rồi code có điểm vào web (bước 4).

Bảng phễu sẽ báo hai cột, để thứ tự áp điều kiện không làm lệch kết luận:
- **cộng dồn:** còn bao nhiêu repo sau mỗi điều kiện, áp theo thứ tự;
- **riêng lẻ:** mỗi điều kiện một mình loại bao nhiêu repo.

**Đề xuất chạy:**
1. **Lượt nhẹ** (cờ, ngày tạo, ngôn ngữ, mô tả, topics): 100 repo mỗi lần, khoảng 630 request.
2. **Lượt nặng** (đếm commit, tìm commit trước cutoff): chỉ cho các repo còn lại, 25 repo mỗi lần.
3. Trước khi chạy hết, thử trên 500 repo chọn bằng hash cố định, để chọn ngưỡng X và N có số liệu làm căn cứ. Lượt thử chỉ dùng metadata, chưa nhìn phiên bản hay kết quả reachability.

Trạng thái: **chờ duyệt**. Bước 3b không chạy cho đến khi cách lấy thông tin và cách lọc phễu được chốt.
