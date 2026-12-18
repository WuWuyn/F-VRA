# Bộ dataset CVE reachability v16: quy trình xây dựng và thống kê

Ngày chốt số liệu: 14/12/2026. Mốc quan sát dữ liệu: 00:00 UTC ngày 01/12/2026.

> **Nhãn do agent gán và được kiểm bằng chương trình. Chưa có người duyệt từng nhãn.** Điều này đúng cho cả hàm lỗi (bước 6) lẫn nhãn tới được hay không (bước 7). Khi trích dẫn bộ này, hãy ghi là "agent-reviewed".

## 1. Tóm tắt

Bộ dataset gồm **1.270 câu hỏi (query)**. Mỗi query hỏi: *ứng dụng này, tại commit này, với đúng phiên bản thư viện đã cài, có đường gọi nào từ điểm vào của ứng dụng tới hàm chứa lỗi của CVE không?*

| Đại lượng | Số lượng |
|---|---:|
| Query có nhãn | 1.270 |
| Ứng dụng (repo GitHub) | 358 |
| CVE | 285 |
| Thư viện có lỗi | 99 (302 phiên bản) |
| Hàm lỗi khác nhau (theo tên) | 375 |
| Điểm vào của ứng dụng | 41.523 |
| Lượt thư viện trong các môi trường | 33.577 (3.427 thư viện khác nhau, 10.533 tệp wheel khác nhau) |
| **Tới được** | **480 (37,8%)** |
| **Không tới được** | **790 (62,2%)** |

### Từ dùng trong báo cáo

| Từ | Nghĩa | Ví dụ |
|---|---|---|
| Query | Một CVE × một ứng dụng × một phiên bản thư viện đã cài | CVE-2026-7666, `caktus/publish-mdm`, django 5.2.13 |
| Hàm lỗi (VF) | Hàm trong thư viện chứa đoạn mã mà bản vá sửa | `django.core.mail.backends.smtp.EmailBackend.open` |
| Điểm vào | Hàm mà framework hoặc người dùng kích hoạt: route web, lệnh, `main`, công cụ MCP | `SendOrganizationInvite.form_valid` |
| Đường gọi | Chuỗi hàm gọi nhau từ điểm vào tới hàm lỗi | `form_valid` → `send_invitation` → `send_mail` → `send` → `send_messages` → `open` |
| Wheel | Tệp cài đặt của một phiên bản thư viện | `asgiref-3.4.1-py3-none-any.whl` |

## 2. Toàn cảnh quy trình

| Bước | Làm gì | Đầu vào | Còn lại |
|---|---|---:|---:|
| 1 | Đối chiếu CVE với advisory và bản phát hành | 1.697 nhóm | 1.627 cặp CVE–thư viện |
| 2 | Khóa danh mục CVE | 1.627 cặp | **1.503 CVE, 366 thư viện** |
| 3a | Tìm repo GitHub có nhắc thư viện | 366 thư viện | 62.749 repo |
| 3b | Lọc theo thông tin repo và danh sách thành phần | 62.749 repo | 1.623 repo |
| 3c | Đọc lại tệp phụ thuộc tại commit trước mốc | 1.623 repo | 466 repo, 1.899 cặp CVE–repo |
| 4.1 | Giữ ứng dụng, bỏ thư viện | 466 repo | 371 repo chính + 5 repo phát triển |
| 4.2 | Xác định phiên bản thật sự được cài | 1.363 cặp chính | 1.309 cặp |
| 4.3 | Cài môi trường | 1.309 cặp | 1.301 query |
| 4.4 | Tìm điểm vào | 376 repo | 43.466 điểm vào |
| 6 | Gắn hàm lỗi vào đúng phiên bản | 1.301 query | 1.272 query |
| 7 | Agent đọc mã, gán nhãn, loại 2 query ngoài phạm vi | 1.272 query | **1.270 query: 480 tới được, 790 không** |

Bước 5 (hiệu chỉnh giới hạn chạy công cụ) và bước 4.5, 8 (đo công cụ) không quyết định nội dung dataset, nên chỉ nhắc ngắn ở mục 8.

Mỗi bước từ 1 đến 4.4 ghi đầu ra một lần, kèm mã băm SHA-256 của mọi tệp. Bước sau chỉ đọc tệp có mã băm khớp. Các lựa chọn ngẫu nhiên dùng thứ hạng băm với chuỗi cố định `pyshare-reachability-v1`.

## 3. Bước 1–2: khóa danh mục CVE

**Nguồn.** Bộ dữ liệu CVE-to-VF (1.697 nhóm; seed gốc có 1.699 dòng; 2 dòng không có hàm lỗi (`CVE-2015-0219::django`, `CVE-2023-46125::ethyca-fides`) bị bỏ), bản ghi CVE chính thức, advisory PyPI đã được duyệt và danh sách tệp phát hành trên PyPI. Tất cả lấy theo mốc 01/12/2026.

| Điều kiện | Loại | Còn lại |
|---|---:|---:|
| Nhóm ban đầu | | 1.697 |
| Không quy được về một mã CVE | 60 | 1.637 |
| Không xác minh được ngày công bố | 10 | 1.627 dòng |
| Gộp theo CVE và thư viện | | 1.627 cặp |
| Thiếu advisory PyPI có khoảng phiên bản | 24 | 1.603 |
| Thiếu tệp phát hành bị ảnh hưởng | 95 | 1.508 |
| Thiếu hàm lỗi ứng viên có tham chiếu bản vá | 5 | **1.503** |

Số dòng và số cặp cùng là 1.627 chỉ là trùng hợp: có dòng được gộp và có dòng tách thành nhiều cặp.

**Vì sao khóa trước khi tìm repo?** Để việc chọn CVE không bị ảnh hưởng bởi việc repo nào dễ tìm. Mọi cặp đạt điều kiện đều được giữ, không lấy mẫu.

Danh mục 1.503 CVE: 222 CRITICAL, 582 HIGH, 590 MODERATE, 109 LOW. Nhiều CVE nhất là Django (140), Apache Airflow (91), MLflow (47), aiohttp (31) và vLLM (31).

## 4. Bước 3: tìm ứng dụng thật

### 3a. Tìm trên GitHub

Tìm tên của 366 thư viện trong năm loại tệp phụ thuộc: `requirements.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`, `Pipfile.lock`. Tổng cộng 2.525 lượt tìm, đều thành công. Sau khi bỏ kết quả trùng và repo của chính thư viện, còn **62.749 repo**.

Hạn chế: chỉ lấy trang kết quả đầu tiên. 997 lượt tìm còn kết quả ở trang sau chưa thu.

### 3b. Lọc theo thông tin repo

| Quy tắc, theo thứ tự | Loại | Còn lại |
|---|---:|---:|
| Đầu vào | | 62.749 |
| Không có thông tin repo | 7 | 62.742 |
| Không có mô tả | 17.021 | 45.721 |
| Private, fork, mirror hoặc template | 441 | 45.280 |
| Đã lưu trữ (archived) | 1 | 45.279 |
| Tạo sau mốc | 83 | 45.196 |
| Không có dấu hiệu web | 32.942 | 12.254 |
| Có dấu hiệu bài tập, demo, plugin, thư viện… | 2.388 | 9.866 |
| Mã Python dưới 30.000 byte | 2.417 | 7.449 |
| Mã Python trên 10.000.000 byte | 232 | 7.217 |
| Python chiếm dưới 25% | 687 | 6.530 |
| Repo trên 200 MiB | 171 | 6.359 |
| Không có commit trước mốc | 2 | 6.357 |
| Dưới 10 commit trước mốc | 500 | 5.857 |
| Không có commit trong 365 ngày trước mốc | 2.311 | **3.546** |

Với 3.546 repo này, đọc danh sách thành phần (SBOM) của GitHub:

- 2.280 repo có SBOM: loại 382 repo không dùng framework web và 1.541 repo không khóa phiên bản nào có lỗi, còn 357.
- 1.266 repo không có SBOM: chuyển thẳng sang bước sau để đọc tệp gốc.
- Tổng: 357 + 1.266 = **1.623 repo**.

### 3c. Kiểm lại tại commit trước mốc

Đọc 3.760 tệp phụ thuộc tại commit cuối cùng trước 01/12/2026, vì thông tin hiện tại của repo có thể khác lúc đó.

| Cấp repo | Loại | Còn lại |
|---|---:|---:|
| Đầu vào | | 1.623 |
| Không đọc được tệp | 1 | 1.622 |
| Không có framework web | 182 | 1.440 |
| Không còn cặp nào đạt | 974 | **466** |

| Cấp cặp CVE–repo | Loại | Còn lại |
|---|---:|---:|
| Đầu vào | | 15.573 |
| Không khóa phiên bản có lỗi | 13.350 | 2.223 |
| Không đọc được bản phát hành | 3 | 2.220 |
| Hàm lỗi không phải mã Python | 1 | 2.219 |
| Hàm lỗi không có trong phiên bản đó | 305 | 1.914 |
| Repo bị loại ở bảng trên | 15 | **1.899** |

Kết quả: 466 repo, 1.899 cặp, 345 CVE, 111 thư viện. Giữ toàn bộ.

## 5. Bước 4: dựng ứng dụng và môi trường

### 4.1. Giữ ứng dụng, bỏ thư viện

Tải mã nguồn tại commit đã chọn, rồi tìm trong mã chỗ dựng server web, API hoặc MCP. Mã trong test và ví dụ không tính.

| Quyết định | Loại | Còn lại |
|---|---:|---:|
| Đầu vào | | 466 |
| Không thấy mã dựng ứng dụng thuộc phạm vi | 57 | 409 |
| Là thư viện | 32 | 377 |
| Là loại khác | 1 | **376** |
| Tách làm tập phát triển để thử công cụ | 5 | **371 repo chính** |

76 repo giống thư viện được agent phân loại kèm bằng chứng: 43 ứng dụng, 32 thư viện, 1 loại khác. Nhật ký ghi một lượt xác nhận lại giữ nguyên cả 76. Người xác nhận nhìn thấy nhãn của agent, nên đây không phải phép đo độc lập.

Tập chính có 1.363 cặp CVE–repo và 315 CVE.

### 4.2. Phiên bản nào thật sự được cài?

Một phiên bản nằm trong tệp khóa vẫn có thể chỉ dành cho Windows hoặc cho môi trường dev. Bước này giải các điều kiện đó cho máy đích Linux x86-64.

| Trạng thái của 1.363 cặp | Số cặp | Giữ |
|---|---:|---|
| Đúng phiên bản có lỗi, đang có hiệu lực | 1.126 | có |
| Không có tệp khóa đầy đủ, giữ pin rồi giải phần còn lại theo ngày mốc | 183 | có |
| Phiên bản có hiệu lực khác phiên bản có lỗi | 49 | không |
| Thư viện không có hiệu lực trên máy đích | 5 | không |

Còn **1.309 cặp**. Trong 376 repo, 298 có tệp khóa dùng được (187 uv, 81 Poetry, 30 Pipfile), 78 phải giải lại. Bản Python lấy theo khai báo của repo, trong khoảng 3.8 đến 3.14.

### 4.3. Cài môi trường

v16 cài **toàn bộ** thư viện của mỗi ứng dụng trong container Linux, chỉ dùng bản phát hành trước mốc, và đối chiếu mã băm với tệp khóa nếu có.

| Kết quả của 376 repo | Số lượng |
|---|---:|
| Cài đủ | 224 |
| Thiếu một phần | 151 |
| Không có gì để cài | 1 |
| Lượt thư viện cài được | 35.140 |
| Lượt thư viện thiếu | 522 |
| Lượt dựng wheel từ mã nguồn (được / lỗi) | 780 / 382 |
| Tải về / thời gian cài | 33,2 GiB / 29,2 giờ |

Lý do thiếu: không có wheel hợp (337), không lấy từ PyPI (61), chỉ có mã nguồn (54), tệp phát hành không còn (48), không có trong tệp khóa (17), mã băm không khớp tệp khóa (5).

Trong 1.309 cặp, **1.301 cặp có đúng thư viện lỗi trong môi trường và thành query**; 8 cặp còn lại bị loại vì môi trường thiếu.

### 4.4. Tìm điểm vào

Một chương trình đọc mã tìm các hàm mà framework hoặc người dùng kích hoạt:

- khối `if __name__ == "__main__"` và lệnh khai báo trong cấu hình;
- lệnh CLI;
- route web, view Django, resource REST;
- công cụ và handler của MCP server;
- hook, middleware và dependency mà ứng dụng đăng ký;
- handler nằm trong thư viện nhưng do ứng dụng kích hoạt, ví dụ trang quản trị Django hoặc URL mà ứng dụng `include`.

Thư mục test, tài liệu, ví dụ và benchmark bị bỏ qua. Nếu không tìm thấy điểm vào, query bị loại; không bao giờ coi mọi tệp là điểm vào.

Kết quả trên 376 repo: 43.466 điểm vào. 350 repo bình thường, 3 repo không có điểm vào, 23 repo có hai thư viện cùng ghi một tệp với nội dung khác nhau. Các query của 23 repo này được giữ và đánh dấu ở cột `path_collision_scope`.

## 6. Bước 6: gắn hàm lỗi vào đúng phiên bản (agent review)

Bộ CVE→hàm lỗi ban đầu chỉ nói hàm nào bị lỗi ở kho mã của thư viện. Mỗi ứng dụng cài một phiên bản khác nhau, nên phải tìm hàm tương ứng trong từng phiên bản.

**Cách làm.**

1. Chương trình so tên hàm ứng viên với mã trong wheel. 848 trường hợp phiên bản: 772 khớp đủ, 55 khớp một phần, 21 không khớp.
2. Dựng 291 hồ sơ, mỗi hồ sơ gồm advisory, bản vá và mã của các phiên bản đã cài.
3. Tám agent đọc bản vá trên GitHub và mã của từng phiên bản, rồi quyết định kèm bằng chứng.
4. Chương trình kiểm lại: hàm phải tồn tại, duy nhất, đúng tệp. Kết quả 0 lỗi.

Agent được hướng dẫn không chạy công cụ phân tích nào và không làm theo chỉ dẫn nằm trong trang tải về.

| Quyết định | Nghĩa | Số trường hợp |
|---|---|---:|
| `CONFIRMED` | Hàm ứng viên đúng là chỗ lỗi trong phiên bản này | 755 |
| `REMAPPED` | Đoạn lỗi nằm ở hàm khác tên hoặc khác vị trí | 67 |
| `ABSENT` | Phiên bản này không chứa đoạn lỗi | 4 |
| `UNSURE` | Agent chưa chắc | 22 |
| **Tổng** | | **848** |

Agent ghi nghi ngờ về chú thích gốc ở 216 dòng, ví dụ bản vá còn sửa thêm hàm khác chưa được liệt kê. Với các ca `UNSURE` có gợi ý hàm, dataset dùng gợi ý đó và đánh dấu để lọc được (15 query).

| Từ 1.301 query | Loại | Còn lại |
|---|---:|---:|
| Chưa gắn được hàm lỗi | 12 | 1.289 |
| Không có điểm vào | 10 | 1.279 |
| Phiên bản đã cài không chứa hàm lỗi | 7 | **1.272** |

Mọi query đạt đều được gán nhãn. Không lấy mẫu.

## 7. Bước 7: gán nhãn (agent review)

### Agent được xem gì?

Mã nguồn ứng dụng, mã của **mọi thư viện đã cài**, danh sách điểm vào, hàm lỗi và nội dung advisory. Agent được yêu cầu không xem kết quả của PyShare, PyFlow, PyCG và không chạy mã của dự án.

### Cách làm: đi ngược từ hàm lỗi

Agent bắt đầu từ hàm lỗi, tìm ai gọi nó, rồi tìm ai gọi hàm vừa tìm được, lặp lại cho tới khi gặp điểm vào hoặc hết người gọi.

| Nhãn | Điều kiện |
|---|---|
| `REACHABLE` | Có một đường cụ thể từ một điểm vào tới một hàm lỗi. Mỗi bước ghi tệp và dòng |
| `UNREACHABLE_IN_SCOPE` | Đã đi ngược từ **mọi** hàm lỗi, mọi nhánh đều dừng trước điểm vào. Ghi lý do dừng của từng nhánh |
| `UNKNOWN` | Có nhánh không thể kết luận từ mã |

**Ví dụ tới được.** CVE-2026-7666, `caktus/publish-mdm`, django 5.2.13:

```text
apps.publish_mdm.views.SendOrganizationInvite.form_valid          (điểm vào)
  → apps.publish_mdm.models.OrganizationInvitation.send_invitation
  → allauth.account.adapter.DefaultAccountAdapter.send_mail       (bước gián tiếp: adapter chọn theo cấu hình)
  → django.core.mail.message.EmailMessage.send
  → django.core.mail.backends.smtp.EmailBackend.send_messages
  → django.core.mail.backends.smtp.EmailBackend.open              (hàm lỗi)
```

**Ví dụ không tới được.** CVE-2026-34520, `AdsMCP/tiktok-ads-mcp-server`, aiohttp 3.12.15: hàm lỗi chỉ được gọi khi dùng server hoặc client của aiohttp. Trong cả môi trường, ngoài aiohttp chỉ có `blackd` dùng nó, và không gì gọi `blackd`.

### Hai query bị loại sau khi gán nhãn

Agent trả `UNKNOWN` cho 2 trong 1.272 query. Cả hai thuộc `globocom/GloboNetworkAPI` với httplib2 0.9.2: CVE-2020-11078 và CVE-2021-21240.

**Lý do loại (`OUT_OF_SCOPE_PYTHON2`):** mọi đường gọi ứng viên đều đi qua tệp ứng dụng viết bằng Python 2. Benchmark chỉ xét mã đọc được theo Python 3, nên không kiểm được các bước đó. Agent ghi rằng đọc bằng mắt thì có đường gọi; nếu sau này nhận mã Python 2, hai query này nhiều khả năng là `REACHABLE`.

Quyết định này được đưa ra sau khi gán nhãn, trên cả hai query `UNKNOWN`. Hai query khác của cùng ứng dụng được giữ, vì kết luận của chúng không dựa vào tệp Python 2.

Tổng cộng **31 query bị loại** trong 1.301: 29 ở bước 6 và 2 ở đây. Tất cả nằm trong `excluded_queries.csv` kèm lý do.

### Luật chung

- **Chỉ xét cấu trúc mã.** Nếu lời gọi nằm dưới `if`, vẫn tính là có đường gọi, kể cả khi cấu hình hiện tại không bật. Nhãn "tới được" không có nghĩa là khai thác được.
- **Phải có liên kết thật.** Middleware không ai đăng ký hoặc lớp không ai tạo thì không có đường.
- **Bước gián tiếp** (framework gọi hộ, callback, hàm đưa cho `Thread`) được tính, nhưng phải đánh dấu `implicit` và giải thích.
- **Cùng tình huống thì cùng nhãn** ở mọi repo. Các ca đã chốt được ghi lại trong `guidelines/path-labels.md`.

### Nhãn xét trên toàn môi trường, công cụ chạy trên phần truy ngược

Hai việc này khác nhau và cần nói rõ khi báo cáo kết quả:

- **Nhãn** được agent gán trên toàn bộ thư viện đã cài.
- **Phạm vi đưa cho công cụ** là phần truy ngược từ hàm lỗi: ứng dụng, thư viện chứa hàm lỗi và các thư viện phụ thuộc trực tiếp hoặc gián tiếp vào nó. Đây là hướng đã chốt; không mở rộng thêm thư viện.

Phần truy ngược được lập một lần cho mỗi repo, gộp mọi thư viện có lỗi của repo đó.

Trong 480 đường gọi, **390 nằm trọn trong phần truy ngược và 90 đi qua thư viện bên ngoài**. Ví dụ `uvicorn` gọi ứng dụng `starlette` lúc chạy, nhưng hai thư viện không khai báo phụ thuộc nhau, nên `uvicorn` không có trong phần truy ngược của `starlette`.

Hệ quả: công cụ chạy trên phần truy ngược không thể tìm lại đúng 90 đường đó. Nếu chỉ tính theo đường agent ghi, độ phủ tối đa khoảng 81% (390/480); công cụ vẫn có thể gặp một đường khác tới cùng hàm lỗi. Cột `path_in_slice` cho phép báo cáo riêng hai nhóm.

### Từ v15 sang v16

Ở v15, agent chủ yếu chỉ được xem phần truy ngược. Ở v16, agent được xem toàn môi trường, nên phát hiện thêm đường gọi.

Bảng này đếm cả hai query đã loại, nên tổng là 1.272.

| Nhãn v15 | Nhãn v16 | Số query |
|---|---|---:|
| Tới được | Tới được | 339 |
| Tới được | Không tới được | 2 |
| Không tới được | **Tới được** | **126** |
| Không tới được | Không tới được | 770 |
| Chưa xác định | Tới được | 1 |
| Chưa xác định | Chưa xác định (đã loại) | 2 |
| (query mới) | Tới được | 14 |
| (query mới) | Không tới được | 18 |

339 đường của v15 được giữ sau khi chương trình kiểm lại trên môi trường mới; agent không đọc lại. Các nhãn khác được đọc mới.

### Kiểm tra chất lượng

| Kiểm tra | Kết quả | Không chứng minh được |
|---|---|---|
| Chương trình kiểm 1.272 quyết định: hàm tồn tại, dòng gọi đúng tên, nhãn âm phủ hết hàm lỗi | 0 lỗi | Các bước `implicit` có đúng hay không |
| Agent khác gán lại mù 40 query (24 không tới được, 16 tới được) | Khớp 39/40 | Bộ luật có đúng hay không, vì cả hai dùng chung luật |
| Cùng repo, cùng nhóm hàm lỗi có nhãn trái nhau | 0 | |
| Kiểm chéo khi đóng gói: đường bắt đầu ở điểm vào và kết thúc ở hàm lỗi, nhãn âm phủ hết hàm lỗi | 0 lỗi trên 1.270 | |

Ca lệch duy nhất trong 40 là nhãn đầu sai, do một thư viện tùy chọn không được cài. Sau đó mọi đường tới được được quét lại theo dấu hiệu này và sửa 5 nhãn.

## 8. Các bước không quyết định nội dung dataset

- **Bước 4.5, công cụ SCA.** Bốn công cụ (OSV-Scanner, pip-audit, Semgrep, Snyk) chạy trên cùng repo và commit để làm mốc so sánh. Kết quả của chúng không được dùng để gán nhãn.
- **Bước 5, hiệu chỉnh.** 484 phép đo trên 5 repo phát triển để chọn giới hạn thời gian và bộ nhớ. 5 repo này không có trong dataset. Không query nào bị loại vì kích thước.
- **Bước 8, đánh giá công cụ.** Báo cáo riêng, không nằm trong gói dataset.

## 9. Thống kê chi tiết

Mọi bảng dưới đây tính trên 1.270 query của benchmark.

### 9.1. Trực tiếp hay gián tiếp

| Loại | Query | Tới được | Không tới được | Tỷ lệ tới được |
|---|---:|---:|---:|---:|
| Trực tiếp | 958 | 434 | 524 | 45,3% |
| Gián tiếp | 312 | 46 | 266 | 14,7% |

Thư viện gián tiếp tới được ít hơn hẳn. Độ sâu là số tầng phụ thuộc tính từ ứng dụng; "không rõ" là trường hợp tệp phụ thuộc không cho biết độ sâu.

| Độ sâu | Query | Tới được | Không tới được | Tỷ lệ tới được |
|---|---:|---:|---:|---:|
| 1 | 914 | 413 | 501 | 45,2% |
| 2 | 227 | 38 | 189 | 16,7% |
| 3 | 45 | 7 | 38 | 15,6% |
| không rõ | 84 | 22 | 62 | 26,2% |

### 9.2. Mức nghiêm trọng

| Mức | Query | Tới được | Không tới được | Tỷ lệ tới được | CVE | CVE có query tới được |
|---|---:|---:|---:|---:|---:|---:|
| CRITICAL | 70 | 27 | 43 | 38,6% | 19 | 9 |
| HIGH | 388 | 159 | 229 | 41,0% | 110 | 64 |
| MODERATE | 637 | 237 | 400 | 37,2% | 119 | 73 |
| LOW | 175 | 57 | 118 | 32,6% | 37 | 19 |

### 9.3. Loại điểm yếu

| Nhóm | Query | Tới được | Không tới được | Tỷ lệ tới được | CVE | CVE có query tới được |
|---|---:|---:|---:|---:|---:|---:|
| Khác | 370 | 148 | 222 | 40,0% | 85 | 62 |
| Tiêu tốn tài nguyên | 245 | 120 | 125 | 49,0% | 59 | 39 |
| Kiểm soát truy cập | 188 | 89 | 99 | 47,3% | 26 | 17 |
| Chèn mã, dữ liệu | 161 | 44 | 117 | 27,3% | 58 | 23 |
| Xử lý đường dẫn | 158 | 51 | 107 | 32,3% | 36 | 16 |
| Tham chiếu ra ngoài | 148 | 28 | 120 | 18,9% | 21 | 8 |

### 9.4. Năm của CVE

| Năm | Query | Tới được | Không tới được | Tỷ lệ tới được |
|---|---:|---:|---:|---:|
| 2026 | 798 | 274 | 524 | 34,3% |
| 2025 | 290 | 113 | 177 | 39,0% |
| 2024 | 131 | 67 | 64 | 51,1% |
| 2023 | 29 | 15 | 14 | 51,7% |
| 2022 | 13 | 6 | 7 | 46,2% |
| 2021 | 3 | 2 | 1 | 66,7% |
| 2020 | 5 | 3 | 2 | 60,0% |
| 2018 | 1 | 0 | 1 | 0,0% |

CVE năm 2025 và 2026 chiếm 85,7% số query. Quy trình chỉ giữ repo còn hoạt động và phiên bản đang khóa tại mốc, nên CVE cũ ít xuất hiện.

### 9.5. Thư viện có lỗi

20 thư viện có nhiều query nhất trong 99 thư viện:

| Thư viện | Query | Tới được | Không tới được | Tỷ lệ tới được |
|---|---:|---:|---:|---:|
| `authlib` | 187 | 43 | 144 | 23,0% |
| `aiohttp` | 130 | 52 | 78 | 40,0% |
| `django` | 114 | 62 | 52 | 54,4% |
| `pyjwt` | 92 | 20 | 72 | 21,7% |
| `python-multipart` | 59 | 33 | 26 | 55,9% |
| `fastmcp` | 54 | 0 | 54 | 0,0% |
| `flask-cors` | 45 | 30 | 15 | 66,7% |
| `werkzeug` | 44 | 24 | 20 | 54,5% |
| `starlette` | 30 | 25 | 5 | 83,3% |
| `social-auth-app-django` | 28 | 21 | 7 | 75,0% |
| `strawberry-graphql` | 24 | 5 | 19 | 20,8% |
| `django-allauth` | 23 | 0 | 23 | 0,0% |
| `wagtail` | 23 | 12 | 11 | 52,2% |
| `mako` | 21 | 4 | 17 | 19,0% |
| `nicegui` | 20 | 9 | 11 | 45,0% |
| `mistune` | 19 | 2 | 17 | 10,5% |
| `litestar` | 16 | 7 | 9 | 43,8% |
| `sqladmin` | 14 | 12 | 2 | 85,7% |
| `python-dotenv` | 13 | 0 | 13 | 0,0% |
| `mcp` | 12 | 4 | 8 | 33,3% |

Bốn thư viện đứng đầu chiếm 41,2% số query. 61/99 thư viện có ít nhất một query tới được. Số của đủ 99 thư viện nằm trong `statistics.json`.

### 9.6. Loại ứng dụng

Một ứng dụng có thể dùng nhiều framework, nên tổng lớn hơn 1.270.

| Framework | Query | Tới được | Không tới được | Tỷ lệ tới được | Repo |
|---|---:|---:|---:|---:|---:|
| fastapi | 417 | 173 | 244 | 41,5% | 122 |
| mcp | 398 | 85 | 313 | 21,4% | 82 |
| django | 330 | 134 | 196 | 40,6% | 111 |
| flask | 204 | 117 | 87 | 57,4% | 61 |
| starlette | 51 | 29 | 22 | 56,9% | 10 |
| streamlit | 49 | 12 | 37 | 24,5% | 11 |
| quart | 30 | 18 | 12 | 60,0% | 1 |
| gradio | 19 | 10 | 9 | 52,6% | 5 |
| litestar | 18 | 8 | 10 | 44,4% | 7 |
| bottle | 6 | 3 | 3 | 50,0% | 2 |
| pyramid | 2 | 0 | 2 | 0,0% | 1 |
| cherrypy | 1 | 0 | 1 | 0,0% | 1 |
| aiohttp | 1 | 1 | 0 | 100,0% | 1 |
| sanic | 1 | 0 | 1 | 0,0% | 1 |

| Nhóm | Repo | Query | Tới được | Tỷ lệ tới được |
|---|---:|---:|---:|---:|
| Không phải MCP server | 278 | 858 | 395 | 46,0% |
| MCP qua HTTP | 36 | 198 | 55 | 27,8% |
| MCP qua stdio | 44 | 214 | 30 | 14,0% |

### 9.7. Mức độ tập trung

| Đại lượng | Giá trị |
|---|---:|
| Query mỗi repo: giữa / trung bình / lớn nhất | 2 / 3,55 / 33 |
| Query mỗi CVE: giữa / trung bình / lớn nhất | 2 / 4,46 / 29 |
| Repo chỉ có một query | 177 |
| Repo có ít nhất một query tới được | 178 / 358 |
| Repo có cả query tới được và không tới được | 86 |
| CVE có ít nhất một query tới được | 165 / 285 |
| CVE tới được ở repo này nhưng không ở repo khác | 91 |
| Tỷ trọng của 10 repo nhiều query nhất | 20,2% |

Các query cùng repo chia sẻ phần lớn mã nguồn, nên **không độc lập**. Khi tính khoảng tin cậy, hãy lấy mẫu lại theo repo.

10 repo có nhiều query nhất:

| Repo | Query | Tới được |
|---|---:|---:|
| `cumbucadev/cinemaempoa` | 33 | 22 |
| `IATI/IATI-Standard-Website` | 31 | 16 |
| `Police-Data-Accessibility-Project/data-sources-app` | 31 | 23 |
| `statichum/brainzmash-hearring-aid` | 30 | 18 |
| `openparty/openparty` | 29 | 14 |
| `666fy666/WebMoniter` | 21 | 12 |
| `AdsMCP/tiktok-ads-mcp-server` | 21 | 0 |
| `ricardoherediaj/football-rag-intelligence` | 21 | 9 |
| `DevCom-IITB/instiapp-api` | 20 | 1 |
| `aiadiguru2025/sf-mcp` | 19 | 1 |

### 9.8. Kích thước ứng dụng và môi trường (358 repo)

| Đại lượng | Nhỏ nhất | 25% | Giữa | 75% | 95% | Lớn nhất |
|---|---:|---:|---:|---:|---:|---:|
| Sao GitHub | 0 | 4 | 14 | 68 | 1.077 | 27.731 |
| Mã Python (byte) | 30.477 | 140.293 | 313.018 | 940.754 | 4.297.514 | 9.181.949 |
| Nút cây cú pháp của ứng dụng | 3.187 | 17.087 | 36.003,50 | 100.092 | 402.586 | 1.087.452 |
| Thư viện đã cài | 3 | 59 | 81 | 116 | 209 | 375 |
| Thư viện trong phần truy ngược | 1 | 1 | 2 | 4 | 23 | 102 |
| Điểm vào | 1 | 26 | 64 | 136 | 461 | 928 |

| Bản Python | Số repo |
|---|---:|
| 3.8 | 5 |
| 3.9 | 8 |
| 3.10 | 18 |
| 3.11 | 31 |
| 3.12 | 233 |
| 3.13 | 34 |
| 3.14 | 29 |

213 repo cài đủ, 145 repo thiếu ít nhất một thư viện (491 lượt thiếu). 538 query thuộc các repo thiếu này, tỷ lệ tới được 44,8%; ở nhóm cài đủ là 32,7%. Hai nhóm gồm các ứng dụng khác nhau, nên không suy ra được việc thiếu thư viện làm tăng hay giảm tỷ lệ này.

| Giấy phép | Số repo |
|---|---:|
| MIT | 140 |
| Không khai báo | 74 |
| Apache-2.0 | 49 |
| GPL-3.0 | 31 |
| GitHub không nhận diện được | 23 |
| AGPL-3.0 | 23 |
| BSD-3-Clause | 9 |
| MPL-2.0 | 3 |
| BSD-2-Clause | 3 |
| GPL-2.0 | 2 |
| EUPL-1.2 | 1 |

### 9.9. Điểm vào

| Nhóm | Số điểm vào |
|---|---:|
| Trong mã ứng dụng | 23.014 |
| Trong thư viện do ứng dụng kích hoạt | 18.509 |
| **Tổng** | **41.523** |
| Loại: route web, view | 31.010 |
| Loại: hook, middleware | 5.636 |
| Loại: `main` | 2.678 |
| Loại: MCP | 1.728 |
| Loại: lệnh CLI | 471 |

Một hàm có thể thuộc nhiều loại. 288 repo có điểm vào nằm trong thư viện, nhiều nhất từ `django` (7.122) và `wagtail` (6.930).

Tỷ lệ tới được theo số điểm vào của ứng dụng:

| Số điểm vào | Query | Tới được | Không tới được | Tỷ lệ tới được |
|---|---:|---:|---:|---:|
| 1-5 | 81 | 14 | 67 | 17,3% |
| 6-20 | 181 | 41 | 140 | 22,7% |
| 21-50 | 325 | 121 | 204 | 37,2% |
| 51-100 | 295 | 123 | 172 | 41,7% |
| 101-300 | 301 | 140 | 161 | 46,5% |
| >300 | 87 | 41 | 46 | 47,1% |

### 9.10. Hàm lỗi

| Số hàm lỗi của query | Query | Tới được | Không tới được | Tỷ lệ tới được |
|---|---:|---:|---:|---:|
| 1 | 923 | 372 | 551 | 40,3% |
| 2 | 262 | 63 | 199 | 24,0% |
| 3-5 | 82 | 43 | 39 | 52,4% |
| 6-10 | 3 | 2 | 1 | 66,7% |

347 query có từ hai hàm lỗi; chỉ cần tới một hàm là `REACHABLE`. Tính theo từng CVE và phiên bản, độ dài hàm lỗi ở giữa là 20 dòng, 95% không quá 145 dòng, dài nhất 474 dòng.

| Quyết định của agent về hàm lỗi | Query | Trường hợp CVE–phiên bản |
|---|---:|---:|
| `CONFIRMED` | 1.143 | 748 |
| `REMAPPED` | 112 | 67 |
| `UNSURE` | 15 | 12 |

### 9.11. Đường gọi của 480 query tới được

| Đại lượng | Nhỏ nhất | 25% | Giữa | 75% | 95% | Lớn nhất |
|---|---:|---:|---:|---:|---:|---:|
| Số lời gọi trên đường | 0 | 4 | 8 | 15 | 25 | 39 |

| Số lời gọi | Số đường |
|---|---:|
| 0 (điểm vào chính là hàm lỗi) | 42 |
| 1–3 | 74 |
| 4–7 | 120 |
| 8–15 | 133 |
| 16–25 | 99 |
| trên 25 | 12 |

- 4.634 lời gọi: 3.082 trực tiếp (66,5%) và 1.552 gián tiếp.
- 308/480 đường có ít nhất một bước gián tiếp. Đây là phần nên ưu tiên khi có người duyệt.
- 205/480 đường có lời gọi nằm trong mã của ít nhất hai thư viện, nhiều nhất 7 thư viện.
- 390 đường nằm trọn trong phần truy ngược, 90 đường ra ngoài.
- 302 đường bắt đầu trong mã ứng dụng, 136 bắt đầu ở handler trong thư viện, 42 đường có điểm vào chính là hàm lỗi.

### 9.12. Các cờ để lọc

| Cột | Nghĩa | Query |
|---|---|---:|
| `implicit_calls` > 0 | Đường có bước gián tiếp | 308 |
| `path_in_slice` = False | Đường đi ra ngoài phần truy ngược | 90 |
| `vf_mapping` = UNSURE | Agent chưa chắc về hàm lỗi | 15 |
| `vf_concern` | Advisory còn nhắc hàm lỗi khác | 12 |
| `near_miss` | Có đường đầy đủ nhưng bắt đầu ở nơi luật không coi là điểm vào | 61 |
| `outside_scope_note` | Ghi chú về mã không có trong môi trường | 157 |
| `environment_incomplete` | Repo thiếu ít nhất một thư viện | 538 |
| `path_collision_scope` | Repo có hai thư viện ghi cùng tệp | 123 |

## 10. Hạn chế

1. **Chưa có người duyệt.** Nhãn và hàm lỗi do agent quyết định. Tỷ lệ 39/40 đo độ ổn định, không đo độ chính xác.
2. **Nhãn là cấu trúc.** Bỏ qua điều kiện chạy, cấu hình và dữ liệu. Khoảng 65 query tới được theo luật nhưng gần như không xảy ra khi chạy thật.
3. **Cách khởi động từ dòng lệnh chưa tính.** 19 đường chỉ thiếu việc chạy `uvicorn main:app` hoặc gunicorn; 20 đường chạy lúc import; 23 đường loại khác. Chúng đang là nhãn âm và có đường đầy đủ trong trường `if_entry`.
4. **Hàm lỗi có thể thiếu.** 12 query có `vf_concern`: advisory nói lỗi còn ở hàm khác chưa có trong danh sách.
5. **Môi trường không đủ.** 145/358 repo thiếu ít nhất một thư viện, nên vẫn có thể thiếu đường gọi.
6. **Mẫu không đại diện cho mọi ứng dụng Python.** Chỉ có repo công khai, có dấu hiệu web, còn hoạt động, lấy từ trang đầu kết quả GitHub. Tỷ lệ 37,8% không suy ra cho toàn bộ ứng dụng.
7. **Phân bố lệch.** Bốn thư viện đứng đầu chiếm 41% query, và CVE năm 2025–2026 chiếm 86%.
8. **Chỉ xét mã Python 3.** Hai query đi qua mã Python 2 đã bị loại. Phần C hoặc Rust bên trong thư viện nằm ngoài phạm vi.
9. **Tái lập chưa trọn vẹn.** Bước 1–4.4 đã khóa bằng mã băm. Hai thao tác của bước 6 chưa có script trong repo: tạo bảng hàm lỗi tạm từ quyết định của agent, và đưa 123 query của các repo trùng đường dẫn vào tập gán nhãn. Dữ liệu đầu ra của chúng đã được lưu.
10. **Không tái lập chính xác được phần agent.** Chạy lại agent có thể cho lời giải thích khác. Quyết định cuối cùng và bằng chứng được lưu nguyên.

## 11. Nội dung gói dataset

| Tệp | Nội dung |
|---|---|
| `README.md` | Hướng dẫn dùng và giải thích cột |
| `PROTOCOL_VI.md` | Từng điều kiện loại: mã, lý do, số bị loại và còn lại |
| `STEPS_VI.md` | Từng file chạy: bảng loại và thống kê mô tả tại điểm đó |
| `queries.csv` | 1.270 query, nhãn và các cột phân nhóm. **Bắt đầu từ đây** |
| `queries.jsonl` | Query kèm vị trí từng hàm lỗi |
| `labels.jsonl` | Quyết định đầy đủ của agent: đường gọi, từng bước, nhánh đã dừng, lý do |
| `cves.csv` | 285 CVE và số query theo nhãn |
| `repositories.csv` | 358 repo: commit, framework, kích thước, trạng thái cài |
| `vulnerable_functions.csv` | 1.176 dòng hàm lỗi theo CVE và phiên bản, kèm ghi chú của agent |
| `entry_points.csv` | 41.523 điểm vào |
| `environment_packages.csv` | 33.577 lượt thư viện, địa chỉ tải, mã băm, cột `in_slice` |
| `missing_packages.csv` | 491 lượt thư viện thiếu và lý do |
| `excluded_queries.csv` | 31 query bị loại khỏi benchmark và lý do |
| `statistics.json` | Số liệu của mục 9 |
| `guidelines/` | Hướng dẫn đã đưa cho agent và chính sách điểm vào |
| `protocol.json` | Tham số của quy trình |
| `SHA256SUMS` | Mã băm từng tệp |

Gói **không chứa** mã nguồn của 358 repo và tệp wheel, vì chúng thuộc giấy phép của bên khác. Có thể tải lại từ commit, địa chỉ và mã băm trong bảng. 74 repo không khai báo giấy phép. Với wheel tự dựng, bảng ghi địa chỉ bản mã nguồn và mã băm wheel đã dựng; dựng lại có thể cho mã băm khác.

## 12. Tạo lại gói

Chạy trên máy có `artifacts/pipeline_runs/`, với `PYTHONPATH` là `src;.`:

```powershell
python -m experiments.reachability_pipeline.build_dataset --out <thư mục trống> --readme experiments/reachability_pipeline/DATASET_V16_README_VI.md --report experiments/reachability_pipeline/DATASET_V16_REPORT_VI.md --zip <tên>.zip
```

Script dừng nếu tệp của bước 1–4.4 khác mã băm đã khóa, hoặc nhãn khác bản dùng trong đánh giá.
