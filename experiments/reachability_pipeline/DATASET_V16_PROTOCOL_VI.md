# Protocol xây dựng dataset v16: điều kiện giữ, loại và lý do

Bản này mô tả đúng quy trình đã tạo ra benchmark **1.270 query**. Các con số được đếm lại từ dữ liệu đã khóa của workspace `reachability-v16` ngày 14/12/2026.

**Nhãn do agent review. Chưa có người duyệt từng nhãn.**

## 1. Quy ước

| Mục | Giá trị |
|---|---|
| Mốc quan sát | 00:00 UTC ngày 01/12/2026. CVE, advisory, bản phát hành và commit đều lấy theo mốc này |
| Đơn vị ở bước 1–2 | Cặp CVE–thư viện |
| Đơn vị ở bước 3a–3b | Repo GitHub |
| Đơn vị ở bước 3c–4 | Cặp CVE–repo |
| Đơn vị ở bước 6–7 | Query: CVE × ứng dụng × phiên bản thư viện đã cài |
| Thứ tự áp dụng | Từ trên xuống trong mỗi bảng. Một mục bị loại được tính ở **điều kiện đầu tiên** nó vi phạm |
| Nguồn ngẫu nhiên | Thứ hạng băm với chuỗi cố định `pyshare-reachability-v1` |

**Nguyên tắc loại.** Chỉ loại khi câu hỏi không thể trả lời được, hoặc khi đối tượng nằm ngoài phạm vi nghiên cứu. Ứng dụng lớn, cài thiếu thư viện phụ, hoặc công cụ chạy quá giờ **không** phải lý do loại; chúng được giữ và gắn cờ.

## 2. Phễu tổng

| Sau bước | Cặp hoặc query | Repo | CVE | Thư viện có lỗi |
|---|---:|---:|---:|---:|
| 1. Thu thập CVE | 1.627 cặp CVE–thư viện | | 1.627 | 374 |
| 2. Khóa danh mục CVE | 1.503 cặp CVE–thư viện | | 1.503 | 366 |
| 3a. Tìm trên GitHub | | 62.749 | 1.495 | 359 |
| 3b. Lọc thông tin repo | | 3.546 | 1.363 | 312 |
| 3b. Lọc danh sách thành phần | 15.573 cặp CVE–repo | 1.623 | 1.204 | 276 |
| 3c. Kiểm tại commit trước mốc | 1.899 | 466 | 345 | 111 |
| 4.1. Giữ ứng dụng, tách tập phát triển | 1.363 | 371 | 315 | 105 |
| 4.2. Xác định phiên bản được cài | 1.309 | 362 | 297 | 103 |
| 4.3. Cài môi trường | 1.301 | 362 | 291 | 101 |
| 6. Gắn hàm lỗi, kiểm điểm vào | 1.272 | 358 | 287 | 100 |
| 7. Gán nhãn | **1.270** | **358** | **285** | **99** |

Ở bước 3a và 3b, cột CVE là số CVE của những thư viện còn ít nhất một repo nhắc tới. Phiên bản có lỗi chưa được kiểm ở đó.

## 3. Bước 1: thu thập CVE

**Đầu vào:** bộ dữ liệu CVE-to-VF, 1.697 nhóm (seed gốc có 1.699 dòng; 2 dòng không có hàm lỗi (`CVE-2015-0219::django`, `CVE-2023-46125::ethyca-fides`) bị bỏ). **Đơn vị:** dòng.

| Mã | Bị loại khi | Vì sao loại | Loại | Còn lại |
|---|---|---|---:|---:|
| | Đầu vào | | | 1.697 |
| `SEED_CVE_UNRESOLVED` | Dòng chỉ có mã GHSA (51) hoặc PYSEC (9), không quy được về mã CVE | Không có định danh chung để đối chiếu các nguồn | 60 | 1.637 |
| `CVE_PUBLICATION_UNVERIFIED` | Bản ghi CVE không ở trạng thái công bố, hoặc không có ngày công bố trước mốc | Không chứng minh được CVE đã tồn tại tại mốc | 10 | 1.627 |

Nhật ký ghi 11 dòng gặp lỗi ngày công bố. Một dòng vẫn được giữ nhờ có mã CVE khác hợp lệ.

1.627 dòng này được chuẩn hóa và gộp thành 1.627 cặp CVE–thư viện. Hai số bằng nhau là trùng hợp: có dòng bị gộp và có dòng sinh nhiều cặp.

## 4. Bước 2: khóa danh mục CVE

**Đơn vị:** cặp CVE–thư viện.

| Mã | Bị loại khi | Vì sao loại | Loại | Còn lại |
|---|---|---|---:|---:|
| | Đầu vào | | | 1.627 |
| `NO_SUPPORTED_CLAIM` | Không có advisory PyPI đã duyệt kèm khoảng phiên bản | Không biết phiên bản nào bị lỗi. Ví dụ CVE-2012-3540 (horizon) | 24 | 1.603 |
| `NO_AFFECTED_FILE` | Không có tệp phát hành nào trên PyPI nằm trong khoảng bị lỗi | Không có mã để phân tích. Ví dụ CVE-2007-0404 (django) | 95 | 1.508 |
| `NO_VF_CANDIDATE` | Không có tên hàm lỗi kèm tham chiếu tới bản vá | Không có đích để tìm đường gọi. Ví dụ CVE-2025-66407 (weblate) | 5 | 1.503 |

**Kết quả:** 1.503 CVE, 366 thư viện. Danh mục được khóa **trước khi** tìm ứng dụng. Giữ toàn bộ, không lấy mẫu.

## 5. Bước 3a: tìm repo trên GitHub

**Cách tìm:** mỗi thư viện được tìm trong 5 loại tệp: `requirements*.txt`, `pyproject.toml`, `poetry.lock`, `uv.lock`, `Pipfile.lock`. Mỗi lượt lấy trang đầu, tối đa 100 kết quả. Tổng 2.525 lượt, đều thành công.

**Đơn vị:** kết quả tìm.

| Mã | Bị loại khi | Vì sao loại | Loại | Còn lại |
|---|---|---|---:|---:|
| | GitHub trả về | | | 118.074 |
| Tên tệp hoặc trùng | Tên tệp không đúng mẫu (ví dụ `poetry.lock.bak`), hoặc cùng một tệp xuất hiện lại | Không phải tệp phụ thuộc đang dùng, hoặc đã đếm rồi | 9.917 | 108.157 |
| Repo của chính thư viện | Repo là nơi phát triển thư viện có lỗi | Cần ứng dụng dùng thư viện, không phải bản thân thư viện | 633 | 107.524 |

107.524 kết quả này thuộc **62.749 repo**. 103 repo bị bỏ vì chỉ xuất hiện với tư cách repo của chính thư viện.

Giới hạn: 997 lượt tìm còn kết quả ở trang sau chưa thu. Bảy thư viện không còn repo nào: 3 không có kết quả, 4 chỉ ra repo của chính nó.

## 6. Bước 3b: lọc repo

### 6.1. Lọc theo thông tin repo

**Đơn vị:** repo.

| Mã | Bị loại khi | Vì sao loại | Loại | Còn lại |
|---|---|---|---:|---:|
| | Đầu vào | | | 62.749 |
| `NO_METADATA` | GitHub không trả thông tin | Không kiểm được điều kiện nào | 7 | 62.742 |
| `NO_DESCRIPTION` | Không có mô tả | Không có căn cứ ban đầu để biết repo làm gì | 17.021 | 45.721 |
| `NOT_SOURCE_REPOSITORY` | Private, fork, mirror hoặc template. Thực tế: 440 template, 1 mirror | Không phải dự án gốc | 441 | 45.280 |
| `ARCHIVED` | Đã lưu trữ | Không còn được duy trì | 1 | 45.279 |
| `CREATED_AFTER_CUTOFF` | Tạo sau mốc | Chưa tồn tại tại mốc | 83 | 45.196 |
| `NO_WEB_TERM` | Mô tả và topic không có từ khóa web (`api`, `server`, `django`, `fastapi`…) | Phạm vi là ứng dụng web, API và MCP | 32.942 | 12.254 |
| `NONAPP_TERM` | Mô tả hoặc topic có từ như `library`, `sdk`, `cli`, `tutorial`, `demo`, `template` | Nhiều khả năng là thư viện, công cụ hoặc bài học | 2.388 | 9.866 |
| `PYTHON_TOO_SMALL` | Mã Python dưới 30.000 byte | Quá nhỏ để là ứng dụng thật | 2.417 | 7.449 |
| `PYTHON_TOO_LARGE` | Mã Python trên 10.000.000 byte | Vượt quy mô phân tích | 232 | 7.217 |
| `PYTHON_SHARE_LOW` | Python dưới 25% mã nguồn | Phần chính viết bằng ngôn ngữ khác | 687 | 6.530 |
| `REPO_TOO_LARGE` | Repo trên 200 MiB | Vượt quy mô tải và lưu | 171 | 6.359 |
| `NO_COMMIT_BEFORE_CUTOFF` | Không có commit trước mốc | Không có bản mã để xét | 2 | 6.357 |
| `TOO_FEW_COMMITS` | Dưới 10 commit trước mốc | Nhiều khả năng là repo thử | 500 | 5.857 |
| `INACTIVE` | Không có commit trong 365 ngày trước mốc | Không còn hoạt động | 2.311 | 3.546 |

Bộ lọc từ khóa có thể loại nhầm. Ví dụ `NO_WEB_TERM` loại `Significant-Gravitas/AutoGPT`. Đổi lại, quy tắc được áp dụng giống nhau cho mọi repo.

### 6.2. Lọc theo danh sách thành phần (SBOM) của GitHub

**Đơn vị:** repo có SBOM. 1.266 repo không có SBOM **không bị loại**; chúng đi thẳng sang bước 3c.

| Mã | Bị loại khi | Vì sao loại | Loại | Còn lại |
|---|---|---|---:|---:|
| | Repo có SBOM (3.546 − 1.266) | | | 2.280 |
| `NO_WEB_FRAMEWORK` | Không có framework web nào trong 15 framework đã liệt kê | Không phải ứng dụng web | 382 | 1.898 |
| `NO_LOCK_MATCH` | Không khóa phiên bản nào bị lỗi | Không có CVE để hỏi | 1.541 | 357 |

**Kết quả:** 357 + 1.266 = **1.623 repo**, sinh ra 15.573 cặp CVE–repo cần kiểm.

## 7. Bước 3c: kiểm tại commit trước mốc

Đọc 3.760 tệp phụ thuộc tại commit cuối cùng trước mốc. Bước này có hai bảng: một theo repo, một theo cặp.

**Đơn vị:** repo.

| Mã | Bị loại khi | Vì sao loại | Loại | Còn lại |
|---|---|---|---:|---:|
| | Đầu vào | | | 1.623 |
| `FILES_UNAVAILABLE` | Không đọc được tệp phụ thuộc | Không có bằng chứng phiên bản | 1 | 1.622 |
| `NO_WEB_FRAMEWORK` | Tệp phụ thuộc không có framework web | Không phải ứng dụng web | 182 | 1.440 |
| `NO_PASSING_PAIR` | Không còn cặp CVE nào đạt ở bảng dưới | Không có câu hỏi nào để hỏi | 974 | 466 |

**Đơn vị:** cặp CVE–repo.

| Mã | Bị loại khi | Vì sao loại | Loại | Còn lại |
|---|---|---|---:|---:|
| | Đầu vào | | | 15.573 |
| `NOT_LOCKED_AT_CUTOFF` | Tại commit đó, repo không khóa phiên bản bị lỗi: 10.925 cặp không khớp phiên bản lỗi nào, 2.425 cặp chỉ khai báo khoảng phiên bản | Không có bằng chứng ứng dụng dùng bản bị lỗi | 13.350 | 2.223 |
| `RELEASE_UNAVAILABLE` | Không đọc được bản phát hành. Gồm djangorestframework 3.12 và waitress 1.1 (2 CVE) | Không có mã để kiểm | 3 | 2.220 |
| `VF_NOT_PYTHON` | Hàm lỗi không phải mã Python: blacksheep, CVE-2026-22779 | Ngoài phạm vi ngôn ngữ | 1 | 2.219 |
| `VF_NOT_IN_VERSION` | Phiên bản đã khóa không có hàm lỗi ứng viên | Không có đích trong phiên bản đó | 305 | 1.914 |
| Repo bị loại | Cặp đạt, nhưng repo vi phạm `NO_WEB_FRAMEWORK` (9 repo) | Repo nằm ngoài phạm vi | 15 | 1.899 |

**Kết quả:** 466 repo, 1.899 cặp, 345 CVE. Giữ toàn bộ.

## 8. Bước 4.1: giữ ứng dụng

Tải mã nguồn tại commit đã chọn và kiểm mã, thay vì chỉ dựa vào mô tả.

| Mã | Bị loại khi | Vì sao loại | Repo loại | Repo còn lại | Cặp loại | Cặp còn lại |
|---|---|---|---:|---:|---:|---:|
| | Đầu vào | | | 466 | | 1.899 |
| `OUT_OF_SCOPE_APP_TYPE` | Không thấy mã dựng ứng dụng web, API hoặc MCP. Mã trong test, tài liệu và ví dụ không tính | Có cài framework nhưng không phải ứng dụng web | 57 | 409 | 325 | 1.574 |
| `OUT_OF_SCOPE_LIBRARY` | Là thư viện, ví dụ `sunscrapers/djoser` | Không có điểm vào của riêng nó; ứng dụng khác mới gọi nó | 32 | 377 | 204 | 1.370 |
| `OUT_OF_SCOPE_APP_TYPE` | Loại khác: `serhiiur/FastAPI-Notes` là bộ ghi chú và đoạn mã mẫu | Không phải một ứng dụng | 1 | 376 | 2 | 1.368 |
| Tập phát triển | 5 repo được tách để thử công cụ | Không dùng cùng dữ liệu để chỉnh và để đánh giá | 5 | 371 | 5 | 1.363 |

**Thư viện hay ứng dụng?** 76 repo có dấu hiệu là thư viện: phát hành trên PyPI hoặc tên kiểu `django-…`. Agent đọc từng repo và ghi bằng chứng: 43 ứng dụng, 32 thư viện, 1 loại khác. Một lượt xác nhận sau đó giữ nguyên cả 76, nhưng người xác nhận nhìn thấy nhãn của agent.

**Tập phát triển** chỉ lấy repo mà khi bỏ ra, mọi CVE vẫn còn trong tập chính.

## 9. Bước 4.2: phiên bản nào được cài?

Tính các thư viện thật sự có hiệu lực trên máy đích Linux x86-64, theo tệp khóa và bản Python của repo. **Đơn vị:** cặp CVE–repo.

| Mã | Bị loại khi | Vì sao loại | Loại | Còn lại |
|---|---|---|---:|---:|
| | Đầu vào | | | 1.363 |
| `VERSION_DIFFERS` | Môi trường dùng phiên bản khác phiên bản bị lỗi đã ghi ở bước 3c | Phiên bản lỗi nằm ở một tệp phụ, không phải tệp quyết định môi trường. Ví dụ `CAVEconnectome/AnnotationEngine`: mako 1.1.6 được ghi, 1.3.11 được dùng | 49 | 1.314 |
| `NOT_ACTIVE` | Thư viện không có trong môi trường đích | Ứng dụng không cài nó trên Linux | 5 | 1.309 |

49 cặp thuộc 10 repo, nhiều nhất là `openparty/openparty` (15) và `MellonNet/mln-backend-emulator` (14). 5 cặp thuộc 3 repo.

Trong 1.309 cặp còn lại, 1.126 có phiên bản lấy thẳng từ tệp khóa. 183 cặp thuộc repo không có tệp khóa đầy đủ; phần còn thiếu được giải theo ngày mốc.

## 10. Bước 4.3: cài môi trường

Cài toàn bộ thư viện trong container Linux, chỉ dùng bản phát hành trước mốc. **Đơn vị:** cặp CVE–repo.

| Mã | Bị loại khi | Vì sao loại | Loại | Còn lại |
|---|---|---|---:|---:|
| | Đầu vào | | | 1.309 |
| `ENV_INCOMPLETE` | Không cài được chính thư viện có lỗi | Không có mã chứa hàm lỗi trong môi trường | 8 | 1.301 |

| Repo | Thư viện | Số CVE | Nguyên nhân |
|---|---|---:|---|
| `Eugeny/tabby-web` | twisted 20.3.0 | 5 | Không có wheel hợp; dựng từ mã nguồn lỗi |
| `thiagopena/djangoSIGE` | lxml 4.2.6 | 2 | Không có wheel hợp; dựng từ mã nguồn lỗi |
| `KoljaB/Linguflex` | llama-cpp-python 0.2.56 | 1 | Chỉ có mã nguồn; dựng lỗi |

**Thiếu thư viện khác không bị loại.** Nếu thư viện có lỗi đã cài được nhưng thiếu thư viện phụ, query được giữ và gắn cờ `environment_incomplete` (538 query trong benchmark).

**Một trường hợp riêng:** `KoljaB/Linguflex`, CVE-2026-26331. Repo ghi yt-dlp 2024.11.4, môi trường có 2024.3.10, và bản này cũng bị lỗi. Query được giữ với phiên bản thật sự đã cài.

## 11. Bước 4.4: tìm điểm vào

Bước này xác định nơi đường gọi được phép bắt đầu. Việc loại được thực hiện ở bước 6.

| Trạng thái của 371 repo chính | Số repo | Xử lý |
|---|---:|---|
| `SCOPE_VERIFIED` | 345 | Giữ |
| `SOURCE_PATH_COLLISION`: hai thư viện ghi cùng một tệp với nội dung khác nhau | 23 | **Giữ**, gắn cờ `path_collision_scope` (123 query) |
| `NO_ENTRY_POINT` | 3 | Loại ở bước 6 |

| Được tính là điểm vào | Không được tính |
|---|---|
| Khối `__main__`, lệnh khai báo trong cấu hình, lệnh CLI | Hàm trong test, tài liệu, ví dụ, benchmark |
| Route web, view Django, resource REST | Mã chỉ chạy lúc import |
| Công cụ và handler MCP | Ứng dụng được bật từ dòng lệnh ngoài mã, như `uvicorn main:app` |
| Hook, middleware, dependency mà ứng dụng đăng ký | Handler của thư viện mà ứng dụng không kích hoạt |
| Handler trong thư viện do ứng dụng kích hoạt, như trang quản trị Django | |

## 12. Bước 6: gắn hàm lỗi và chốt query

Agent đọc bản vá và mã của từng phiên bản để chỉ ra hàm lỗi. Chương trình kiểm lại hàm có tồn tại và duy nhất.

| Quyết định của agent | Nghĩa | Số trường hợp CVE–phiên bản | Xử lý |
|---|---|---:|---|
| `CONFIRMED` | Hàm ứng viên đúng là chỗ lỗi | 755 | Dùng |
| `REMAPPED` | Đoạn lỗi nằm ở hàm khác tên hoặc khác chỗ | 67 | Dùng hàm đã sửa |
| `UNSURE`, có gợi ý hàm | Chưa chắc nhưng có hàm hợp lý nhất | 12 | Dùng, gắn cờ `vf_mapping = UNSURE` (15 query) |
| `UNSURE`, không có hàm | Không gắn được | 10 | Loại query |
| `ABSENT` | Phiên bản không chứa đoạn lỗi | 4 | Loại query |

**Đơn vị:** query.

| Mã | Bị loại khi | Vì sao loại | Loại | Còn lại |
|---|---|---|---:|---:|
| | Đầu vào | | | 1.301 |
| `VF_BINDING_MISSING` | Không gắn được hàm lỗi vào phiên bản đã cài | Không có đích để tìm đường | 12 | 1.289 |
| `NO_ENTRY_POINT` | Ứng dụng không có điểm vào nào theo chính sách | Không có nơi bắt đầu đường gọi | 10 | 1.279 |
| `VF_ABSENT_IN_RELEASE` | Phiên bản đã cài không chứa đoạn mã lỗi | Advisory ghi bị ảnh hưởng, nhưng mã cho thấy không có đoạn lỗi | 7 | 1.272 |

Chi tiết 29 query:

| Mã | CVE và thư viện | Query |
|---|---|---:|
| `VF_BINDING_MISSING` | CVE-2026-34515, aiohttp | 7 |
| `VF_BINDING_MISSING` | CVE-2022-0430, httpie | 3 |
| `VF_BINDING_MISSING` | CVE-2024-22423, yt-dlp | 1 |
| `VF_BINDING_MISSING` | CVE-2024-47164, gradio | 1 |
| `NO_ENTRY_POINT` | `0xsirsaif/frappeapi`: werkzeug (4), python-multipart (2) | 6 |
| `NO_ENTRY_POINT` | `aluiziolira/rate-limit-patterns`: python-multipart | 3 |
| `NO_ENTRY_POINT` | `viventriglia/personal-finance-for-newbies`: curl-cffi | 1 |
| `VF_ABSENT_IN_RELEASE` | CVE-2026-41479, authlib 1.3.x | 4 |
| `VF_ABSENT_IN_RELEASE` | CVE-2024-6221, flask-cors 3.0.10 | 3 |

## 13. Bước 7: gán nhãn và loại sau cùng

Agent đi ngược từ hàm lỗi, tìm người gọi từng bước cho tới khi gặp điểm vào hoặc hết người gọi.

| Nhãn | Điều kiện chấp nhận | Số query |
|---|---|---:|
| `REACHABLE` | Có một đường cụ thể từ điểm vào tới một hàm lỗi. Mỗi bước ghi tệp và dòng | 480 |
| `UNREACHABLE_IN_SCOPE` | Đã xét **mọi** hàm lỗi; mọi nhánh đều dừng trước điểm vào, có ghi lý do | 790 |
| `UNKNOWN` | Không thể kết luận từ mã | 2 |

**Đơn vị:** query.

| Mã | Bị loại khi | Vì sao loại | Loại | Còn lại |
|---|---|---|---:|---:|
| | Đầu vào | | | 1.272 |
| `OUT_OF_SCOPE_PYTHON2` | Mọi đường gọi ứng viên đi qua tệp ứng dụng viết bằng Python 2 | Benchmark chỉ xét mã đọc được theo Python 3, nên không kiểm được các bước đó | 2 | 1.270 |

Hai query này là `globocom/GloboNetworkAPI` với httplib2 0.9.2: CVE-2020-11078 và CVE-2021-21240. Chúng là toàn bộ nhãn `UNKNOWN`. Việc loại được quyết định **sau khi gán nhãn**, và agent ghi rằng đọc bằng mắt thì có đường gọi.

## 14. Tổng hợp: từ 1.899 cặp còn 1.270 query

| Bước | Mã | Loại | Còn lại |
|---|---|---:|---:|
| 3c | Cặp CVE–repo đạt | | 1.899 |
| 4.1 | `OUT_OF_SCOPE_APP_TYPE`, không có mã ứng dụng | 325 | 1.574 |
| 4.1 | `OUT_OF_SCOPE_LIBRARY` | 204 | 1.370 |
| 4.1 | `OUT_OF_SCOPE_APP_TYPE`, loại khác | 2 | 1.368 |
| 4.1 | Tập phát triển | 5 | 1.363 |
| 4.2 | `VERSION_DIFFERS` | 49 | 1.314 |
| 4.2 | `NOT_ACTIVE` | 5 | 1.309 |
| 4.3 | `ENV_INCOMPLETE` | 8 | 1.301 |
| 6 | `VF_BINDING_MISSING` | 12 | 1.289 |
| 6 | `NO_ENTRY_POINT` | 10 | 1.279 |
| 6 | `VF_ABSENT_IN_RELEASE` | 7 | 1.272 |
| 7 | `OUT_OF_SCOPE_PYTHON2` | 2 | 1.270 |

| Nhóm lý do | Số cặp | Tỷ lệ trong 629 cặp bị loại |
|---|---:|---:|
| Không phải ứng dụng trong phạm vi | 531 | 84,4% |
| Phiên bản lỗi không có trong môi trường đích | 62 | 9,9% |
| Không có hàm lỗi hoặc không có điểm vào | 29 | 4,6% |
| Dành cho tập phát triển | 5 | 0,8% |
| Mã Python 2 | 2 | 0,3% |

## 15. Những trường hợp được giữ, chỉ gắn cờ

Các query này **nằm trong benchmark**. Có thể lọc ra khi phân tích độ nhạy.

| Cờ trong `queries.csv` | Trường hợp | Query |
|---|---|---:|
| `environment_incomplete` | Repo thiếu ít nhất một thư viện khác | 538 |
| `outside_scope_note` | Agent ghi chú về mã không có trong môi trường | 157 |
| `path_collision_scope` | Hai thư viện ghi cùng một tệp | 123 |
| `near_miss` | Nhãn âm, nhưng có đường bắt đầu ở nơi luật không coi là điểm vào | 61 |
| `vf_mapping` = `UNSURE` | Agent chưa chắc về hàm lỗi | 15 |
| `vf_concern` | Advisory còn nhắc hàm lỗi khác | 12 |

Không query nào bị loại vì kích thước ứng dụng hoặc vì công cụ phân tích chạy không xong.

## 16. Tra lại từng mục bị loại

| Muốn xem | Tệp |
|---|---|
| 31 query bị loại ở bước 6 và 7 | `excluded_queries.csv` trong gói dataset |
| Cặp CVE–thư viện, bước 1–2 | `results/reachability-v16/02_cve_sample/frame.csv` |
| 62.749 repo và lý do, bước 3b | `results/reachability-v16/03b_repos/repositories.csv` |
| Kết quả lọc SBOM | `results/reachability-v16/03b_sbom/screening.csv` |
| 1.623 repo và 15.573 cặp, bước 3c | `results/reachability-v16/03c_lockfiles/repo_screening.csv` và `pairs.csv` |
| Lọc ứng dụng và thư viện, bước 4.1 | `results/reachability-v16/04.1a_screen/` và `04.1b_library/` |
| Trạng thái từng cặp, bước 4.2 và 4.3 | `results/reachability-v16/04.2_pins/pair_checks.csv` và `04.3_install/pair_checks.csv` |

Các đường dẫn `results/` tính từ thư mục `experiments/reachability_pipeline/` của repo. Chúng không nằm trong gói zip.
