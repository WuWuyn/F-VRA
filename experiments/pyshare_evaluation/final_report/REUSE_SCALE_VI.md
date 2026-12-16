# Tái sử dụng facts ở quy mô lớn hơn (mức 1 và 2)

Script: `reuse_scale.py` → `data/reuse_scale.json`; hình: `reuse_scale_figure.py` → `figures/reuse/reuse-scale.png`.
Không tải gì mới: dùng lockfile đã đọc khi sàng lọc v16 và các wheel đã có của v15 + v16.

## Mức 1: đường cong tái sử dụng trên 899 ứng dụng

- Nguồn: 1.623 repo sàng lọc của v16. 899 repo có lockfile dùng được (uv.lock, poetry.lock, Pipfile.lock); 724 repo chỉ có requirements/pyproject nên bị loại. Chỉ lấy release runtime: nhóm `main` của poetry, `default` của Pipfile, mọi package của uv.
- Một release = (distribution, version). Khóa theo nội dung chỉ gộp được nhiều hơn, nên đây là **cận dưới** của chia sẻ.
- Mỗi ứng dụng có trung vị **75 release** (P25–P75: 51–102). Tổng 72.739 lượt dùng, 13.367 release khác nhau, 5.773 release dùng bởi ≥ 2 ứng dụng.
- Thêm ứng dụng theo thứ tự ngẫu nhiên, 200 lần:

| Số ứng dụng | Lượt dùng lấy từ store | Giờ trích, dùng chung | Giờ trích, mỗi ứng dụng tự làm | Tiết kiệm |
|---:|---:|---:|---:|---:|
| 100 | 57,7% | 0,52 | 0,90 | 42% |
| 350 | 73,0% | 1,21 | 3,18 | 62% |
| 899 | 81,6% | 2,11 | 8,17 | 74% |

- Thời gian mỗi release: 63,6% lượt dùng có số đo đúng release đó (`facts_seconds.json`), 25,8% lấy trung vị các phiên bản khác đã đo, 10,6% lấy trung vị chung. Phần giờ vì vậy là **ước lượng**; phần tỷ lệ lượt dùng thì là đếm chính xác.

**Vì sao khác con số 22% trước đây:** môi trường được cài trong đánh giá v15 chỉ có trung vị 2 package mỗi ứng dụng, còn môi trường khóa thật có trung vị 75. Chia sẻ tăng theo số package dùng chung, nên số 22% đánh giá thấp mức tái sử dụng trong thực tế.

## Mức 2: khóa theo nội dung có giúp gì hơn khóa theo phiên bản?

- 8.372 wheel của v15 + v16 → 8.229 release của 3.425 distribution (bỏ 143 wheel trùng release khác nền tảng). 1.239 distribution có từ 2 phiên bản.
- Giữa hai phiên bản liền kề, chỉ **321/5.196 import root (6,2%)** có khóa giống hệt. Toàn bộ: 8.785 cặp (release, import root) cho 8.458 khóa khác nhau, tức chỉ gộp thêm **3,7%**.
- Các trường hợp gộp được chủ yếu là mã vendored hoặc root không đổi (ví dụ một số root của setuptools); các gói lớn như django, fastapi, cryptography thì không phiên bản nào trùng.

**Kết luận:** khóa theo nội dung là cách định danh đúng (an toàn khi cùng phiên bản nhưng khác bản build), nhưng gần như không tạo thêm chia sẻ. Không nên nêu nó là đóng góp.

## Hệ quả cho cách viết

- Tái sử dụng **có ý nghĩa** khi tính trên môi trường thật: với 350 ứng dụng, 73% lượt dùng package lấy được từ store và thời gian trích giảm khoảng 62%. Có thể đưa vào như một kết quả phụ của RQ2 (chi phí).
- Đây là đặc tính kỹ thuật đi kèm, không phải đóng góp chính. Đóng góp chính vẫn là: chỉ dùng lại facts trước khi giải, còn mọi lời gọi được giải khi liên kết trong ngữ cảnh ứng dụng.
- Giới hạn cần nêu: (1) 899 repo là mẫu đã sàng lọc theo CVE và theo việc có lockfile, không phải mẫu ngẫu nhiên của hệ sinh thái; (2) phần giờ có 36% lượt dùng là ước lượng; (3) facts chỉ được trích thật cho release có trong v15/v16, chưa trích cho toàn bộ 13.367 release (đó là mức 3).

Đoạn văn mẫu (tiếng Anh):

> Facts are keyed by the content of an import root, so an application reads the facts of every release another application already used. Over the runtime lock files of 899 screened repositories (median 75 locked releases each), 73.0% of release references are served from the store after 350 applications and 81.6% after all 899; estimated extraction time falls from 8.2 to 2.1 hours (Fig. X). Keying by content rather than by version adds little: only 6.2% of import roots are unchanged between adjacent versions of the same distribution.
