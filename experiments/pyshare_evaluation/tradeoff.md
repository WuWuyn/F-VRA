Cùng 1.238 query của 350 repo, chấm bằng nhãn v16 (466 query tới được).

### Chi phí

| Phạm vi | Package mỗi repo, trung vị | Package khác nhau phải dựng | Giờ dựng đồ thị và ghi chú (N, S0–S4) | Giây một repo từ đầu, trung vị | 95% dưới | Giờ chỉ ghi chú (T1) | Giây một repo từ đầu cho T1, trung vị | 95% dưới | Giây nối và truy vấn, trung vị | Tổng phút nối và truy vấn | Repo T1 không chạy xong |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Cài theo phụ thuộc (v15) | 1 | 724 | 3,7 | 18 | 158 | chưa đo | chưa đo | chưa đo | 1,0 | 8,0 | 0 |
| Cài đủ, phân tích theo phụ thuộc | 2 | 1.227 | 6,8 | 14 | 510 | chưa đo | chưa đo | chưa đo | 0,8 | 9,0 | 0 |

Giờ dựng là thời gian cộng dồn của mọi package, không phải thời gian chờ khi chạy song song. "Từ đầu" là một repo khi chưa có package nào dựng sẵn, gồm cả phần nối và truy vấn.

### Độ chính xác

| Cấu hình | Phạm vi | Tìm đúng | Báo sai | Bỏ sót | Precision % | Recall % | F1 % |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| T1 | Cài theo phụ thuộc (v15) | 220 | 9 | 246 | 96,1 | 47,2 | 63,3 |
| T1 | Cài đủ, phân tích theo phụ thuộc | 237 | 15 | 229 | 94,0 | 50,9 | 66,0 |
| N | Cài theo phụ thuộc (v15) | 125 | 3 | 341 | 97,7 | 26,8 | 42,1 |
| N | Cài đủ, phân tích theo phụ thuộc | 126 | 3 | 340 | 97,7 | 27,0 | 42,4 |
| S1 | Cài theo phụ thuộc (v15) | 229 | 36 | 237 | 86,4 | 49,1 | 62,7 |
| S1 | Cài đủ, phân tích theo phụ thuộc | 246 | 42 | 220 | 85,4 | 52,8 | 65,3 |
| S3-5 | Cài theo phụ thuộc (v15) | 243 | 55 | 223 | 81,5 | 52,1 | 63,6 |
| S3-5 | Cài đủ, phân tích theo phụ thuộc | 263 | 61 | 203 | 81,2 | 56,4 | 66,6 |
| T3-3 | Cài theo phụ thuộc (v15) | 236 | 25 | 230 | 90,4 | 50,6 | 64,9 |
| T3-3 | Cài đủ, phân tích theo phụ thuộc | 257 | 31 | 209 | 89,2 | 55,2 | 68,2 |

### T1 đổi gì khi mở rộng phạm vi

| So sánh | Tìm thêm đúng | Mất đúng | Thêm báo sai | Bớt báo sai | Recall đổi, điểm [95%] | F1 đổi, điểm [95%] | Thêm giờ dựng | Phút dựng cho mỗi query tìm thêm | Giờ dựng tính theo |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Cài theo phụ thuộc (v15) → Cài đủ, phân tích theo phụ thuộc | 17 | 0 | 6 | 0 | 3,6 [1,5 tới 6,1] | 2,7 [0,4 tới 5,3] | 3,13 | 11,0 | đồ thị và ghi chú |

### Nhãn phụ thuộc phạm vi cài đặt

| Nhãn khi chỉ cài theo phụ thuộc (v15) | Nhãn khi cài đủ (v16) | Số query |
| --- | --- | ---: |
| Không tới được | Không tới được | 770 |
| Tới được | Tới được | 339 |
| Không tới được | Tới được | 126 |
| Tới được | Không tới được | 2 |
| Chưa rõ | Tới được | 1 |

> Phạm vi toàn bộ chưa chạy xong, nên chưa có trong các bảng trên.
