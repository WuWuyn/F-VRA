# Phép đo SCA và chạy thử reachability ngày 13/12/2026

Đã có thêm phép đo quét đệ quy toàn bộ mã nguồn của 376 repo, bao gồm các thư mục con và dependency ngoài Python. [Kết quả SCA toàn dự án và phần giao với inventory](SCA_FULL_PROJECTS_2026-12-13_VI.md)

## SCA trên inventory đã cài

Đã chạy OSV-Scanner 2.2.3 và pip-audit 2.10.1 trên inventory của bước 4.3, workspace `reachability-v15`. Mỗi repo dùng một tệp requirements chứa tên và phiên bản chính xác của tất cả package đã cài trong phạm vi đã chọn. Có 376 inventory, trong đó 368 có package và 8 rỗng. Đã đối chiếu từng dòng đầu ra của cả hai scanner với đầu vào, khớp đủ **6.986 lượt package**. Với 300 repo được cài theo lát cắt dependency, độ phủ SCA cũng giới hạn trong lát cắt ấy. [Danh mục inventory và hash](../../artifacts/pipeline_runs/measurement-v15-20261213/inventory.json)

Đơn vị đếm là một bộ **(repo, distribution, phiên bản, CVE)**. Chỉ tính CVE thuộc tập 1.503 của nghiên cứu và đúng distribution. Các advisory trùng nhau được gộp qua ID, alias và ánh xạ GHSA đã khóa ở bước 1.

| Phạm vi | Repo có package | Lượt package | OSV-Scanner | pip-audit | Cả hai báo | Chỉ OSV báo | Chỉ pip-audit báo |
|---|---:|---:|---:|---:|---:|---:|---:|
| Tập chính | 363/371 | 6.512 | 3.235 | 3.171 | 3.171 | 64 | 0 |
| Tập phát triển | 5/5 | 474 | 159 | 156 | 156 | 3 | 0 |
| Tổng | 368/376 | 6.986 | 3.394 | 3.327 | 3.327 | 67 | 0 |

**Tại sao có 3.235 cảnh báo trên tập chính khi bước 4.3 chỉ có 1.300 cặp cài hoàn tất?** Scanner xét mọi package đã cài trong repo với toàn bộ danh mục CVE nghiên cứu. Bước 4.3 chỉ theo dõi những cặp đã được tuyển vào từ bước 3c, với đúng phiên bản ghi trong cặp. Khi lấy giao trên cùng repo, package, phiên bản và CVE, có kết quả sau.

| Các cặp đã tuyển có trạng thái cài `COMPLETE` | Mẫu số | OSV-Scanner báo | pip-audit báo |
|---|---:|---:|---:|
| Chính | 1.300 | 1.300 (100%) | 1.260 (96,9%) |
| Phát triển | 5 | 5 | 3 |
| Tổng | 1.305 | 1.305 | 1.263 |

Đối chiếu riêng theo đúng phiên bản trong bộ query tạm của bước 6, OSV-Scanner báo **1.240/1.240** và pip-audit báo **1.201/1.240**. Trên **cùng mẫu 97 query**, hai số lần lượt là **97/97** và **94/97**. Đây là mẫu số có thể dùng để so SCA với kết quả reachability nếu giữ nguyên query. Tỷ lệ cảnh báo có thể hạ ưu tiên còn cần nhãn đường gọi đã được duyệt.

Mốc cutoff của mã nguồn và bản phát hành là 01/12. Cơ sở advisory của hai scanner được truy vấn trong đợt đo ngày 13/12. OSV dùng bản tải về của database PyPI, có lưu toàn bộ ZIP và SHA-256. pip-audit dùng dịch vụ PyPI và đã lưu JSON thô theo repo. Dịch vụ này không cung cấp mã phiên bản database trong kết quả. Do đó phép đo phản ánh khả năng phát hiện của hai công cụ ngày quét trên môi trường lịch sử. Việc một công cụ báo phiên bản bị ảnh hưởng chưa xác định được ứng dụng có đường gọi tới hàm liên quan đến CVE hay không. [Bảng tổng hợp](../../artifacts/pipeline_runs/measurement-v15-20261213/sca-summary.json) · [Phiên bản, lệnh chạy và hash đầu ra](../../artifacts/pipeline_runs/measurement-v15-20261213/sca-receipt.json)

## Reachability trên tập phát triển

Đầu vào là 5 repo phát triển trong v15. Tập điểm vào lấy từ preview `c`. Trong 5 cặp, 4 cặp có ánh xạ tạm khớp đúng CVE, distribution, phiên bản và SHA-256 của artifact. Đã xác minh lại vị trí hàm trên wheel trước khi đưa vào phép thử. Cặp thứ năm thiếu ánh xạ cho đúng artifact nên chưa đưa vào chạy. Mỗi công cụ chạy một lần theo chế độ `fresh`, dùng chung mã nguồn và tập điểm vào của từng repo. Lần kiểm tra ban đầu giới hạn **60 giây và 3 GiB mỗi lượt worker**, với chi phí dựng cây mã nguồn được tính bên ngoài giới hạn này. Đây là ngân sách kiểm tra khả năng chạy trên tập phát triển. [Kết quả từng lượt và thông số runtime](../../artifacts/pipeline_runs/measurement-v15-20261213/reachability-dev.json)

| Backend | Số lượt | Hoàn tất | Hết giờ | Lỗi nội bộ | Kết luận trong ngân sách thử |
|---|---:|---:|---:|---:|---|
| PyShare | 4 | 1 | 3 | 0 | Lượt hoàn tất ghi `VF_NOT_IN_GRAPH`. Cả 4 là `UNKNOWN`. |
| PyFlow | 4 | 0 | 4 | 0 | Cả 4 là `UNKNOWN`. |
| PyCG 0.0.8 | 4 | 0 | 0 | 4 | Hai `IndexError` và hai `RecursionError`. Cả 4 là `UNKNOWN`. |

Với một lượt PyCG gặp `IndexError`, traceback chỉ tới mã đọc giá trị mặc định của tham số. Tái hiện được lỗi trên một hàm độc lập khai báo `def add_one(value=0, /)`. Như vậy trong 12 lượt, các công cụ chưa xác nhận được đường gọi nào dưới cấu hình thử. Cả 4 cặp tiếp tục ở trạng thái chưa kết luận. Kết quả này không cung cấp bằng chứng để hạ ưu tiên cảnh báo.

**Phạm vi còn lại.** Mẫu 97 query của tập chính đã được đối chiếu SCA. Mẫu này chưa được chạy reachability trong đợt đo trên. Có thể dùng mẫu làm pilot với VF tạm. Để công bố kết quả chính cần chốt hàm đích và điểm vào, hiệu chỉnh ngân sách trên tập phát triển, rồi đối chiếu kết quả với nhãn tham chiếu đã duyệt.
