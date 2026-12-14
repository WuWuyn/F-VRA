# Độ phủ SCA trên toàn bộ 376 repo v15

Chốt lúc 21:55 ngày 13/12/2026 theo giờ Việt Nam. Đã kiểm tra cùng 37.835 lượt package Python–phiên bản trên 376 snapshot. Sau khi chuẩn hóa cách viết phiên bản, còn 37.824 lượt theo repo và 11.037 cặp khác nhau khi gộp giữa các repo. OSV trong bảng dưới đếm theo phiên bản chuẩn hóa. Với ba công cụ còn lại, số lượt được lấy từ các tệp đầu ra của công cụ.

| Công cụ | Repo có kết quả Python từ tệp gốc | Repo có kết quả Python trên đầu vào chung | Lượt thành phần công cụ trả về | Query khớp đúng phiên bản / 1.240 |
|---|---:|---:|---:|---:|
| OSV-Scanner | 371 | 376 | 37.824 | 1.234 |
| pip-audit | 373 | 376 | 37.805 | 1.195 |
| Semgrep Supply Chain | 371 | 376 | 37.835 | 1.222 |
| Snyk Open Source | 222 | 376 | 37.835 | 1.230 |

Trên đầu vào chung, 1.234/1.240 query có đúng package và phiên bản trong danh sách đầu vào. Ít nhất một công cụ báo 1.234 query và cả bốn cùng báo 1.182. Một query khớp khi cảnh báo có đúng repo tại commit đã khóa, distribution, phiên bản và CVE trong benchmark.

## Phạm vi và cách kiểm

1. Dùng biên nhận của lần duyệt đệ quy 376 archive ở các commit v15. Gom các phiên bản Python ghim chính xác trong tệp phụ thuộc và lockfile mà bộ đọc hỗ trợ, kể cả trong thư mục con. Mỗi repo giữ riêng danh sách của mình. Ở ba repo mà bộ đọc trước đây bỏ qua registry mirror, đã xác minh 325 lượt package–phiên bản bằng SHA-256 của tệp phát hành trong lockfile đối chiếu với PyPI. Bộ đọc ghi nhận 1.104 tệp được hỗ trợ và 7.892 lượt khai báo không ghi phiên bản chính xác tại 320 repo. Một khai báo như vậy vẫn được đại diện nếu package có pin ở tệp khác. Các khoảng phiên bản chưa có pin tương ứng nằm ngoài phép đo.
2. Với mỗi repo, xuất danh sách sang CycloneDX cho Snyk và requirements cho ba công cụ còn lại. Tách các phiên bản thay thế của cùng package thành các tệp riêng. Tổng cộng có 526 tệp requirements. Hai biểu diễn giữ cùng tập cặp tên–phiên bản, không suy diễn quan hệ gọi hàm hay cây phụ thuộc giữa các cặp.
3. OSV-Scanner 2.2.3 quét đệ quy đầu vào bằng database offline của đợt trước. pip-audit 2.10.1 đọc từng tệp với các phiên bản đã khóa. Semgrep 1.168.0 quét theo lô thư mục, dùng đường dẫn subproject để quy kết quả về repo, bật dry-run và tắt metrics. Snyk CLI 1.1307.4 chạy `snyk sbom test` riêng cho từng SBOM và gửi thông tin thành phần tới Snyk. Đây là phép đo cảnh báo ở cấp package. Kết quả reachability từ mã ứng dụng cần lượt phân tích mã nguồn riêng.
4. Kiểm mã thoát, đường dẫn, số lượng và SHA-256 của đầu vào. Với OSV và pip-audit, đối chiếu các tên và phiên bản được xuất. Với Semgrep và Snyk, dùng số thành phần mà công cụ trả về rồi kiểm các package có cảnh báo theo đúng đầu vào của repo. Semgrep giải được 526/526 tệp. pip-audit ghi bỏ qua 30 lượt thành phần theo repo. Một repo vẫn có thể có kết quả hữu dụng cho các thành phần còn lại.

Cột tệp gốc giữ kết quả khi mỗi công cụ tự nhận diện đầu vào dự án. Trong báo cáo cũ, Snyk đạt 356 repo sau khi bổ sung requirements xuất từ uv và giới hạn theo wheel đã cài. Phép đo mới dùng danh sách pin của toàn cây dự án, kể cả các phiên bản dùng cho ví dụ hoặc cấu hình khác. Độ phủ repo và độ phủ mọi dependency trong mọi môi trường là hai đại lượng riêng.

[CSV theo 376 repo](../../artifacts/pipeline_runs/sca-coverage-v15/projects.csv) · [Tổng hợp](../../artifacts/pipeline_runs/sca-coverage-v15/summary.json) · [Biên nhận đầu vào](../../artifacts/pipeline_runs/sca-coverage-v15/manifest.json) · [Báo cáo quét tệp gốc](SCA_FOUR_PROJECTS_V15_VI.md)
