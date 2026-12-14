# Quét SCA trên toàn bộ cây nguồn của 376 dự án

**Ngày đo 13/12/2026.** Đối tượng là toàn bộ cohort đã khóa ở bước 4.1 của `reachability-v15`, gồm 371 repo chính và 5 repo phát triển. Mỗi repo dùng archive tại commit trước cutoff 01/12/2026. Đã kiểm SHA-256 cả 376 archive với manifest, đọc đệ quy 228.142 tệp thường trong cây nguồn, bao gồm các thư mục con, test, tài liệu và ví dụ. Có 139 mục là liên kết hoặc tệp đặc biệt được bỏ qua khi giải nén. [Danh sách commit](../../artifacts/pipeline_runs/sca-projects-v15-20261213/cohort.json) · [Biên nhận từng archive](../../artifacts/pipeline_runs/sca-projects-v15-20261213/source-receipts.json)

## Kết quả trên toàn dự án

**376/376 dự án có ít nhất một cảnh báo thuộc danh mục nghiên cứu khi gộp hai công cụ.** OSV-Scanner xuất danh sách thành phần cho 373 repo. pip-audit kiểm được ít nhất một pin ở 373 repo. Hai nhóm thiếu kết quả gồm các repo khác nhau. Đây là cohort đã được tuyển theo bằng chứng phụ thuộc vào phiên bản bị ảnh hưởng.

| Phạm vi | OSV toàn dự án, trong 1.503 CVE | pip-audit toàn dự án, trong 1.503 CVE | Cả hai cùng báo |
|---|---:|---:|---:|
| 371 repo chính | 10.149 | 9.755 | 9.557 |
| 5 repo phát triển | 203 | 159 | 159 |
| **Tổng 376 repo** | **10.352** | **9.914** | **9.716** |

Hai công cụ cùng phủ **10.550** bộ repo–distribution–phiên bản–CVE khác nhau khi lấy hợp. OSV nhận diện 509 CVE khác nhau trong danh mục, pip-audit nhận diện 488. [CSV đủ 376 dự án](../../artifacts/pipeline_runs/sca-projects-v15-20261213/projects.csv) · [Số liệu tổng hợp](../../artifacts/pipeline_runs/sca-projects-v15-20261213/summary.json)

### So với quét inventory đã cài

| Công cụ, trên 376 repo | Trên toàn dự án | Trong inventory đã cài | Trùng hai phạm vi | Chỉ toàn dự án | Chỉ inventory |
|---|---:|---:|---:|---:|---:|
| OSV-Scanner | 10.352 | 3.394 | 3.318 | **7.034** | 76 |
| pip-audit | 9.914 | 3.327 | 3.289 | **6.625** | 38 |

Ví dụ, đối với OSV-Scanner, chênh lệch ròng là 6.958, còn số cảnh báo mới thấy khi mở rộng phạm vi là 7.034. Có 76 cảnh báo theo chiều ngược lại. Mỗi dòng so cùng một công cụ và cùng đơn vị đếm.

### Kết quả OSV trên mọi hệ sinh thái, trước khi giới hạn theo CVE nghiên cứu

OSV trả kết quả từ **822 tệp**, gồm **102.982 lượt thành phần** sau khi gộp theo repo và **65.845 lượt cảnh báo** sau khi gộp các alias mà OSV xếp vào cùng nhóm. Một advisory có thể được tính ở nhiều repo hoặc nhiều phiên bản. Số ở cột cảnh báo vì thế có thể lớn hơn số CVE riêng biệt.

| Hệ sinh thái | Repo có thành phần | Lượt thành phần | Lượt cảnh báo OSV |
|---|---:|---:|---:|
| PyPI | 371 | 38.725 | 53.555 |
| npm | 122 | 63.607 | 12.169 |
| crates.io | 3 | 542 | 51 |
| RubyGems | 1 | 56 | 55 |
| Maven | 1 | 10 | 15 |
| Pub | 1 | 40 | 0 |
| Không ghi hệ sinh thái | 1 | 2 | 0 |

Phần đối chiếu Python độc lập đọc thành công 1.104 tệp, thu 11.019 pin khác nhau trước chuẩn hóa phiên bản. Có 29 pin mà dịch vụ PyPI báo không tìm thấy, tương ứng 30 lượt theo repo. Sau chuẩn hóa và gộp trùng, pip-audit có kết quả cho 37.469 lượt repo–package–phiên bản. Bên cạnh các pin còn 7.892 lượt khai báo được bộ đọc nhận diện nhưng không có phiên bản chính xác. Những lượt này có thể đã có pin ở một tệp khác của cùng repo. [Output và hash kiểm tra](../../artifacts/pipeline_runs/sca-projects-v15-20261213/receipt.json)

## Hai phép đo

- **OSV-Scanner 2.2.3** quét đệ quy toàn bộ thư mục dự án với `--no-ignore`. Công cụ tự tìm các tệp phụ thuộc mà phiên bản này hỗ trợ và tra cứu bằng database theo hệ sinh thái. Đặt `--no-resolve` để giữ các phiên bản có bằng chứng trong snapshot. Việc chọn một bản mới từ khoảng phiên bản mở vào ngày quét có thể làm sai mốc lịch sử. Database PyPI có cùng SHA-256 với lần đo inventory. [Lệnh quét](../../artifacts/pipeline_runs/sca-projects-v15-20261213/scan.sh) · [Output OSV theo lô](../../artifacts/pipeline_runs/sca-projects-v15-20261213/osv)
- **pip-audit 2.10.1** đối chiếu độc lập phần Python. Bộ đọc duyệt cây nguồn và trích các pin cụ thể từ requirements, constraints, pyproject và lockfile Python mà nó hỗ trợ, kể cả pin thuộc nhóm phát triển hoặc extra. Nó kiểm nguồn registry cho uv và Poetry. Sau khi gộp các pin trùng, pip-audit tra cứu mỗi cặp tên–phiên bản một lần trên dịch vụ PyPI, rồi kết quả được ghép về từng repo chứa pin đó. Việc trích pin từ lockfile là bước chuẩn bị đầu vào cho pip-audit. [Tệp đã đọc và pin theo repo](../../artifacts/pipeline_runs/sca-projects-v15-20261213/python-inputs.json) · [Output pip-audit](../../artifacts/pipeline_runs/sca-projects-v15-20261213/pip)

## Cách đọc kết quả

Một package có thể được khai báo trong nhiều tệp, hoặc với nhiều phiên bản cho các môi trường khác nhau. Khi đếm thành phần, mỗi tổ hợp **repo, hệ sinh thái, tên và phiên bản** được tính một lần. OSV gộp các advisory mà công cụ xác định là alias của nhau. Với phần so sánh giữa hai công cụ và với lần quét inventory, chỉ so trên 1.503 CVE thuộc tập nghiên cứu và đúng distribution, sau đó gộp theo **repo, distribution, phiên bản và CVE**.

Các dependency của frontend, công cụ phát triển, nền tảng khác và ví dụ có thể xuất hiện trong lần quét toàn dự án. Ngược lại, một phiên bản được giải và cài ở bước 4.3 có thể chỉ xuất hiện dưới dạng một khoảng phiên bản trong mã nguồn. Vì vậy hai tập kết quả có thể đều có cảnh báo riêng. Phép đo reachability vẫn cần đúng artifact đã cài, đúng hàm đích và tập điểm vào của ứng dụng.

## Trạng thái Semgrep Supply Chain và Snyk Open Source

Số liệu cho hai công cụ trên cohort v15 được cập nhật theo biên nhận từng repo trong [báo cáo đối chiếu bốn công cụ](SCA_FOUR_PROJECTS_V15_VI.md).

Ngày 13/12/2026 đã kiểm tra quyền truy cập bằng hai lượt quét trên dữ liệu mẫu. Semgrep 1.168.0 chạy `ci --supply-chain --dry-run`, trả về 3 finding có trường `sca_info` và 0 lỗi trong JSON. Snyk CLI 1.1307.4 xác thực thành công và chạy `snyk test` trên một requirements mẫu, trả JSON với 7 bản ghi cảnh báo. Hai lượt này xác nhận công cụ chạy được. Chưa có kết quả của hai công cụ cho bộ 376 snapshot v15 trong báo cáo này.

| Công cụ | Kết quả lưu sẵn của đợt 34 repo trước |
|---|---|
| Semgrep Supply Chain | 23 repo có cảnh báo, 11 repo được ghi `clean`. Tổng 2.283 finding gồm 362 `reachable`, 1.135 `undetermined` và 786 `unreachable` theo bảng tổng hợp của lần chạy. |
| Snyk Open Source | 30 repo có cảnh báo, 4 repo được ghi `clean`. Tổng 19.445 lượt đường phụ thuộc mà Snyk báo có lỗ hổng. Cùng một advisory có thể xuất hiện qua nhiều chuỗi phụ thuộc. |

Chỉ 1/34 tên repo của mỗi bảng cũ trùng với danh sách v15. Hai đợt có phạm vi và đơn vị đếm khác nhau. Để so với OSV-Scanner và pip-audit cần chạy đúng các commit v15, chuẩn hóa về repo–distribution–phiên bản–CVE và ghi riêng ca chưa quét được. Nhãn reachability của Semgrep cần ghi cùng phương thức xuất kết quả vì runner cũ lấy các số tổng hợp từ đầu ra CLI sau bước gửi kết quả. [Bảng Semgrep 34 repo](../../data/_scans/semgrep_sc_summary.csv) · [Bảng Snyk 34 repo](../../data/_scans/snyk/summary.combined.csv) · [Runner Semgrep cũ](../../tools/run_semgrep_sc.py)
