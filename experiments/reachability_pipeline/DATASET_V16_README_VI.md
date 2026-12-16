# PyShare CVE reachability dataset v16

1.270 query trên 358 ứng dụng Python và 285 CVE. Mỗi query hỏi ứng dụng có đường gọi tới hàm chứa lỗi trong đúng phiên bản thư viện đã cài hay không.

**Nhãn do agent gán và được kiểm bằng chương trình. Chưa có người duyệt từng nhãn** (`label_source = agent`, `human_reviewed = False`).

| Nhãn | Nghĩa | Số query |
|---|---|---:|
| `REACHABLE` | Có ít nhất một đường gọi từ điểm vào tới hàm lỗi | 480 |
| `UNREACHABLE_IN_SCOPE` | Đã xét mọi hàm lỗi, không có đường trong mã của môi trường | 790 |

31 query khác đã bị loại và được ghi lại trong `excluded_queries.csv` kèm lý do. Trong đó có 2 query đi qua mã Python 2 (`OUT_OF_SCOPE_PYTHON2`). Đừng tính chúng vào benchmark.

Nhãn chỉ nói về cấu trúc mã. Nó không cho biết lỗi có khai thác được hay không.

## Bắt đầu

Mở `queries.csv`: mỗi dòng là một query kèm nhãn. Mọi bảng CSV và tệp JSONL dùng mã UTF-8.

```python
import pandas as pd

queries = pd.read_csv("queries.csv", dtype={"repo_id": str})
print(queries.groupby("dependency_type")["label"].value_counts())

# Chỉ các đường nằm trọn trong phần truy ngược từ hàm lỗi
inside = queries[(queries["label"] != "REACHABLE") | (queries["path_in_slice"] == True)]
```

Nối bảng bằng `query_id` (query và nhãn), `repo_id` (repo, điểm vào, thư viện), hoặc `cve_id` + `package` + `artifact_sha256` (hàm lỗi).

## Các cột của `queries.csv`

| Cột | Nghĩa |
|---|---|
| `query_id` | Mã của query |
| `repo`, `repo_id`, `commit_sha` | Ứng dụng và commit đã xét |
| `cve_id`, `package`, `version` | CVE, thư viện có lỗi và phiên bản đã cài |
| `artifact_sha256` | Mã băm tệp phát hành trên PyPI |
| `label` | Nhãn |
| `label_source`, `human_reviewed` | Nguồn của nhãn |
| `dependency_type`, `dependency_depth` | Trực tiếp hay gián tiếp, và số tầng (trống là không rõ) |
| `severity`, `weakness_group`, `cwes` | Mức nghiêm trọng và loại điểm yếu |
| `vf_count`, `entry_points` | Số hàm lỗi và số điểm vào phải xét |
| `target_vf` | Hàm lỗi mà đường gọi tới |
| `path_calls`, `implicit_calls` | Số lời gọi trên đường, và số bước do framework hoặc callback gọi hộ |
| `path_in_slice` | Đường có nằm trọn trong ứng dụng, thư viện có lỗi và các thư viện phụ thuộc vào nó hay không |
| `vf_mapping` | Agent chắc đến đâu về hàm lỗi trong phiên bản này |
| `vf_concern` | Advisory còn nhắc hàm lỗi khác ngoài danh sách |
| `near_miss` | Nhãn âm nhưng có đường đầy đủ bắt đầu ở nơi luật không coi là điểm vào |
| `outside_scope_note` | Agent ghi chú về mã không có trong môi trường |
| `environment_incomplete` | Ứng dụng thiếu ít nhất một thư viện khi cài |
| `path_collision_scope` | Ứng dụng có hai thư viện ghi cùng một tệp với nội dung khác nhau |

Các cột từ `target_vf` đến `path_in_slice` trống khi nhãn không phải `REACHABLE`.

## Các trường của `labels.jsonl`

| Trường | Nghĩa |
|---|---|
| `path` | Chuỗi hàm từ điểm vào tới hàm lỗi |
| `edges` | Từng lời gọi: tệp, dòng, `call` hoặc `implicit`, và giải thích. `app/` là mã ứng dụng, `site/` là thư viện |
| `target_vf_id`, `covered_vf_ids` | Hàm lỗi tới được, hoặc các hàm lỗi đã xét hết |
| `frontier`, `frontier_complete` | Với nhãn âm: từng nhánh dừng ở đâu và vì sao |
| `reason` | Giải thích của agent (tiếng Anh) |
| `if_entry`, `vf_concern`, `outside_scope_note` | Ghi chú thêm, nếu có |
| `carried_from_v15` | Đường của bản v15 được giữ sau khi chương trình kiểm lại |

## Các tệp khác

| Tệp | Nội dung |
|---|---|
| `queries.jsonl` | Vị trí từng hàm lỗi: tệp, dòng, mã băm thân hàm |
| `vulnerable_functions.csv` | Hàm lỗi theo CVE và phiên bản, kèm ghi chú của agent |
| `cves.csv`, `repositories.csv` | Thông tin CVE và ứng dụng |
| `entry_points.csv` | Điểm vào của từng ứng dụng |
| `environment_packages.csv` | Thư viện đã cài; `in_slice` đánh dấu phần truy ngược của ứng dụng |
| `excluded_queries.csv` | Query bị loại: bước loại, mã lý do, và ghi chú của agent nếu đã gán nhãn |
| `missing_packages.csv` | Thư viện không cài được và lý do |
| `statistics.json` | Thống kê |
| `PROTOCOL_VI.md` | Từng điều kiện loại: mã, lý do, số bị loại và còn lại |
| `STEPS_VI.md` | Từng file chạy: bảng loại và thống kê mô tả tại điểm đó |
| `CONSTRUCTION_REPORT_VI.md` | Quy trình xây dựng, thống kê và hạn chế |
| `guidelines/` | Luật gán nhãn, gắn hàm lỗi và tìm điểm vào |
| `protocol.json` | Tham số của quy trình |
| `SHA256SUMS` | Mã băm từng tệp |

## Lưu ý khi dùng

- Các query cùng repo không độc lập. Hãy tính khoảng tin cậy bằng cách lấy mẫu lại theo `repo_id`.
- Nhãn xét trên toàn bộ thư viện đã cài. 90 trong 480 đường đi ra ngoài phần truy ngược, nên hãy báo cáo riêng `path_in_slice` nếu công cụ chỉ chạy trên phần đó.
- Gói không chứa mã nguồn ứng dụng và tệp cài của thư viện. Dùng `commit_sha`, `url` và mã băm để tải lại từ nơi phát hành. Giấy phép của từng ứng dụng nằm trong `repositories.csv`.
- Một số ứng dụng có thể vẫn dùng phiên bản có lỗi. Hãy cân nhắc điều này trước khi công bố rộng rãi.
