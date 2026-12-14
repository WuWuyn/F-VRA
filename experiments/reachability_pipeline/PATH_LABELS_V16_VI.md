# Nhãn đường gọi v16, trên toàn bộ môi trường (14/12/2026)

**1.272 query đều đã có nhãn: 480 tới được, 790 không tới được, 2 chưa xác định.** Nhãn do agent gán, **chưa có người duyệt**. VF vẫn là ánh xạ tạm.

Bảng duyệt: `artifacts/pipeline_runs/path-review-v16/path-review-sheet.csv`, kèm `agent-reviews.jsonl`. Từng ca nằm trong `artifacts/pipeline_runs/path-review-v16/queries/<mã>/decision.json`.

| | Tới được | Không tới được | Chưa xác định | Tổng |
|---|---:|---:|---:|---:|
| Direct | 434 | 524 | 2 | 960 |
| Transitive | 46 | 266 | 0 | 312 |
| **Tổng** | **480** | **790** | **2** | **1.272** |

## Môi trường

- Bước 4.3 và 4.4 đã niêm phong trong `artifacts/pipeline_runs/reachability-v16` cho đủ 376 repo: 224 cài đủ, 151 thiếu một phần, 1 không có gì để cài.
- Thiếu 522 package; lý do chính là không có wheel hợp (337), không lấy từ PyPI (61), chỉ có sdist (54) và không còn tệp phát hành (48). 546 query thuộc repo thiếu ít nhất một package.
- 23 repo có hai package cùng ghi một đường dẫn tệp với nội dung khác nhau (`SOURCE_PATH_COLLISION`). 123 query của các repo này vẫn được gán nhãn. Bước 6 chính thức phải quyết định giữ hay loại.
- Workspace này đặt `require_clean_source: false` vì mã nguồn chưa commit; phần khác biệt mã nguồn lưu trong `runner/`.

## Thay đổi so với nhãn v15 (làm trên lát cắt)

| Nhãn v15 | Nhãn v16 | Số query |
|---|---|---:|
| Tới được | Tới được | 339 |
| Tới được | Không tới được | 2 |
| Không tới được | **Tới được** | **126** |
| Không tới được | Không tới được | 770 |
| Chưa xác định | Tới được | 1 |
| Chưa xác định | Chưa xác định | 2 |
| (query mới) | Tới được / không tới được | 14 / 18 |

126 trên 896 nhãn âm v15 (14%) sai vì lát cắt thiếu package trung gian: uvicorn và starlette, `social_core`, celery, SQLAlchemy, litellm, fsspec, requests_html.

339 đường v15 được giữ bằng kiểm tra tự động trên phạm vi mới, agent không đọc lại. Các nhãn khác được agent đọc mới.

## Kiểm tra đã làm

- Mọi quyết định qua bộ kiểm tra: hàm tồn tại, dòng gọi đúng tên hàm được gọi, nhãn âm phủ hết VF. 0 lỗi. Bộ kiểm tra **không** chứng minh được các bước `implicit` (framework gọi hộ).
- Gán lại mù 40 query (24 âm, 16 dương mới) bằng agent khác: khớp 39/40. Cả hai lượt dùng cùng bộ luật, nên con số này đo độ ổn định, không đo độ đúng của luật.
- Ca lệch là nhãn đầu sai: package tuỳ chọn không được cài nên đoạn mã luôn báo lỗi. Quét lại mọi đường tới được theo dấu hiệu này, sửa 5 nhãn (4 gradio, 1 mem0).
- Không có repo nào mang hai nhãn khác nhau cho cùng một nhóm VF.

## Nhãn phụ thuộc cách đọc luật

Các nhãn dưới đây đúng theo luật "chỉ xét cấu trúc, bỏ qua điều kiện", nhưng gần như không xảy ra khi chạy thật. Người duyệt nên quyết theo nhóm. Số đếm lấy bằng cách dò chữ trong đường đi và lý do, một query có thể thuộc nhiều nhóm; tổng khoảng 65 query.

| Nhóm | Số query | Vấn đề |
|---|---:|---|
| Server MCP mặc định chạy stdio, đường đi qua HTTP | 22 | Giá trị `transport` bị bỏ qua |
| Route `/authorize` của mcp SDK | 14 | Ứng dụng không cấu hình xác thực |
| fastmcp có bảng provider theo tên | 9 | Không có thiết lập nào chọn provider |
| `pandas.read_csv` → fsspec → aiohttp | 9 | Đường dẫn thật là tệp cục bộ |
| FastAPI đọc form | 7 | Không route nào khai báo form |
| `run_simple` của werkzeug | 5 | Tuỳ chọn debugger, tệp tĩnh không bật |
| Celery chạy task ngay (`task_always_eager`) | 5 | Tuỳ chọn không bật |
| alembic `init` (mako) | 4 | Ứng dụng chỉ gọi lệnh khác |
| pymysql `escape_dict` | 3 | Không thấy tham số kiểu dict |
| litellm chọn provider `vllm` | 2 | Cấu hình mặc định dùng provider khác |
| dnspython qua DNS-over-HTTPS (h11) | 1 | Cần nameserver dạng `https` |

## Cần quyết định

1. **Cách khởi động.** 19 đường chỉ thiếu việc ứng dụng được bật từ dòng lệnh (`uvicorn main:app`, gunicorn), 20 đường chạy lúc import, 23 đường loại khác (tiến trình con, package tuỳ chọn). Chúng đang là nhãn âm và có đường đầy đủ trong `if_entry` (một query có thể có nhiều đường), nên đổi luật không phải đọc lại.
2. **VF có thể thiếu.** 12 query có `vf_concern`: lỗi nằm cả ở hàm không có trong danh sách VF mà ứng dụng chạy tới. Gồm authlib CVE-2025-68158 (3) và CVE-2026-41425 (2) ở `StarletteIntegration`, fastapi-users CVE-2025-68481 (4) ở handler lồng bên trong, weasyprint CVE-2025-68616, nicegui CVE-2026-21872, mcp CVE-2025-66416 (mỗi CVE 1).
3. **Bộ quét điểm vào còn sót:** phương thức kế thừa gọi trong `__main__` (`AutoWorker.run()` ở `shell-nlp/gpt_server`).
4. **Repo có xung đột đường dẫn:** giữ hay loại 123 query.

Luật gán nhãn, kể cả các ca đã chốt trong đợt này, nằm trong [path_review/AGENT.md](path_review/AGENT.md).
