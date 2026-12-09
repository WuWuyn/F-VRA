# Kết quả `reachability-v8` (bước 1 → 3c)

Bản sao nhỏ, được git theo dõi, của các đầu ra chính trong workspace `artifacts/pipeline_runs/reachability-v8` (workspace bị `.gitignore` loại vì chứa dữ liệu thô vài GB). Báo cáo phễu: [RUN_REPORT_reachability-v8.md](../../RUN_REPORT_reachability-v8.md).

| File | Nội dung |
|---|---|
| `protocol.json` | Protocol đã khóa của workspace |
| `<stage>/manifest.json` | Manifest có hash của từng stage (cves, cve_sample, search, repos, sbom, lockfiles) |
| `cves/collection-summary.json`, `<stage>/report.json` | Báo cáo của từng stage, nguồn của các con số trong báo cáo phễu |
| `lockfiles/selection.jsonl` | 466 repo qua, theo thứ tự chọn tham lam mà bước 4 sẽ dùng |
| `lockfiles/passing_repositories.jsonl` | 466 repo qua với commit `head_before_cutoff`, file phụ thuộc, framework, `large_environment` (bỏ trường `tree`) |
| `lockfiles/passing_pairs.jsonl` | 1.899 cặp (CVE, repo) qua với phiên bản đang khóa, file, nhãn và VF khớp |

Các file `protocol.json`, `manifest.json`, `report.json`, `collection-summary.json` và `selection.jsonl` được chép nguyên byte từ workspace. Hai file `passing_*` được lọc từ `lockfiles/repo_screening.jsonl` và `lockfiles/pairs.jsonl`: giữ repo có `status` PASS, và cặp PASS nằm trong các repo đó. Để kiểm tra lại từ đầu, chạy lại pipeline theo mục *Current state* trong README của pipeline.
