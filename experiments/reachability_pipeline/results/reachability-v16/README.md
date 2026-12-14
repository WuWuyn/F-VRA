# Đầu ra từng bước của pipeline, `reachability-v16`

Tạo bằng `python -m experiments.reachability_pipeline.export_outputs`. Nguồn và SHA-256 của từng file nằm trong `index.json`.

**Nhãn VF và nhãn đường gọi do agent gán, chưa có người duyệt.** Bước 1 đến 4.4 lấy từ workspace đã khóa. Bước 6 và 7 là bản tạm. Bước 4.5 và 8 chạy trên v15, bước 5 là lần thử trên v14, nên không ghép trực tiếp với nhãn v16.

Không xuất: dữ liệu thô (wheel, mã nguồn repo, phản hồi API) và từng kết quả tìm GitHub; chúng vẫn nằm trong workspace.

| File | Số dòng | Nội dung |
|---|---:|---|
| [01_cves/manifest.json](01_cves/manifest.json) |  | Manifest đã khóa, có hash của đầu ra gốc |
| [01_cves/collection-summary.json](01_cves/collection-summary.json) |  | Số liệu tổng hợp của bước |
| [01_cves/cve_package_scope.csv](01_cves/cve_package_scope.csv) | 1.629 | Cặp CVE–package và trạng thái advisory |
| [01_cves/vf_candidates.csv](01_cves/vf_candidates.csv) | 2.704 | Hàm lỗi ứng viên từ seed |
| [01_cves/affected_versions.csv](01_cves/affected_versions.csv) | 1.510 | Phiên bản bị ảnh hưởng, gộp theo cặp CVE–package |
| [02_cve_sample/manifest.json](02_cve_sample/manifest.json) |  | Manifest đã khóa, có hash của đầu ra gốc |
| [02_cve_sample/report.json](02_cve_sample/report.json) |  | Số liệu tổng hợp của bước |
| [02_cve_sample/frame.csv](02_cve_sample/frame.csv) | 1.629 | Mọi cặp CVE–package và lý do giữ hoặc loại |
| [02_cve_sample/weakness.csv](02_cve_sample/weakness.csv) | 1.503 | Nhóm CWE và mức nghiêm trọng |
| [02_cve_sample/package_types.csv](02_cve_sample/package_types.csv) | 366 | Loại package |
| [03a_search/manifest.json](03a_search/manifest.json) |  | Manifest đã khóa, có hash của đầu ra gốc |
| [03a_search/report.json](03a_search/report.json) |  | Số liệu tổng hợp của bước |
| [03a_search/queries.csv](03a_search/queries.csv) | 2.525 | Lượt tìm GitHub theo package và loại tệp |
| [03b_repos/manifest.json](03b_repos/manifest.json) |  | Manifest đã khóa, có hash của đầu ra gốc |
| [03b_repos/report.json](03b_repos/report.json) |  | Số liệu tổng hợp của bước |
| [03b_repos/repositories.csv](03b_repos/repositories.csv) | 62.749 | Mọi repo và lý do giữ hoặc loại |
| [03b_sbom/manifest.json](03b_sbom/manifest.json) |  | Manifest đã khóa, có hash của đầu ra gốc |
| [03b_sbom/report.json](03b_sbom/report.json) |  | Số liệu tổng hợp của bước |
| [03b_sbom/screening.csv](03b_sbom/screening.csv) | 3.546 | Kết quả sàng SBOM theo repo |
| [03b_sbom/matches.csv](03b_sbom/matches.csv) | 25.216 | Kết quả khớp SBOM theo CVE và repo |
| [03c_lockfiles/manifest.json](03c_lockfiles/manifest.json) |  | Manifest đã khóa, có hash của đầu ra gốc |
| [03c_lockfiles/report.json](03c_lockfiles/report.json) |  | Số liệu tổng hợp của bước |
| [03c_lockfiles/repo_screening.csv](03c_lockfiles/repo_screening.csv) | 1.623 | Kết quả kiểm lockfile theo repo |
| [03c_lockfiles/pairs.csv](03c_lockfiles/pairs.csv) | 15.573 | Cặp CVE–repo và lý do giữ hoặc loại |
| [03c_lockfiles/selection.csv](03c_lockfiles/selection.csv) | 466 | Repo đạt, theo thứ tự chọn |
| [04.1a_screen/manifest.json](04.1a_screen/manifest.json) |  | Manifest đã khóa, có hash của đầu ra gốc |
| [04.1a_screen/report.json](04.1a_screen/report.json) |  | Số liệu tổng hợp của bước |
| [04.1a_screen/repo_screening.csv](04.1a_screen/repo_screening.csv) | 466 | Kết quả sàng mã nguồn |
| [04.1b_library/manifest.json](04.1b_library/manifest.json) |  | Manifest đã khóa, có hash của đầu ra gốc |
| [04.1b_library/report.json](04.1b_library/report.json) |  | Số liệu tổng hợp của bước |
| [04.1b_library/labels.csv](04.1b_library/labels.csv) | 76 | Nhãn thư viện hay ứng dụng |
| [04.1c_cohort/manifest.json](04.1c_cohort/manifest.json) |  | Manifest đã khóa, có hash của đầu ra gốc |
| [04.1c_cohort/report.json](04.1c_cohort/report.json) |  | Số liệu tổng hợp của bước |
| [04.1c_cohort/projects.csv](04.1c_cohort/projects.csv) | 376 | Repo trong tập nghiên cứu |
| [04.1c_cohort/pairs.csv](04.1c_cohort/pairs.csv) | 1.368 | Cặp CVE–repo trong tập nghiên cứu |
| [04.2_pins/manifest.json](04.2_pins/manifest.json) |  | Manifest đã khóa, có hash của đầu ra gốc |
| [04.2_pins/report.json](04.2_pins/report.json) |  | Số liệu tổng hợp của bước |
| [04.2_pins/projects.csv](04.2_pins/projects.csv) | 376 | Nguồn pin, Python và số package theo repo |
| [04.2_pins/pair_checks.csv](04.2_pins/pair_checks.csv) | 1.368 | Cặp CVE–repo sau khi xét môi trường |
| [04.3_install/manifest.json](04.3_install/manifest.json) |  | Manifest đã khóa, có hash của đầu ra gốc |
| [04.3_install/report.json](04.3_install/report.json) |  | Số liệu tổng hợp của bước |
| [04.3_install/projects.csv](04.3_install/projects.csv) | 376 | Kết quả cài và chi phí theo repo |
| [04.3_install/pair_checks.csv](04.3_install/pair_checks.csv) | 1.368 | Package lỗi đã cài hay chưa |
| [04.3_install/missing_packages.csv](04.3_install/missing_packages.csv) | 522 | Package cài thiếu và lý do |
| [04.4_profiles/manifest.json](04.4_profiles/manifest.json) |  | Manifest đã khóa, có hash của đầu ra gốc |
| [04.4_profiles/report.json](04.4_profiles/report.json) |  | Số liệu tổng hợp của bước |
| [04.4_profiles/projects.csv](04.4_profiles/projects.csv) | 376 | Trạng thái scope theo repo |
| [04.4_profiles/packages.csv](04.4_profiles/packages.csv) | 35.140 | Package trong từng môi trường |
| [04.4_profiles/entry_points.csv](04.4_profiles/entry_points.csv) | 43.466 | Điểm vào theo repo |
| [04.5_sca/four_tools_projects.csv](04.5_sca/four_tools_projects.csv) | 376 | Bốn công cụ SCA theo repo (v15) |
| [04.5_sca/four_tools_summary.json](04.5_sca/four_tools_summary.json) |  | Tổng hợp bốn công cụ (v15) |
| [04.5_sca/coverage_projects.csv](04.5_sca/coverage_projects.csv) | 376 | Độ phủ trên cùng đầu vào (v15) |
| [04.5_sca/coverage_summary.json](04.5_sca/coverage_summary.json) |  | Tổng hợp độ phủ (v15) |
| [04.5_sca/cve_to_vf_summary.json](04.5_sca/cve_to_vf_summary.json) |  | Công cụ SCA khớp được query nào (v15) |
| [05_calibration/limits.json](05_calibration/limits.json) |  | Giới hạn của lần chạy thử (v14) |
| [05_calibration/trials.csv](05_calibration/trials.csv) | 484 | Phép đo thử trên repo phát triển (v14) |
| [06_vf/vf_review_sheet.csv](06_vf/vf_review_sheet.csv) | 848 | Quyết định VF của agent, chưa có người duyệt |
| [06_vf/vf_bindings_provisional.jsonl](06_vf/vf_bindings_provisional.jsonl) | 838 | Binding VF tạm đã dùng để tạo query |
| [06_queries/queries.csv](06_queries/queries.csv) | 1.301 | Mọi query và trạng thái (cột entry_points là số lượng) |
| [06_queries/sample.csv](06_queries/sample.csv) | 97 | Mẫu 97 query |
| [07_path_labels/path_review_sheet.csv](07_path_labels/path_review_sheet.csv) | 1.272 | Nhãn đường gọi của agent, chưa có người duyệt |
| [07_path_labels/decisions.jsonl](07_path_labels/decisions.jsonl) | 1.272 | Quyết định đầy đủ: đường đi, từng cạnh, frontier, lý do |
| [08_evaluation/query_results.csv](08_evaluation/query_results.csv) | 1.240 | Kết luận của từng công cụ trên từng query (v15) |
| [08_evaluation/run_status.csv](08_evaluation/run_status.csv) | 5.404 | Trạng thái, thời gian, RAM theo công cụ và repo (v15) |
| [08_evaluation/T1_paths.jsonl](08_evaluation/T1_paths.jsonl) | 1.240 | Đường gọi PyShare T1 tìm được (v15) |
| [08_evaluation/report.json](08_evaluation/report.json) |  | Báo cáo đã tính trước khi baseline chạy tiếp (v15) |
| [08_evaluation/tables.md](08_evaluation/tables.md) |  | Bảng đã tính trước khi baseline chạy tiếp (v15) |
