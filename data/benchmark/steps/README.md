# Outputs of every pipeline step, `reachability-v16`

Made by `python -m benchmark.export_outputs`. The source and SHA-256 of every file are in `index.json`.

Steps 1 to 4.4 come from the sealed workspace; steps 6 and 7 from data/benchmark/vf_labels and path_labels. Step 4.5 (SCA scans) ran once on the 376 repositories of the cohort; step 5 is the trial on five development repositories. The evaluation results are in data/evaluation, not here.

Not exported: raw data (wheels, repository sources, API responses) and each GitHub search result; they stay in the workspace.

| File | Rows | Content |
|---|---:|---|
| [01_cves/manifest.json](01_cves/manifest.json) |  | Sealed manifest with the hashes of the original outputs |
| [01_cves/collection-summary.json](01_cves/collection-summary.json) |  | Summary counts of the step |
| [01_cves/cve_package_scope.csv](01_cves/cve_package_scope.csv) | 1,629 | CVE-package pairs and advisory status |
| [01_cves/vf_candidates.csv](01_cves/vf_candidates.csv) | 2,704 | Candidate vulnerable functions from the seed |
| [01_cves/affected_versions.csv](01_cves/affected_versions.csv) | 1,510 | Affected releases, grouped by CVE-package pair |
| [02_cve_sample/manifest.json](02_cve_sample/manifest.json) |  | Sealed manifest with the hashes of the original outputs |
| [02_cve_sample/report.json](02_cve_sample/report.json) |  | Summary counts of the step |
| [02_cve_sample/frame.csv](02_cve_sample/frame.csv) | 1,629 | Every CVE-package pair and why it was kept or dropped |
| [02_cve_sample/weakness.csv](02_cve_sample/weakness.csv) | 1,503 | CWE groups and severity |
| [02_cve_sample/package_types.csv](02_cve_sample/package_types.csv) | 366 | Package types |
| [03a_search/manifest.json](03a_search/manifest.json) |  | Sealed manifest with the hashes of the original outputs |
| [03a_search/report.json](03a_search/report.json) |  | Summary counts of the step |
| [03a_search/queries.csv](03a_search/queries.csv) | 2,525 | GitHub searches by package and file type |
| [03b_repos/manifest.json](03b_repos/manifest.json) |  | Sealed manifest with the hashes of the original outputs |
| [03b_repos/report.json](03b_repos/report.json) |  | Summary counts of the step |
| [03b_repos/repositories.csv](03b_repos/repositories.csv) | 62,749 | Every repository and why it was kept or dropped |
| [03b_sbom/manifest.json](03b_sbom/manifest.json) |  | Sealed manifest with the hashes of the original outputs |
| [03b_sbom/report.json](03b_sbom/report.json) |  | Summary counts of the step |
| [03b_sbom/screening.csv](03b_sbom/screening.csv) | 3,546 | SBOM screen per repository |
| [03b_sbom/matches.csv](03b_sbom/matches.csv) | 25,216 | SBOM matches per CVE and repository |
| [03c_lockfiles/manifest.json](03c_lockfiles/manifest.json) |  | Sealed manifest with the hashes of the original outputs |
| [03c_lockfiles/report.json](03c_lockfiles/report.json) |  | Summary counts of the step |
| [03c_lockfiles/repo_screening.csv](03c_lockfiles/repo_screening.csv) | 1,623 | Lockfile check per repository |
| [03c_lockfiles/pairs.csv](03c_lockfiles/pairs.csv) | 15,573 | CVE-repository pairs and why each was kept or dropped |
| [03c_lockfiles/selection.csv](03c_lockfiles/selection.csv) | 466 | Accepted repositories, in selection order |
| [04.1a_screen/manifest.json](04.1a_screen/manifest.json) |  | Sealed manifest with the hashes of the original outputs |
| [04.1a_screen/report.json](04.1a_screen/report.json) |  | Summary counts of the step |
| [04.1a_screen/repo_screening.csv](04.1a_screen/repo_screening.csv) | 466 | Source screen |
| [04.1b_library/manifest.json](04.1b_library/manifest.json) |  | Sealed manifest with the hashes of the original outputs (input label file not included) |
| [04.1b_library/report.json](04.1b_library/report.json) |  | Summary counts of the step |
| [04.1b_library/labels.csv](04.1b_library/labels.csv) | 76 | Library or application labels |
| [04.1c_cohort/manifest.json](04.1c_cohort/manifest.json) |  | Sealed manifest with the hashes of the original outputs |
| [04.1c_cohort/report.json](04.1c_cohort/report.json) |  | Summary counts of the step |
| [04.1c_cohort/projects.csv](04.1c_cohort/projects.csv) | 376 | Repositories of the cohort |
| [04.1c_cohort/pairs.csv](04.1c_cohort/pairs.csv) | 1,368 | CVE-repository pairs of the cohort |
| [04.2_pins/manifest.json](04.2_pins/manifest.json) |  | Sealed manifest with the hashes of the original outputs |
| [04.2_pins/report.json](04.2_pins/report.json) |  | Summary counts of the step |
| [04.2_pins/projects.csv](04.2_pins/projects.csv) | 376 | Pin source, Python and package count per repository |
| [04.2_pins/pair_checks.csv](04.2_pins/pair_checks.csv) | 1,368 | CVE-repository pairs after the environment check |
| [04.3_install/manifest.json](04.3_install/manifest.json) |  | Sealed manifest with the hashes of the original outputs |
| [04.3_install/report.json](04.3_install/report.json) |  | Summary counts of the step |
| [04.3_install/projects.csv](04.3_install/projects.csv) | 376 | Install outcome and cost per repository |
| [04.3_install/pair_checks.csv](04.3_install/pair_checks.csv) | 1,368 | Whether the vulnerable package is installed |
| [04.3_install/missing_packages.csv](04.3_install/missing_packages.csv) | 522 | Missing packages and why |
| [04.4_profiles/manifest.json](04.4_profiles/manifest.json) |  | Sealed manifest with the hashes of the original outputs |
| [04.4_profiles/report.json](04.4_profiles/report.json) |  | Summary counts of the step |
| [04.4_profiles/projects.csv](04.4_profiles/projects.csv) | 376 | Scope status per repository |
| [04.4_profiles/packages.csv](04.4_profiles/packages.csv) | 35,140 | Packages of each environment |
| [04.4_profiles/entry_points.csv](04.4_profiles/entry_points.csv) | 43,466 | Entry points per repository |
| [04.5_sca/four_tools_projects.csv](04.5_sca/four_tools_projects.csv) | 376 | Four SCA tools per repository (376 repositories) |
| [04.5_sca/four_tools_summary.json](04.5_sca/four_tools_summary.json) |  | Four SCA tools, summary |
| [04.5_sca/coverage_projects.csv](04.5_sca/coverage_projects.csv) | 376 | Coverage on the same inputs (376 repositories) |
| [04.5_sca/coverage_summary.json](04.5_sca/coverage_summary.json) |  | Coverage, summary |
| [04.5_sca/cve_to_vf_summary.json](04.5_sca/cve_to_vf_summary.json) |  | Which SCA tool matches each query |
| [05_calibration/limits.json](05_calibration/limits.json) |  | Limits of the calibration trial |
| [05_calibration/trials.csv](05_calibration/trials.csv) | 484 | Trial measurements on the development repositories |
| [06_vf/vf_labels.csv](06_vf/vf_labels.csv) | 848 | Vulnerable functions per CVE and installed release |
| [06_vf/vf_bindings.jsonl](06_vf/vf_bindings.jsonl) | 838 | Vulnerable functions used to build the queries |
| [06_queries/queries.csv](06_queries/queries.csv) | 1,301 | Every query and its status (entry_points is a count) |
| [06_queries/sample.csv](06_queries/sample.csv) | 97 | Pilot sample of 97 queries |
| [07_path_labels/path_labels.csv](07_path_labels/path_labels.csv) | 1,272 | Path label of every query |
| [07_path_labels/decisions.jsonl](07_path_labels/decisions.jsonl) | 1,272 | Full decisions: path, every edge, frontier, reason |
