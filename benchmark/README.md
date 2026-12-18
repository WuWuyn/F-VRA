# Pipeline A: building the reachability benchmark (v16)

This folder builds the benchmark from frozen public sources: CVEs and their vulnerable functions,
applications from GitHub that pin an affected release, an installed environment per application,
and one labelled reachability query per (application, CVE, vulnerable function). Run each module
from the repository root as `python -m benchmark.<module>`, with the project environment from
[docs/REPRODUCE.md](../docs/REPRODUCE.md).

Every stage writes its output and a hash-linked `manifest.json` into the workspace
`data/benchmark/workspace`. A later stage checks the hashes of what it reads, so a sealed stage
cannot change without the next one stopping. The workspace holds cloned sources, wheels and installs
(about 64 GB) and is not in git. What git keeps of it is the export of every stage in
[data/benchmark/steps](../data/benchmark/steps/README.md), with the source and SHA-256 of each file in
`index.json`, and the released dataset in `data/dataset/pyshare-reachability-v16`.

`protocol-v16.json` holds every setting of the v16 capture: the cutoff (2026-12-01 00:00 UTC), the
seed, the GitHub search and screening rules, the analyzer bounds and the reason for each value. It
differs from `protocol.json`, the template for a new capture, only in `require_clean_source`: v16
records uncommitted changes in the receipt instead of refusing to run.

## Steps

| Step | Module | Command (after `python -m benchmark.`) |
|---|---|---|
| 1. CVEs, advisories and releases | `collection` | `collection --step 1 --work data/benchmark/workspace --protocol benchmark/protocol-v16.json --offline` |
| 2. Freeze the CVE set | `step02_cve_sample` | `step02_cve_sample --work data/benchmark/workspace` |
| 3a. GitHub code search | `step03a_search` | `step03a_search --work data/benchmark/workspace --fetch` |
| 3b. Repository metadata | `step03b_repos` | `step03b_repos --work data/benchmark/workspace --fetch --workers 4` |
| 3b. SBOM screen | `step03b_sbom` | `step03b_sbom --work data/benchmark/workspace --fetch` |
| 3c. Lockfiles at the cutoff | `step03c_lockfiles` | `step03c_lockfiles --work data/benchmark/workspace --fetch --workers 4` |
| 4.1 Application screen | `step04_screen` | `step04_screen --work data/benchmark/workspace --fetch --workers 4` |
| 4.1 Library or application | `step04_library` | `step04_library --work data/benchmark/workspace --agent agent_labels.csv --review review_v9.csv` (labels in `data/benchmark/library_review`) |
| 4.1 Freeze the cohort | `step04_screen` | `step04_screen --work data/benchmark/workspace --freeze` |
| 4.2 Pins | `step04b_pins` | `step04b_pins --work data/benchmark/workspace` |
| 4.3 Install | `step04c_install` | `step04c_install --work data/benchmark/workspace --run` |
| 4.4 Entry points and scopes | `step04_profiles` | `step04_profiles --work data/benchmark/workspace` |
| 5. Calibrate limits | `step05_calibrate` | `step05_calibrate --work <trial workspace> --worker-hours 0.5 --scheduled-slots 1 --memory-mib 16384` |
| 6. Vulnerable functions per release | `step06_vf_map` | `step06_vf_map --work data/benchmark/workspace --out data/benchmark/vf_review --packets` |
| 6. Queries | `step06_queries` | `step06_queries --work data/benchmark/workspace --vf-bindings vf-bindings.jsonl` |
| 7. Path labels | `step07_agent` | `step07_agent --work data/benchmark/workspace --packets --all` |
| Dataset | `build_dataset` | `build_dataset --out <empty folder> --readme benchmark/DATASET_V16_README_VI.md --report benchmark/DATASET_V16_REPORT_VI.md --zip <name>.zip` |
| Export of every stage | `export_outputs` | `export_outputs --out <empty folder>` |
| Step-by-step description | `describe_steps` | `describe_steps --out benchmark/DATASET_V16_STEPS_VI.md` |
| Flow figures | `draw_flow` | `draw_flow --out benchmark/figures` |

Steps 3 to 4.3 need a GitHub token in `.env` (`GITHUB_TOKEN`) when they fetch; without `--fetch`
they replay the responses frozen in the workspace. Step 5 ran on five development repositories
outside the benchmark. The SCA scans of step 4.5 are run from `evaluation/sca_scans/`. Vulnerable
functions (step 6) and path labels (step 7) were decided by an agent following
[vf_review/AGENT.md](vf_review/AGENT.md) and [path_review/AGENT.md](path_review/AGENT.md); no person
has reviewed each label.

## Notes

- [DATASET_V16_PROTOCOL_VI.md](DATASET_V16_PROTOCOL_VI.md): every exclusion rule with its count.
- [DATASET_V16_STEPS_VI.md](DATASET_V16_STEPS_VI.md): each module, what it drops and the data after it (written by `describe_steps`).
- [DATASET_V16_REPORT_VI.md](DATASET_V16_REPORT_VI.md), [DATASET_V16_README_VI.md](DATASET_V16_README_VI.md): the report and README shipped in the dataset.
- [PATH_LABELS_V16_VI.md](PATH_LABELS_V16_VI.md): how the path labels were made.
- [SCA_FOUR_PROJECTS_V15_VI.md](SCA_FOUR_PROJECTS_V15_VI.md), [SCA_COVERAGE_376_V15_VI.md](SCA_COVERAGE_376_V15_VI.md): the SCA scans, run on the same 376 repositories before the v16 labels.
- [protocol/](protocol/): the library codebook and entry-point policy fixed before step 4.
