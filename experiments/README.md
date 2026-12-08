# Experiments

Runnable experiment entry points.

The [CVE reachability benchmark pipeline](reachability_pipeline/README.md) builds a
new downstream cohort, verifies release evidence, and produces a frozen query workload
for independent review and source-only evaluation.

## Collecting and labeling a new reachability benchmark

Use `pyshare eval freeze-reachability` to join a frozen project cohort to a pinned
advisory export and publish structural reachability labels. The inputs are an
archived capture and, for a labeled release, an independent review log.

### Capture the inputs once

1. Fix the population, cutoff, inclusion criteria, commit selection rule, and
   any sampling algorithm and seed before matching advisories. Archive the
   population and selection record referenced by `cohort_policy`. Record each
   selected project with its repository URL, full commit SHA, Git tree
   fingerprint in `snapshot.source_hash`, and hashed `source_archive`. Record
   failed captures in `capture_failures`.
2. For each project and profile, archive the complete dependency lock, the
   target image by digest, the resolver version, exact Python version, platform,
   and entry-point scope. Capture `pip install --report` from the actual install
   in a clean environment using the hashed lock and archived wheels. Run
   `pip inspect` immediately afterward in that environment. Archive both JSON
   reports. Capture resolved top-level dependencies separately from the lock as
   `direct_dependencies` when available. The freezer takes installed versions
   from the inspection report and checks installer versions, environment
   markers, and release metadata against the installation report. It uses
   the installation report to link installed releases to wheel digests.
   [Pip installation report](https://pip.pypa.io/en/stable/reference/installation-report/)
   [Pip inspection report](https://pip.pypa.io/en/stable/reference/inspect-report/)
3. Write the selected `cve_ids` into the capture and archive the full Git
   revision of the GitHub Advisory Database. From a local checkout, create
   `reviewed.zip` with `git archive --format=zip --output=reviewed.zip <full-sha> advisories/github-reviewed`.
   Record the ZIP and SHA-256 in `advisory_snapshot`. The freezer matches CVE
   aliases or IDs, reads PyPI version evidence, and records withdrawn records,
   missing CVEs and unsupported ranges in `advisory_audit.jsonl`. It checks the
   Git revision embedded in the ZIP comment. [GitHub Advisory Database](https://github.com/github/advisory-database)
   [OSV affected version evaluation](https://ossf.github.io/osv-schema/#evaluation)
4. Add one `vf_bindings` row per CVE and distribution with a `releases` array.
   Each release has `version`, `artifact_sha256`, and `targets` entries with
   `file`, `qualified_name`, and `provenance`. Missing bindings remain visible
   in the exposure cohort. The freezer checks wheel metadata and binds exact
   names in the wheel's Python source. Existing normalized captures can supply
   `advisories` with their original `affected` and `releases` fields.

The capture file has `schema_version` set to `pyshare.reachability-dataset.v1`
and contains `cohort_policy`, `advisory_revision`, `advisory_snapshot`,
`projects`, `cve_ids`, and optionally `vf_bindings`. File references pair a relative `path` with its
`sha256`. Each `projects` row has a `snapshot` and may have `source_archive`,
`environments`, and `capture_failures`. Each environment captures `lockfile`,
`pip_inspect`, `pip_install_report`, `image_digest`, `python_version`, `platform`,
`resolver_version`, `install_profile`, `entry_points`, and optionally
`direct_dependencies`, `wheels`, and `application_prefix`. The prefix selects
the application import root inside the ZIP or tar archive, including any
repository wrapper directory. Set `entry_points` to qualified application
function names under that root. The
[synthetic capture fixture](../tests/unit/test_reachability_dataset.py) shows
the JSON structure and builds an archived input bundle locally.

### Freeze the cohort and adjudicate the labels

Record the hash files once when sealing the inputs and review log. Use those
recorded digests for every replay. Archive the PyShare commit and its Python
and dependency versions with the evidence bundle.

```powershell
$inputSha = (Get-Content capture/inputs.sha256 -Raw).Trim()
pyshare eval freeze-reachability --inputs capture/inputs.json --inputs-sha256 $inputSha --output release-pending

$reviewSha = (Get-Content annotation/reviews.sha256 -Raw).Trim()
pyshare eval freeze-reachability --inputs capture/inputs.json --inputs-sha256 $inputSha --reviews annotation/reviews.json --reviews-sha256 $reviewSha --output release-labeled
```

`queries.jsonl` contains the installed affected pairs, their eligibility
statuses, and exact VF anchors. The query ID uses the project snapshot,
environment, source scope, CVE, and package artifact identity. The scope ID
includes the frozen entry points and archive prefix. `project_audit.jsonl` retains
cohort members whose environments failed. `review_queue.jsonl` contains
eligible queries awaiting annotation and is independent of PyShare predictions.
Replay older captures to publish `source_scopes.jsonl`. The new scope IDs
change query IDs, so review logs remain attached to the dataset they reviewed.

Review `review_queue.jsonl` against the archived source under the recorded
entry-point scope. Archive file and line references for each reviewed call
edge, or a closure inventory and boundary checks for a negative decision. Use
an independent second reviewer on disagreements and preserve the adjudication
in the evidence. The finalized `reviews.json` uses the `dataset_id` from the
pending release and a `reviews` array. Each entry has `query_id`, `decision`,
`reviewer`, `reason`, and an `evidence` file reference relative to the log.

| Decision | Evidence and fields |
| --- | --- |
| `REACHABLE` | A reviewed structural call path whose first name is a frozen entry point and whose last name is the VF named by `target_vf_id`. Set `path` to the ordered list of qualified names. |
| `UNREACHABLE` | A reviewed closed call frontier over the declared entry points and all bound VFs. Set `frontier_complete` to `true` and include every anchor in `covered_vf_ids`. |
| `UNKNOWN` | A reason for uncertainty or incomplete coverage. A query without a finalized review stays `UNKNOWN`, with its pending or blocking reason. |

`manifest.json` records the cohort and release IDs, stage counts, input and
review digests, and hashes of the output files. Replay into a fresh directory.
Identical archived inputs and review evidence under the pinned PyShare runtime
produce byte-identical outputs. A revised review log creates a new release ID
with the same cohort and query IDs. The reviewed labels describe call paths
within the frozen scope. The publication step checks evidence hashes and review
requirements. Reviewers establish the validity of call edges and frontier
coverage.

### Compare source-only backends

Run from this checkout to use its vendored PyFlow adapter. For PyFlow and
PyCG, install the pinned analyzer dependencies in the benchmark environment.
The tested PyCG release is `pycg==0.0.8`. The smoke environment also used
`networkx==3.5`, `graphviz==0.21`, `rstr==3.2.2`, and `typing_inspect==0.9.0`.
Record the dataset manifest hash once when publishing the release. Keep the
exact Python build and dependency versions with the run. Use a new output
directory for each replay.

```powershell
$datasetSha = (Get-Content release-labeled.sha256 -Raw).Trim()
pyshare eval run-reachability --dataset release-labeled --manifest-sha256 $datasetSha --inputs capture/inputs.json --output source-run-a --timeout-s 45 --repeats 3
```

`--backend` and `--query-id` select explicit subsets. The default runs the
frozen cohort through PyShare, PyFlow and PyCG. A smoke test can use one or two
IDs from `queries.jsonl`. The runner validates the dataset and captures, then
stages each scope from its archived source and wheels. Each trial starts a
fresh process. PyShare uses its application worklist and package summaries.
PyFlow and PyCG derive edges from the same source files and check paths from
the frozen application entry points. PyCG receives all staged files as graph
inputs. Unresolved launch behavior and native boundaries can limit coverage.

`results.jsonl` records the graph observations, solver coverage and normalized
decision. A path to an exact VF gives a positive prediction. An absent path,
timeout or backend error retains `UNKNOWN` and its own reason. Reviewed
outcome counts keep abstentions on both positive and negative reference labels.
The summary counts each reviewed query once and records inconsistent repeated
decisions as `UNKNOWN`.
`source_inventory.jsonl` preserves source scope hashes and missing artifacts.
`timings.jsonl` records wall time from process launch through graph construction
and query, with source archive staging outside the timer. The run manifest
pins query order, budgets, runtime and analyzer source hashes. Compare protocol
IDs and `results.jsonl` to verify replay, and report timing variability across
repeats.

## Reproducible evaluation harness

Install the experiment dependencies and use the `pyshare eval` lifecycle. Raw
Docker, JARVIS, and cache calls are kept behind these commands so every run
records the same contracts and event fields.

```powershell
pip install -e ".[dev,experiments]"

# Freeze commits and the accepted CVE/VF dataset.
pyshare eval freeze --output-dir experiments/dataset/current

# Build immutable project images and derive installed package identities.
pyshare eval build-env --dataset experiments/dataset/current
pyshare eval audit --dataset experiments/dataset/current

# Import manual_label from an XLSX sheet or CSV export as pending candidates.
# auto_reachability is retained only as historical output and is never an oracle label.
pyshare eval oracle-import "C:\path\to\project.xlsx - manual_annotation.csv" --dataset experiments/dataset/current
pyshare eval oracle-review experiments/oracle/reviews.jsonl --dataset experiments/dataset/current

# Check Fresh determinism, run R0-R3, ablations, and reports.
pyshare eval determinism --dataset experiments/dataset/current
pyshare eval compare --dataset experiments/dataset/current --seeds 1:30
pyshare eval ablate --dataset experiments/dataset/current
pyshare eval report --dataset experiments/dataset/current
```

`build-env` permits `--project-id` and `--limit` for smoke tests. A partial
build merges its outputs by project; it never silently replaces other project
rows. Analysis containers run with no network, eight CPUs, and 16 GiB memory.

### Dataset and run contracts

The dataset directory contains `projects`, `environments`, `packages`,
`vulnerabilities`, and `queries` Parquet files plus source, environment, and
eligibility audits. Each run contains:

```text
runs/<run-id>/config.yaml
runs/<run-id>/query_results.parquet
runs/<run-id>/artifact_events.parquet
runs/<run-id>/analysis_events.parquet
runs/<run-id>/environment.json
runs/<run-id>/summary.json
```

Research decisions are `REACHABLE`, `UNREACHABLE`, or `UNKNOWN`. Missing
source, native/dynamic boundaries, parse failures, timeouts, VF mismatches, and
exhausted budgets are explicit `UNKNOWN_*` reasons. Oracle accuracy uses only
labels whose `review_status` is `accepted`; Fresh agreement is reported as a
separate same-backend metric.
