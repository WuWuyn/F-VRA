# F-VRA: function-level vulnerability reachability for Python applications

This repository holds the code, the data and the results of one study, built on two benchmarks:

- **fvra-reachability-v16**: 358 Python applications that pin a vulnerable release of a PyPI package,
  with one labelled query per (application, CVE, vulnerable function): can an entry point of the
  application call the vulnerable function? On it the study compares the F-VRA linker with call-graph
  tools (PyCG, PyFlow, JARVIS), package summaries and SCA scanners.
- **fvra-cve-vf**: 1,697 CVEs of PyPI packages, each with the functions that hold the flaw and the
  fixing commits. On it the study localizes the vulnerable functions from the advisory, then feeds them
  to the reachability analysis in place of the given ones.

- **RQ1.** What determines the effectiveness of function-level reachability for SCA alerts in Python
  applications?
- **RQ2.** What changes in the reachability verdicts when the vulnerable functions are localized from
  the advisory instead of given?

| | Data | Code | Results |
|---|---|---|---|
| Reachability benchmark | `data/benchmark` | `benchmark/` | `data/dataset/fvra-reachability-v16` |
| CVE-to-VF benchmark | `data/dataset/fvra-cve-vf`, `data/localization/adjudication.json` | `vf-freeze` in `src/fvra/cli/commands/eval.py`, `src/fvra/evaluation/vf_localize.py` | `data/localization/prepared_manifest_v6.*` |
| RQ1: reachability, its cost, SCA alerts | `data/evaluation`, `data/store`, `data/sca` | `src/fvra/linker`, `evaluation/` | `report/results`, `report/figures` |
| RQ2: localized vulnerable functions | `data/localization` | `src/fvra/evaluation/vf_*`, `src/fvra/localization`, `report/localization*.py`, `report/targets*.py` | `report/data`, `report/results/localization_*.json` |

The reachability benchmark was captured once, with the cutoff 2026-12-01 00:00 UTC (version v16). The sealed
protocol of that capture keeps the earlier project name in three values that cannot change without changing the
capture: the sampling seed `pyshare-reachability-v1`, the backend name `pyshare` (the F-VRA engine) and the
runtime field `pyshare_sha256`. Its note on `entrypoints.packages` names the module now at
`fvra.analysis.project.package_entrypoints`.

## Contents

1. [Layout](#layout)
2. [Environments](#environments)
3. [Data outside git](#data-outside-git)
4. [Reproducing the study](#reproducing-the-study): level 1 (tables and figures), level 2 (analyses), level 3 (benchmark)
5. [Counts and statistics](#counts-and-statistics)
6. [Checking the outputs](#checking-the-outputs)
7. [Licences and the Zenodo package](#licences-and-the-zenodo-package)

## Layout

```
benchmark/            pipeline A: build the benchmark (python -m benchmark.<step>)
  protocol-v16.json   every setting of the capture: cutoff, seed, search and screening rules, analyzer bounds
  protocol/           the library codebook and the entry-point policy
  dataset-card.md     the README shipped with the released dataset
evaluation/           pipeline B (RQ1): build the store, run F-VRA and the baselines, score
  sca_scans/          step 4.5: the SCA scans (OSV, pip-audit, Semgrep Supply Chain, Snyk)
  envs/               package lists of the two baseline environments
src/fvra/             the library
  linker/             the F-VRA linker: facts, link (T1), context (C1), ablation (A-*)
  analysis/           call graphs and summaries of packages and applications (configurations N, S0-S4)
  evaluation/         localization runner (vf_*), reachability workers
  localization/       retrieval and ranking used by the localization modes
  cli/                python -m fvra.cli.main eval vf-* (pipeline C, RQ2), vf-freeze included
  paths.py            every data folder below, in one place
report/               pipeline D: the scripts behind every table and figure, with results/, data/, figures/
tools/                check_golden.py and golden-sha256.txt (did a change move any output?), link_data.py,
                      fetch_jarvis.py, zenodo.py and zenodo-data.txt (the Zenodo package)
vendor/               PyFlow as run in the study; JARVIS is downloaded into it by tools/fetch_jarvis.py
data/
  seeds/              the CVE-to-vulnerable-function seed of step 1
  benchmark/
    steps/            the export of every sealed stage, with sources and SHA-256 in index.json
    library_labels/   application-or-library labels of step 4.1
    workspace/        * the sealed workspace: sources, wheels, installs, manifests (64 GB)
    vf_labels/        * vulnerable functions per installed release (step 6)
    path_labels/      * the path label of every query (step 7)
    calibration/      * the step 5 trial
  dataset/
    fvra-reachability-v16/   the reachability benchmark as released
    fvra-cve-vf/             the CVE-to-VF benchmark: cve_vf_benchmark.jsonl and its card
  evaluation/
    inputs/           frozen queries, scopes, entry points and labels, with digest.json
    eval/<run>/<configuration>/<owner>__<name>.json   answers; scores.json per run
    merged.json, slice.json, misses.json, reuse/
  store/
    63fca8065776/     wheel and project records of the build store; graphs/ * holds the call graphs
    facts-7/          * syntax facts of every import root (all T1 reads)
  sca/
    scans/            * the raw SCA scans
    alerts/           one SCA verdict per query (query_alerts.csv)
  localization/
    adjudication.json   case decisions applied when the CVE-to-VF benchmark is frozen
    prepared_manifest_v6.*   the frozen benchmark: sources, patches, CWE text, eligibility
    inputs/vf-input-aa79242b904b7c68/, shard-plans/   the inputs of each mode and the six machine plans
    outputs/          * the six machine archives of the localization run
envs/                 * baseline-env (PyCG, PyFlow) and jarvis-env (JARVIS)
```

Folders marked `*` are not in git: they are too large or hold third-party code (cloned applications,
wheels). See [Data outside git](#data-outside-git).

## Environments

Run every command from the repository root in PowerShell. Every Python file reads and writes UTF-8.
The study ran on Windows 11 with uv and Python 3.12 (3.11 for RQ2); RQ1 ran on one machine with 16
logical CPUs and 32 GiB of RAM, the RQ2 localization on six machines. Step 4.3 of the benchmark installs
each application in a Docker container.

**Project environment** (Python 3.12, pinned by `uv.lock`):

```powershell
uv sync --frozen --all-extras --python 3.12
```

Then use `.venv\Scripts\python.exe`, written `python` below.

**Baseline environment** for PyCG and PyFlow, at `envs/baseline-env`. PyFlow is loaded from
`vendor/pyflow`; PyCG is installed:

```powershell
uv venv -p 3.12 envs/baseline-env
uv pip install -p envs/baseline-env -r evaluation/envs/baseline-env.txt
```

**JARVIS environment** at `envs/jarvis-env`. JARVIS carries no licence, so it is not in this repository:
`tools/fetch_jarvis.py` downloads it, unchanged, from upstream commit `8871b864` into
`vendor/pythonJaRvis/Jarvis` and checks every file against `vendor/pythonJaRvis/SOURCES.json`. It needs
networkx 3.1:

```powershell
python tools/fetch_jarvis.py
uv venv -p 3.12 envs/jarvis-env
uv pip install -p envs/jarvis-env -r evaluation/envs/jarvis-env.txt
```

**Localization environment** (RQ2): the Conda environment locked in `conda-lock.yml` (`environment-vf.yml`),
Python 3.11:

```powershell
conda-lock install -n fvra-vf conda-lock.yml
conda activate fvra-vf
python -m pip install --no-deps --editable .
```

The modes that call a model read an OpenAI-compatible chat endpoint and an embedding endpoint from `.env`
(see `.env.example`: `LOCAL_LLM_*`, `LOCAL_EMBEDDING_*`); any local server such as Ollama will do. The
study used `qwen3-coder` at temperature 0 for the pairwise comparisons and `bge-m3` for the embeddings.
Retrieval keeps the top 100 functions of BM25 and of the embeddings and fuses them by reciprocal rank
(weights 0.45 and 0.55, constant 60); the pairwise modes rank the top 20 in 8 Swiss rounds and a round
robin of the finalists. `.env` is never committed. Steps 3 to 4.3 of the benchmark read `GITHUB_TOKEN`
from it when they fetch.

The SCA scans ran in containers, once, and are not re-run: Snyk CLI 1.1307.4, Semgrep 1.168.0
(`semgrep/semgrep:1.168.0`), and OSV-Scanner and pip-audit from images pinned by digest
(`sha256:fca9be4446310094be881b63f6862879282647f121ad3326e91dd90afbf8ef50` and `sha256:87bd8cd7f31f9a0719eff50d02d688981cebeb0c16a20b2a375c659eb56d0ce8`). The receipt
`data/sca/scans/coverage/receipt.json` holds the digest of every image and the SHA-256 of each scan report.

## Data outside git

The folders marked `*` come from the archive of the study, or from a checkout made before the refactor:

```powershell
python tools/link_data.py --source <old checkout>          # link them in (junctions on Windows)
python tools/link_data.py --source <old checkout> --check  # show where each one points
python tools/link_data.py --source <old checkout> --unlink # remove the links
```

Links are for reading: a command that writes below one writes into the old checkout. Remove them with
`--unlink` before `git clean -x`, `git worktree remove` or deleting the checkout. `--move` moves the folders
instead of linking them. Level 1 needs only the part of them listed in `tools/zenodo-data.txt`, which the
Zenodo package carries (see the last section).

## Reproducing the study

Each level starts from the frozen outputs of the level below it, so a reader can stop at any level.

| Level | What it redoes | Needs | Time |
|---|---|---|---|
| 1. Tables and figures | every number, table and figure from the frozen answers | the Zenodo package | about 30 minutes |
| 2. Analyses | the call graphs, the answers of F-VRA and the baselines, the localization rankings | the frozen inputs and the data outside git | hours to days |
| 3. Benchmark | the CVEs, applications, environments and queries | network, a GitHub token, about 70 GB | days |

### Level 1: tables and figures (pipeline D)

Run the scripts in this order; each reads the frozen answers and the outputs of the scripts above it.

| # | Command | Writes | RQ |
|---|---|---|---|
| D0 | `python evaluation/misses.py` | `data/evaluation/misses.json`: where T1 misses (links T1 again, 400 s per application) | 1 |
| D1 | `python report/results_v16.py` | `report/results/*.csv`, `numbers.json`: effectiveness, strata, SCA alerts, configurations, ablation, cost, reuse | 1 |
| D2 | `python report/results_extra_v16.py` | `report/results/extra.json` | 1 |
| D3 | `python report/results_jarvis_v16.py` | `report/results/jarvis.json`: JARVIS scored like PyCG and PyFlow | 1 |
| D4 | `python report/localization.py` | `report/data/ranks.json.gz`: the rank of every reference function, from `data/localization/outputs/*.zip` | 2 |
| D5 | `python report/localization_stats.py` | `report/data/localization_stats.json`: Hit@K and MRR per mode | 2 |
| D6 | `python report/targets.py` | `report/data/reached_v16.json`: T1 linked again with the localized functions as targets (600 s per application) | 2 |
| D7 | `python report/targets_stats.py` | `report/data/targets_stats_v16.json`, `targets_moves_v16.json`: verdicts with localized targets | 2 |
| D8 | `python report/localization_errors.py`, `python report/localization_absent.py` | `report/results/localization_errors.json`, `localization_absent.json`: which errors change a verdict, and why a localized function is not installed | 2 |
| D9 | `python report/reuse_scale.py`, `graph_stats_v16.py`, `graph_scale_v16.py` | `report/data/reuse_scale.json`, `graph_*` | 1 |
| D10 | `python report/dataset_figures.py`, `results_figures.py`, `discussion_figures.py`, `reuse_scale_figure.py` | `report/figures/{dataset,results,discussion,reuse}`, `report/results/discussion.json` | 1, 2 |
| D11 | `python report/fvra_method.py`, `fvra_transform.py`, `research_framework_landscape.py` | `report/figures/framework`: the method and the research framework | |

`reuse_scale.py` reads the wheels through `data/evaluation/reuse/wheel_catalog.json.gz`, which keeps for
each wheel installed during the evaluation its release and the content key of each import root.

### Level 2: the analyses

#### RQ1: F-VRA, the call-graph baselines and the SCA scanners (pipeline B)

The inputs are frozen in `data/evaluation/inputs` (`evaluation/freeze_inputs.py` made them from the
labels and never overwrites them). The steps write to `data/store` and `data/evaluation/eval`, and every
step resumes where it stopped.

| # | Command | Writes |
|---|---|---|
| B1 | `python evaluation/build_store.py plan` | the build plan |
| B2 | `python evaluation/build_store.py wheels` | call graph and facts of every wheel; 900 s and 10 GiB per release. Only N and S0-S4 need the graphs |
| B3 | `python evaluation/build_store.py facts` | `data/store/facts-7`: all T1 needs |
| B4 | `python evaluation/build_store.py projects --slice`, then `projects --merge` | project files of the sliced scope and of the whole environment |
| B5 | `python evaluation/facts_cost.py --jobs 4` | `facts_seconds.json`: the cost of T1 from scratch |
| B6 | `python evaluation/run_eval.py run --slice --tag slice-2 --jobs 3 --configs T1,B1,S0,S1,S2:5,S3:5,N,T3:3,S4:5` | `eval/slice-2`: the main run |
| B7 | `python evaluation/run_eval.py run --merge --tag final --jobs 3 --configs T1,B1,S0,S1,S2:5,S3:5,N,T3:3` | `eval/final`: the whole environment |
| B8 | `python evaluation/run_eval.py run --slice --tag ablation --jobs 3 --configs A-names,A-params,A-cross,A-callback,A-declared,A-framework` | `eval/ablation` |
| B9 | `python evaluation/run_eval.py run --slice --tag context --jobs 3 --seconds 600 --configs C1:16` | `eval/context` |
| B10 | `python evaluation/baselines.py pyflow --jobs 3`, `pycg --jobs 6`, `jarvis` | `eval/baselines/{pyflow,pycg,jarvis}`; 600 s CPU, 1,800 s wall, 10 GiB; `--out <folder>` writes elsewhere |
| B11 | `python evaluation/sca_alerts.py --out data/sca/alerts` | `query_alerts.csv`, from the scans in `data/sca/scans/coverage` |
| B12 | `python evaluation/semgrep_answers.py` | `eval/baselines/semgrep`, from the reports in `data/sca/scans/four` |
| B13 | `python evaluation/run_eval.py score --tag slice-2` (and `final`, `ablation`, `context`, `baselines`) | `scores.json` of each run |
| B14 | `python evaluation/snapshot.py slice --skip eval/final` | `data/snapshots/evaluation-slice.zip`, with the SHA-256 of every file |

The store is keyed by the engine: `build_store.py` builds under a hash of
`src/fvra/{analysis/callgraph, core/models.py, core/config.py}`, and every reader uses the pinned store
`63fca8065776` (`fvra.paths.ENGINE_PINNED`), so a change of that code builds a new store instead of
changing the one the results come from. The current code builds under `f13efef326c7`;
`check_golden.py graphs` shows that it gives the same graphs and facts as `63fca8065776`.
`facts_seconds.json` times every wheel of the sliced scope (1,296) and every application (358), which is
what the cost results read; B5 run again also times the wheels only the whole environment uses.

The SCA scans of step 4.5 ran once, on the 376 repositories of the cohort, with the scripts in
`evaluation/sca_scans/`. They are not run again.

#### RQ2: vulnerable functions localized from the advisory (pipeline C)

The input is the CVE-to-VF benchmark, `data/dataset/fvra-cve-vf` (its README gives the fields).

```powershell
python -m fvra.cli.main eval vf-freeze --materialize-sources --materialize-patches --reuse-manifest-from data/localization/prepared_manifest_v6.jsonl
python -m fvra.cli.main eval vf-prepare --cases data/localization/prepared_manifest_v6.jsonl --output-root data/localization/inputs --workers 2
python -m fvra.cli.main eval vf-shard-plan data/localization/inputs/vf-input-aa79242b904b7c68 --shard-count 6 --output-root data/localization/shard-plans/vf-input-aa79242b904b7c68
python -m fvra.cli.main eval vf-run-index-shard data/localization/inputs/vf-input-aa79242b904b7c68 data/localization/shard-plans/vf-input-aa79242b904b7c68/machine-00K-of-006/shard_manifest.json --run-id vf-cross-machine-v1 --workers 2 --case-limit 0
```

`vf-freeze` audits the benchmark, applies `data/localization/adjudication.json`, exports the source at
each vulnerable commit to `~/rq3-snapshots` (or `FVRA_SNAPSHOT_ROOT`), fetches each fixing diff, resolves
the CWE text and writes `prepared_manifest_v6.*`. Sources are recorded relative to their root:
`rq3-snapshots/<id>` below the snapshot root, `source_cache/...` below `data/localization`. With
`--reuse-manifest-from` it reuses the sources and
patches of the frozen manifest whose identities match and the CWE text it cached, so it fetches nothing
already there. The frozen summary also counts the overlap with an earlier reachability benchmark
(`downstream_rows`, `--downstream`); nothing in the results reads it.

The four modes are `D_LEX` (lexical retrieval), `D_SEM` (embedding retrieval), `P_DUAL_PRESENT` and
`P_DUAL_HIDDEN` (pairwise ranking by the model, with and without the fixing patch); `ORACLE` gives the
reference functions. `vf-prepare` needs the same source snapshots; the prepared input `vf-input-aa79242b904b7c68` is in git, so a rerun can start at
`vf-shard-plan`, which gives the plans in `data/localization/shard-plans` byte for byte. Each machine runs
the plan of one shard (K = 1 to 6) and returns its folder as a zip; the six archives are in
`data/localization/outputs`.

The six machines ran Python 3.11 with the locked environment. The archives keep, for every case and mode,
the candidates and the final ranking, so level 1 scores them without calling the model again. `report/localization.py` scores the six
archives directly (level 1, D4); no merge step is needed.

What the localized functions change in the verdicts, the second half of RQ2, is computed at level 1:
`targets.py` links T1 again with the top 1, 3 and 5 functions of each mode as targets, and
`targets_stats.py`, `localization_errors.py` and `localization_absent.py` compare the verdicts with those
of the reference functions.

### Level 3: the benchmark (pipeline A)

Every stage writes its output and a hash-linked `manifest.json` into the workspace
`data/benchmark/workspace`; a later stage checks the hashes of what it reads, so a sealed stage cannot
change without the next one stopping. `benchmark/protocol-v16.json` holds every setting of the capture
and the reason for each value; it differs from `benchmark/protocol.json`, the template for a new capture,
only in `require_clean_source`. Run each module as `python -m benchmark.<module>`:

| Step | Command (after `python -m benchmark.`) |
|---|---|
| 1. CVEs, advisories and releases | `collection --step 1 --work data/benchmark/workspace --protocol benchmark/protocol-v16.json --offline` |
| 2. Freeze the CVE set | `step02_cve_sample --work data/benchmark/workspace` |
| 3a. GitHub code search | `step03a_search --work data/benchmark/workspace --fetch` |
| 3b. Repository metadata | `step03b_repos --work data/benchmark/workspace --fetch --workers 4` |
| 3b. SBOM screen | `step03b_sbom --work data/benchmark/workspace --fetch` |
| 3c. Lockfiles at the cutoff | `step03c_lockfiles --work data/benchmark/workspace --fetch --workers 4` |
| 4.1 Application screen | `step04_screen --work data/benchmark/workspace --fetch --workers 4` |
| 4.1 Application or library | `step04_library --work data/benchmark/workspace --labels data/benchmark/library_labels/labels.csv` (codebook: `benchmark/protocol/library-codebook.md`) |
| 4.1 Freeze the cohort | `step04_screen --work data/benchmark/workspace --freeze` |
| 4.2 Pins | `step04b_pins --work data/benchmark/workspace` |
| 4.3 Install | `step04c_install --work data/benchmark/workspace --run` |
| 4.4 Entry points and scopes | `step04_profiles --work data/benchmark/workspace` (policy: `benchmark/protocol/entrypoint-policy.md`) |
| 5. Calibrate limits | `step05_calibrate --work <trial workspace> --worker-hours 0.5 --scheduled-slots 1 --memory-mib 16384` |
| 6. Queries | `step06_queries --work data/benchmark/workspace --vf-bindings data/benchmark/vf_labels/provisional/vf-bindings.jsonl` |
| 7. Path labels | the label, path and frontier of every query, in `data/benchmark/path_labels` |
| Dataset | `build_dataset --out <empty folder> --readme benchmark/dataset-card.md` |
| Export of every stage | `export_outputs --out <empty folder>` (gives `data/benchmark/steps`) |

Without `--fetch`, steps 3 to 4.3 replay the responses frozen in the workspace, so a replay gives the same
bytes; a fresh capture after the cutoff will not, because GitHub and PyPI have changed since. Step 5 ran
on five development repositories outside the benchmark.

## Counts and statistics

Step 6 built 1,301 queries (`data/evaluation/inputs/queries.jsonl`). 29 could not be asked: 12 have no
vulnerable function bound to the installed release, 10 no entry point, and in 7 the release does not hold
the vulnerable code. F-VRA, the baselines and the SCA scanners answered the other 1,272
(`data/sca/alerts/query_alerts.csv` has one row for each). Two of them were then excluded because every
call chain runs through Python 2 files, so every table scores the same 1,270 labelled queries; the 31
excluded queries are listed with their reason in `data/dataset/fvra-reachability-v16/excluded_queries.csv`.
A tool that times out or fails on an application answers none of its queries; `numbers.json` (`runs`)
counts them as unknown, and the scores count an unknown answer as negative.

Confidence intervals are 95% percentile intervals of 2,000 bootstrap draws of applications, since queries
of one application are not independent (`report/results_v16.py`, seed 7; `report/localization_stats.py` resamples packages and
`report/targets_stats.py` applications, with seed 20261215). Paired comparisons of
two tools on the same queries use the exact two-sided McNemar test on the queries only one of them
answers correctly, without correction for multiple comparisons.

## Checking the outputs

`tools/check_golden.py` compares the outputs with those of the study:

```powershell
python tools/check_golden.py hash       # SHA-256 of 19 trees against tools/golden-sha256.txt
python tools/check_golden.py rerun      # level 1 again, each output compared with its bytes before the run
python tools/check_golden.py sca        # B11 again, into a temporary folder
python tools/check_golden.py t1         # 20 applications linked again with T1
python tools/check_golden.py facts      # facts of 30 sources extracted again
python tools/check_golden.py graphs     # graphs and facts of 30 wheels built again
python tools/check_golden.py runs       # every configuration of B6-B9 again on 5 applications each
python tools/check_golden.py baselines  # PyCG, PyFlow and JARVIS again on 5 applications each
python tools/check_golden.py all
```

Trees outside git are reported as absent when they are missing. `rerun` fails when a script changes,
adds or removes an output file. In the Zenodo package `rerun` and `sca` apply; the other checks need the
workspace and the baseline environments.

## Licences and the Zenodo package

- Code: MIT (`LICENSE`). Data in `data/dataset`: CC BY 4.0, as stated in each dataset README.
- PyFlow (`vendor/pyflow`): Apache-2.0, with the three changed files listed in `vendor/pyflow/SOURCES.json`.
  PyCG is installed from PyPI (Apache-2.0). JARVIS has no licence and is downloaded, not redistributed.
- Not distributed: `.env`, the sources of the 358 applications and the PyPI packages (fetch them again from
  the commit and SHA-256 in the datasets), the benchmark workspace and the baseline environments.

The Zenodo package is the files of git at HEAD, without the history, and the data outside git that level 1
reads, listed in `tools/zenodo-data.txt` (about 7 GB, most of it the six localization archives). The copies
in the package are anonymized: the temporary folder of the study machine in the skipped files of some call
graphs and the scanner account in the Snyk and Semgrep reports are replaced; no script reads those fields.

```powershell
python tools/zenodo.py --out <folder>   # writes fvra.zip and fvra.zip.sha256
```

Unpacked, it reproduces every table and figure: `uv sync --frozen`, then
`python tools/check_golden.py rerun`.
