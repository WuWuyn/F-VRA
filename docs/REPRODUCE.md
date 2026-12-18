# Reproducing the experiments

This repository holds one version of the study: the v16 benchmark (cutoff 2026-12-01 00:00 UTC), its
evaluation (RQ1, RQ2) and the CVE-to-vulnerable-function localization (RQ3). Earlier captures (v8 to v15)
and their code are gone; [ARCHIVE.md](ARCHIVE.md) says where to find them.

There are three levels of reproduction. Each one starts from the frozen outputs of the level below it, so
a reader can stop at any level:

| Level | What it redoes | Needs | Time |
|---|---|---|---|
| 1. Tables and figures | every number, table and figure of the report from the frozen answers | git only | minutes |
| 2. Analyses | the call graphs, the answers of F-VRA and the baselines, the RQ3 rankings | the frozen inputs, a few large folders outside git | hours to days |
| 3. Benchmark | the CVEs, applications, environments, queries and labels | network, GitHub token, about 70 GB | days |

## Layout

```
benchmark/            pipeline A: build the benchmark (python -m benchmark.<step>), its notes and protocol
evaluation/           pipeline B: build the store, run F-VRA and the baselines, score (RQ1, RQ2)
  sca_scans/          step 4.5: the SCA scans (OSV, pip-audit, Semgrep Supply Chain, Snyk)
  envs/               package lists of the two baseline environments
src/pyshare/          the library
  fvra/               the F-VRA linker: facts, link (T1), context (C1), ablation (A-*)
  analysis/           call graphs and summaries of packages and applications (configurations N, S0-S4)
  evaluation/         RQ3 runner (vf_*), reachability workers
  localization/       retrieval and ranking used by the RQ3 modes
  cli/                `python -m pyshare.cli.main eval vf-*` (pipeline C)
  paths.py            every data folder below, in one place
report/               pipeline D: scripts, results/, data/, figures/ and drafts of the report
tools/                check_golden.py (did a change move any output?), link_data.py (data outside git)
data/
  seeds/              the CVE-to-VF seed of step 1
  benchmark/
    steps/            the export of every sealed stage, with sources and SHA-256 in index.json
    library_review/   library-or-application labels of step 4.1
    workspace/        * the sealed workspace: sources, wheels, installs, manifests (64 GB)
    path_review/      * the agent's path decision for every query (step 7)
    vf_review/        * vulnerable-function decisions per release (step 6)
    calibration/      * the step 5 trial
  dataset/            the released dataset pyshare-reachability-v16 (folder and zip)
  evaluation/
    inputs/           frozen queries, scopes, entry points and labels, with digest.json
    eval/<run>/<configuration>/<owner>__<name>.json   answers; scores.json per run
    merged.json, slice.json, misses.json, reuse/, logs/
  store/
    63fca8065776/     wheel and project records of the build store; graphs/ * holds the call graphs
    facts-7/          * syntax facts of every import root (all T1 reads)
  sca/
    scans/            * the raw SCA scans
    alerts/           one SCA verdict per query (query_alerts.csv)
  rq3/
    prepared_manifest_v6.*, adjudication.json, inputs/vf-input-aa79242b904b7c68/, shard-plans/
    outputs/          * the six machine archives of the RQ3 run
envs/                 * baseline-env (PyCG, PyFlow) and jarvis-env (JARVIS)
```

Folders marked `*` are not in git: they are too large, or they hold third-party code (cloned
applications, wheels). They come from the archive of the study, from a checkout made before the
refactor (`python tools/link_data.py --source <old checkout>` links them in, `--move` moves them), or are
built again at level 2 or 3. Level 1 needs none of them, except `targets.py`, `misses.py` and
`reuse_scale.py`, which read the store or the workspace.

## Environments

Run every command from the repository root in PowerShell. All Python files read and write UTF-8.

**Project environment** (Python 3.12, from `uv.lock`):

```powershell
uv sync --frozen --all-extras --python 3.12
```

Then use `.venv\Scripts\python.exe` (written `python` below). `pip install -e ".[dev,experiments,reachability]"`
in a Python 3.12 environment works too, without the exact pins.

**Baseline environment** for PyCG and PyFlow, at `envs/baseline-env`. PyFlow is loaded from
`vendor/pyflow`; PyCG is installed:

```powershell
uv venv -p 3.12 envs/baseline-env
uv pip install -p envs/baseline-env -r evaluation/envs/baseline-env.txt
```

**JARVIS environment** at `envs/jarvis-env`. JARVIS is loaded from `vendor/pythonJaRvis` and needs networkx 3.1:

```powershell
uv venv -p 3.12 envs/jarvis-env
uv pip install -p envs/jarvis-env -r evaluation/envs/jarvis-env.txt
```

**RQ3 environment**: the locked Conda environment of `conda-lock.yml` (`environment-vf.yml`), see
[rq3/MODE_PIPELINE.md](rq3/MODE_PIPELINE.md). The modes that call a model read the chat and embedding
endpoints from `.env`, which is never committed.

## Level 1: tables and figures (pipeline D)

Each script reads the frozen answers and the outputs of the scripts above it. Run them in this order:

| # | Command | Writes |
|---|---|---|
| D0 | `python evaluation/misses.py` | `data/evaluation/misses.json` (relinks T1, 400 s per application; needs the store) |
| D1 | `python report/results_v16.py` | `report/results/*.csv`, `numbers.json`: Tables 8 to 11 |
| D2 | `python report/results_extra_v16.py` | `report/results/extra.json` |
| D2b | `python report/results_jarvis_v16.py` | `report/results/rq1_jarvis.json`: JARVIS scored like PyCG and PyFlow |
| D3 | `python report/localization.py` | `report/data/ranks.json.gz`, from `data/rq3/outputs/*.zip` |
| D4 | `python report/localization_stats.py` | `report/data/localization_stats.json`: Table 12 |
| D5 | `python report/targets.py` | `report/data/reached_v16.json` (relinks T1, 600 s; needs the store) |
| D6 | `python report/targets_stats.py` | `report/data/targets_stats_v16.json`, `targets_moves_v16.json`: Table 13 |
| D7 | `python report/rq2_absent.py`, `python report/rq2_errors.py` | `report/results/rq2_absent.json`, `rq2_errors.json` |
| D8 | `python report/reuse_scale.py`, `python report/graph_stats_v16.py`, `python report/graph_scale_v16.py` | `report/data/reuse_scale.json`, `graph_*` |
| D9 | `python report/dataset_figures.py`, `python report/results_figures.py`, `python report/discussion_figures.py`, `python report/reuse_scale_figure.py` | `report/figures/*/*.png`, `report/results/discussion.json` |
| D10 | `python report/fvra_method.py`, `fvra_transform.py`, `research_framework_*.py`, `vsdx_export.py` | figures of the method |
| D11 | `uv run --no-project --with python-docx python report/build_results_docx.py [--prose] <style.docx> <out.docx>` | the Word chapter |

`reuse_scale.py` reads the wheels through `data/evaluation/reuse/wheel_catalog.json.gz`, which keeps, for
each wheel installed during the evaluation, its release and the content key of each import root.

To check that the outputs are those of the study, run `python tools/check_golden.py rerun` on a clean
checkout: it runs D0 to D8 except D3 and D5, the scoring and the Semgrep answers again, and fails when a
tracked file changes.

## Level 2: the analyses

### Pipeline B: F-VRA and the call-graph baselines (RQ1, RQ2)

The inputs are frozen in `data/evaluation/inputs` (`freeze_inputs.py` made them from the path review
and never overwrites them). The steps below write to `data/store` and `data/evaluation/eval`. Every
step resumes where it stopped.

| # | Command | Writes |
|---|---|---|
| B1 | `python evaluation/build_store.py plan` | the build plan |
| B2 | `python evaluation/build_store.py wheels` | call graph and facts of every wheel (`data/store/63fca8065776`, `facts-7`); 900 s and 10 GiB per release. Only N and S0-S4 need the graphs |
| B3 | `python evaluation/build_store.py facts` | `data/store/facts-7`; all T1 needs |
| B4 | `python evaluation/build_store.py projects --slice`, then `projects --merge` | project files of the sliced scope, and of the whole environment |
| B5 | `python evaluation/facts_cost.py --jobs 4` | `facts_seconds.json`: the cost of T1 from scratch (Table 11) |
| B6 | `python evaluation/run_eval.py run --slice --tag slice-2 --jobs 3 --configs T1,B1,S0,S1,S2:5,S3:5,N,T3:3,S4:5` | `eval/slice-2`: **the main run** |
| B7 | `python evaluation/run_eval.py run --merge --tag final --jobs 3 --configs T1,B1,S0,S1,S2:5,S3:5,N,T3:3` | `eval/final`: the whole environment |
| B8 | `python evaluation/run_eval.py run --slice --tag ablation --jobs 3 --configs A-names,A-params,A-cross,A-callback,A-declared,A-framework` | `eval/ablation` |
| B9 | `python evaluation/run_eval.py run --slice --tag context --jobs 3 --seconds 600 --configs C1:16` | `eval/context` |
| B10 | `python evaluation/baselines.py pyflow --jobs 3`, `pycg --jobs 6`, `jarvis` | `eval/baselines/{pyflow,pycg,jarvis}`; 600 s CPU, 1,800 s wall, 10 GiB; `--out <folder>` writes elsewhere |
| B11 | `python evaluation/sca_alerts.py --out data/sca/alerts` | `query_alerts.csv`, from the scans in `data/sca/scans/coverage` |
| B12 | `python evaluation/semgrep_answers.py` | `eval/baselines/semgrep`, from the reports in `data/sca/scans/four` |
| B13 | `python evaluation/run_eval.py score --tag slice-2` (and `final`, `ablation`, `context`, `baselines`) | `scores.json` of each run |
| B14 | `python evaluation/snapshot.py slice --skip eval/final` | `data/snapshots/evaluation-slice.zip`, with the SHA-256 of every file |

The build store is keyed by the engine: `build_store.py` builds under the hash of
`src/pyshare/{analysis/callgraph, core/models.py, core/config.py}`, while every reader uses the pinned
store `63fca8065776` (`pyshare.paths.ENGINE_PINNED`). A change of that code therefore builds a new store
instead of changing the one the results come from. The refactor removed four files of that folder that
the build never imported, so `build_store.py` now builds under `23bab6fdf267`; `check_golden.py graphs`
builds a sample of wheels again and finds the same graphs and facts as in `63fca8065776`.

`facts_seconds.json` times every wheel of the sliced scope (1,296) and every application (358), which is
what Table 11 reads; the wheels only the whole environment uses were not timed, so B5 run again times
them too.

The SCA scans themselves (step 4.5) ran once, on the 376 repositories of the cohort, with the scripts in
`evaluation/sca_scans/`; their notes are `benchmark/SCA_*_V15_VI.md`. They are not run again.

### Pipeline C: CVE-to-VF localization (RQ3)

```powershell
python -m pyshare.cli.main eval vf-prepare --cases data/rq3/prepared_manifest_v6.jsonl --output-root data/rq3/inputs --workers 2
python -m pyshare.cli.main eval vf-shard-plan data/rq3/inputs/vf-input-aa79242b904b7c68 --shard-count 6 --output-root data/rq3/shard-plans/vf-input-aa79242b904b7c68
python -m pyshare.cli.main eval vf-run-index-shard data/rq3/inputs/vf-input-aa79242b904b7c68 data/rq3/shard-plans/vf-input-aa79242b904b7c68/machine-00K-of-006/shard_manifest.json --run-id vf-cross-machine-v1 --workers 2 --case-limit 0
python -m pyshare.cli.main eval vf-merge data/rq3/inputs/vf-input-aa79242b904b7c68 --shard-run-dir <the six machine folders> --run-id vf-cross-machine-v1 --output-root data/rq3/results
```

`vf-prepare` needs the source snapshots named in the manifest; the prepared input
`vf-input-aa79242b904b7c68` is in git, so a rerun can start at `vf-shard-plan`, which gives the plans in
`data/rq3/shard-plans` byte for byte. The six machines ran Python 3.11 with the `conda-lock.yml` of commit
`0a79eb28c`; `vf-merge` refuses shards from another Python or lock, so merging the archives in
`data/rq3/outputs` needs that Python and `git show 0a79eb28c:conda-lock.yml` in place of the newer lock
for the length of the merge. Its central ORACLE run takes more than an hour on one worker. The report does not use
`vf-metrics`: its name matcher misses functions below `src/`. `report/localization.py` scores the
machine archives in `data/rq3/outputs` with the corrected matcher. Details:
[rq3/MODE_PIPELINE.md](rq3/MODE_PIPELINE.md), [rq3/README.md](rq3/README.md).

## Level 3: the benchmark (pipeline A)

[benchmark/README.md](../benchmark/README.md) lists the 17 steps with their commands, from the CVE
records to the labelled queries and the released dataset. Every stage is sealed with the SHA-256 of
its output, so a replay of a frozen workspace must give the same bytes; a fresh capture after the
cutoff will not, because GitHub and PyPI have changed since. Steps 6 and 7 were decided by an agent
with the instructions in `benchmark/vf_review/AGENT.md` and `benchmark/path_review/AGENT.md`.

## Checking a change

`tools/check_golden.py` guards the outputs above:

```powershell
python tools/check_golden.py hash     # SHA-256 of 18 trees against docs/golden-sha256.txt
python tools/check_golden.py rerun    # level 1 again, compared with git
python tools/check_golden.py sca      # B11 again, into a temporary folder
python tools/check_golden.py t1       # 20 applications linked again with T1
python tools/check_golden.py facts    # facts of 30 sources extracted again
python tools/check_golden.py graphs   # graphs and facts of 30 wheels built again
python tools/check_golden.py runs     # every configuration of B6-B9 again on 5 applications each
python tools/check_golden.py baselines  # PyCG, PyFlow and JARVIS again on 5 applications each
python tools/check_golden.py all
```

Trees outside git are reported as absent when they are missing. `pytest` runs the unit tests.
