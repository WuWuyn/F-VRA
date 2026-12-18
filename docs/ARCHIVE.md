# What the refactor removed, and where it still is

On 2026-12-18 the repository was cut down to one version of the study, v16, in the layout of
[REPRODUCE.md](REPRODUCE.md). Nothing was rewritten in place: everything below is in git history.

**Where to find the old state**

- Tag `pre-refactor-2026-12-18` (commit `f2672f19a`) and branch `backup/pre-refactor-2026-12-18` on
  origin; a bundle of the whole repository in `../F-VRA-backups/F-VRA-pre-refactor-2026-12-18.bundle`.
- The data outside git as it was that day, in `../F-VRA-backups/data-2026-12-18/` (RQ3 archives, the
  build store with its graphs, `facts-7`, the JARVIS answers, the SCA scans, package lists of the two
  baseline environments). The 64 GB workspace `reachability-v16` was not copied.
- [tools/link_data.py](../tools/link_data.py) maps every data folder of the new layout to its old path.

## Removed versions

| What | Old place | Why |
|---|---|---|
| Captures v8 to v15 and their reports | `artifacts/pipeline_runs/reachability-v8` ... `-v15` (outside git), `experiments/reachability_pipeline/results/reachability-v8`, `RUN_REPORT_*`, `HANDOFF.md`, `PROGRESS_*`, `PROTOCOL_*`, `PROTOCOL_VI.md` | superseded by v16 |
| Evaluation v15, the development set and trial runs | `evaluation-v15-20261214`, `measurement-v15-20261213`, `eval/{slice,smoke,merged-try,final-8g,final-notbuilt}` of v16, `data/store/63fca8065776/{dev,dev-packages}`, the `--set dev` option | the report uses v16 only |
| Launch scripts of the v16 runs | `evaluation-v16-20261214/{run_slice,run_rest,run_baselines}.py`, `launch.ps1` | their commands are in REPRODUCE.md (B6 to B10) |
| The export of the v15 evaluation in the step outputs | `results/reachability-v16/08_evaluation` | v15 results; v16 results are in `data/evaluation` |
| v15 report scripts and data | `final_report/{sharing,rq3_mcnemar,figures,fvra_core,fvra_figure,fvra_components,research_framework,build_chapters,build_docx,restructure_rq1_docx,restructure_rq2_docx,dataset_main_preview,graph_hairball_v16,graph_figures_v16}.py`, `data/{sharing,rq3_mcnemar,reached,targets_stats,targets_moves}.json`, old drafts `Chapter_VI_draft.docx`, `Chapters_VI_VII_draft.docx`, `APPROACH_EN.v1-blocks.md`, `DATASET_CHARACTERISTICS_MAIN_PREVIEW_VI.md` | computed on v15, or one-off tools |
| The `PYSHARE_DATASET` switch | every script that chose between v15 and v16 | one version only |

## Removed code

| What | Old place |
|---|---|
| Earlier engines and experiments (stitching, method graphs, query backends, Neo4j, receipts) | `src/pyshare/engine/`, `tools/*_873.py`, `tools/*_50000*.py`, `tools/pyshare_stitch_*`, `tools/root_tree_stitch_873/`, `tests/research/` |
| The product CLI (`scan`, `index`, `localize`, `status`, `localization`, `rq3-*`, `freeze-reachability`) and the modules only it used | `src/pyshare/cli/commands/{scan,index,localize,status,localization_debug}.py`, `src/pyshare/cve_vf/`, `src/pyshare/version_audit.py`, `src/pyshare/localization/service.py`, `src/pyshare/core/{kb,errors,imports,paths,repositories}`, `src/pyshare/evaluation/{artifacts,backend,dataset,jarvis_driver,metrics,oracle,policies,reports,runner}.py`, `src/pyshare/storage/server.py`, `src/pyshare/runtime/{closure,progress}.py` |
| Older evaluation tools | `tools/pyshare_{dev,figures,report,tables_v16,tradeoff}.py`, `reuse_baselines.py`, `run_scanners.py`, `run_semgrep_sc.py`, `pip_audit_batched_fallback.py`, `pip-docker`, `verify_pyflow_vendor.py` and the other files of `tools/` |
| Pipeline steps not used by v16 | `experiments/reachability_pipeline/{capture_runtime,step03_cohort,step03_comparison,step04_entrypoints_preview,step07_reviews,step08_aggregate,step09_lookup}.py`, the v15 measurement in `step08_pyshare_only.py` |
| Folders of earlier designs | `experiments/` (except what moved), `artifacts/`, `results/`, `configs/`, `openspec/`, `data/{_scans,interim,raw}`, `data/pyshare_downstream_*` |
| Product documentation | `docs/{index,knowledge-base,dataset-card,localization}.md` |

The F-VRA linker moved from `tools/pyshare_{facts,link,context,ablation}.py` to `src/pyshare/fvra/` and
the evaluation tools from `tools/` to `evaluation/` under clearer names (`build_reachability` →
`build_store`, `pyshare_eval` → `run_eval`, `pyshare_baselines` → `baselines`, `sca_baseline` →
`sca_alerts`, `pyshare_semgrep` → `semgrep_answers`, `pyshare_facts_cost` → `facts_cost`,
`snapshot_evaluation` → `snapshot`, `freeze_evaluation` → `freeze_inputs`). Their logic is unchanged.

## What changed in the outputs

`tools/check_golden.py all` passes on the new layout. Three outputs differ from the old ones, on purpose:

- `data/store/63fca8065776` lost the development set (`dev`, `dev-packages`, 1,388 files); every other
  file has the same bytes.
- `report/data` lost the five v15 files listed above; the other twelve have the same bytes.
- `data/sca/alerts/summary.json` names its inputs by their new paths; their SHA-256 are the same, and
  `query_alerts.csv` has the same bytes.

`data/benchmark/steps/index.json` names the sources by their new paths and no longer lists the v15
export. Two report scripts sorted ties by the order of a Python set; they now sort by name, which gives
the order of the frozen files on every run (`results_v16.py` edge kinds, `results_extra_v16.py`
dependency types).
