# Kế hoạch refactor F-VRA / PyShare

Ngày khảo sát: 18/12/2026. Điểm xuất phát: tag `pre-refactor-2026-12-18` (commit `f2672f19a`), đã đẩy lên origin cùng nhánh `backup/pre-refactor-2026-12-18`. Có thêm bundle `../F-VRA-backups/F-VRA-pre-refactor-2026-12-18.bundle`.

Mục tiêu của đợt refactor: repo chỉ giữ những gì cần để **tái lập benchmark và các kết quả trong báo cáo**, mỗi bước có câu lệnh rõ ràng, và đầu ra của benchmark đã đóng băng **không thay đổi một byte nào**.

---

## 1. Hiện trạng

### 1.1 Repo có bốn pipeline, nằm rải ở ba nơi

| Pipeline | Kết quả trong báo cáo | Code chạy | Code thư viện dùng |
|---|---|---|---|
| **A. Dựng benchmark reachability v16** | Dataset 1.270 query, 358 ứng dụng, 285 CVE | `experiments/reachability_pipeline/` (step01 → step07, `build_dataset.py`) | `src/pyshare/analysis/project/*` (tìm entry point), `runtime/conda.py`, `evaluation/reachability_*` |
| **B. Đánh giá RQ1/RQ2** | Table 8–11, Fig. 21–24 | `tools/build_reachability.py`, `pyshare_facts.py`, `pyshare_link.py`, `pyshare_eval.py`, `pyshare_baselines.py`, `sca_baseline.py`, `pyshare_semgrep.py`, `pyshare_facts_cost.py` | `src/pyshare/analysis/callgraph/*` (graph cho N, S0–S4), `evaluation/reachability_worker.py` (PyCG, PyFlow, JARVIS) |
| **C. CVE-to-VF localization (RQ3)** | Table 12–13 | `python -m pyshare.cli.main eval vf-*` | `src/pyshare/evaluation/{rq3,vf_*}.py`, `src/pyshare/localization/*` |
| **D. Bảng, hình, bản Word của báo cáo** | Mọi bảng/hình | `experiments/pyshare_evaluation/final_report/*.py` | đọc kết quả đã đóng băng; vài script gọi lại `tools/pyshare_link.py` |

**Phát hiện quan trọng nhất:** lõi của phương pháp F-VRA (cấu hình T1: trích facts rồi link theo yêu cầu) **không nằm trong `src/`**. Nó nằm ở `tools/pyshare_facts.py` (577 dòng) và `tools/pyshare_link.py` (693 dòng), và được import theo kiểu `sys.path` giữa các script trong `tools/`. Còn `src/pyshare` chủ yếu chứa engine dựng call graph cũ (dùng cho N, S0–S4), phần localization và rất nhiều thử nghiệm đã bỏ.

### 1.2 Code còn dùng và code chết

Đo bằng bao đóng import (AST, có tính cả import nằm trong hàm và chuỗi `pyshare.x.y` truyền cho subprocess), xuất phát từ các file chạy của bốn pipeline trên:

| Khu vực | Tổng | Còn dùng | Không pipeline nào dùng |
|---|---:|---:|---:|
| `src/pyshare/*.py` (không tính `__init__`) | ~150 file | ~66 | **~72 file, ≈ 19.000 dòng** |
| `tools/*.py` | 80 | 24 | **56 file, ≈ 17.000 dòng** |
| `experiments/*.py` ngoài `reachability_pipeline` và `final_report` | 20 | 0 | **20** |

Code chết chia thành các nhóm:

- `src/pyshare/engine/**` (composition, facts, query; khoảng 40 file `pyflow_*`, `method_*`, `query_*`): các thử nghiệm stitching/PyFlow của các đợt 873 và 50000.
- `src/pyshare/cve_vf/**`, `version_audit.py`, `runtime/closure.py`, `runtime/progress.py`, `storage/server.py`, `core/{imports,paths,repositories,errors,kb}`, `analysis/callgraph/{jarvis_backend,report,resolver,package_builder}.py`, `analysis/dependencies/callgraph_builder.py`, `analysis/package/service.py`, `evaluation/jarvis_driver.py`, `localization/service.py`.
- `src/pyshare/cli/commands/{localize,scan,index,status,localization_debug}.py`, `cli/output/`. Đây là các lệnh của "sản phẩm" PyShare, không dùng cho benchmark. `cli/main.py` vẫn cần, vì RQ3 chạy qua `python -m pyshare.cli.main eval ...`.
- `tools/*_873.py`, `tools/*_50000*.py`, `tools/root_tree_stitch_873/`, `tools/audit_*`, `tools/evaluate_*`, `tools/run_*_873.py`, `pyshare_stitch_*`, `frontier_link_v15.py`, `reground_complete_rq1_projects.py`, `extract_benchmark_vf_sources.py`, `verify_pyflow_vendor.py`.
- `experiments/*.py` ở gốc, `experiments/current_cve_vf/`, `experiments/protocol/archive/`, `experiments/oracle/`.
- `tests/research/*` và một phần `tests/unit/*` đang kiểm các module chết (ví dụ `test_frontier_linking.py`, `test_version_audit.py`, `test_cve_vf_*`, `test_conda_runtime.py` dùng `run_conda_cve_vf_rebuild`).

> **Lưu ý về CVE-to-VF seed.** `data/pyshare_cve_vf_benchmark.jsonl` (đầu vào của step01) và `experiments/vf/prepared_manifest_v6.jsonl` (đầu vào RQ3) do `src/pyshare/cve_vf` và `experiments/current_cve_vf` dựng ở một đợt trước. Hai file này đã đóng băng và có SHA-256 ghi trong summary. Chạy lại phần dựng seed không nằm trong phạm vi tái lập, nên code đó có thể vào kho lưu trữ (tag), không cần giữ ở `main`.

### 1.3 Những cái bẫy có thể làm hỏng kết quả khi refactor

1. **`engine_id()` trong `tools/build_reachability.py`** hash *nội dung và đường dẫn* của `src/pyshare/analysis/callgraph/**`, `core/models.py`, `core/config.py`. Giá trị hiện tại là `63fca8065776`, khớp tên thư mục kho `artifacts/pipeline_runs/pyshare-build/63fca8065776/`. `results_v16.py`, `targets.py`, `rq2_absent.py`, `sharing.py`, `reuse_scale.py`, `snapshot_evaluation.py` và `pyshare_facts_cost.py` đều tìm kho qua hàm này. **Chỉ cần di chuyển, đổi tên hay format lại một file trong engine là các script báo cáo không còn thấy graph đã đóng băng.** Phải ghim id này trước khi chạm vào engine.
2. **`FACTS_FORMAT = "facts-7"`** trong `tools/pyshare_facts.py` chọn thư mục `pyshare-build/facts-7/`. Nếu đổi phần trích facts thì phải chứng minh facts sinh lại giống hệt, hoặc nâng format và dựng lại kho.
3. **Đường dẫn cứng.** `build_reachability.DATASETS` (v15/v16) trỏ vào `artifacts/pipeline_runs/...`; `pyshare_dev.OLD = REPO.parent / "pyshare"` trỏ ra ngoài repo; `prepared_manifest_v6.jsonl` chứa `source_path` tuyệt đối của máy cũ; `launch.ps1` ghi `C:\Users\lwh4i\...`.
4. **Biến môi trường `PYSHARE_DATASET`** mặc định là `v15`. Quên đặt `v16` thì script đọc nhầm dataset mà không báo lỗi.
5. **Hai môi trường Python phụ:** baseline (`evaluation-v15.../baseline-env`, dùng cho PyCG/PyFlow) và `evaluation-v16-20261214/jarvis-env` (Python 3.12, networkx 3.1). Cả hai không nằm trong git.
6. **Hành vi đã biết là sai nhưng phải giữ nguyên khi refactor:** bộ khớp tên của RQ3 (`vf_metrics._matches`, `rq3._prediction_matches`) bỏ sót hàm dưới `src/`. Báo cáo dùng bộ khớp đã sửa trong `final_report/localization.py`. Bug này sửa ở một commit riêng, sau refactor, không gộp chung.
7. **Thứ tự `set` trong patch tracker** phụ thuộc `PYTHONHASHSEED` (RESULTS_PROVENANCE_VI §6.2). Chạy lại P_DUAL_PRESENT có thể không giống từng byte. Kiểm tra hồi quy chỉ so phần chấm điểm, không so lần chạy LLM.

### 1.4 Dữ liệu và kích thước

Đang nằm trong git (tổng ~27.750 file):

| Đường dẫn | Dung lượng | Ghi chú |
|---|---:|---|
| `data/_scans/snyk` | 126 MB | Báo cáo Snyk thô |
| `experiments/reachability_pipeline/results` | 65 MB | CSV xuất từ từng bước v16 |
| `experiments/vf/inputs` + `prepared_manifest_v6.jsonl` | 93 MB | Đầu vào RQ3 đã đóng băng |
| `artifacts/pipeline_runs/evaluation-v16-20261214` | 52 MB, 12.659 file | Câu trả lời của mọi cấu hình |
| `experiments/pyshare_evaluation/final_report` | 47 MB | Bản nháp, hình, docx |
| `artifacts/datasets/pyshare-reachability-v16` (+ zip) | 30 MB | **Dataset đã phát hành, có `SHA256SUMS`** |
| `artifacts/pipeline_runs/pyshare-build` | 8,6 MB tracked, 12.145 file | Chỉ phần manifest; graph và facts lớn nằm ngoài git |
| `vendor/pyflow`, `vendor/pythonJaRvis` | 15 MB | Mã baseline được vendor |

Không nằm trong git: `artifacts/pipeline_runs/reachability-v8…v16` (workspace thu thập), `measurement-v15` (1,7 GB), phần lớn `pyshare-build`, `output-rq3/*.zip`, `.venv`, `jarvis-env`.

---

## 2. Những gì phải giữ nguyên (đầu ra của benchmark)

Đây là "golden set". Refactor không được sửa các file này, và sau mỗi giai đoạn, kết quả sinh lại từ chúng phải giống từng byte.

| Nhóm | Đường dẫn | Kiểm bằng |
|---|---|---|
| Dataset v16 | `artifacts/datasets/pyshare-reachability-v16/` | `SHA256SUMS` có sẵn |
| Đầu vào đã đóng băng của đánh giá | `evaluation-v16-20261214/inputs/` (queries, entrypoints, scopes, labels, `digest.json`) | `digest.json` |
| Câu trả lời | `evaluation-v16-20261214/eval/{slice-2,final,ablation,context,baselines}/` | SHA-256 toàn cây (bước 0) |
| Kho facts, graph | `pyshare-build/facts-7/`, `pyshare-build/63fca8065776/`, `facts_seconds.json` | SHA-256 toàn cây |
| SCA | `experiments/pyshare_evaluation/sca-v16/`, `artifacts/pipeline_runs/sca-coverage-v15`, `sca-four-v15-20261213` | SHA-256 |
| RQ3 | `experiments/vf/inputs/vf-input-aa79242b904b7c68/` (có `manifest.json` SHA), `output-rq3/*.zip` | SHA-256 |
| Số liệu báo cáo | `final_report/results/*.csv`, `numbers.json`, `extra.json`, `discussion.json`, `rq2_*.json`; `final_report/data/*.json` | so byte sau khi chạy lại script |

`output-rq3/*.zip` và phần lớn `pyshare-build` **không có trong git hay bundle**. Trước khi refactor nên chép chúng vào `F-VRA-backups/` (xem bước 0.3).

---

## 3. Tái lập thí nghiệm: các bước và câu lệnh

Có ba mức tái lập, từ rẻ đến đắt:

- **Mức 1, từ kết quả đóng băng ra bảng và hình** (vài phút). Không chạy phân tích nào.
- **Mức 2, chạy lại phân tích trên dataset đã đóng băng** (hàng chục giờ). Gồm trích facts, T1, các baseline, chấm điểm.
- **Mức 3, dựng lại dataset từ đầu.** Cần GitHub API, PyPI, Docker và agent gán nhãn. Mức này không tất định: GitHub Code Search và trạng thái repo thay đổi theo thời gian, mốc quan sát là 01/12/2026. Ta chỉ ghi lại để kiểm toán được, không kỳ vọng ra đúng từng byte.

Mọi lệnh chạy từ gốc repo, trong PowerShell, với `.venv`:

```powershell
$env:PYSHARE_DATASET = "v16"; $env:PYTHONUTF8 = "1"; $env:PYTHONDONTWRITEBYTECODE = "1"
```

### 3.0 Môi trường

| Môi trường | Dùng cho | Cách dựng |
|---|---|---|
| `.venv` (Python ≥ 3.11) | mọi thứ trừ baseline | `uv sync` theo `uv.lock`, hoặc `pip install -e ".[dev,experiments,reachability]"` |
| `baseline-env` | PyCG, PyFlow | (cần ghi lại; hiện nằm ở `evaluation-v15-20261214/baseline-env`) |
| `jarvis-env` | JARVIS | `uv venv -p 3.12 <run>/jarvis-env` rồi `uv pip install -p <run>/jarvis-env "networkx==3.1" "setuptools<81"` |
| Conda `pyshare-vf` | RQ3 (tuỳ chọn) | `conda-lock install -n pyshare-vf conda-lock.yml` |
| Biến LLM/embedding | RQ3 | `LOCAL_LLM_*`, `LOCAL_EMBEDDING_*` trong `.env` (mẫu ở `.env.example`); mô hình `qwen3-coder`, nhiệt độ 0, và `bge-m3` |

### 3.1 Mức 3: dựng dataset v16 (pipeline A)

Chi tiết từng bước, số liệu và bảng loại nằm ở `experiments/reachability_pipeline/DATASET_V16_STEPS_VI.md`. Tóm tắt lệnh, với `W = artifacts/pipeline_runs/reachability-v16`:

| # | Lệnh | Đầu ra |
|---|---|---|
| 1 | `python -m experiments.reachability_pipeline.collection --step 1 --work $W --protocol artifacts/pipeline_runs/protocol-v16.json --offline` | 1.627 cặp CVE–thư viện |
| 2 | `python -m experiments.reachability_pipeline.step02_cve_sample --work $W` | 1.503 CVE |
| 3a | `python -m experiments.reachability_pipeline.step03a_search --work $W --fetch` | 62.749 repo |
| 3b | `python -m experiments.reachability_pipeline.step03b_repos --work $W --fetch --workers 4` | 3.546 repo |
| 3b' | `python -m experiments.reachability_pipeline.step03b_sbom --work $W --fetch` | 1.623 repo |
| 3c | `python -m experiments.reachability_pipeline.step03c_lockfiles --work $W --fetch --workers 4` | 466 repo, 1.899 cặp |
| 4 | `python -m experiments.reachability_pipeline.step04_screen --work $W --fetch --workers 4` | 409 repo |
| 4' | `python -m experiments.reachability_pipeline.step04_library --work $W --agent agent_labels.csv --review review_v9.csv` | 43/76 repo bị gắn cờ được giữ |
| 4'' | `python -m experiments.reachability_pipeline.step04_screen --work $W --freeze` | 371 repo chính, 1.363 cặp |
| 4b | `python -m experiments.reachability_pipeline.step04b_pins --work $W` | 1.309 cặp |
| 4c | `python -m experiments.reachability_pipeline.step04c_install --work $W --run` | 1.301 query |
| 4d | `python -m experiments.reachability_pipeline.step04_profiles --work $W` | 43.466 entry point |
| 5 | `python -m experiments.reachability_pipeline.step05_calibrate --work artifacts/pipeline_runs/reachability-v14-caltry --worker-hours 0.5 --scheduled-slots 1 --memory-mib 16384` | Giới hạn chạy (trên tập dev) |
| 6 | `python -m experiments.reachability_pipeline.step06_vf_map --work artifacts/pipeline_runs/reachability-v15 --out artifacts/pipeline_runs/vf-review-v15 --packets` | 834 quyết định hàm lỗi (agent) |
| 6' | `python -m experiments.reachability_pipeline.step06_queries --work $W --vf-bindings vf-bindings.jsonl` | 1.272 query |
| 7 | `python -m experiments.reachability_pipeline.step07_agent --work $W --packets --all` | 1.270 nhãn (agent) |
| 8 | `python tools/freeze_evaluation.py` | Chép query, scope, entry point, nhãn vào `evaluation-v16-20261214/inputs` kèm hash |
| 9 | `python -m experiments.reachability_pipeline.build_dataset --out <thư mục trống> --zip <tên>.zip` | Dataset phát hành |

Bước 6 chạy trên workspace v15 rồi dùng lại cho v16. Bước 5 chạy trên v14. Kế hoạch giữ nguyên điều này và ghi rõ trong tài liệu.

### 3.2 Mức 2: chạy lại phân tích (pipeline B)

| # | Lệnh | Đầu ra | Ghi chú |
|---|---|---|---|
| B1 | `python tools/build_reachability.py plan` | kế hoạch build | |
| B2 | `python tools/build_reachability.py wheels` | graph và facts của từng wheel trong `pyshare-build/63fca8065776/` | Chỉ cần cho N, S0–S4. Giới hạn 900 s và 10 GiB mỗi bản phát hành |
| B3 | `python tools/build_reachability.py facts` | `pyshare-build/facts-7/` | T1 chỉ cần bước này |
| B4 | `python tools/build_reachability.py projects --slice`, rồi `python tools/build_reachability.py projects --merge` | file project của slice, và của toàn môi trường đã gộp X.Y | |
| B5 | `python tools/pyshare_facts_cost.py --jobs 4` | `facts_seconds.json` | Chi phí của T1 (Table 11, "from scratch") |
| B6 | `python tools/pyshare_eval.py run --set eval --slice --tag slice-2 --jobs 3 --configs T1,B1,S0,S1,S2:5,S3:5,N,T3:3,S4:5` | `eval/slice-2/*` | **Run chính** (`run_slice.py`, `run_rest.py`) |
| B7 | `python tools/pyshare_eval.py run --set eval --merge ... --configs T1,...` | `eval/final/*` | Toàn môi trường (cần xác minh cờ chính xác trong log) |
| B8 | `python tools/pyshare_eval.py run --set eval --slice --tag ablation --configs A-names,A-params,A-cross,A-callback,A-declared,A-framework` | `eval/ablation` | |
| B9 | `python tools/pyshare_eval.py run --set eval --slice --tag context --seconds 600 --configs C1:16` | `eval/context` | |
| B10 | `python tools/pyshare_baselines.py pyflow --jobs 3`, `... pycg --jobs 6`, `... jarvis` | `eval/baselines/{pyflow,pycg,jarvis}` | 600 s CPU / 1.800 s wall, 10 GiB |
| B11 | `python tools/sca_baseline.py --labels v16 --out experiments/pyshare_evaluation/sca-v16` | `query_alerts.csv` | Đọc các lần quét đã có trong `sca-coverage-v15` |
| B12 | `python tools/pyshare_semgrep.py` | `eval/baselines/semgrep` | Đọc báo cáo trong `sca-four-v15-20261213` |
| B13 | `python tools/pyshare_eval.py score --set eval` | `scores.json` | |
| B14 | `python tools/pyshare_tables_v16.py misses` | `misses.json` | Chạy lại T1 với hạn 400 s |
| B15 | `python tools/snapshot_evaluation.py slice --skip eval/final eval/merged-try` | archive kèm SHA | |

Các lần quét SCA (`tools/run_scanners.py`, `run_semgrep_sc.py`, `pip_audit_batched_fallback.py`, Snyk) được làm ở đợt v15 và không chạy lại cho v16.

### 3.3 Mức 2: RQ3 localization (pipeline C)

```powershell
python -m pyshare.cli.main eval vf-prepare --cases experiments/vf/prepared_manifest_v6.jsonl --output-root experiments/vf/inputs --workers 2
python -m pyshare.cli.main eval vf-shard-plan experiments/vf/inputs/vf-input-aa79242b904b7c68 --shard-count 6 --output-root experiments/vf/shard-plans/vf-input-aa79242b904b7c68
python -m pyshare.cli.main eval vf-run-index-shard experiments/vf/inputs/vf-input-aa79242b904b7c68 experiments/vf/shard-plans/vf-input-aa79242b904b7c68/machine-00K-of-006/shard_manifest.json --run-id vf-v6-main --workers 2 --case-limit 0
python -m pyshare.cli.main eval vf-merge experiments/vf/inputs/vf-input-aa79242b904b7c68 --shard-run-dir ... (6 thư mục) --run-id vf-v6-main --output-root experiments/vf/results
```

Báo cáo **không** dùng `vf-metrics` (vì bộ khớp sai). Nó dùng `final_report/localization.py` đọc `output-rq3/*.zip`.

### 3.4 Mức 1: bảng và hình (pipeline D)

Thứ tự chạy, mỗi script đọc đầu ra của script trước:

| # | Lệnh (trong `experiments/pyshare_evaluation/final_report/`) | Ghi ra |
|---|---|---|
| D1 | `python results_v16.py` | `results/*.csv`, `results/numbers.json` (Table 8–11) |
| D2 | `python results_extra_v16.py` | `results/extra.json` |
| D3 | `python localization.py` | `data/ranks.json.gz` (đọc `output-rq3/*.zip`) |
| D4 | `python localization_stats.py` | `data/localization_stats.json` (Table 12) |
| D5 | `python targets.py` | `data/reached_v16.json` (chạy lại T1 với hạn 600 s) |
| D6 | `python targets_stats.py` | `data/targets_stats_v16.json`, `targets_moves_v16.json` (Table 13) |
| D7 | `python rq2_absent.py`, `python rq2_errors.py` | `results/rq2_absent.json`, `rq2_errors.json` |
| D8 | `python reuse_scale.py`, `python graph_stats_v16.py`, `python graph_scale_v16.py` | `data/reuse_scale.json`, `graph_*` |
| D9 | `python dataset_figures.py`, `python results_figures.py`, `python discussion_figures.py` | `figures/{dataset,results,discussion}/*.png`, `results/discussion.json` |
| D10 | `python fvra_method.py`, `fvra_transform.py`, `research_framework_*.py`, `vsdx_export.py` | Hình minh hoạ phương pháp |
| D11 | `uv run --no-project --with python-docx python build_results_docx.py [--prose] <style.docx> <out.docx>` | Bản Word |

Lưu ý: `sharing.py` vẫn chạy với `PYSHARE_DATASET=v15`. Các script `build_chapters.py`, `build_docx.py`, `figures.py`, `fvra_core.py`, `fvra_figure.py`, `fvra_components.py`, `research_framework.py`, `rq3_mcnemar.py`, `restructure_rq*_docx.py`, `dataset_main_preview.py`, `graph_hairball_v16.py`, `graph_figures_v16.py` thuộc các bản nháp cũ (v15) hoặc là công cụ một lần. Cần hỏi lại trước khi bỏ.

---

## 4. Cấu trúc đích

Đề xuất. **Giữ tên package `pyshare`** trong đợt này để không phá import và `pyproject.toml`; đổi tên thành `fvra` (nếu muốn) để một bước riêng ở cuối.

```
src/pyshare/
  fvra/                 # LÕI PHƯƠNG PHÁP (chuyển từ tools/)
    facts.py            #   <- tools/pyshare_facts.py   (FACTS_FORMAT giữ "facts-7")
    link.py             #   <- tools/pyshare_link.py    (CONFIGS T1, N, S0–S4, T3)
    context.py          #   <- tools/pyshare_context.py
    ablation.py         #   <- tools/pyshare_ablation.py
  graphs/               # engine call graph cho N, S0–S4 (analysis/callgraph, package/summary)
  entrypoints/          # analysis/project/{entrypoints,package_entrypoints}.py
  localization/         # giữ nguyên
  evaluation/
    store.py            #   <- phần build/kho của tools/build_reachability.py
    run.py, score.py    #   <- tools/pyshare_eval.py
    baselines/          #   <- tools/pyshare_baselines.py + reachability_worker.py
    sca.py, semgrep.py  #   <- tools/sca_baseline.py, pyshare_semgrep.py
    rq3/                #   <- rq3.py, vf_*.py, vf_modes/
  config.py             # MỘT nơi cho đường dẫn dữ liệu, DATASETS, engine id đã ghim
  cli/                  # chỉ giữ lệnh eval (+ lệnh mới cho pipeline B)
benchmark/              # <- experiments/reachability_pipeline (pipeline A), giữ nguyên tên step
report/                 # <- experiments/pyshare_evaluation/final_report (scripts, results/, data/, figures/)
tools/                  # chỉ còn wrapper mỏng giữ nguyên CLI cũ (python tools/pyshare_eval.py ...)
vendor/                 # giữ nguyên
docs/REPRODUCE.md       # mục 3 của tài liệu này, viết thành hướng dẫn
```

Code chết không chuyển sang. Nó vẫn còn trong tag `pre-refactor-2026-12-18`, và `docs/ARCHIVE.md` ghi lại vị trí.

---

## 5. Các giai đoạn thực hiện

Mỗi giai đoạn là một commit (hoặc vài commit) riêng, và **chỉ được qua giai đoạn sau khi kiểm hồi quy ở bước 0 cho kết quả giống hệt**.

**Làm trong worktree riêng.** Mọi việc refactor diễn ra ở `../F-VRA-refactor`, nhánh `refactor/structure`, tạo bằng `git worktree add -b refactor/structure ../F-VRA-refactor experiment`. Thư mục `F-VRA` (nhánh `experiment`) giữ nguyên làm bản gốc để đối chiếu. Worktree có `.venv` riêng (`uv sync --frozen --all-extras`), để bản cài editable của `pyshare` trỏ vào `src` của worktree chứ không phải của bản gốc. Dữ liệu ngoài git (kho graph, `facts-7`, `reachability-v16`, `output-rq3`, các lần quét SCA) chỉ nằm ở bản gốc. Worktree đọc chúng qua các junction chỉ dùng để đọc, và không lệnh dựng nào được chạy qua các junction đó. Khi refactor xong và mọi kiểm tra đều khớp, mới gộp `refactor/structure` về `experiment`.

### Giai đoạn 0: dựng lưới an toàn (chưa sửa code)

0.1. **Ghim engine id.** *(đã làm)* `tools/build_reachability.py` có `ENGINE_PINNED = "63fca8065776"` và `store_id()`. Mọi lệnh *đọc* kho (`pyshare_eval`, `pyshare_baselines`, `pyshare_facts_cost`, các script report, ...) dùng `store_id()`, luôn trả về giá trị ghim, trừ khi đặt `PYSHARE_ENGINE=live`. Lệnh *dựng* (`build_reachability.py wheels|projects`, `pyshare_dev.py`) vẫn dùng `engine_id()`. Vì vậy, nếu engine đổi (kể cả chỉ do dời file), graph mới sẽ được ghi vào một thư mục mới, không bao giờ ghi đè kho đã đóng băng.

0.2. **Script kiểm hồi quy `tools/check_golden.py`** *(đã làm)*. Chạy trong worktree, với `.venv` của worktree:

| Lệnh | Kiểm gì | Thời gian |
|---|---|---|
| `check_golden.py hash` | SHA-256 của 16 cây trong golden set (mục 2), so với `docs/golden-sha256.txt` | ~5 phút |
| `check_golden.py rerun` | chạy lại D1, D2, D4, D6, D7 (`rq2_errors`, `rq2_absent`), B12 `pyshare_semgrep`, B13 `score --tag slice-2`, rồi dùng `git status` để thấy file nào đổi | ~2 phút |
| `check_golden.py sca` | chạy lại B11 `sca_baseline` ra thư mục tạm, so byte với `sca-v16/` | ~15 giây |
| `check_golden.py t1` | liên kết lại bằng T1 cho 20 ứng dụng cố định (seed 16, trong số các ứng dụng chạy xong dưới 20 s), so câu trả lời với `eval/slice-2/T1`, bỏ qua các trường thời gian | ~15 giây |
| `check_golden.py facts` | trích lại facts cho 30 nguồn cố định (seed 7), so với `facts-7/`, không ghi gì | ~45 giây |
| `check_golden.py all` | tất cả các lệnh trên | ~8 phút |

`rerun` ghi đè đầu ra tại chỗ, như các script vẫn làm, nên chỉ chạy nó khi worktree sạch. Nếu có lệch, xem bằng `git diff`, rồi `git checkout` để trả lại file cũ.

Kết quả lần đầu, trên `refactor/structure` khi đã ghim engine id: cả 5 lệnh đều khớp, pytest cho 335 passed và 15 skipped. Lệch duy nhất ban đầu nằm ở `sca-v16/`: `core.autocrlf=true` đổi LF thành CRLF khi checkout. Đã sửa bằng cách thêm `/experiments/pyshare_evaluation/sca-v16/** -text` vào `.gitattributes`. Lưu ý: một bản clone mới cũng phải có `.gitattributes` này thì mới khớp byte.

0.3. **Sao lưu dữ liệu ngoài git** *(đã làm)* vào `F-VRA-backups/data-2026-12-18/`, có `README.md` đi kèm. Gồm `output-rq3` (4,5 GB), `pyshare-build/63fca8065776` (1,3 GB), `facts-7` (2,5 GB), `eval/baselines/jarvis`, `sca-coverage-v15`, `sca-four-v15-20261213`, cùng danh sách gói đã freeze của `baseline-env` và `jarvis-env`. Không chép `reachability-v16` vì nó nặng 64 GB.

0.4. **Junction dữ liệu cho worktree** *(đã làm)*: `python tools/link_data.py --source ../F-VRA`. Trước khi chạy `git clean -x`, `git worktree remove` hay xoá worktree, phải chạy `python tools/link_data.py --unlink`, vì các lệnh đó có thể đi theo junction và xoá dữ liệu gốc.

### Giai đoạn 1: dọn code chết

- Xoá các file ở mục 1.2, cùng các test chỉ kiểm chúng. Ghi `docs/ARCHIVE.md`: nhóm nào, ở commit nào, vì sao bỏ.
- Chạy `check_golden.py`.
- Rủi ro thấp, vì bao đóng import cho thấy không pipeline nào dùng các file này. Riêng hai nhóm cần xác nhận lại trước khi xoá: các lệnh CLI "sản phẩm" (`localize`, `scan`) và `src/pyshare/cve_vf` (code dựng seed).

### Giai đoạn 2: gom cấu hình và đường dẫn

- Tạo `src/pyshare/config.py`: `REPO`, `RUNS`, `DATASETS`, dataset mặc định, `ENGINE_ID_PINNED`, `FACTS_FORMAT`. `build_reachability.py` và các script report import từ đây.
- Bỏ phụ thuộc `pyshare_dev.OLD` (`../pyshare`) khỏi luồng v16, hoặc chỉ kích hoạt với `--set dev`.
- Đổi mặc định `PYSHARE_DATASET` thành `v16`, hoặc bắt buộc khai báo rõ.
- Đường dẫn máy cụ thể (`launch.ps1`, `source_path` tuyệt đối): ghi chú lại, không sửa file đã đóng băng.

### Giai đoạn 3: đưa lõi F-VRA vào `src`

- Chuyển `pyshare_facts`, `pyshare_link`, `pyshare_context`, `pyshare_ablation` sang `src/pyshare/fvra/`. Giữ `tools/pyshare_*.py` làm wrapper `from pyshare.fvra.link import *`, để các lệnh cũ và các script report vẫn chạy.
- **Không đổi logic.** Chỉ di chuyển và sửa import. `FACTS_FORMAT` giữ `facts-7`.
- Chạy `check_golden.py` (facts và câu trả lời T1 trên mẫu phải trùng).

### Giai đoạn 4: tách `build_reachability.py` và `pyshare_eval.py`

- `build_reachability.py` (783 dòng) đang làm bốn việc: kế hoạch, wheels, facts, projects. Tách thành `evaluation/store.py` cộng lệnh CLI.
- `pyshare_eval.py`: tách `cases()`, `answer()`, `score()`. Hàm `answer()` là quy tắc quyết định trong Methodology §2.3, nên cần test riêng.
- Chuyển engine call graph (`analysis/callgraph`) **sau cùng, hoặc không chuyển**. Nếu chuyển thì phải dựa vào giá trị đã ghim ở 0.1.

### Giai đoạn 5: pipeline dataset và report

- `experiments/reachability_pipeline` → `benchmark/`. Giữ tên file `stepNN_*.py`, vì tài liệu v16 trích theo tên này. Các file `PROTOCOL_*`, `RUN_REPORT_reachability-v3…v8`, `PROGRESS_*` của các đợt cũ chuyển vào `benchmark/history/`.
- `final_report` → `report/`, thêm `report/run_all.py` chạy D1 → D9 theo đúng thứ tự, có tuỳ chọn `--check` để so với golden set.
- Sửa docstring còn ghi "v15 / 350 repositories" ở `targets.py` và `targets_stats.py`.

### Giai đoạn 6: tài liệu và dữ liệu lớn

- Viết `docs/REPRODUCE.md` từ mục 3. Cập nhật `README.md` (README hiện tại vẫn mô tả "PyShare" như một sản phẩm, và thiếu pipeline B).
- Xử lý file lớn trong git. **Cần bạn quyết định**: để nguyên; chuyển sang Git LFS; hay chỉ giữ bản zip trên GitHub Release kèm SHA-256 (`data/_scans/snyk` 126 MB, `reachability_pipeline/results` 65 MB, `experiments/vf` 93 MB).

### Giai đoạn 7 (tuỳ chọn, sau refactor)

- Sửa bug bộ khớp tên của RQ3 trong `vf_metrics`/`rq3` cho khớp `localization.py`. Commit riêng, kèm số liệu trước và sau.
- Cố định `PYTHONHASHSEED` cho patch tracker.
- Đổi tên package `pyshare` → `fvra`.

---

## 6. Việc cần xác minh trước khi bắt đầu

- [x] Cờ chính xác của run `eval/final`: `--merge --tag final` (results_v16.py đọc `cases(merged=True)` cho run này).
- [x] Cách dựng `baseline-env`: `evaluation/envs/baseline-env.txt` (pycg 0.0.8; PyFlow nạp từ `vendor/pyflow`).
- [x] `output-rq3/*.zip` và `pyshare-build` đủ để chạy lại D1–D7: `check_golden rerun` qua.
- [x] Kết quả `pytest` trước refactor (xem mục 7).
- [x] Các script report cũ ở cuối mục 3.4: bỏ, theo yêu cầu chỉ giữ một phiên bản (xem docs/ARCHIVE.md).

## 7. Trạng thái test trước refactor

18/12/2026, tại commit `f2672f19a`: `pytest` cho **335 passed, 15 skipped** (96 s). Chạy bằng `.venv/Scripts/python.exe -m pytest -q`. Sau giai đoạn 1, số test sẽ giảm vì các test của code chết bị xoá theo; số test còn lại phải đạt hết.

## 8. Kết quả giai đoạn 1 (18/12/2026, nhánh `refactor/structure`)

Đã làm: chỉ giữ v16, chuyển code vào `benchmark/`, `evaluation/`, `src/pyshare/fvra/`, `report/`, `tools/`, chuyển dữ liệu vào `data/` theo `src/pyshare/paths.py`, xoá code chết theo bao đóng import từ các điểm vào còn dùng. Cách chạy lại nằm ở `docs/REPRODUCE.md`, những gì đã bỏ nằm ở `docs/ARCHIVE.md`.

Kiểm tra: `pytest` cho 244 passed (các test của code đã xoá bị xoá theo). `tools/check_golden.py all` qua: hash của 18 cây, chạy lại các bước báo cáo, SCA, T1 trên 20 ứng dụng, facts của 30 nguồn. Ba thay đổi có chủ đích được ghi trong `docs/ARCHIVE.md`.

Còn lại: gộp `refactor/structure` về `experiment` cùng các sửa JARVIS-trong-RQ1 chưa commit ở checkout gốc; sau đó dùng `python tools/link_data.py --source <checkout cũ> --move` để chuyển dữ liệu ngoài git sang cấu trúc mới. Các file `facts-7/sources.txt` ghi đường dẫn tuyệt đối của checkout cũ, nên kiểm tra `facts` cần chạy trước khi chuyển hoặc sau khi sửa đường dẫn đó.

### 8.1 Kiểm tra lại sau refactor (18/12/2026)

- `check_golden.py` có thêm `graphs` (dựng lại đồ thị của 30 wheel), `runs` (mọi cấu hình B6–B9 trên 5 ứng dụng mỗi run) và `baselines` (PyCG, PyFlow, JARVIS trên 5 ứng dụng); cả ba ra cùng kết quả, trừ thời gian.
- Pipeline A: `build_dataset` cho đúng mọi bảng của bản phát hành; `export_outputs` cho đúng 62 file của `data/benchmark/steps`; `describe_steps` cho đúng mọi số.
- Pipeline C: `vf-shard-plan` cho đúng các plan. Sáu file input RQ3 đã lưu với CRLF nên không khớp mã băm trong manifest; đã đổi sang LF để khớp lại.
- Sửa: import cũ trong `build_store.py` và `baselines.py`; `baselines.py` resolve workspace và có `--out`; `export_outputs.py` không resolve qua junction; `localization.py` ghi gzip với mtime cố định; `measure.py` tìm `compare.py` trong `evaluation/sca_scans/four`.
