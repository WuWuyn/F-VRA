"""Where every pipeline finds its data. This is the only place that names data folders.

data/
  seeds/        CVE-to-vulnerable-function seed that step 1 of the benchmark starts from
  benchmark/    pipeline A: step outputs (steps/), labels, and the workspace (outside git)
  dataset/      the released benchmark, fvra-reachability-v16, with its SHA256SUMS
  evaluation/   pipeline B: frozen inputs/, the answers of every configuration in eval/, logs/
  store/        facts (facts-7/) and graphs (63fca8065776/) of every package and application
  sca/          scans/ of the four SCA tools and the per-query alerts/ built from them
  localization/ pipeline C: the prepared manifest, frozen inputs/ and the run archives in outputs/
envs/           the Python environments of the PyCG, PyFlow and JARVIS baselines (outside git)
report/         pipeline D: scripts, results/, data/ and figures/ of the report
"""

from __future__ import annotations

from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DATA = REPO / "data"

SEEDS = DATA / "seeds"
CVE_VF_SEED = SEEDS / "fvra_cve_vf_benchmark.jsonl"

BENCHMARK = DATA / "benchmark"
BENCHMARK_STEPS = BENCHMARK / "steps"           # exported outputs of every step, hashed in index.json
WORKSPACE = BENCHMARK / "workspace"             # cloned repositories, wheels, installs (outside git)
PATH_LABELS = BENCHMARK / "path_labels"         # path labels of step 7 (outside git)
PATH_LABEL_SHEET = PATH_LABELS / "path-review-sheet.csv"  # the final label of every query; file name as sealed
LIBRARY_LABELS = BENCHMARK / "library_labels"   # library or application labels of step 4.1
VF_LABELS = BENCHMARK / "vf_labels"             # vulnerable functions per release of step 6 (outside git)
VF_LABEL_SHEET = VF_LABELS / "vf-review-sheet.csv"  # the vulnerable functions of every release; file name as sealed
CALIBRATION = BENCHMARK / "calibration"         # limits and trial runs of step 5 (outside git)

DATASET = DATA / "dataset/fvra-reachability-v16"
CVE_VF_DATASET = DATA / "dataset/fvra-cve-vf"

EVALUATION = DATA / "evaluation"
INPUTS = EVALUATION / "inputs"                  # queries, scopes, entry points, labels; digest.json
ENTRY_POINTS = INPUTS / "entrypoints.jsonl"
EVAL = EVALUATION / "eval"                      # one folder per run tag, one per configuration below it

STORE = DATA / "store"
# The store every result was read from. The build step names its folder after a hash of the call-graph
# engine's source (evaluation/build_store.py engine_id()); moving those files changes the hash, so the
# tools that read the store use this pinned name.
ENGINE_PINNED = "63fca8065776"
FACTS_FORMAT = "facts-7"

SCA = DATA / "sca"
SCA_COVERAGE = SCA / "scans/coverage"           # OSV, pip-audit, Semgrep, Snyk on the pinned packages
SCA_FOUR = SCA / "scans/four"                   # Semgrep Supply Chain and Snyk on the project sources
SCA_ALERTS = SCA / "alerts"                     # query_alerts.csv and summary.json

LOCALIZATION = DATA / "localization"
CVE_VF_RAW = LOCALIZATION / "cve_vf_benchmark_raw.jsonl"           # as collected, before adjudication.json
LOCALIZATION_INPUTS = LOCALIZATION / "inputs/vf-input-aa79242b904b7c68"
LOCALIZATION_OUTPUTS = LOCALIZATION / "outputs"                   # *-vf-cross-machine-v1.zip (outside git)

ENVS = REPO / "envs"
BASELINE_PYTHON = ENVS / "baseline-env/Scripts/python.exe"   # PyCG and PyFlow
JARVIS_PYTHON = ENVS / "jarvis-env/Scripts/python.exe"

REPORT = REPO / "report"
