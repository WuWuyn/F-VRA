<#
Re-run the experiments. Run scripts/setup.ps1 first. Each part starts from the frozen outputs of the part
before it, so any part can run alone.

  scripts/reproduce.ps1 tables           every table and figure from the frozen answers (about 30 minutes)
  scripts/reproduce.ps1 rq1              the RQ1 analyses: store, F-VRA runs, baselines, SCA, scores (days)
  scripts/reproduce.ps1 rq2 -Shard 1     one of the six machine shards of the RQ2 localization (Conda env fvra-vf)

-Jobs sets the parallel workers of rq1 (default 3). Outputs are written in place, as in the study.
#>
param(
    [Parameter(Mandatory = $true)][ValidateSet("tables", "rq1", "rq2")][string]$Part,
    [ValidateRange(1, 6)][int]$Shard = 1,
    [int]$Jobs = 3
)
$ErrorActionPreference = "Stop"
$Repo = Split-Path $PSScriptRoot -Parent
Set-Location $Repo
$env:PYTHONUTF8 = "1"
$Python = Join-Path $Repo ".venv/Scripts/python.exe"

function Invoke-Python([string]$Folder, [string[]]$Arguments, [string]$Interpreter = $Python) {
    Write-Host ">> $Folder> python $($Arguments -join ' ')"
    Push-Location (Join-Path $Repo $Folder)
    try {
        & $Interpreter @Arguments
        if ($LASTEXITCODE -ne 0) { throw "python $($Arguments -join ' ') failed with exit code $LASTEXITCODE" }
    } finally { Pop-Location }
}

switch ($Part) {
    "tables" {
        # Answers derived from the frozen scans and runs.
        Invoke-Python "." @("evaluation/sca_alerts.py", "--out", "data/sca/alerts")
        Invoke-Python "." @("evaluation/semgrep_answers.py")
        Invoke-Python "." @("evaluation/run_eval.py", "score", "--tag", "slice-2")
        Invoke-Python "." @("evaluation/misses.py")
        # RQ1: effectiveness, SCA alerts, configurations, ablation, cost, JARVIS.
        foreach ($script in "results_v16.py", "results_extra_v16.py", "results_jarvis_v16.py") {
            Invoke-Python "report" @($script)
        }
        # RQ2: localization ranks and what the localized functions change in the verdicts.
        foreach ($script in "localization.py", "localization_stats.py", "targets.py", "targets_stats.py",
                            "localization_errors.py", "localization_absent.py") {
            Invoke-Python "report" @($script)
        }
        # Reuse, graph sizes and the figures.
        foreach ($script in "reuse_scale.py", "graph_stats_v16.py", "graph_scale_v16.py") {
            Invoke-Python "report" @($script)
        }
        # Every figure of the paper, the dataset tables and the Discussion numbers come from one notebook.
        Invoke-Python "report" @("-m", "jupyter", "nbconvert", "--to", "notebook", "--execute", "--inplace",
                                 "springer_figures.ipynb")
    }
    "rq1" {
        Invoke-Python "." @("evaluation/build_store.py", "plan")
        Invoke-Python "." @("evaluation/build_store.py", "wheels")
        Invoke-Python "." @("evaluation/build_store.py", "facts")
        Invoke-Python "." @("evaluation/build_store.py", "projects", "--slice")
        Invoke-Python "." @("evaluation/build_store.py", "projects", "--merge")
        Invoke-Python "." @("evaluation/facts_cost.py", "--jobs", "4")
        Invoke-Python "." @("evaluation/run_eval.py", "run", "--slice", "--tag", "slice-2", "--jobs", "$Jobs",
                            "--configs", "T1,B1,S0,S1,S2:5,S3:5,N,T3:3,S4:5")
        Invoke-Python "." @("evaluation/run_eval.py", "run", "--merge", "--tag", "final", "--jobs", "$Jobs",
                            "--configs", "T1,B1,S0,S1,S2:5,S3:5,N,T3:3")
        Invoke-Python "." @("evaluation/run_eval.py", "run", "--slice", "--tag", "ablation", "--jobs", "$Jobs",
                            "--configs", "A-names,A-params,A-cross,A-callback,A-declared,A-framework")
        Invoke-Python "." @("evaluation/run_eval.py", "run", "--slice", "--tag", "context", "--jobs", "$Jobs",
                            "--seconds", "600", "--configs", "C1:16")
        Invoke-Python "." @("evaluation/baselines.py", "pyflow", "--jobs", "$Jobs")
        Invoke-Python "." @("evaluation/baselines.py", "pycg", "--jobs", "$($Jobs * 2)")
        Invoke-Python "." @("evaluation/baselines.py", "jarvis")
        Invoke-Python "." @("evaluation/sca_alerts.py", "--out", "data/sca/alerts")
        Invoke-Python "." @("evaluation/semgrep_answers.py")
        foreach ($tag in "slice-2", "final", "ablation", "context", "baselines") {
            Invoke-Python "." @("evaluation/run_eval.py", "score", "--tag", $tag)
        }
    }
    "rq2" {
        # Run inside the Conda environment: conda activate fvra-vf. The prepared input is in git.
        $vfInput = "data/localization/inputs/vf-input-aa79242b904b7c68"
        $plans = "data/localization/shard-plans/vf-input-aa79242b904b7c68"
        $conda = (Get-Command python).Source
        Invoke-Python "." @("-m", "fvra.cli.main", "eval", "vf-shard-plan", $vfInput, "--shard-count", "6",
                            "--output-root", $plans) $conda
        Invoke-Python "." @("-m", "fvra.cli.main", "eval", "vf-run-index-shard", $vfInput,
                            "$plans/machine-00$Shard-of-006/shard_manifest.json", "--run-id", "vf-cross-machine-v1",
                            "--workers", "2", "--case-limit", "0") $conda
    }
}
Write-Host "Done: $Part."
