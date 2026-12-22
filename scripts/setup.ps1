<#
Install the environments of the experiments. Run from any folder, in PowerShell:

  scripts/setup.ps1                  project environment (.venv, Python 3.12): enough for the tables and figures
  scripts/setup.ps1 -Baselines       also PyCG, PyFlow and JARVIS (envs/), for RQ1 step B10
  scripts/setup.ps1 -Localization    also the Conda environment fvra-vf (Python 3.11), for RQ2

Needs uv (https://docs.astral.sh/uv/); -Localization also needs conda and conda-lock.
#>
param([switch]$Baselines, [switch]$Localization)
$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)
$env:PYTHONUTF8 = "1"

function Invoke-Checked([string]$Program, [string[]]$Arguments) {
    Write-Host ">> $Program $($Arguments -join ' ')"
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program failed with exit code $LASTEXITCODE" }
}

if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
    throw "uv is not installed: powershell -ExecutionPolicy ByPass -c `"irm https://astral.sh/uv/install.ps1 | iex`""
}

# Project environment, pinned by uv.lock.
Invoke-Checked uv @("sync", "--frozen", "--all-extras", "--python", "3.12")

if ($Baselines) {
    # PyCG from PyPI and PyFlow from vendor/pyflow, in envs/baseline-env.
    Invoke-Checked uv @("venv", "-p", "3.12", "envs/baseline-env")
    Invoke-Checked uv @("pip", "install", "-p", "envs/baseline-env", "-r", "evaluation/envs/baseline-env.txt")
    # JARVIS is downloaded from its upstream commit and checked file by file, then run in envs/jarvis-env.
    Invoke-Checked ".venv/Scripts/python.exe" @("evaluation/fetch_jarvis.py")
    Invoke-Checked uv @("venv", "-p", "3.12", "envs/jarvis-env")
    Invoke-Checked uv @("pip", "install", "-p", "envs/jarvis-env", "-r", "evaluation/envs/jarvis-env.txt")
}

if ($Localization) {
    Invoke-Checked conda-lock @("install", "-n", "fvra-vf", "conda-lock.yml")
    Invoke-Checked conda @("run", "-n", "fvra-vf", "python", "-m", "pip", "install", "--no-deps", "--editable", ".")
    if (-not (Test-Path .env)) {
        Copy-Item .env.example .env
        Write-Host "Wrote .env from .env.example: set the model endpoints in it before running the model modes."
    }
}

Write-Host "Done."
