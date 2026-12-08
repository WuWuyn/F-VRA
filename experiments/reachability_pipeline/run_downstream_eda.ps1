[CmdletBinding()]
param(
    [string]$WorkDir,
    [switch]$DiscoveryOnly,
    [switch]$Offline,
    [string]$RunnerRequirements,
    [switch]$LegacySearch
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
if (-not $WorkDir) {
    $WorkDir = Join-Path $repoRoot 'artifacts\pipeline_runs\reachability'
}

$uvArgs = @('run', '--no-project', '--with-editable', '.')
if ($RunnerRequirements) {
    $uvArgs += @('--with-requirements', (Resolve-Path -LiteralPath $RunnerRequirements).Path)
}
$edaArgs = @(
    'python', '-m', 'experiments.reachability_pipeline.step02_eda',
    '--work', ($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WorkDir))
)
$localEnv = Join-Path $repoRoot '.env'
if ($Offline) {
    $uvArgs += '--offline'
    $edaArgs += '--offline'
} elseif (-not $env:UV_ENV_FILE -and (Test-Path -LiteralPath $localEnv -PathType Leaf)) {
    $uvArgs += @('--env-file', '.env')
}
if ($DiscoveryOnly) {
    $edaArgs += '--discovery-only'
}
if ($LegacySearch) {
    $edaArgs += '--legacy-search'
}

Push-Location -LiteralPath $repoRoot
try {
    & uv @uvArgs @edaArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Downstream EDA failed. Completed inputs are retained in $WorkDir."
    }
}
finally {
    Pop-Location
}
