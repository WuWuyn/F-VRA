[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet(1, 2)]
    [int]$Step,

    [string]$WorkDir,
    [string]$Protocol,
    [string]$AdvisoryArchive,
    [string]$CveArchive,

    [ValidateRange(1, 2147483647)]
    [int]$ScreenLimit = 15,

    [switch]$Offline,
    [string]$RunnerRequirements
)

$ErrorActionPreference = 'Stop'
$repoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
if (-not $WorkDir) {
    $WorkDir = Join-Path $repoRoot 'artifacts\pipeline_runs\reachability'
}

$collectionArgs = @(
    'python', '-m', 'experiments.reachability_pipeline.collection',
    '--step', "$Step",
    '--work', ($ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($WorkDir)),
    '--screen-limit', "$ScreenLimit"
)
if ($Protocol) {
    $collectionArgs += @('--protocol', (Resolve-Path -LiteralPath $Protocol).Path)
}
if ($AdvisoryArchive) {
    $collectionArgs += @('--advisory-archive', (Resolve-Path -LiteralPath $AdvisoryArchive).Path)
}
if ($CveArchive) {
    $collectionArgs += @('--cve-archive', (Resolve-Path -LiteralPath $CveArchive).Path)
}

$uvArgs = @('run', '--no-project', '--with-editable', '.')
if ($RunnerRequirements) {
    $uvArgs += @('--with-requirements', (Resolve-Path -LiteralPath $RunnerRequirements).Path)
}
$localEnv = Join-Path $repoRoot '.env'
if ($Offline) {
    $uvArgs += '--offline'
    $collectionArgs += '--offline'
} elseif (-not $env:UV_ENV_FILE -and (Test-Path -LiteralPath $localEnv -PathType Leaf)) {
    $uvArgs += @('--env-file', '.env')
}
Push-Location -LiteralPath $repoRoot
try {
    & uv @uvArgs @collectionArgs
    if ($LASTEXITCODE -ne 0) {
        throw "Collection step $Step failed. Completed inputs are retained in $WorkDir."
    }
}
finally {
    Pop-Location
}
