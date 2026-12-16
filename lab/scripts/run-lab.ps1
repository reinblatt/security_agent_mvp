param([switch]$BuildOnly)
$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Write-Host "[lab] building/running docker lab from $root"
docker compose -f "$root/lab/compose.lab.yml" up --build --abort-on-container-exit --exit-code-from test-runner