param([switch]$BuildOnly)
$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$compose = "$root/lab/compose.lab.yml"

Write-Host "[lab] building docker lab from $root"
docker compose -f $compose build
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if ($BuildOnly) {
    exit 0
}

Write-Host "[lab] starting bounded core lab (db, init, ingest, signer, api, enroll agent)"
docker compose -f $compose up -d db init ingest signer api agent-enroll mirror
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[lab] running end-to-end test runner"
docker compose -f $compose run --rm test-runner
exit $LASTEXITCODE