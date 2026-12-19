param([switch]$BuildOnly)
$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$compose = "$root/lab/compose.lab.yml"

try {
    $dockerMemBytes = [long](docker info --format "{{.MemTotal}}" 2>$null)
    if ($LASTEXITCODE -ne 0 -or $dockerMemBytes -le 0) {
        throw "Docker daemon is unavailable"
    }
} catch {
    Write-Error "[lab] Docker daemon is unavailable. Start Docker Desktop and retry."
    exit 1
}
$minimumMemBytes = [long]6 * 1024 * 1024 * 1024
if ($dockerMemBytes -lt $minimumMemBytes) {
    $allocatedGiB = [math]::Round($dockerMemBytes / 1GB, 1)
    Write-Error "[lab] Docker has only $allocatedGiB GiB available; at least 6 GiB is required (8 GiB recommended). Increase Docker Desktop memory and retry."
    exit 1
}

Write-Host "[lab] building minimal docker lab image from $root"
docker compose -f $compose build init agent-ubuntu-staging
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if ($BuildOnly) {
    exit 0
}

Write-Host "[lab] starting bounded core lab (db, init, ingest, signer, api, enroll agent)"
docker compose -f $compose up -d db init ingest signer api api-oidc jwks agent-enroll agent-ubuntu-staging mirror
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[lab] running end-to-end test runner"
docker compose -f $compose run --rm test-runner
exit $LASTEXITCODE