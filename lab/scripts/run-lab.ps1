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
# Sequential: agent-ubuntu-staging's Dockerfile COPYs --from the lab image,
# which is only current after `init` (safe-endpoint-lab:local) finishes.
docker compose -f $compose build init
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
docker compose -f $compose build agent-ubuntu-staging
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if ($BuildOnly) {
    exit 0
}

# Reset mutable state volumes so reruns are deterministic: enrollment tokens
# are single-use and persisted ingest state would otherwise reject re-enroll.
# labstate (PKI/trust keys) and oidcstate (JWKS doc) are kept — the e2e
# restores jwks.json to k1 itself, and keeping the CA stable preserves any
# externally provisioned material (e.g. lab/vm trust bundles).
Write-Host "[lab] resetting mutable state volumes (labstate/oidcstate kept)"
docker compose -f $compose down
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
# Remove only volumes that exist (compose may not have created all of them
# yet); lab_labstate/lab_oidcstate are intentionally kept.
docker volume ls -q --filter "name=^lab_" |
  Where-Object { $_ -notin @('lab_labstate', 'lab_oidcstate') } |
  ForEach-Object { docker volume rm $_ | Out-Null }

Write-Host "[lab] starting bounded core lab (db, init, ingest, signer, api, enroll agent)"
docker compose -f $compose up -d db init ca ingest signer api api-oidc jwks agent-enroll agent-ubuntu-staging mirror
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[lab] running end-to-end test runner"
docker compose -f $compose run --rm test-runner
exit $LASTEXITCODE