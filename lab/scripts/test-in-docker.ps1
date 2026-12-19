# Run full workspace validation in a clean Linux container (runs openssl-gated TLS tests).
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
docker build -f "$root/lab/dockerfiles/Dockerfile.ci" -t safe-endpoint-ci "$root"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
docker run --rm safe-endpoint-ci
exit $LASTEXITCODE