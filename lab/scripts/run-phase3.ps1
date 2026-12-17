param([switch]$BuildOnly)
$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$compose = "$root/lab/compose.lab.yml"

Write-Host "[phase3] building core lab image"
docker compose -f $compose build init
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[phase3] building Ubuntu, Debian, and Rocky action hosts"
docker compose -f $compose build agent-ubuntu-staging agent-debian agent-rocky
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if ($BuildOnly) { exit 0 }

Write-Host "[phase3] starting apt/dnf action hosts"
docker compose -f $compose up -d agent-debian agent-rocky
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[phase3] Debian/apt package inventory"
docker compose -f $compose exec -T agent-debian dpkg-query -W "-f=`${binary:Package} `${Version}\n" | Select-Object -First 5
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
docker compose -f $compose exec -T agent-debian apt-get -s upgrade
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[phase3] Rocky/dnf package inventory"
$dnfInventory = docker compose -f $compose exec -T agent-rocky rpm -qa --qf "%{NAME} %{VERSION}-%{RELEASE}`n"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$dnfInventory | Select-Object -First 5
docker compose -f $compose exec -T agent-rocky dnf -y --assumeno update
$dnfRc = $LASTEXITCODE
if ($dnfRc -ne 0 -and $dnfRc -ne 100 -and $dnfRc -ne 1) { exit $dnfRc }

Write-Host "[phase3] VM-only acceptance remains gated: snapshots, reboot, rollback, SELinux"
