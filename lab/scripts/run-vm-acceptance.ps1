param(
    [switch]$Up,
    [switch]$SnapshotSmoke,
    [switch]$RebootSmoke
)
$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location (Join-Path $root "lab/vm")

$vagrant = Get-Command vagrant -ErrorAction SilentlyContinue
$vagrantExe = if ($vagrant) { $vagrant.Source } elseif (Test-Path "$env:ProgramFiles\Vagrant\bin\vagrant.exe") {
    "$env:ProgramFiles\Vagrant\bin\vagrant.exe"
} else {
    $null
}
if (-not $vagrantExe) {
    Write-Error "VM acceptance blocked: Vagrant is not installed. Install Vagrant plus VirtualBox or elevated Hyper-V, then rerun."
    exit 2
}

Write-Host "[vm] validating VM acceptance topology"
& $vagrantExe validate
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if ($Up -or $SnapshotSmoke -or $RebootSmoke) {
    Write-Host "[vm] booting Ubuntu 24.04 acceptance host"
    & $vagrantExe up ubuntu2404 --provider=virtualbox
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if ($RebootSmoke) {
    Write-Host "[vm] reboot smoke"
    & $vagrantExe ssh ubuntu2404 -c 'sudo touch /var/lib/safe-endpoint-reboot-marker'
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $vagrantExe reload ubuntu2404
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $vagrantExe ssh ubuntu2404 -c 'test -e /var/lib/safe-endpoint-reboot-marker && sudo rm -f /var/lib/safe-endpoint-reboot-marker'
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Host "[vm] reboot preserved and cleaned VM marker"
}

if ($SnapshotSmoke) {
    $snapshot = "vm-acceptance-$([DateTime]::UtcNow.ToString('yyyyMMddHHmmss'))"
    Write-Host "[vm] snapshot smoke: $snapshot"
    & $vagrantExe snapshot save ubuntu2404 $snapshot
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $vagrantExe ssh ubuntu2404 -c 'sudo touch /var/lib/safe-endpoint-vm-marker'
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $vagrantExe snapshot restore ubuntu2404 $snapshot
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & $vagrantExe ssh ubuntu2404 -c 'test ! -e /var/lib/safe-endpoint-vm-marker'
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Host "[vm] snapshot restore removed VM marker"
}

Write-Host "[vm] VM acceptance bootstrap status"
& $vagrantExe status
exit $LASTEXITCODE
