$ErrorActionPreference = "Stop"
$root = Resolve-Path (Join-Path $PSScriptRoot "..\..")
Set-Location (Join-Path $root "lab/vm")

$vagrant = Get-Command vagrant -ErrorAction SilentlyContinue
if (-not $vagrant) {
    Write-Error "VM acceptance blocked: Vagrant is not installed. Install Vagrant plus VirtualBox or elevated Hyper-V, then rerun."
    exit 2
}

Write-Host "[vm] validating VM acceptance topology"
& vagrant validate
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

Write-Host "[vm] VM acceptance bootstrap is ready; snapshot/reboot/rollback checks require host-specific acceptance tooling"
& vagrant status
exit $LASTEXITCODE
