$ErrorActionPreference = "Continue"
$crates = Get-ChildItem -Path "crates" -Filter "Cargo.toml" | ForEach-Object { $_.FullName }
foreach ($p in $crates) {
    $rel = $p.Replace("C:\Users\jrein\Documents\security_agent_mvp\", "")
    $deps = (Get-Content -LiteralPath $p -Raw).Matches '\[[A-Za-z0-9_]+(=\s*\{.*\})?\s' | ForEach-Object { $_.Groups[1].Value }
    Write-Output "=== $($rel.Split('.')[0]) ==="
    $deps | Sort-Object -Unique | ForEach-Object { Write-Output "  - $_" }
    Write-Output ""
}
