$cratesDir = "crates"
foreach ($c in Get-ChildItem -Path $cratesDir -Filter "Cargo.toml" | Where-Object { $_.Name -ne "console/Cargo.toml" }) {
  $name = $c.Name.Split('/')[0]
  $content = Get-Content -LiteralPath $c.FullName -Raw
  $rel = $c.FullName.Replace("C:\Users\jrein\Documents\security_agent_mvp\", "")
  Write-Output ("=== {0} ({1}) ===" -f $rel.Split('.')[0], $name)
  # match dependency lines like: key = "1.0" or key = { ... }
  $lines = $content -split "`n"
  foreach ($l in $lines) {
    $m = $l.Match("^\s*([a-zA-Z0-9_]+)\s*=\s*".*)
    if ($m) { Write-Output ("  {0,-18} {1}" -f $m.Groups[1].Value, $m.Groups[2].Value.Trim()) }
  }
}
