$wanted = @(
  "ed25519-dalek", "ed25519", "ml-dsa", "tough", "webauthn-rs", "wasmtime",
  "ml-kem", "ml-kem-dilithium2", "digest", "signature", "sha2", "base64",
  "rand", "hex", "subtle", "crypto-bigint", "k256", "p256", "pem", "rcgen",
  "tokio", "hyper", "axum", "axum-server", "rustls", "reqwest", "once_cell",
  "thiserror", "chrono", "sqlx", "webauthn", "ed25519-consensus"
)
$src = "$env:USERPROFILE\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f"
foreach ($w in $wanted) {
  $found = (Get-ChildItem -Path $src | Where-Object { $_.Name -like "$w-*" }).Name -join ", "
  if ($found) { Write-Output ("  {0,-20} => {1}" -f $w, $found) }
  else { Write-Output ("  {0,-20} => NOT CACHED" -f $w) }
}
