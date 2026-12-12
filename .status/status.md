# Safe Endpoint Agent — Rebuild Status

**Last updated:** December 2026
**Authoritative status:** `docs/STATUS.md`

## Summary

The security core is implemented and verified by automated tests. Server/lab
scaffolding remains for later phases.

- **Tests:** 56 passing (`cargo test --workspace`)
- **Lint:** `cargo clippy --workspace --all-targets -- -D warnings` → exit 0

### Done

- `proto`: signed envelope types, canonical bytes, typed params (7 tests)
- `crypto`: hybrid Ed25519 + ML-DSA-65, keystore, WebAuthn verifier (6 tests)
- `trust`: threshold metadata, root rotation, approver set, policy (4 tests)
- `signer`: envelope signing with both algorithms (2 tests)
- `agent`: §9.4 acceptance pipeline, replay set, hash-chained audit (9 tests)
- `agent-actions`: inventory/diagnose/fetch/restart/patch+rollback (6 tests)
- `keyctl`: offline ceremony / `lab-init` fixture generation
- `test-runner`: 22 acceptance tests including the compromised-control-plane
  drill and audit tamper detection

### Remaining (requires lab / later phases)

- `ingest` (mTLS, enrollment), `api` (RBAC/MCP), `pki`, `console` (WASM)
- TLS transport with `X25519MLKEM768` + SPKI pinning (needs aws-lc-rs)
- TUF (`tough`) updates, WASM sandbox, WebAuthn end-to-end, VM patch/rollback,
  NVD/catalog integration, Docker/VM lab and hosted CI runner

See `docs/STATUS.md` for the full, test-backed breakdown.
