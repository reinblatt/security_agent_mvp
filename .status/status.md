# Safe Endpoint Agent — Rebuild Status

**Last updated:** December 2026
**Authoritative remaining-work checklist:** `docs/IMPLEMENTATION_CHECKLIST.md`
**Narrative status:** `docs/STATUS.md`

## Summary

The security core is implemented and verified by automated tests. Server/lab
scaffolding remains for later phases.

- **Tests:** 98 passing (`cargo test --workspace`)
- **Lint:** `cargo clippy --workspace --all-targets -- -D warnings` → exit 0

### Done

- `proto`: signed envelope types, canonical bytes, typed params (7 tests)
- `crypto`: hybrid Ed25519 + ML-DSA-65, keystore, WebAuthn verifier (6 tests)
- `trust`: threshold metadata, root rotation, approver set, policy, audit
  checkpoints / Merkle roots, signed targets + staged rollout / kill switch (19 tests)
- `signer`: envelope signing with both algorithms (2 tests)
- `agent`: §9.4 acceptance pipeline, replay set, hash-chained audit (9 tests)
- `agent-actions`: inventory/diagnose/fetch/restart/patch+rollback (6 tests)
- `api`: job state machine (§9.5), RBAC with "AI can never approve", typed MCP
  tool registry, CVE matching + patch catalog (24 tests)
- `keyctl`: offline ceremony / `lab-init` fixture generation
- `test-runner`: 22 §15 acceptance tests including the compromised-control-plane
  drill and audit tamper detection, plus 3 control-plane domain tests

### Remaining (requires lab / later phases)

- Full production HTTP/DB wiring for `api`, complete PKI issuance ceremony,
  and `console` WASM packaging
- Real end-to-end production transport, TUF/WASM integration, and VM lab
- `tough` artifact fetching (signed rollout decisions exist), WASM sandbox,
  WebAuthn end-to-end, VM patch/rollback, NVD seed ingestion, Docker/VM lab,
  hosted CI runner

The bounded Docker lab core is runnable via `lab/scripts/run-lab.ps1` and passed
its end-to-end checks. Full compose startup can exceed host Docker resource
limits; VM/action services remain separate acceptance work.

See `docs/STATUS.md` for the full, test-backed breakdown.
