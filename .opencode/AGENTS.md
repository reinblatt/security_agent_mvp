# Safe Endpoint Agent: build rules

REBUILD_SPEC.md is the authoritative spec and source of truth. If it is ambiguous
or wrong, stop and ask rather than guessing. Record any deviation and its reason
in docs/DECISIONS.md.

## Workflow
- Build one phase at a time, in the order of the table in §16. Never start the
  next phase until the user says "continue".
- Start each phase with a short plan: crates/files to touch, the §15 acceptance
  tests it must satisfy, and open questions. Wait for the user's OK.
- Write tests first for every security check (§9.4 refusal reasons, §15 list).
- Security-relevant parsing and verification lives only in crates proto, crypto
  and trust, with no network or filesystem I/O.
- Before pinning any crate (rustls, aws-lc-rs, reqwest, axum-server, tough,
  wasmtime, webauthn-rs, ml-dsa), fetch its current version and feature flags
  from crates.io or docs.rs. Never rely on memory for feature names. Pin exact
  versions in Cargo.lock and note choices in docs/DECISIONS.md.
- Each item in §17 must have a test proving it cannot recur.
- You may delegate running cargo fmt/clippy/test and the lab suite to
  @local-helper, but you write and edit all code yourself.

## Hard rules
- Never commit keys or secrets.
- Never compile fixed test-vector keys into release builds.
- Never read trust anchors from environment variables.
- No TLS-terminating proxy in front of ingest.
- No floats in signed structures.
- No shell execution: actions pass argv directly.
- Fail closed on any missing trust material.

## End of each phase
1. Run cargo fmt --check, cargo clippy -D warnings, cargo test --workspace,
   and the lab acceptance suite (docker compose in lab/).
2. Fix failures before reporting.
3. Commit with a message naming the phase.
4. Report: what was built, test results, deviations, open risks.