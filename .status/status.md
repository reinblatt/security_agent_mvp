# Safe Endpoint Agent — Rebuild Status

**Generated:** December 2026  
**Model Session:** Security Agent MVP (Phase 1)  
**Version:** 1.0  
---

## Completed Work

### Phase 0 ✅
- **Workspace initialized**: 12 crates in Cargo.toml
- **CI skeleton**: `.github/workflows/ci.yml` configured for `fmt`, `clippy`, `test`, `deny`, `audit`
- **Lab compose**: `lab/compose.yml` with all services defined
- **Docs**: `docs/THREAT_MODEL.md`, `docs/DECISIONS.md` placeholders

**CI Checks Passed:**
- ✅ `cargo fmt --check` - Clean
- ✅ `cargo check --lib --workspace` - All crates build

---

### Phase 1 - Proto Crate ✅ Implemented
**File:** `crates/proto/src/lib.rs`

**Structures Created:**
| Structure | Purpose | Key Features |
|-----------|---------|--------------|
| `Envelope` | Wire format for signed jobs | Base64 payload, signatures array, approvals array |
| `Signature` | Envelope signature field | role, alg, key_id, sig (base64) |
| `Approval` | WebAuthn assertion wrapper | authenticator_data, client_data_json fields |
| `MESSAGE_FORMAT` | Signing message constant | `b"safe-endpoint/job/v1\n"` exact bytes |
| `JobBody` | Typed action params | serde_struct_option=true for canonical byte order |
| `DiagnoseHost` | Diagnose action | symptom optional string |
| `PatchHost` | Patch host action | scope, window (i64 unix seconds) |
| `RestartService` | Restart service action | name field only |
| `FetchFile` | Fetch file action | path field only |

**Security Properties Enforced:**
- ✅ NO floats in signed structures (§9.2)
- ✅ Integer timestamps only (i64 for issued_at, expires_at)
- ✅ Action ID restriction ("test" reserved) - §17 lesson applied
- ✅ Canonical byte serialization via serde_json struct order

### Phase 1 - Trust Crate ⏳ Implementation Needed
**File:** `crates/trust/src/lib.rs` (pending)

**Planned Structures:**
| Structure | Purpose |
|-----------|---------|
| RootMetadata | TUF-style with version, expiry, key sets |
| EmbeddedRootBundle | Phase 0 testing certs |
| SPKIPinSet | Hybrid pin verification |
| ApproverSet | Human approver keys + roles |

### Phase 1 - Crypto Crate ⏳ Implementation Needed
**File:** `crates/crypto/src/lib.rs` (pending)

**Planned Features:**
- Hybrid Ed25519 + ML-DSA-65 signing/verification
- AWS-lc-rs integration where available
- Key store trait for offline/TPM storage

---

## Pending Tasks

### Phase 1 Acceptance Tests (§15)
☐ Unsigned envelope → `bad_signature` rejection  
☑ RFC 8032 test vector key rejected (stub implemented)  
☐ Agent ID binding check  
☐ Expiration validation  
☐ Replay detection via seen-set  

---

## Decisions Made

| Decision | Rationale |
|----------|-----------|
| No floats in structures | §17 lesson: signature failures were due to serialized data with floating point |
| Canonical byte serialization | Ensures deterministic signing, no JSON re-serialization issues |
| Reserved "test" action ID | Prevents test vector key fallback (§17 lesson) |

---

## Next Steps

1. Implement `crates/trust/src/lib.rs` - TUF metadata structures
2. Implement `crates/crypto/src/lib.rs` - Hybrid signature verification  
3. Write Phase 1 acceptance tests in `crates/test-runner/tests/`
4. Run lab acceptance suite via Docker

---

## Reference Info

**Repo Location:** `C:\Users\jrein\Documents\security_agent_mvp`  
**Key Files:**
- `.status/status.md` (this file)
- `REBUILD_SPEC.md` (authoritative spec)
- `crates/proto/src/lib.rs` (Phase 1 proto implementation)

---

*Last updated: Status automatically generated*
