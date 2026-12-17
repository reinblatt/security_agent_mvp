//! Safe Endpoint Agent - Console (Rust -> WASM).
//!
//! Phase 4/5: minimal approval view-model. The console decodes a JobBody so a
//! human can see exactly what will be signed. WebAuthn ceremony wiring is done
//! by the hosting page/JS; this crate provides deterministic decoding/rendering
//! helpers and is safe to compile as WASM.

use proto::JobBody;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApprovalView {
    pub job_id: String,
    pub tenant_id: String,
    pub agent_id: String,
    pub action: String,
    pub params_json: String,
    pub requested_by: String,
    pub on_behalf_of: Option<String>,
    pub issued_at: i64,
    pub expires_at: i64,
    pub policy_version: u64,
    pub trust_version: u64,
}

pub fn decode_job_body(bytes: &[u8]) -> Result<ApprovalView, String> {
    let body: JobBody = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
    body.validate_structure().map_err(|e| e.to_string())?;
    Ok(ApprovalView {
        job_id: body.job_id,
        tenant_id: body.tenant_id,
        agent_id: body.agent_id,
        action: body.action.as_str().to_string(),
        params_json: serde_json::to_string_pretty(&body.params).map_err(|e| e.to_string())?,
        requested_by: format!("{:?}:{}", body.requested_by.kind, body.requested_by.id),
        on_behalf_of: body.on_behalf_of,
        issued_at: body.issued_at,
        expires_at: body.expires_at,
        policy_version: body.policy_version,
        trust_version: body.trust_version,
    })
}

pub fn render_text(view: &ApprovalView) -> String {
    format!(
        "Job {}\nAction: {}\nAgent: {} (tenant {})\nRequested by: {}\nOn behalf of: {}\nExpires: {}\nPolicy: v{} Trust: v{}\nParams:\n{}\n",
        view.job_id,
        view.action,
        view.agent_id,
        view.tenant_id,
        view.requested_by,
        view.on_behalf_of.clone().unwrap_or_else(|| "-".into()),
        view.expires_at,
        view.policy_version,
        view.trust_version,
        view.params_json,
    )
}

/// Decode canonical JobBody bytes into the JSON [`ApprovalView`] the approval
/// screen renders. This is what the passkey actually authorizes — the page
/// must display this, never a re-serialization (§12.5).
pub fn decode_job_body_json(bytes: &[u8]) -> Result<String, String> {
    let view = decode_job_body(bytes)?;
    serde_json::to_string(&view).map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// WASM ABI (plain WebAssembly exports — no wasm-bindgen, so the API can serve
// the .wasm directly under a strict CSP).
//
// Memory contract:
//   se_alloc(len) -> ptr        zeroed buffer of exactly `len` bytes
//   se_free(ptr, len)           release a buffer from se_alloc/decode
//   se_decode_job_body(in,in_len,out_len_ptr) -> ptr|null
//     writes the ApprovalView JSON length (usize, 4 bytes on wasm32) to
//     out_len_ptr and returns the JSON bytes, or null on decode failure.
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
mod wasm {
    use super::decode_job_body_json;

    #[no_mangle]
    pub extern "C" fn se_alloc(len: usize) -> *mut u8 {
        if len == 0 {
            return std::ptr::null_mut();
        }
        let mut v = vec![0u8; len];
        let ptr = v.as_mut_ptr();
        std::mem::forget(v);
        ptr
    }

    #[no_mangle]
    pub extern "C" fn se_free(ptr: *mut u8, len: usize) {
        if ptr.is_null() || len == 0 {
            return;
        }
        // Safety: callers only pass pointers/lengths produced by se_alloc or
        // se_decode_job_body, both of which allocate exactly `len` bytes.
        unsafe {
            let _ = Vec::from_raw_parts(ptr, len, len);
        }
    }

    #[no_mangle]
    pub extern "C" fn se_decode_job_body(
        input: *const u8,
        input_len: usize,
        out_len: *mut usize,
    ) -> *mut u8 {
        if input.is_null() || out_len.is_null() {
            return std::ptr::null_mut();
        }
        // Safety: caller guarantees `input` is readable for `input_len` bytes.
        let bytes = unsafe { std::slice::from_raw_parts(input, input_len) };
        let Ok(json) = decode_job_body_json(bytes) else {
            return std::ptr::null_mut();
        };
        let mut b = json.into_bytes().into_boxed_slice();
        let len = b.len();
        let ptr = b.as_mut_ptr();
        std::mem::forget(b);
        unsafe {
            *out_len = len;
        }
        ptr
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::{Action, ActionParams, DiagnoseParams, Principal, PrincipalKind};

    #[test]
    fn decodes_job_body_for_approval() {
        let body = JobBody {
            job_id: "0123456789abcdef0123456789abcdef".into(),
            nonce: "0123456789abcdef0123456789abcdef".into(),
            tenant_id: "t1".into(),
            agent_id: "a1".into(),
            action: Action::DiagnoseHost,
            params: ActionParams::DiagnoseHost(DiagnoseParams {
                symptom: Some("cpu".into()),
            }),
            issued_at: 1,
            expires_at: 2,
            requested_by: Principal {
                kind: PrincipalKind::AiAgent,
                id: "ai".into(),
            },
            on_behalf_of: Some("alice".into()),
            policy_version: 1,
            trust_version: 1,
        };
        let bytes = body.canonical_bytes();
        let view = decode_job_body(&bytes).unwrap();
        assert_eq!(view.action, "diagnose_host");
        assert!(render_text(&view).contains("cpu"));
    }

    #[test]
    fn decode_job_body_json_returns_view() {
        let body = JobBody {
            job_id: "0123456789abcdef0123456789abcdef".into(),
            nonce: "0123456789abcdef0123456789abcdef".into(),
            tenant_id: "t1".into(),
            agent_id: "a1".into(),
            action: Action::Inventory,
            params: ActionParams::Inventory(proto::InventoryParams {}),
            issued_at: 1,
            expires_at: 2,
            requested_by: Principal {
                kind: PrincipalKind::Human,
                id: "alice".into(),
            },
            on_behalf_of: None,
            policy_version: 1,
            trust_version: 1,
        };
        let json = decode_job_body_json(&body.canonical_bytes()).unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["action"], "inventory");
        assert_eq!(v["agent_id"], "a1");
        assert!(decode_job_body_json(b"garbage").is_err());
    }
}
