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
}
