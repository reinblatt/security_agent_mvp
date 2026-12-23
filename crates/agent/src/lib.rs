//! Safe Endpoint Agent core library.
//!
//! The binary in `main.rs` and the acceptance tests drive this library. The
//! security-relevant logic lives in [`acceptance`] (the §9.4 pipeline),
//! [`audit`] (the hash-chained log, §13), [`seen`] (replay protection, §9.4),
//! and [`identity`] (§8.3).

pub mod acceptance;
pub mod audit;
pub mod client;
pub mod daemon;
pub mod fetch;
pub mod identity;
pub mod seen;
pub mod selfupdate;
pub mod transport;
pub mod trustrefresh;
pub mod updater;
pub mod updates;

pub use acceptance::{evaluate, AcceptanceContext, AcceptedJob, Refusal};
pub use audit::{AuditEntry, AuditError, AuditLog, AuditRecord};
pub use identity::agent_id;

/// Which [`crypto::KeyStore`] backs the agent identity key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KeyBackend {
    /// Prefer the TPM-sealed store when compiled in (`tpm-keystore`), else the
    /// file store when `lab-keystore` is compiled in, else fail closed.
    #[default]
    Auto,
    /// Cleartext seed file — lab/dev only (`lab-keystore` feature).
    File,
    /// TPM 2.0 sealed-data store — Linux + `tpm-keystore` feature only.
    Tpm,
}

impl KeyBackend {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "auto" => Some(Self::Auto),
            "file" => Some(Self::File),
            "tpm" => Some(Self::Tpm),
            _ => None,
        }
    }
}

/// Load (or create) the agent identity key via [`KeyBackend::Auto`].
pub fn load_identity_key(path: &std::path::Path) -> Result<crypto::HybridSecretKey, String> {
    load_identity_key_backend(path, KeyBackend::Auto)
}

/// Load (or create) the agent identity key with an explicit backend choice.
/// Fails closed when the requested backend is not compiled in.
pub fn load_identity_key_backend(
    path: &std::path::Path,
    backend: KeyBackend,
) -> Result<crypto::HybridSecretKey, String> {
    use crypto::KeyStore;
    let want_tpm = match backend {
        KeyBackend::Tpm => true,
        KeyBackend::File => false,
        KeyBackend::Auto => cfg!(all(feature = "tpm-keystore", target_os = "linux")),
    };
    if want_tpm {
        #[cfg(all(feature = "tpm-keystore", target_os = "linux"))]
        {
            return crypto::tpm::TpmKeyStore::new(path)
                .load_or_create()
                .map_err(|e| e.to_string());
        }
        #[cfg(not(all(feature = "tpm-keystore", target_os = "linux")))]
        {
            let _ = path;
            return Err(
                "key-backend tpm requested but agent was built without tpm-keystore (linux only)"
                    .into(),
            );
        }
    }
    #[cfg(feature = "lab-keystore")]
    {
        crypto::FileKeyStore::new(path)
            .load_or_create()
            .map_err(|e| e.to_string())
    }
    #[cfg(not(feature = "lab-keystore"))]
    {
        let _ = path;
        Err(
            "agent built without lab-keystore: FileKeyStore disabled; TPM/OS keystore required"
                .into(),
        )
    }
}
pub use fetch::{ArtifactFetcher, FetchError, DEFAULT_MAX_ARTIFACT_BYTES};
pub use seen::SeenSet;
pub use updater::{report_for, ModuleUpdater};
pub use updates::{
    StubWasmExecutor, UpdateEvaluator, WasiPreopen, WasmExecutor, WasmLoadError, WasmtimeExecutor,
    DEFAULT_MODULE_FUEL,
};

use proto::{Envelope, JobBody, Principal, PrincipalKind};
use std::io;
use trust::{ApproverSet, PolicyBundle, Trust};

/// Static configuration for one agent instance.
#[derive(Clone, Debug)]
pub struct AgentConfig {
    pub agent_id: String,
    pub tenant_id: String,
    pub env: String,
}

/// Role of a processed job from the agent's point of view.
pub enum Outcome {
    Accepted(Box<AcceptedJob>),
    Refused(Refusal),
}

/// Stateful job processor: acceptance + replay persistence + audit logging.
pub struct Processor {
    config: AgentConfig,
    trust: Trust,
    policy: PolicyBundle,
    approver_set: ApproverSet,
    seen: SeenSet,
    audit: AuditLog,
}

impl Processor {
    pub fn new(
        config: AgentConfig,
        trust: Trust,
        policy: PolicyBundle,
        approver_set: ApproverSet,
        seen: SeenSet,
        audit: AuditLog,
    ) -> Self {
        Self {
            config,
            trust,
            policy,
            approver_set,
            seen,
            audit,
        }
    }

    pub fn config(&self) -> &AgentConfig {
        &self.config
    }

    pub fn audit(&self) -> &AuditLog {
        &self.audit
    }

    /// Swap in refreshed trust material (§6.3 live rotation). The caller must
    /// have already verified the new root/policy/approver set — this method
    /// performs no checks of its own.
    pub fn update_material(
        &mut self,
        trust: Trust,
        policy: PolicyBundle,
        approver_set: ApproverSet,
    ) {
        self.trust = trust;
        self.policy = policy;
        self.approver_set = approver_set;
    }

    /// Run acceptance, persist the seen-set on success, and audit the decision.
    pub fn process(&mut self, envelope: &Envelope, now: i64) -> io::Result<Outcome> {
        let result = {
            let ctx = AcceptanceContext {
                own_agent_id: &self.config.agent_id,
                tenant_id: &self.config.tenant_id,
                env: &self.config.env,
                now,
                trust: &self.trust,
                policy: &self.policy,
                approver_set: &self.approver_set,
            };
            evaluate(&ctx, envelope, &mut self.seen)
        };

        match result {
            Ok(job) => {
                // Persist replay state before executing anything.
                self.seen.commit()?;
                self.audit_decision(
                    now,
                    &job.body.job_id,
                    job.body.action.as_str(),
                    "accepted",
                    None,
                    &job.body.requested_by,
                    job.body.on_behalf_of.as_deref(),
                    &job.approvers,
                    None,
                )?;
                Ok(Outcome::Accepted(Box::new(job)))
            }
            Err(refusal) => {
                let parsed: Option<JobBody> = envelope.job_body().ok();
                let (job_id, action, requested_by, on_behalf_of) = match &parsed {
                    Some(b) => (
                        b.job_id.clone(),
                        b.action.as_str().to_string(),
                        Some(b.requested_by.clone()),
                        b.on_behalf_of.clone(),
                    ),
                    None => ("unknown".to_string(), "unknown".to_string(), None, None),
                };
                let requester = requested_by
                    .as_ref()
                    .map(principal_str)
                    .unwrap_or_else(|| "unknown".to_string());
                self.audit_decision(
                    now,
                    &job_id,
                    &action,
                    "refused",
                    Some(refusal.as_str()),
                    &Principal {
                        kind: PrincipalKind::System,
                        id: requester,
                    },
                    on_behalf_of.as_deref(),
                    &[],
                    None,
                )?;
                Ok(Outcome::Refused(refusal))
            }
        }
    }

    /// Record the outcome of executing an accepted job (§13 attribution).
    pub fn record_result(
        &mut self,
        now: i64,
        job: &AcceptedJob,
        decision: &str,
        result_digest: Option<String>,
    ) -> io::Result<()> {
        self.audit_decision(
            now,
            &job.body.job_id,
            job.body.action.as_str(),
            decision,
            None,
            &job.body.requested_by,
            job.body.on_behalf_of.as_deref(),
            &job.approvers,
            result_digest,
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn audit_decision(
        &mut self,
        now: i64,
        job_id: &str,
        action: &str,
        decision: &str,
        reason: Option<&str>,
        requested_by: &Principal,
        on_behalf_of: Option<&str>,
        approvers: &[String],
        result_digest: Option<String>,
    ) -> io::Result<()> {
        self.audit.append(AuditRecord {
            time: now,
            job_id: job_id.to_string(),
            action: action.to_string(),
            decision: decision.to_string(),
            reason: reason.map(|r| r.to_string()),
            requested_by: principal_str(requested_by),
            on_behalf_of: on_behalf_of.map(|s| s.to_string()),
            approvers: approvers.to_vec(),
            result_digest,
        })?;
        Ok(())
    }
}

fn principal_str(p: &Principal) -> String {
    let kind = match p.kind {
        PrincipalKind::Human => "human",
        PrincipalKind::AiAgent => "ai_agent",
        PrincipalKind::System => "system",
    };
    format!("{kind}:{}", p.id)
}
