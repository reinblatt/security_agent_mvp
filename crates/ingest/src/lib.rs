//! Agent-facing ingest service logic (§7, §8).
//!
//! This crate contains the transport-independent ingest decisions. The TLS/mTLS
//! listener is a deployment concern; in production it must terminate TLS 1.3 with
//! client auth required (except the dedicated `/enroll` listener) and pass the
//! verified client SAN identity into these handlers.
//!
//! Security rules enforced here:
//! - enrollment tokens are single-use, expiring, hash-compared (§8)
//! - agent_id is derived from the agent key and must match the request (§8.3)
//! - existing agent IDs are never overwritten/re-enrolled silently (§8.7, §17)
//! - identity for mTLS routes comes only from the verified client cert SAN (§7.1)

pub mod audit;
mod ca_client;
mod checkpoint;
mod persist;
pub mod server;
pub mod tls;

pub use ca_client::CaClient;

use pki::{
    parse_agent_san_uri, AgentIdentity, EnrollmentRecord, EnrollmentRequest, EnrollmentStore,
    PkiError,
};
use proto::audit::AuditUpload;
use proto::{AgentJobs, Envelope, JobResultReport};
pub use proto::{EnrollResponse, RenewRequest, RenewResponse};
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use thiserror::Error;

/// Cap on a single agent inventory push (serialized JSON bytes).
pub const MAX_INVENTORY_BYTES: usize = 1024 * 1024;
/// Bounds on the parsed inventory tree (CodeQL rust/unsafe-deserialization):
/// the byte cap alone still permits ~10^5-node `Value` trees. Real inventory
/// snapshots stay well under both limits.
const MAX_INVENTORY_DEPTH: usize = 32;
const MAX_INVENTORY_NODES: usize = 100_000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IngestError {
    #[error("unauthenticated")]
    Unauthenticated,
    #[error("identity mismatch")]
    IdentityMismatch,
    #[error("enrollment error: {0}")]
    Enrollment(#[from] PkiError),
    #[error("bad request: {0}")]
    BadRequest(&'static str),
    #[error("ca upstream: {0}")]
    CaUpstream(String),
    #[error("ca rejected: {0}")]
    CaRejected(String),
    #[error("checkpoint upstream: {0}")]
    CkptUpstream(String),
    #[error("checkpoint rejected: {0}")]
    CkptRejected(String),
    #[error("audit rejected: {0}")]
    AuditRejected(#[from] audit::AuditReject),
}

/// Cert-signing backend for `/enroll` + `/agent/renew` (§7.1).
enum CaBackend {
    /// Embedded `tls-ca` — tests and lab tooling only; the CA key lives in
    /// this process.
    Local(Box<pki::CaIssuer>),
    /// Remote `casvc` over mTLS — production path; the CA key never leaves
    /// the internal CA service.
    Remote(CaClient),
}

impl CaBackend {
    fn issue_agent_cert(
        &self,
        csr_pem: &str,
        trust_domain: &str,
        tenant_id: &str,
        agent_id: &str,
        serial: u64,
        now: i64,
    ) -> Result<pki::IssuedCert, IngestError> {
        match self {
            CaBackend::Local(i) => {
                Ok(i.issue_agent_cert(csr_pem, trust_domain, tenant_id, agent_id, serial, now)?)
            }
            // casvc owns the trust domain; the remote request does not carry
            // it (the CA decides the SPIFFE domain it signs under).
            CaBackend::Remote(c) => c.issue_agent_cert(csr_pem, tenant_id, agent_id, serial),
        }
    }
}

#[derive(Default)]
pub struct IngestService {
    store: EnrollmentStore,
    trust_bundle: String,
    next_serial: u64,
    /// Cert-signing backend for `/enroll` + `/agent/renew` (§7.1): either an
    /// embedded `tls-ca` (tests/lab tooling) or the remote `casvc` service.
    /// `None` fails closed: enrollment endpoints refuse rather than issue
    /// nothing. Production uses `Remote` so the CA key never lives here.
    ca: Option<CaBackend>,
    /// Trust domain used in issued certs' SPIFFE SANs.
    trust_domain: String,
    /// Dispatched-but-undelivered job envelopes per agent (§11).
    jobs: BTreeMap<String, VecDeque<Envelope>>,
    /// Results posted by agents, keyed by job_id.
    results: BTreeMap<String, JobResultReport>,
    /// Which agent each dispatched job_id was queued for (result binding).
    job_agents: BTreeMap<String, String>,
    /// Last accepted audit-chain head per agent (§13).
    audit_heads: BTreeMap<String, audit::AuditHead>,
    /// Verified audit entries per agent, in upload order.
    audit_entries: BTreeMap<String, Vec<proto::AuditEntry>>,
    /// Latest successful inventory report per agent (§12 inventory view).
    inventory: BTreeMap<String, InventorySnapshot>,
    /// Module-rollout health counters per (agent, module, version), fed by
    /// `POST /agent/module-report` (§11 Phase 7). In-memory: a restart resets
    /// the error-rate window, which only delays an automatic-halt decision —
    /// it can never fabricate health.
    module_stats: BTreeMap<(String, String, String), proto::ModuleStat>,
    /// When set, every mutation write-throughs durable state (`persist.rs`):
    /// either a `--state-dir` JSON snapshot or a `--database-url` Postgres
    /// row. `None` keeps the service fully in-memory.
    backend: Option<persist::Backend>,
    /// Remote `ckptsvc` client for §13 audit checkpoints (`--checkpoint-url`).
    /// `None` disables checkpointing entirely.
    checkpoint_client: Option<checkpoint::CheckpointClient>,
    /// Highest checkpoint version published per tenant — persisted so a
    /// restart never reuses a version (ckptsvc treats re-publish as conflict).
    checkpoint_versions: BTreeMap<String, u64>,
}

/// Latest inventory report an agent posted (`/agent/result` for an
/// inventory job, or the `/agent/inventory` telemetry push).
#[derive(Clone, Debug, Serialize, serde::Deserialize)]
pub struct InventorySnapshot {
    pub agent_id: String,
    /// `Some` when the snapshot came from a dispatched job result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
    /// `inventory`, `vuln_assess`, or `telemetry`.
    pub action: String,
    /// The agent's `Inventory` JSON (os/packages/ports/users/services).
    pub result: serde_json::Value,
}

impl IngestService {
    pub fn new(trust_bundle: impl Into<String>) -> Self {
        Self {
            store: EnrollmentStore::default(),
            trust_bundle: trust_bundle.into(),
            next_serial: 1,
            jobs: BTreeMap::new(),
            results: BTreeMap::new(),
            job_agents: BTreeMap::new(),
            ca: None,
            trust_domain: String::new(),
            audit_heads: BTreeMap::new(),
            audit_entries: BTreeMap::new(),
            inventory: BTreeMap::new(),
            module_stats: BTreeMap::new(),
            backend: None,
            checkpoint_client: None,
            checkpoint_versions: BTreeMap::new(),
        }
    }

    /// Enable durable state (`--state-dir`): loads any existing snapshot from
    /// `dir` into the service, then write-throughs every subsequent mutation.
    /// Call before bootstrap records are inserted so restored state is not
    /// clobbered; inserts after this point persist on top of it.
    pub fn set_state_dir(&mut self, dir: &std::path::Path) -> Result<(), IngestError> {
        if self.backend.is_some() {
            return Err(IngestError::BadRequest("state backend already configured"));
        }
        let backend = persist::Backend::Dir(dir.to_path_buf());
        if let Some(state) = backend
            .load()
            .map_err(|_| IngestError::BadRequest("state load failed"))?
        {
            self.restore(state);
        }
        self.backend = Some(backend);
        Ok(())
    }

    /// Enable durable state in Postgres (`--database-url`): same snapshot
    /// semantics as [`IngestService::set_state_dir`] backed by the
    /// `ingest_state` table. Mutually exclusive with `--state-dir`.
    pub fn set_database_url(&mut self, url: &str) -> Result<(), IngestError> {
        if self.backend.is_some() {
            return Err(IngestError::BadRequest("state backend already configured"));
        }
        let pg = persist::PgWriter::connect(url)
            .map_err(|_| IngestError::BadRequest("postgres connect failed"))?;
        let backend = persist::Backend::Pg(pg);
        if let Some(state) = backend
            .load()
            .map_err(|_| IngestError::BadRequest("state load failed"))?
        {
            self.restore(state);
        }
        self.backend = Some(backend);
        Ok(())
    }

    fn restore(&mut self, state: persist::PersistedState) {
        self.store = state.store;
        self.next_serial = state.next_serial;
        self.jobs = state.jobs;
        self.job_agents = state.job_agents;
        self.results = state.results;
        self.audit_heads = state.audit_heads;
        self.audit_entries = state.audit_entries;
        self.inventory = state.inventory;
        self.checkpoint_versions = state.checkpoint_versions;
    }

    fn snapshot(&self) -> persist::PersistedState {
        persist::PersistedState {
            store: self.store.clone(),
            next_serial: self.next_serial,
            jobs: self.jobs.clone(),
            job_agents: self.job_agents.clone(),
            results: self.results.clone(),
            audit_heads: self.audit_heads.clone(),
            audit_entries: self.audit_entries.clone(),
            inventory: self.inventory.clone(),
            checkpoint_versions: self.checkpoint_versions.clone(),
        }
    }

    /// Write-through persistence; fails closed so a durability error surfaces
    /// to the caller instead of silently dropping state.
    fn persist(&self) -> Result<(), IngestError> {
        let Some(backend) = &self.backend else {
            return Ok(());
        };
        backend
            .save(&self.snapshot())
            .map_err(|_| IngestError::BadRequest("state persist failed"))
    }

    /// Configure an embedded `tls-ca` used to issue agent client certs
    /// (§7.1). `trust_domain` is the SPIFFE trust domain, e.g.
    /// `safe-endpoint.local`. Tests/lab tooling only — production should use
    /// [`IngestService::set_ca_remote`] so the CA key stays off this host.
    pub fn set_ca(
        &mut self,
        ca_cert_pem: &str,
        ca_key_pem: &str,
        trust_domain: &str,
    ) -> Result<(), PkiError> {
        self.ca = Some(CaBackend::Local(Box::new(pki::CaIssuer::load(
            ca_cert_pem,
            ca_key_pem,
        )?)));
        self.trust_domain = trust_domain.to_string();
        Ok(())
    }

    /// Delegate cert issuance to the internal `casvc` service over mTLS
    /// (§7.1). `ca_url` is the service base (e.g. `https://ca:9445`);
    /// `ca_pem`/`cert_pem`/`key_pem` are the ingest→CA client identity whose
    /// SPIFFE SAN casvc authorizes via `--client-san`.
    pub fn set_ca_remote(
        &mut self,
        ca_url: &str,
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> Result<(), String> {
        self.ca = Some(CaBackend::Remote(CaClient::new(
            ca_url, ca_pem, cert_pem, key_pem,
        )?));
        Ok(())
    }

    /// Override the issued agent-cert lifetime in seconds (§7.1 default is
    /// seven days). Lab knob for the embedded issuer; with a remote CA the
    /// lifetime is configured on casvc (`--cert-ttl-secs`) instead. Fails
    /// closed when no backend is configured.
    pub fn set_cert_ttl_secs(&mut self, secs: i64) -> Result<(), IngestError> {
        match self.ca.as_mut() {
            Some(CaBackend::Local(i)) => {
                i.set_cert_ttl_secs(secs)?;
                Ok(())
            }
            Some(CaBackend::Remote(_)) => Err(IngestError::BadRequest(
                "cert ttl is configured on the CA service",
            )),
            None => Err(IngestError::BadRequest("issuer not configured")),
        }
    }

    /// Queue a signed envelope for an enrolled, unrevoked agent.
    pub fn enqueue_job(&mut self, agent_id: &str, envelope: Envelope) -> Result<(), IngestError> {
        let agent = self
            .store
            .get_agent(agent_id)
            .ok_or(IngestError::BadRequest("unknown agent"))?;
        if agent.revoked {
            return Err(IngestError::BadRequest("agent revoked"));
        }
        // Delivery is at-least-once and acked by job_id (`record_result`), so
        // every queued envelope must carry a parseable JobBody — otherwise it
        // could never be acknowledged and would be redelivered forever.
        let body = envelope
            .job_body()
            .map_err(|_| IngestError::BadRequest("unparseable job payload"))?;
        self.job_agents
            .insert(body.job_id.clone(), agent_id.to_string());
        self.jobs
            .entry(agent_id.to_string())
            .or_default()
            .push_back(envelope);
        self.persist()?;
        Ok(())
    }

    /// Pending envelopes for `agent_id`. Cloned, NOT drained: delivery is
    /// at-least-once — envelopes leave the queue only when the agent's result
    /// report is recorded (`record_result`), so a dropped response or agent
    /// crash cannot lose a job.
    pub fn pending_jobs(&self, agent_id: &str) -> Vec<Envelope> {
        self.jobs
            .get(agent_id)
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn jobs_response(&self, id: &AgentIdentity) -> AgentJobs {
        AgentJobs {
            agent_id: id.agent_id.clone(),
            tenant_id: id.tenant_id.clone(),
            jobs: self.pending_jobs(&id.agent_id),
        }
    }

    /// Record a result posted by an authenticated agent. The agent identity
    /// comes from the verified client-cert SAN, never the body.
    pub fn record_result(
        &mut self,
        agent_id: &str,
        report: JobResultReport,
    ) -> Result<(), IngestError> {
        if report.job_id.is_empty() {
            return Err(IngestError::BadRequest("missing job_id"));
        }
        // Every legitimate result answers a dispatched job: `job_agents`
        // maps job_id -> owning agent and is persisted, so an id absent here
        // was never queued — reject rather than record a forged result.
        match self.job_agents.get(&report.job_id) {
            Some(owner) if owner == agent_id => {}
            Some(_) => return Err(IngestError::IdentityMismatch),
            None => return Err(IngestError::BadRequest("unknown job_id")),
        }
        // Keep the newest successful inventory payload per agent for the
        // control-plane inventory view (§12). `vuln_assess` returns the same
        // `Inventory` shape, so both count.
        if report.decision == "succeeded"
            && matches!(
                report.action,
                proto::Action::Inventory | proto::Action::VulnAssess
            )
        {
            if let Some(result) = report.result.clone() {
                self.inventory.insert(
                    agent_id.to_string(),
                    InventorySnapshot {
                        agent_id: agent_id.to_string(),
                        job_id: Some(report.job_id.clone()),
                        action: report.action.as_str().to_string(),
                        result,
                    },
                );
            }
        }
        // Ack: the agent's result dequeues the envelope it answers (§11
        // at-least-once). A redelivery after a lost result produces a
        // replay-refusal carrying the same job_id, which acks here too.
        if let Some(owner) = self.job_agents.get(&report.job_id) {
            if let Some(q) = self.jobs.get_mut(owner) {
                q.retain(|env| {
                    env.job_body()
                        .map(|b| b.job_id != report.job_id)
                        .unwrap_or(true)
                });
            }
        }
        self.jobs.retain(|_, q| !q.is_empty());
        // A replay-refusal must not overwrite the real terminal result: the
        // agent may have executed the job, lost the response, and then
        // refused the redelivery via its seen-set.
        let replay_refusal = report.decision == "refused"
            && self
                .results
                .get(&report.job_id)
                .is_some_and(|prev| prev.decision != "refused");
        if !replay_refusal {
            self.results.insert(report.job_id.clone(), report);
        }
        self.persist()?;
        Ok(())
    }

    /// Latest inventory snapshot per agent (control-plane read path).
    pub fn inventory_snapshots(&self) -> Vec<InventorySnapshot> {
        self.inventory.values().cloned().collect()
    }

    /// `POST /agent/inventory`: scheduled telemetry push (§12). The agent
    /// identity comes from the verified client-cert SAN; the body must be a
    /// JSON object within the size cap. Latest snapshot wins.
    pub fn record_inventory(
        &mut self,
        agent_id: &str,
        value: serde_json::Value,
    ) -> Result<(), IngestError> {
        if !value.is_object() {
            return Err(IngestError::BadRequest("inventory must be a JSON object"));
        }
        check_inventory_bounds(&value)?;
        if serde_json::to_vec(&value)
            .map(|v| v.len())
            .unwrap_or(usize::MAX)
            > MAX_INVENTORY_BYTES
        {
            return Err(IngestError::BadRequest("inventory too large"));
        }
        self.inventory.insert(
            agent_id.to_string(),
            InventorySnapshot {
                agent_id: agent_id.to_string(),
                job_id: None,
                action: "telemetry".to_string(),
                result: value,
            },
        );
        self.persist()?;
        Ok(())
    }

    /// `POST /agent/audit` (§13): verify a batch of chain entries against the
    /// audit-identity key bound at enrollment, then store them. The agent
    /// identity comes from the verified client-cert SAN; the body's
    /// `agent_id` must match it and every entry must continue the stored
    /// chain head. Tampered or deleted entries are rejected before storage.
    pub fn record_audit(
        &mut self,
        id: &AgentIdentity,
        upload: AuditUpload,
    ) -> Result<usize, IngestError> {
        if upload.agent_id != id.agent_id {
            return Err(IngestError::IdentityMismatch);
        }
        let record = self
            .store
            .get_agent(&id.agent_id)
            .ok_or(IngestError::Unauthenticated)?;
        let public = audit::identity_key(record)?;
        let head = self
            .audit_heads
            .get(&id.agent_id)
            .cloned()
            .unwrap_or_else(audit::AuditHead::genesis);
        let (expected_seq, expected_prev) = head.continuation();
        audit::verify_batch(&upload, &public, expected_seq, &expected_prev)?;
        let count = upload.entries.len();
        audit::advance_head(
            self.audit_heads.entry(id.agent_id.clone()).or_insert(head),
            &upload.entries,
        );
        self.audit_entries
            .entry(id.agent_id.clone())
            .or_default()
            .extend(upload.entries);
        self.persist()?;
        Ok(count)
    }

    /// `POST /agent/module-report` (§11 Phase 7): agents report the outcome of
    /// each module-rollout check (adopted version health, or a candidate that
    /// failed fetch/verify/sandbox). Identity comes from the verified
    /// client-cert SAN; counters accumulate per (agent, module, version) so
    /// the control plane can apply the canary error-rate halt threshold.
    pub fn record_module_report(
        &mut self,
        agent_id: &str,
        report: &proto::ModuleReport,
    ) -> Result<(), IngestError> {
        if report.modules.len() > 128 {
            return Err(IngestError::BadRequest("too many module statuses"));
        }
        for status in &report.modules {
            if status.name.is_empty()
                || status.name.len() > 128
                || status.version.is_empty()
                || status.version.len() > 128
                || !matches!(status.outcome.as_str(), "ok" | "failed")
            {
                return Err(IngestError::BadRequest("invalid module status"));
            }
            let key = (
                agent_id.to_string(),
                status.name.clone(),
                status.version.clone(),
            );
            let stat = self
                .module_stats
                .entry(key)
                .or_insert_with(|| proto::ModuleStat {
                    agent_id: agent_id.to_string(),
                    name: status.name.clone(),
                    version: status.version.clone(),
                    total: 0,
                    failures: 0,
                });
            stat.total += 1;
            if status.outcome == "failed" {
                stat.failures += 1;
            }
        }
        Ok(())
    }

    /// Aggregated module-rollout counters (control-plane read path).
    pub fn module_stats(&self) -> Vec<proto::ModuleStat> {
        self.module_stats.values().cloned().collect()
    }

    /// Stored audit entries for one agent (lab/test inspection).
    pub fn audit_entries(&self, agent_id: &str) -> &[proto::AuditEntry] {
        self.audit_entries
            .get(agent_id)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// All recorded results (lab/test inspection).
    pub fn results(&self) -> Vec<JobResultReport> {
        self.results.values().cloned().collect()
    }

    /// Results for one job.
    pub fn result_for(&self, job_id: &str) -> Option<&JobResultReport> {
        self.results.get(job_id)
    }

    /// Bootstrap seed: inserts only when absent. With durable state the
    /// snapshot is authoritative — re-inserting a bootstrap token would reset
    /// its `uses` count (token replay) and re-inserting an agent record would
    /// clear a revocation or a renewed cert serial.
    pub fn insert_token(&mut self, record: pki::EnrollmentTokenRecord) {
        if self.store.has_token(&record.token_hash_hex) {
            return;
        }
        self.store.insert_token(record);
        let _ = self.persist();
    }

    /// Bootstrap seed: inserts only when absent (see [`Self::insert_token`]).
    pub fn insert_agent(&mut self, record: pki::EnrollmentRecord) {
        if self.store.get_agent(&record.agent_id).is_some() {
            return;
        }
        self.store.insert_agent(record);
        let _ = self.persist();
    }

    pub fn reset_agent(&mut self, agent_id: &str) -> bool {
        if self.store.reset_agent(agent_id) {
            let _ = self.persist();
            return true;
        }
        false
    }

    fn alloc_serial(&mut self) -> u64 {
        let s = self.next_serial;
        self.next_serial += 1;
        s
    }

    fn ca(&self) -> Result<&CaBackend, IngestError> {
        self.ca
            .as_ref()
            .ok_or(IngestError::BadRequest("issuer not configured"))
    }

    /// `POST /admin/enrollment-tokens` (control-plane only): mint a
    /// single-use-class enrollment token. The plaintext token is returned
    /// once — only its hash is stored.
    pub fn create_enrollment_token(
        &mut self,
        req: &proto::AdminTokenRequest,
        now: i64,
    ) -> Result<(String, pki::EnrollmentTokenRecord), IngestError> {
        if req.tenant_id.is_empty()
            || req.env.is_empty()
            || req.created_by.is_empty()
            || req.max_uses == 0
            || req.max_uses > 1000
            || req.ttl_secs <= 0
            || req.ttl_secs > 90 * 24 * 3600
        {
            return Err(IngestError::BadRequest("invalid token request"));
        }
        let token = pki::generate_token();
        let record = pki::EnrollmentTokenRecord::new(
            &token,
            req.tenant_id.clone(),
            req.env.clone(),
            req.max_uses,
            now + req.ttl_secs,
            req.created_by.clone(),
        );
        self.store.insert_token(record.clone());
        self.persist()?;
        Ok((token, record))
    }

    /// `POST /admin/agents/revoke` (control-plane only): mark an enrolled
    /// agent revoked. Revoked agents fail `authenticate_client`, cannot be
    /// dispatched to, and cannot renew — they get nothing (§8 kill switch).
    /// Re-enrollment of the same agent_id is still possible with a fresh
    /// token (admin reset semantics in `EnrollmentStore::enroll`).
    pub fn revoke_agent(&mut self, agent_id: &str) -> Result<(), IngestError> {
        if agent_id.is_empty() {
            return Err(IngestError::BadRequest("missing agent_id"));
        }
        if !self.store.reset_agent(agent_id) {
            return Err(IngestError::BadRequest("unknown agent"));
        }
        // Drop pending envelopes queued for the revoked agent — it can never
        // authenticate to collect them, so they'd linger in the queue (and
        // in job_agents) forever otherwise.
        if let Some(queue) = self.jobs.remove(agent_id) {
            for env in &queue {
                if let Ok(body) = env.job_body() {
                    self.job_agents.remove(&body.job_id);
                }
            }
        }
        self.persist()?;
        Ok(())
    }

    /// `GET /admin/agents` (control-plane only): enrollment records for the
    /// admin view. No secrets — records carry public identity keys only.
    pub fn list_agents(&self) -> Vec<pki::EnrollmentRecord> {
        self.store.agents().cloned().collect()
    }

    /// Enable §13 audit checkpoints via remote `ckptsvc` (the
    /// `--checkpoint-url` and `--checkpoint-tls-*` flags). The mTLS
    /// identity's SPIFFE SAN must be one of ckptsvc's `--client-san` values.
    pub fn set_checkpoint_remote(
        &mut self,
        url: &str,
        ca_pem: &[u8],
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> Result<(), IngestError> {
        self.checkpoint_client = Some(
            checkpoint::CheckpointClient::new(url, ca_pem, cert_pem, key_pem)
                .map_err(IngestError::CkptUpstream)?,
        );
        Ok(())
    }

    /// Build the next checkpoint for every tenant with enrolled agents.
    /// `last_seq_per_agent` covers agents with at least one accepted audit
    /// entry; the Merkle leaves are those agents' head hashes. Tenants with
    /// no audit yet still get a checkpoint (empty commitment) so the hourly
    /// cadence proves liveness, not just activity.
    pub fn pending_checkpoints(&self) -> Vec<trust::AuditCheckpoint> {
        // tenant -> agent_ids (enrolled agents only; revoked agents' verified
        // history is still committed — revocation does not erase evidence).
        let mut tenants: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for rec in self.store.agents() {
            tenants
                .entry(rec.tenant_id.clone())
                .or_default()
                .push(rec.agent_id.clone());
        }
        let now = now_unix();
        tenants
            .into_iter()
            .map(|(tenant, agent_ids)| {
                let mut last_seq = BTreeMap::new();
                let mut heads = Vec::new();
                for agent_id in &agent_ids {
                    if let Some(head) = self.audit_heads.get(agent_id) {
                        last_seq.insert(agent_id.clone(), head.seq);
                        if let Ok(bytes) = hex::decode(&head.hash) {
                            if let Ok(arr) = <[u8; 32]>::try_from(bytes.as_slice()) {
                                heads.push(arr);
                            }
                        }
                    }
                }
                let version = self.checkpoint_versions.get(&tenant).copied().unwrap_or(0) + 1;
                trust::AuditCheckpoint::new(tenant, version, now, last_seq, &heads)
            })
            .collect()
    }

    /// Record that a checkpoint was durably published for `tenant_id`
    /// (fresh sign or already-present version) and bump its version counter.
    pub fn checkpoint_posted(&mut self, tenant_id: &str) -> Result<(), IngestError> {
        *self
            .checkpoint_versions
            .entry(tenant_id.to_string())
            .or_insert(0) += 1;
        self.persist()?;
        Ok(())
    }

    /// Clone of the configured ckptsvc client, for callers that must perform
    /// the blocking POST outside the service lock (the checkpoint task in
    /// `main.rs` snapshots pending work under a short lock, posts via
    /// `spawn_blocking`, then marks versions posted under a second lock).
    pub fn checkpoint_client(&self) -> Option<checkpoint::CheckpointClient> {
        self.checkpoint_client.clone()
    }

    /// `/enroll` is served on a listener without client-cert auth but requires a
    /// valid one-time token. The agent_id must already be derived from the key
    /// in the CSR by the caller; we bind the issued record to that id.
    ///
    /// Order matters: the CSR is parsed+verified and the cert signed *before*
    /// the token is consumed, so a malformed CSR never burns a use. The cert
    /// is only returned if enrollment then succeeds.
    pub fn enroll(
        &mut self,
        req: &EnrollmentRequest,
        now: i64,
    ) -> Result<EnrollResponse, IngestError> {
        if req.agent_id.is_empty() || req.tenant_id.is_empty() || req.csr_pem.is_empty() {
            return Err(IngestError::BadRequest("missing required field"));
        }
        // §8.3: agent_id is derived from the identity public keys, never
        // chosen. Verify the claim before issuing anything — otherwise a
        // token holder could squat arbitrary agent ids (or bind a cert to an
        // identity that does not match the id the control plane expects).
        let identity = hybrid_identity_from_hex(&req.identity_ed25519, &req.identity_ml_dsa)
            .ok_or(IngestError::BadRequest("invalid identity keys"))?;
        if crypto::agent_id(&identity) != req.agent_id {
            return Err(IngestError::BadRequest("agent_id does not match identity keys"));
        }
        let serial_num = self.alloc_serial();
        let serial_hex = format!("{serial_num:016x}");
        // tenant_id here equals the token's: `store.enroll` rejects mismatches.
        let issued = {
            let ca = self.ca()?;
            ca.issue_agent_cert(
                &req.csr_pem,
                &self.trust_domain,
                &req.tenant_id,
                &req.agent_id,
                serial_num,
                now,
            )?
        };
        let rec = self.store.enroll(req, now, serial_hex)?;
        self.persist()?;
        Ok(EnrollResponse {
            agent_id: rec.agent_id,
            tenant_id: rec.tenant_id,
            env: rec.env,
            cert_serial: rec.cert_serial,
            cert_chain_pem: issued.cert_chain_pem,
            trust_bundle: self.trust_bundle.clone(),
        })
    }

    /// `/agent/renew` requires mTLS. Identity is derived only from the verified
    /// client cert SAN; the new CSR may carry a rotated key.
    pub fn renew(
        &mut self,
        client_san_uri: Option<&str>,
        req: &RenewRequest,
    ) -> Result<RenewResponse, IngestError> {
        let san = client_san_uri.ok_or(IngestError::Unauthenticated)?;
        let id = parse_agent_san_uri(san)?;
        // Authorization before input validation: a revoked/unknown agent gets
        // 401 regardless of body shape.
        let agent = self
            .store
            .get_agent(&id.agent_id)
            .ok_or(IngestError::Unauthenticated)?;
        if agent.tenant_id != id.tenant_id || agent.revoked {
            return Err(IngestError::Unauthenticated);
        }
        if req.csr_pem.is_empty() {
            return Err(IngestError::BadRequest("missing csr"));
        }
        let serial_num = self.alloc_serial();
        let serial_hex = format!("{serial_num:016x}");
        let issued = {
            let ca = self.ca()?;
            ca.issue_agent_cert(
                &req.csr_pem,
                &self.trust_domain,
                &id.tenant_id,
                &id.agent_id,
                serial_num,
                now_unix(),
            )?
        };
        self.store.set_cert_serial(&id.agent_id, serial_hex.clone());
        self.persist()?;
        Ok(RenewResponse {
            agent_id: id.agent_id,
            tenant_id: id.tenant_id,
            cert_serial: serial_hex,
            cert_chain_pem: issued.cert_chain_pem,
        })
    }

    /// Resolve identity from a verified client SAN. Used by mTLS routes.
    pub fn authenticate_client(
        &self,
        client_san_uri: Option<&str>,
    ) -> Result<AgentIdentity, IngestError> {
        let san = client_san_uri.ok_or(IngestError::Unauthenticated)?;
        let id = parse_agent_san_uri(san)?;
        let agent = self
            .store
            .get_agent(&id.agent_id)
            .ok_or(IngestError::Unauthenticated)?;
        if agent.tenant_id != id.tenant_id || agent.revoked {
            return Err(IngestError::IdentityMismatch);
        }
        Ok(id)
    }

    pub fn get_agent(&self, agent_id: &str) -> Option<&EnrollmentRecord> {
        self.store.get_agent(agent_id)
    }
}

/// Rebuild the agent's hybrid identity public key from the hex fields of an
/// [`EnrollmentRequest`]. Both keys must be present and well-formed — the
/// agent_id derivation (§8.3) and audit verification (§13) both depend on
/// them, so enrollment fails closed without them.
fn hybrid_identity_from_hex(
    ed25519_hex: &str,
    ml_dsa_hex: &str,
) -> Option<crypto::HybridPublicKey> {
    let ed = hex::decode(ed25519_hex).ok()?;
    let ml = hex::decode(ml_dsa_hex).ok()?;
    Some(crypto::HybridPublicKey {
        ed25519: crypto::Ed25519PublicKey::from_bytes(&ed).ok()?,
        ml_dsa: crypto::MlDsa65PublicKey::from_bytes(&ml).ok()?,
    })
}

/// Iterative depth/node budget check for parsed inventory `Value`s. serde_json
/// already rejects nesting past 128 during parse; this enforces the tighter
/// product limits without recursion.
fn check_inventory_bounds(value: &serde_json::Value) -> Result<(), IngestError> {
    let mut stack: Vec<(&serde_json::Value, usize)> = vec![(value, 0)];
    let mut nodes = 0usize;
    while let Some((node, depth)) = stack.pop() {
        nodes += 1;
        if nodes > MAX_INVENTORY_NODES {
            return Err(IngestError::BadRequest("inventory too complex"));
        }
        if depth > MAX_INVENTORY_DEPTH {
            return Err(IngestError::BadRequest("inventory nesting too deep"));
        }
        match node {
            serde_json::Value::Array(items) => {
                stack.extend(items.iter().map(|v| (v, depth + 1)));
            }
            serde_json::Value::Object(map) => {
                stack.extend(map.values().map(|v| (v, depth + 1)));
            }
            _ => {}
        }
    }
    Ok(())
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pki::{generate_token, EnrollmentTokenRecord};

    /// Deterministic test identity: the same label always derives the same
    /// agent_id, so tests can enroll "A1" twice and hit AgentAlreadyEnrolled.
    fn test_identity(label: &str) -> crypto::HybridSecretKey {
        let ed_seed = crypto::sha256(format!("ingest-test-ed:{label}").as_bytes());
        let ml_seed = crypto::sha256(format!("ingest-test-ml:{label}").as_bytes());
        crypto::HybridSecretKey::from_seeds(&ed_seed, &ml_seed)
    }

    /// The agent_id `crypto::agent_id` derives for `label`'s identity.
    fn aid(label: &str) -> String {
        crypto::agent_id(&test_identity(label).public_key())
    }

    /// Enrollment request for `label`'s deterministic identity — `agent_id`
    /// is always the derived value, as §8.3 requires.
    fn req(token: &str, label: &str) -> EnrollmentRequest {
        let key = test_identity(label);
        let public = key.public_key();
        let agent_id = aid(label);
        EnrollmentRequest {
            token: token.to_string(),
            agent_id: agent_id.clone(),
            tenant_id: "t1".to_string(),
            csr_pem: pki::generate_client_csr(&agent_id).unwrap().0,
            hostname: "h".to_string(),
            os: "linux".to_string(),
            machine_id_hash: "m".to_string(),
            identity_ed25519: hex::encode(public.ed25519.to_bytes()),
            identity_ml_dsa: hex::encode(public.ml_dsa.to_bytes()),
        }
    }

    /// Service with a real in-memory tls-ca so enroll/renew can issue certs.
    fn service_with_ca() -> IngestService {
        let mut svc = IngestService::new("trust-bundle");
        let (_ca, cert_pem, key_pem) = pki::CaIssuer::generate_test_ca().unwrap();
        svc.set_ca(&cert_pem, &key_pem, "safe-endpoint.local")
            .unwrap();
        svc
    }

    #[test]
    fn enroll_happy_path_and_single_use() {
        let mut svc = service_with_ca();
        let token = generate_token();
        svc.insert_token(EnrollmentTokenRecord::new(
            &token, "t1", "prod", 1, 1000, "admin",
        ));
        let resp = svc.enroll(&req(&token, "A1"), 900).unwrap();
        assert_eq!(resp.agent_id, aid("A1"));
        assert_eq!(resp.env, "prod");
        assert_eq!(resp.trust_bundle, "trust-bundle");
        assert!(resp.cert_chain_pem.contains("BEGIN CERTIFICATE"));
        // Leaf + CA chain.
        assert_eq!(resp.cert_chain_pem.matches("BEGIN CERTIFICATE").count(), 2);

        let err = svc.enroll(&req(&token, "A2"), 900).unwrap_err();
        assert!(matches!(
            err,
            IngestError::Enrollment(PkiError::TokenExhausted | PkiError::TokenInvalid)
        ));
    }

    #[test]
    fn reenroll_existing_agent_refused() {
        let mut svc = service_with_ca();
        let t1 = generate_token();
        svc.insert_token(EnrollmentTokenRecord::new(
            &t1, "t1", "prod", 1, 1000, "admin",
        ));
        svc.enroll(&req(&t1, "A1"), 900).unwrap();
        let t2 = generate_token();
        svc.insert_token(EnrollmentTokenRecord::new(
            &t2, "t1", "prod", 1, 1000, "admin",
        ));
        let err = svc.enroll(&req(&t2, "A1"), 900).unwrap_err();
        assert!(matches!(
            err,
            IngestError::Enrollment(PkiError::AgentAlreadyEnrolled)
        ));
    }

    #[test]
    fn renew_requires_valid_san_and_existing_agent() {
        let mut svc = service_with_ca();
        let t1 = generate_token();
        svc.insert_token(EnrollmentTokenRecord::new(
            &t1, "t1", "prod", 1, 1000, "admin",
        ));
        svc.enroll(&req(&t1, "A1"), 900).unwrap();
        let csr = pki::generate_client_csr(&aid("A1")).unwrap().0;

        let err = svc
            .renew(
                None,
                &RenewRequest {
                    csr_pem: csr.clone(),
                },
            )
            .unwrap_err();
        assert_eq!(err, IngestError::Unauthenticated);

        let err = svc
            .renew(
                Some("spiffe://safe-endpoint.local/tenant/t1/agent/UNKNOWN"),
                &RenewRequest {
                    csr_pem: csr.clone(),
                },
            )
            .unwrap_err();
        assert_eq!(err, IngestError::Unauthenticated);

        let san1 = format!(
            "spiffe://safe-endpoint.local/tenant/t1/agent/{}",
            aid("A1")
        );
        let ok = svc
            .renew(
                Some(san1.as_str()),
                &RenewRequest { csr_pem: csr },
            )
            .unwrap();
        assert_eq!(ok.agent_id, aid("A1"));
        assert!(ok.cert_chain_pem.contains("BEGIN CERTIFICATE"));
    }

    fn envelope_for(job_id: &str) -> proto::Envelope {
        // Minimal structurally-valid envelope; signature validity is the
        // agent's concern, not the queue's.
        let body = serde_json::json!({
            "job_id": job_id,
            "nonce": "n",
            "tenant_id": "t1",
            "agent_id": "A1",
            "action": "inventory",
            "params": {},
            "issued_at": 1,
            "expires_at": 100,
            "requested_by": {"kind": "system", "id": "s"},
            "on_behalf_of": null,
            "policy_version": 1,
            "trust_version": 1
        });
        proto::Envelope {
            envelope_version: 1,
            payload: proto::b64_encode(&serde_json::to_vec(&body).unwrap()),
            signatures: vec![],
            approvals: vec![],
        }
    }

    fn enrolled_service() -> IngestService {
        let mut svc = service_with_ca();
        let t = generate_token();
        svc.insert_token(EnrollmentTokenRecord::new(
            &t, "t1", "prod", 1, 1000, "admin",
        ));
        svc.enroll(&req(&t, "A1"), 900).unwrap();
        svc
    }

    #[test]
    fn job_queue_dispatch_and_result_binding() {
        let mut svc = enrolled_service();
        let a1 = aid("A1");
        let env = envelope_for("job-1");
        svc.enqueue_job(&a1, env.clone()).unwrap();

        // Unknown agent cannot receive jobs.
        assert!(svc.enqueue_job("NOPE", env.clone()).is_err());

        let pending = svc.pending_jobs(&a1);
        assert_eq!(pending.len(), 1);
        // Not drained: redelivery until the agent's result acks the job.
        assert_eq!(svc.pending_jobs(&a1).len(), 1);

        // Result from the owning agent is accepted and acks the queue entry.
        svc.record_result(
            &a1,
            JobResultReport {
                job_id: "job-1".into(),
                action: proto::Action::Inventory,
                decision: "succeeded".into(),
                reason: None,
                result_digest: None,
                result: None,
            },
        )
        .unwrap();
        assert!(svc.pending_jobs(&a1).is_empty());
        assert_eq!(svc.result_for("job-1").unwrap().decision, "succeeded");

        // A result for a job that was never dispatched is rejected.
        let err = svc
            .record_result(
                &a1,
                JobResultReport {
                    job_id: "job-never".into(),
                    action: proto::Action::Inventory,
                    decision: "succeeded".into(),
                    reason: None,
                    result_digest: None,
                    result: None,
                },
            )
            .unwrap_err();
        assert_eq!(err, IngestError::BadRequest("unknown job_id"));

        // A different agent cannot report on A1's job.
        let err = svc
            .record_result(
                &aid("A2"),
                JobResultReport {
                    job_id: "job-1".into(),
                    action: proto::Action::Inventory,
                    decision: "succeeded".into(),
                    reason: None,
                    result_digest: None,
                    result: None,
                },
            )
            .unwrap_err();
        assert_eq!(err, IngestError::IdentityMismatch);
    }

    fn inventory_report(job_id: &str, decision: &str) -> JobResultReport {
        JobResultReport {
            job_id: job_id.into(),
            action: proto::Action::Inventory,
            decision: decision.into(),
            reason: None,
            result_digest: None,
            result: Some(serde_json::json!({
                "os": {"pretty_name": "Ubuntu 24.04"},
                "packages": [{"name": "bash", "version": "5.2.15"}],
                "listening_ports": [],
                "users": [],
                "services": []
            })),
        }
    }

    /// Insert an enrollment record directly (no cert issuance needed for
    /// queue/result paths) so `enqueue_job` accepts the agent.
    fn insert_test_agent(svc: &mut IngestService, label: &str) {
        svc.insert_agent(pki::EnrollmentRecord {
            agent_id: aid(label),
            tenant_id: "t1".into(),
            env: "prod".into(),
            hostname: "h".into(),
            os: "linux".into(),
            machine_id_hash: "m".into(),
            cert_serial: "1".into(),
            revoked: false,
            identity_ed25519: String::new(),
            identity_ml_dsa: String::new(),
        });
    }

    #[test]
    fn inventory_snapshot_tracks_latest_success_per_agent() {
        let mut svc = IngestService::new("bundle");
        insert_test_agent(&mut svc, "A1");
        insert_test_agent(&mut svc, "A2");
        let a1 = aid("A1");
        // Results are only accepted for dispatched jobs.
        for (agent, job) in [
            (&a1, "j-fail"),
            (&a1, "j-1"),
            (&aid("A2"), "j-2"),
            (&a1, "j-3"),
        ] {
            svc.enqueue_job(agent, envelope_for(job)).unwrap();
        }
        assert!(svc.inventory_snapshots().is_empty());

        // Failed results never become snapshots.
        svc.record_result(&a1, inventory_report("j-fail", "failed"))
            .unwrap();
        assert!(svc.inventory_snapshots().is_empty());

        svc.record_result(&a1, inventory_report("j-1", "succeeded"))
            .unwrap();
        let snaps = svc.inventory_snapshots();
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].agent_id, a1);
        assert_eq!(snaps[0].job_id.as_deref(), Some("j-1"));
        assert_eq!(snaps[0].action, "inventory");

        // A newer success replaces the snapshot for that agent only.
        svc.record_result(&aid("A2"), inventory_report("j-2", "succeeded"))
            .unwrap();
        svc.record_result(&a1, inventory_report("j-3", "succeeded"))
            .unwrap();
        let snaps = svc.inventory_snapshots();
        assert_eq!(snaps.len(), 2);
        let a1s = snaps.iter().find(|s| s.agent_id == a1).unwrap();
        assert_eq!(a1s.job_id.as_deref(), Some("j-3"));
    }

    #[test]
    fn record_inventory_stores_telemetry_snapshot() {
        let mut svc = IngestService::new("bundle");
        insert_test_agent(&mut svc, "A1");
        let a1 = aid("A1");
        let inv = serde_json::json!({
            "os": {"pretty_name": "Debian 12"},
            "packages": [{"name": "bash", "version": "5.2.15"}],
            "listening_ports": [], "users": [], "services": []
        });
        svc.record_inventory(&a1, inv.clone()).unwrap();
        let snaps = svc.inventory_snapshots();
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].agent_id, a1);
        assert_eq!(snaps[0].job_id, None);
        assert_eq!(snaps[0].action, "telemetry");
        assert_eq!(snaps[0].result, inv);

        svc.enqueue_job(&a1, envelope_for("j-9")).unwrap();
        // A telemetry push and a job result both count; newest wins.
        svc.record_result(&a1, inventory_report("j-9", "succeeded"))
            .unwrap();
        let snaps = svc.inventory_snapshots();
        assert_eq!(snaps[0].job_id.as_deref(), Some("j-9"));
    }

    #[test]
    fn record_inventory_rejects_non_object_and_oversize() {
        let mut svc = IngestService::new("bundle");
        assert_eq!(
            svc.record_inventory("A1", serde_json::json!([1, 2, 3])),
            Err(IngestError::BadRequest("inventory must be a JSON object"))
        );
        let huge = serde_json::json!({"blob": "x".repeat(MAX_INVENTORY_BYTES)});
        assert_eq!(
            svc.record_inventory("A1", huge),
            Err(IngestError::BadRequest("inventory too large"))
        );
        // Node-count budget: a flat array of zeros stays under the byte cap
        // but exceeds MAX_INVENTORY_NODES.
        let many = serde_json::json!({"a": vec![0; MAX_INVENTORY_NODES + 1]});
        assert_eq!(
            svc.record_inventory("A1", many),
            Err(IngestError::BadRequest("inventory too complex"))
        );
        // Depth budget.
        let mut deep = serde_json::json!(0);
        for _ in 0..(MAX_INVENTORY_DEPTH + 2) {
            deep = serde_json::json!([deep]);
        }
        let deep = serde_json::json!({"a": deep});
        assert_eq!(
            svc.record_inventory("A1", deep),
            Err(IngestError::BadRequest("inventory nesting too deep"))
        );
        assert!(svc.inventory_snapshots().is_empty());
    }

    #[test]
    fn revoked_agent_cannot_authenticate() {
        let mut svc = service_with_ca();
        let t1 = generate_token();
        svc.insert_token(EnrollmentTokenRecord::new(
            &t1, "t1", "prod", 1, 1000, "admin",
        ));
        svc.enroll(&req(&t1, "A1"), 900).unwrap();
        assert!(svc.reset_agent(&aid("A1")));
        let san = format!("spiffe://example.com/tenant/t1/agent/{}", aid("A1"));
        let err = svc.authenticate_client(Some(san.as_str())).unwrap_err();
        assert_eq!(err, IngestError::IdentityMismatch);
    }

    #[test]
    fn admin_token_create_enroll_and_revoke() {
        let mut svc = enrolled_service(); // A1 enrolled via bootstrap token

        // Token creation validates bounds and returns the plaintext once.
        let bad = proto::AdminTokenRequest {
            tenant_id: "t1".into(),
            env: "prod".into(),
            max_uses: 0,
            ttl_secs: 60,
            created_by: "admin".into(),
        };
        assert!(svc.create_enrollment_token(&bad, 1000).is_err());
        let good = proto::AdminTokenRequest {
            tenant_id: "t1".into(),
            env: "prod".into(),
            max_uses: 1,
            ttl_secs: 3600,
            created_by: "admin".into(),
        };
        let (token, record) = svc.create_enrollment_token(&good, 1000).unwrap();
        assert_eq!(record.uses, 0);
        assert_eq!(record.created_by, "admin");

        // The minted token enrolls a new agent through the normal path.
        svc.enroll(&req(&token, "A2"), 1001).unwrap();
        let san2 = pki::agent_san_uri("safe-endpoint.local", "t1", &aid("A2"));
        assert_eq!(svc.authenticate_client(Some(&san2)).unwrap().agent_id, aid("A2"));

        // Revocation cuts the agent off: auth, dispatch, renew all refuse.
        svc.revoke_agent(&aid("A2")).unwrap();
        assert!(svc.authenticate_client(Some(&san2)).is_err());
        assert!(svc.enqueue_job(&aid("A2"), envelope_for("job-r1")).is_err());
        assert!(svc.revoke_agent("NOPE").is_err());

        // The admin listing reflects both agents and the revocation.
        let agents = svc.list_agents();
        assert_eq!(agents.len(), 2);
        assert!(agents.iter().any(|a| a.agent_id == aid("A2") && a.revoked));
        assert!(agents.iter().any(|a| a.agent_id == aid("A1") && !a.revoked));
    }

    // ---- §13 audit upload ----

    use crypto::HybridSecretKey;
    use proto::audit::{encode_entry_sigs, EntrySig, GENESIS_HASH as AUDIT_GENESIS};
    use proto::AuditUpload;

    fn audit_identity() -> (HybridSecretKey, String, String) {
        let key = HybridSecretKey::generate();
        let public = key.public_key();
        (
            key,
            hex::encode(public.ed25519.to_bytes()),
            hex::encode(public.ml_dsa.to_bytes()),
        )
    }

    fn signed_audit_entry(
        key: &HybridSecretKey,
        seq: u64,
        prev: &str,
        agent_id: &str,
    ) -> proto::AuditEntry {
        let mut e = proto::AuditEntry {
            seq,
            prev_hash: prev.into(),
            time: 1_700_000_000 + seq as i64,
            agent_id: agent_id.into(),
            job_id: format!("j{seq}"),
            action: "inventory".into(),
            decision: "accepted".into(),
            reason: None,
            requested_by: "ai-1".into(),
            on_behalf_of: None,
            approvers: vec![],
            result_digest: None,
            sig: String::new(),
        };
        let sigs: Vec<EntrySig> = key
            .sign(&e.signing_message())
            .into_iter()
            .map(|s| EntrySig {
                alg: s.alg,
                key_id: s.key_id,
                sig: s.sig,
            })
            .collect();
        e.sig = encode_entry_sigs(&sigs);
        e
    }

    /// Enrolled agent whose audit-identity pubkeys are bound (§13).
    fn audit_service() -> (IngestService, HybridSecretKey, pki::AgentIdentity) {
        let (key, ed_hex, ml_hex) = audit_identity();
        let mut svc = IngestService::new("trust-bundle");
        svc.insert_agent(pki::EnrollmentRecord {
            agent_id: "A1".into(),
            tenant_id: "t1".into(),
            env: "prod".into(),
            hostname: "h".into(),
            os: "linux".into(),
            machine_id_hash: "m".into(),
            cert_serial: "1".into(),
            revoked: false,
            identity_ed25519: ed_hex,
            identity_ml_dsa: ml_hex,
        });
        let id = pki::AgentIdentity {
            trust_domain: "safe-endpoint.local".into(),
            tenant_id: "t1".into(),
            agent_id: "A1".into(),
        };
        (svc, key, id)
    }

    #[test]
    fn audit_upload_verifies_and_stores_chain() {
        let (mut svc, key, id) = audit_service();
        let e1 = signed_audit_entry(&key, 1, AUDIT_GENESIS, "A1");
        let e2 = signed_audit_entry(&key, 2, &hex::encode(e1.entry_hash()), "A1");

        let n = svc
            .record_audit(
                &id,
                AuditUpload {
                    agent_id: "A1".into(),
                    entries: vec![e1, e2],
                },
            )
            .unwrap();
        assert_eq!(n, 2);
        assert_eq!(svc.audit_entries("A1").len(), 2);

        // A continuation batch links to the stored head (entry 2's hash).
        let e2_hash = hex::encode(svc.audit_entries("A1")[1].entry_hash());
        let n = svc
            .record_audit(
                &id,
                AuditUpload {
                    agent_id: "A1".into(),
                    entries: vec![signed_audit_entry(&key, 3, &e2_hash, "A1")],
                },
            )
            .unwrap();
        assert_eq!(n, 1);
        assert_eq!(svc.audit_entries("A1").len(), 3);
    }

    #[test]
    fn audit_upload_rejects_tampered_and_deleted_entries() {
        let (mut svc, key, id) = audit_service();
        let e1 = signed_audit_entry(&key, 1, AUDIT_GENESIS, "A1");
        let mut e2 = signed_audit_entry(&key, 2, &hex::encode(e1.entry_hash()), "A1");
        svc.record_audit(
            &id,
            AuditUpload {
                agent_id: "A1".into(),
                entries: vec![e1.clone()],
            },
        )
        .unwrap();

        // Edited decision invalidates the signature.
        e2.decision = "refused".into();
        let err = svc
            .record_audit(
                &id,
                AuditUpload {
                    agent_id: "A1".into(),
                    entries: vec![e2.clone()],
                },
            )
            .unwrap_err();
        assert!(matches!(err, IngestError::AuditRejected(_)));

        // Re-signed but skipping seq 2 leaves a gap against the head.
        let e3 = signed_audit_entry(&key, 3, &hex::encode(e2.entry_hash()), "A1");
        let err = svc
            .record_audit(
                &id,
                AuditUpload {
                    agent_id: "A1".into(),
                    entries: vec![e3],
                },
            )
            .unwrap_err();
        assert!(matches!(err, IngestError::AuditRejected(_)));
        assert_eq!(svc.audit_entries("A1").len(), 1);
    }

    #[test]
    fn audit_upload_binds_san_identity_and_enrolled_keys() {
        let (mut svc, key, id) = audit_service();
        let e = signed_audit_entry(&key, 1, AUDIT_GENESIS, "A1");

        // Body agent_id must match the mTLS-derived identity.
        let err = svc
            .record_audit(
                &id,
                AuditUpload {
                    agent_id: "A2".into(),
                    entries: vec![e.clone()],
                },
            )
            .unwrap_err();
        assert_eq!(err, IngestError::IdentityMismatch);

        // An agent enrolled without identity keys fails closed.
        svc.insert_agent(pki::EnrollmentRecord {
            agent_id: "B1".into(),
            tenant_id: "t1".into(),
            env: "prod".into(),
            hostname: "h".into(),
            os: "linux".into(),
            machine_id_hash: "m".into(),
            cert_serial: "1".into(),
            revoked: false,
            identity_ed25519: String::new(),
            identity_ml_dsa: String::new(),
        });
        let id_b = pki::AgentIdentity {
            trust_domain: "safe-endpoint.local".into(),
            tenant_id: "t1".into(),
            agent_id: "B1".into(),
        };
        let eb = signed_audit_entry(&key, 1, AUDIT_GENESIS, "B1");
        let err = svc
            .record_audit(
                &id_b,
                AuditUpload {
                    agent_id: "B1".into(),
                    entries: vec![eb],
                },
            )
            .unwrap_err();
        assert!(matches!(
            err,
            IngestError::AuditRejected(audit::AuditReject::IdentityNotBound)
        ));
    }

    #[test]
    fn checkpoint_versions_commit_audit_heads() {
        let (mut svc, key, id) = audit_service();
        // Enrolled tenant with no audit yet still gets an (empty) v1
        // commitment — the cadence proves liveness, not just activity.
        let cps = svc.pending_checkpoints();
        assert_eq!(cps.len(), 1);
        assert_eq!(cps[0].tenant_id, "t1");
        assert_eq!(cps[0].version, 1);
        assert!(cps[0].last_seq_per_agent.is_empty());

        // After audit lands and v1 is marked posted, the next pending
        // checkpoint is v2 and commits the agent's head.
        let e1 = signed_audit_entry(&key, 1, AUDIT_GENESIS, "A1");
        svc.record_audit(
            &id,
            AuditUpload {
                agent_id: "A1".into(),
                entries: vec![e1],
            },
        )
        .unwrap();
        svc.checkpoint_posted("t1").unwrap();
        let cps = svc.pending_checkpoints();
        assert_eq!(cps[0].version, 2);
        assert_eq!(cps[0].last_seq_per_agent.get("A1"), Some(&1));
        assert_ne!(
            cps[0].merkle_root,
            hex::encode(crypto::sha256(b"safe-endpoint/merkle/empty"))
        );

        // checkpoint_posted without a configured client still bumps the
        // persisted counter (unit path; the task only calls it on success).
        svc.checkpoint_posted("t1").unwrap();
        assert_eq!(svc.pending_checkpoints()[0].version, 3);
    }

    #[test]
    fn state_dir_roundtrip_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let token = generate_token();
        let (key, ed_hex, ml_hex) = audit_identity();
        let id = pki::AgentIdentity {
            trust_domain: "safe-endpoint.local".into(),
            tenant_id: "t1".into(),
            agent_id: "A1".into(),
        };
        let san = pki::agent_san_uri("safe-endpoint.local", "t1", "A1");

        // Phase 1 ("process" 1): pre-enrolled audit-bound agent, a queued job,
        // a recorded result, and one accepted audit entry.
        {
            let mut svc = service_with_ca();
            svc.set_state_dir(dir.path()).unwrap();
            svc.insert_agent(pki::EnrollmentRecord {
                agent_id: "A1".into(),
                tenant_id: "t1".into(),
                env: "prod".into(),
                hostname: "h".into(),
                os: "linux".into(),
                machine_id_hash: "m".into(),
                cert_serial: "s1".into(),
                revoked: false,
                identity_ed25519: ed_hex,
                identity_ml_dsa: ml_hex,
            });
            svc.insert_token(EnrollmentTokenRecord::new(
                &token, "t1", "prod", 1, 1000, "admin",
            ));
            svc.enqueue_job("A1", envelope_for("job-p1")).unwrap();
            svc.record_result(
                "A1",
                proto::JobResultReport {
                    job_id: "job-p1".into(),
                    action: proto::Action::Inventory,
                    decision: "succeeded".into(),
                    reason: None,
                    result_digest: None,
                    result: Some(serde_json::json!({"os": "linux"})),
                },
            )
            .unwrap();
            // A second job stays queued (delivered-but-unacked jobs persist).
            svc.enqueue_job("A1", envelope_for("job-p2")).unwrap();
            svc.record_audit(
                &id,
                AuditUpload {
                    agent_id: "A1".into(),
                    entries: vec![signed_audit_entry(&key, 1, AUDIT_GENESIS, "A1")],
                },
            )
            .unwrap();
        }

        // Phase 2 ("restart"): everything survives; the unacked job is still
        // pending — at-least-once delivery redelivers it after restart.
        let mut svc = service_with_ca();
        svc.set_state_dir(dir.path()).unwrap();
        assert_eq!(svc.authenticate_client(Some(&san)).unwrap().agent_id, "A1");
        assert_eq!(svc.pending_jobs("A1").len(), 1);
        assert!(svc.result_for("job-p1").is_some());
        assert_eq!(svc.audit_entries("A1").len(), 1);
        assert_eq!(svc.inventory_snapshots().len(), 1);

        // Audit chain head survived: seq 2 must continue from entry 1's hash.
        let prev = hex::encode(svc.audit_entries("A1")[0].entry_hash());
        let e2 = signed_audit_entry(&key, 2, &prev, "A1");
        svc.record_audit(
            &id,
            AuditUpload {
                agent_id: "A1".into(),
                entries: vec![e2],
            },
        )
        .unwrap();
        assert_eq!(svc.audit_entries("A1").len(), 2);

        // Bootstrap seed-if-absent: re-inserting the token record must not
        // reset `uses`. Enroll A2 (consumes the single use), restart again,
        // and confirm the token stays exhausted.
        svc.enroll(&req(&token, "A2"), 900).unwrap();
        drop(svc);
        let mut svc = service_with_ca();
        svc.set_state_dir(dir.path()).unwrap();
        svc.insert_token(EnrollmentTokenRecord::new(
            &token, "t1", "prod", 1, 1000, "admin",
        ));
        assert!(svc.enroll(&req(&token, "A3"), 900).is_err());
        // ...but the enrolled agents still authenticate.
        assert!(svc.authenticate_client(Some(&san)).is_ok());
    }
}
