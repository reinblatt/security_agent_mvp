//! Agent daemon: enroll-ready poll loop over mTLS (§7.2, §9.4, §11).
//!
//! The daemon loads its identity key, the signed trust material (root, policy,
//! approver set), and its mTLS transport files, then long-polls
//! `GET /agent/jobs` on the ingest plane. Every envelope still goes through the
//! full [`Processor`] acceptance pipeline before anything executes; results
//! (and refusals) are posted back to `POST /agent/result`.
//!
//! Action execution is delegated to `agent-actions`, which is shell-free and
//! policy-gated. Mutating actions were already approval-verified by the
//! processor; execution adds only parameter-level safety checks.

use crate::transport::TransportFiles;
use crate::{client::AgentClient, AgentConfig, AuditLog, Outcome, Processor, SeenSet};
use agent_actions::patch::CommandRunner;
use agent_actions::{self, patch};
use proto::{ActionParams, Envelope, JobBody, JobResultReport};
use std::path::{Path, PathBuf};
use std::time::Duration;
use trust::{ApproverSet, PolicyBundle, Trust};

/// Static configuration for one daemon instance (all paths are files).
#[derive(Clone, Debug)]
pub struct DaemonConfig {
    /// Hybrid identity key file (0600). Created on first boot if absent.
    /// With `KeyBackend::Tpm` this path holds the TPM-sealed blob instead.
    pub key_path: PathBuf,
    /// Which KeyStore backs `key_path` (§6.2 key protection).
    pub key_backend: crate::KeyBackend,
    /// Signed root metadata (`root.json`).
    pub trust_path: PathBuf,
    /// Signed policy bundle (`policy.signed.json`).
    pub policy_path: PathBuf,
    /// Signed approver set (`approvers.signed.json`).
    pub approvers_path: PathBuf,
    /// Environment override; defaults to the policy bundle's `env`.
    pub env: Option<String>,
    /// Directory for `seen.json`, `audit.log`, and patch `snapshots/`.
    pub state_dir: PathBuf,
    /// Ingest mTLS address, e.g. `ingest:9444`.
    pub ingest_addr: String,
    /// TLS server name to verify (SAN DNS name).
    pub server_name: String,
    /// Private CA bundle PEM (roots the ingest server cert).
    pub trust_bundle_path: PathBuf,
    /// Agent mTLS client certificate chain PEM.
    pub client_cert_path: PathBuf,
    /// Agent mTLS client private key PEM.
    pub client_key_path: PathBuf,
    /// SPKI pins (hex SHA-256) for the ingest server chain.
    pub tls_spki_pins: Vec<String>,
    /// Seconds between polls when the queue is empty.
    pub poll_interval: Duration,
    /// Interval between scheduled inventory telemetry pushes to
    /// `POST /agent/inventory` (§12). `None` disables scheduled reporting —
    /// inventory is still collected on demand by dispatched jobs.
    pub inventory_interval: Option<Duration>,
    /// Signed targets-metadata URL polled for module rollouts (§11 Phase 7).
    /// `None` disables the update loop entirely.
    pub targets_url: Option<String>,
    /// Interval between module rollout checks. Required when `targets_url`
    /// is set; ignored otherwise.
    pub update_interval: Option<Duration>,
    /// Base URL serving the signed trust docs (`root.json`,
    /// `policy.signed.json`, `approvers.signed.json`) for live trust/policy
    /// refresh (§6.3). `None` disables refresh — bootstrap files only.
    pub trust_url: Option<String>,
    /// Interval between trust-material refresh checks. Required when
    /// `trust_url` is set; ignored otherwise.
    pub trust_interval: Option<Duration>,
}

/// Material shared between the acceptance processor and the executor.
pub struct DaemonMaterial {
    pub processor: Processor,
    /// A second `Trust` view for actions that verify signed artifacts
    /// (`deploy_upatch`). Kept in lockstep with the processor's trust on
    /// refresh.
    pub trust: Trust,
    pub policy: PolicyBundle,
    /// Applied approver set — tracked for version-monotonic refresh (§6.3).
    pub approvers: ApproverSet,
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Build the mTLS client from on-disk transport files (re-run after renewal).
fn build_client(cfg: &DaemonConfig) -> std::io::Result<AgentClient> {
    let files = TransportFiles::load(
        &cfg.trust_bundle_path,
        &cfg.client_cert_path,
        &cfg.client_key_path,
        cfg.tls_spki_pins.clone(),
        &cfg.server_name,
    )
    .map_err(|e| std::io::Error::other(format!("transport files: {e}")))?;
    AgentClient::new(&files, &cfg.ingest_addr)
        .map_err(|e| std::io::Error::other(format!("transport config: {e}")))
}

/// Write a file with owner-only permissions where the platform supports it.
fn write_secret_file(path: &Path, contents: &str) -> std::io::Result<()> {
    std::fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Load identity + signed trust material and build the processor (§8, §9.4).
/// Fails closed: any missing or unverifiable input is an error, never a
/// default.
pub fn load_material(cfg: &DaemonConfig) -> std::io::Result<DaemonMaterial> {
    let identity = crate::load_identity_key_backend(&cfg.key_path, cfg.key_backend)
        .map_err(|e| std::io::Error::other(format!("identity: {e}")))?;
    let agent_id = crate::agent_id(&identity.public_key());

    let now = now();
    // Per-document candidate selection: bootstrap files compete with docs
    // persisted by earlier refreshes under `{state_dir}/trust/`; the
    // highest-version candidate that verifies wins, so a restart never
    // downgrades trust material (§6.3 rollback protection).
    let (trust, policy, approver_set, _docs) = crate::trustrefresh::load_applied(
        &cfg.trust_path,
        &cfg.policy_path,
        &cfg.approvers_path,
        &cfg.state_dir.join("trust"),
        now,
    )
    .map_err(|e| std::io::Error::other(format!("trust material: {e}")))?;
    let trust_exec = trust.clone();

    let env = cfg.env.clone().unwrap_or_else(|| policy.env.clone());
    let config = AgentConfig {
        agent_id,
        tenant_id: policy.tenant_id.clone(),
        env,
    };
    let state = cfg.state_dir.clone();
    std::fs::create_dir_all(&state)?;
    let seen = SeenSet::open(state.join("seen.json"))?;
    let audit = AuditLog::open(state.join("audit.log"), config.agent_id.clone(), identity)?;
    let processor = Processor::new(
        config,
        trust,
        policy.clone(),
        approver_set.clone(),
        seen,
        audit,
    );
    Ok(DaemonMaterial {
        processor,
        trust: trust_exec,
        policy,
        approvers: approver_set,
    })
}

/// Execute an accepted job's typed params through `agent-actions`.
///
/// Returns the JSON result to report. Any error becomes a `failed` result
/// with the error string as the reason — never a panic, never a shell.
pub fn execute_action(
    body: &JobBody,
    policy: &PolicyBundle,
    trust: Option<&Trust>,
    snapshot_dir: &Path,
    now: i64,
) -> Result<serde_json::Value, String> {
    let params = &body.params;
    let result: serde_json::Value = match params {
        ActionParams::DiagnoseHost(p) => {
            serde_json::to_value(agent_actions::diagnose::collect(p.symptom.as_deref()))
                .map_err(|e| e.to_string())?
        }
        ActionParams::FetchFile(p) => {
            let f = agent_actions::fetch::fetch_file(policy, &p.path).map_err(err_str)?;
            serde_json::json!({
                "path": f.path,
                "size": f.contents.len(),
                "sha256": hex::encode(f.sha256),
                "content_b64": proto::b64_encode(&f.contents),
            })
        }
        ActionParams::Inventory(_) => {
            serde_json::to_value(agent_actions::inventory::collect()).map_err(|e| e.to_string())?
        }
        ActionParams::VulnAssess(_) => {
            // Matching is server-side (§12.3); the agent returns inventory.
            serde_json::to_value(agent_actions::inventory::collect()).map_err(|e| e.to_string())?
        }
        ActionParams::PatchHost(p) => {
            if !policy.allowed_patch_scopes.contains(&p.scope) {
                return Err("policy_denied: patch scope not allowed".into());
            }
            if let Some(window) = p.window {
                if now > window {
                    return Err("param_invalid: outside maintenance window".into());
                }
            }
            let manager =
                patch::PackageManager::detect().ok_or_else(|| "no_package_manager".to_string())?;
            // Health-check the services the signed policy treats as critical;
            // an empty allowlist means "trust the package manager exit status".
            let report = patch::apply_with_rollback(
                &patch::SystemRunner,
                policy,
                manager,
                p.scope,
                snapshot_dir,
                &policy.allowed_services,
            )
            .map_err(err_str)?;
            serde_json::to_value(report).map_err(|e| e.to_string())?
        }
        ActionParams::ApplyPatch(p) => {
            if !agent_actions::safe_cve_id(&p.cve_id) {
                return Err(format!("param_invalid: cve_id {:?}", p.cve_id));
            }
            if !policy.allowed_packages.is_empty() {
                for pkg in &p.packages {
                    if !policy.allowed_packages.iter().any(|a| a == pkg) {
                        return Err(format!("policy_denied: package {pkg}"));
                    }
                }
            }
            let manager =
                patch::PackageManager::detect().ok_or_else(|| "no_package_manager".to_string())?;
            let report = patch::apply_packages_with_rollback(
                &patch::SystemRunner,
                policy,
                manager,
                &p.packages,
                snapshot_dir,
                &policy.allowed_services,
            )
            .map_err(err_str)?;
            serde_json::to_value(report).map_err(|e| e.to_string())?
        }
        ActionParams::RollbackPatch(p) => {
            let snapshot = patch::load_snapshot(snapshot_dir, &p.snapshot_id).map_err(err_str)?;
            // Re-check the snapshot's package set against the live policy: a
            // policy rotated downward after the snapshot was taken must not
            // resurrect removed packages.
            if !policy.allowed_packages.is_empty() {
                for pkg in &snapshot.packages {
                    if !policy.allowed_packages.iter().any(|a| a == &pkg.name) {
                        return Err(format!("policy_denied: package {}", pkg.name));
                    }
                }
            }
            let mut commands = Vec::new();
            for cmd in patch::plan_rollback(&snapshot) {
                patch::SystemRunner
                    .run(&cmd.program, &cmd.args)
                    .map_err(err_str)?;
                commands.push(cmd);
            }
            serde_json::json!({
                "snapshot_id": snapshot.snapshot_id,
                "rolled_back": true,
                "commands": commands,
            })
        }
        ActionParams::RestartService(p) => {
            let r = agent_actions::service::restart_service(policy, &p.name).map_err(err_str)?;
            serde_json::to_value(r).map_err(|e| e.to_string())?
        }
        ActionParams::DeployUpatch(p) => {
            let trust = trust.ok_or_else(|| "trust_unavailable".to_string())?;
            let (_manifest, report) =
                agent_actions::upatch::deploy_upatch(trust, policy, p).map_err(err_str)?;
            serde_json::to_value(report).map_err(|e| e.to_string())?
        }
    };
    Ok(result)
}

fn err_str(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Minimum seconds between cert-renewal attempts after a failure, so a
/// broken renew path cannot spam the ingest listener every poll.
const RENEW_RETRY_SECS: i64 = 300;

/// The running daemon: processor + mTLS client + executor context.
pub struct Daemon {
    material: DaemonMaterial,
    client: AgentClient,
    snapshot_dir: PathBuf,
    cfg: DaemonConfig,
    /// Unix time before which no renewal attempt is made (failure backoff).
    next_renew_attempt: i64,
    /// Highest audit `seq` already accepted by ingest (§13 upload cursor).
    audit_cursor: u64,
    /// File persisting `audit_cursor` across restarts.
    audit_cursor_path: PathBuf,
    /// Unix time of the last successful inventory push (0 = never).
    last_inventory_report: i64,
    /// Module rollout checker (§11 Phase 7); `None` when `targets_url` unset.
    updater: Option<crate::updater::ModuleUpdater>,
    /// Binary self-update checker (§11 Phase 7); `Some` only when running as
    /// the supervised worker (`SAFE_ENDPOINT_AGENT_WORKER`) with a targets
    /// URL — the supervisor owns the actual swap/rollback.
    self_updater: Option<crate::selfupdate::SelfUpdater>,
    /// Set when the self-updater staged a rollback and asked the worker to
    /// exit so the supervisor can restore `bin/prev`.
    exit_requested: bool,
    /// Unix time of the last module-rollout check (0 = never).
    last_update_check: i64,
    /// Unix time of the last self-update check (0 = never). Separate from
    /// `last_update_check` — the two updaters share the interval but must not
    /// starve each other.
    last_self_update_check: i64,
    /// Trust/policy refresh poller (§6.3); `None` when `trust_url` unset.
    trust_refresher: Option<crate::trustrefresh::TrustRefresher>,
    /// Unix time of the last trust-material refresh check (0 = never).
    last_trust_check: i64,
}

impl Daemon {
    pub fn new(cfg: &DaemonConfig) -> std::io::Result<Self> {
        let material = load_material(cfg)?;
        let client = build_client(cfg)?;
        let snapshot_dir = cfg.state_dir.join("snapshots");
        std::fs::create_dir_all(&snapshot_dir)?;
        let audit_cursor_path = cfg.state_dir.join("audit-upload.seq");
        let audit_cursor = std::fs::read_to_string(&audit_cursor_path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let updater = cfg.targets_url.as_ref().map(|url| {
            crate::updater::ModuleUpdater::new(
                material.trust.clone(),
                material.processor.config().agent_id.clone(),
                &cfg.state_dir,
                url,
            )
        });
        let self_updater = if std::env::var_os(crate::selfupdate::WORKER_ENV).is_some() {
            cfg.targets_url.as_ref().map(|url| {
                crate::selfupdate::SelfUpdater::new(
                    material.trust.clone(),
                    material.processor.config().agent_id.clone(),
                    &cfg.state_dir,
                    url,
                )
            })
        } else {
            None
        };
        let trust_refresher = cfg
            .trust_url
            .as_ref()
            .map(|url| crate::trustrefresh::TrustRefresher::new(&cfg.state_dir, url));
        Ok(Self {
            material,
            client,
            snapshot_dir,
            cfg: cfg.clone(),
            next_renew_attempt: 0,
            audit_cursor,
            audit_cursor_path,
            last_inventory_report: 0,
            updater,
            self_updater,
            exit_requested: false,
            last_update_check: 0,
            last_self_update_check: 0,
            trust_refresher,
            last_trust_check: 0,
        })
    }

    /// §8.8: once the client cert passes 2/3 of its lifetime, renew it over
    /// mTLS and rebuild the transport so later polls use the new cert.
    /// Failures are logged and retried after [`RENEW_RETRY_SECS`]; the
    /// existing cert keeps working until expiry.
    async fn maybe_renew(&mut self) {
        let now = now();
        if now < self.next_renew_attempt {
            return;
        }
        let pem = match std::fs::read_to_string(&self.cfg.client_cert_path) {
            Ok(p) => p,
            Err(e) => {
                eprintln!(
                    "[agent] cert renewal check: read {}: {e}",
                    self.cfg.client_cert_path.display()
                );
                self.next_renew_attempt = now + RENEW_RETRY_SECS;
                return;
            }
        };
        let (nb, na) = match pki::cert_validity_window_pem(&pem) {
            Ok(w) => w,
            Err(e) => {
                eprintln!("[agent] cert renewal check: parse: {e}");
                self.next_renew_attempt = now + RENEW_RETRY_SECS;
                return;
            }
        };
        if !pki::cert_needs_renewal(nb, na, now) {
            return;
        }
        match self.renew_cert().await {
            Ok(()) => eprintln!("[agent] client cert renewed"),
            Err(e) => eprintln!("[agent] cert renewal failed: {e}"),
        }
        self.next_renew_attempt = now + RENEW_RETRY_SECS;
    }

    /// POST `/agent/renew` with a CSR for the existing client key, persist
    /// the issued chain, and rebuild the mTLS client.
    async fn renew_cert(&mut self) -> std::io::Result<()> {
        let agent_id = self.material.processor.config().agent_id.clone();
        let key_pem = std::fs::read_to_string(&self.cfg.client_key_path)?;
        let csr_pem = pki::csr_for_key(&key_pem, &agent_id)
            .map_err(|e| std::io::Error::other(format!("csr: {e}")))?;
        let resp: proto::RenewResponse = self
            .client
            .post_json("/agent/renew", &proto::RenewRequest { csr_pem })
            .await?;
        if resp.agent_id != agent_id {
            return Err(std::io::Error::other(format!(
                "renew returned agent_id {} but expected {agent_id}",
                resp.agent_id
            )));
        }
        // Write via temp + rename so a crash cannot leave a half-written cert.
        let tmp = self.cfg.client_cert_path.with_extension("pem.tmp");
        write_secret_file(&tmp, &resp.cert_chain_pem)?;
        std::fs::rename(&tmp, &self.cfg.client_cert_path)?;
        self.client = build_client(&self.cfg)?;
        Ok(())
    }

    /// One poll cycle: fetch pending envelopes, process, execute, report.
    /// Returns the number of jobs handled.
    pub async fn poll_once(&mut self) -> std::io::Result<usize> {
        self.maybe_renew().await;
        let own_agent = self.material.processor.config().agent_id.clone();
        let own_tenant = self.material.processor.config().tenant_id.clone();
        let jobs: proto::AgentJobs = self.client.get_json("/agent/jobs").await?;
        if jobs.agent_id != own_agent || jobs.tenant_id != own_tenant {
            return Err(std::io::Error::other(
                "ingest returned jobs for a different agent/tenant",
            ));
        }
        let mut handled = 0usize;
        for envelope in jobs.jobs {
            handled += 1;
            self.handle_envelope(envelope).await?;
        }
        self.upload_audit().await?;
        self.maybe_report_inventory().await;
        self.maybe_update_modules().await;
        self.maybe_self_update().await;
        self.maybe_refresh_trust().await;
        Ok(handled)
    }

    /// §11 Phase 7: on `update_interval`, fetch the signed targets metadata,
    /// evaluate module releases through the ring logic, adopt/rollback via
    /// the wasmtime health check, and report outcomes to ingest for the
    /// canary error-rate halt decision. Failures are logged and retried next
    /// interval — a bad mirror or metadata must never crash the job loop.
    async fn maybe_update_modules(&mut self) {
        let (Some(updater), Some(interval)) = (&self.updater, self.cfg.update_interval) else {
            return;
        };
        let now = now();
        if now.saturating_sub(self.last_update_check) < interval.as_secs().max(1) as i64 {
            return;
        }
        self.last_update_check = now;
        // `tls` is None: the lab mirror is plaintext http and artifact
        // integrity is enforced by the signed sha256/length pins. An
        // https repository_base fails closed (TlsRequired) until a dedicated
        // mirror TLS profile exists — the ingest SPKI pins must not be
        // reused for a different host.
        let statuses = match updater.check_once(None).await {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[agent] module update check: {e}");
                return;
            }
        };
        let report = crate::updater::report_for(statuses);
        if report.modules.is_empty() {
            return;
        }
        if let Err(e) = self
            .client
            .post_json::<_, serde_json::Value>("/agent/module-report", &report)
            .await
        {
            eprintln!("[agent] module report failed: {e}");
        }
    }

    /// §11 Phase 7 binary self-update: on the same interval as module checks,
    /// evaluate `TargetKind::Agent` releases. Staging a candidate or requesting
    /// a rollback only writes state files — the supervisor performs the swap.
    /// A rollback request sets `exit_requested` so the process exits and the
    /// supervisor restores `bin/prev`.
    async fn maybe_self_update(&mut self) {
        let (Some(updater), Some(interval)) = (&self.self_updater, self.cfg.update_interval) else {
            return;
        };
        if self.exit_requested {
            return;
        }
        let now = now();
        if now.saturating_sub(self.last_self_update_check) < interval.as_secs().max(1) as i64 {
            return;
        }
        self.last_self_update_check = now;
        match updater.check_once(None).await {
            Ok(crate::selfupdate::SelfUpdateOutcome::ExitRequested) => {
                eprintln!("[agent] self-update rollback staged; exiting for supervisor");
                self.exit_requested = true;
            }
            Ok(crate::selfupdate::SelfUpdateOutcome::Continue) => {}
            Err(e) => eprintln!("[agent] self-update check: {e}"),
        }
    }

    /// §6.3 live trust refresh: on `trust_interval`, fetch the signed
    /// root/policy/approver-set docs, verify them under the current trust
    /// (root rotation goes through `Trust::accept_root_update` — strictly
    /// higher version, old-root authorization, new-root self-consistency),
    /// adopt only strictly-newer versions, persist adopted docs under
    /// `{state_dir}/trust/`, and hot-swap the processor's material. A
    /// replayed or downgraded document is ignored; a forged one fails
    /// verification. Failures are logged and retried — never fatal.
    async fn maybe_refresh_trust(&mut self) {
        let (Some(refresher), Some(interval)) = (&self.trust_refresher, self.cfg.trust_interval)
        else {
            return;
        };
        let now = now();
        if now.saturating_sub(self.last_trust_check) < interval.as_secs().max(1) as i64 {
            return;
        }
        self.last_trust_check = now;
        let docs = match refresher.fetch().await {
            Ok(d) => d,
            Err(e) => {
                eprintln!("[agent] trust refresh fetch: {e}");
                return;
            }
        };

        let mut trust = self.material.trust.clone();
        let mut changed = false;

        // Root first: policy/approvers below verify under the resulting trust.
        if let Ok(root_meta) = docs.root.parse::<trust::RootMetadata>() {
            if root_meta.version > trust.root().version {
                let mut candidate = trust.clone();
                match candidate.accept_root_update(&docs.root, now) {
                    Ok(()) => {
                        trust = candidate;
                        changed = true;
                        if let Err(e) = refresher.persist_doc("root.json", &docs.root) {
                            eprintln!("[agent] trust refresh persist root: {e}");
                        }
                    }
                    Err(e) => eprintln!("[agent] trust refresh: root update rejected: {e}"),
                }
            }
        }

        let mut policy = self.material.policy.clone();
        match trust.policy_bundle(&docs.policy) {
            Ok(p) if p.version > policy.version => {
                policy = p;
                changed = true;
                if let Err(e) = refresher.persist_doc("policy.signed.json", &docs.policy) {
                    eprintln!("[agent] trust refresh persist policy: {e}");
                }
            }
            Ok(_) => {}
            Err(e) => eprintln!("[agent] trust refresh: policy verify: {e}"),
        }

        let mut approvers = self.material.approvers.clone();
        match trust.approver_set(&docs.approvers) {
            Ok(a) if a.version > approvers.version => {
                approvers = a;
                changed = true;
                if let Err(e) = refresher.persist_doc("approvers.signed.json", &docs.approvers) {
                    eprintln!("[agent] trust refresh persist approvers: {e}");
                }
            }
            Ok(_) => {}
            Err(e) => eprintln!("[agent] trust refresh: approver set verify: {e}"),
        }

        if !changed {
            return;
        }
        eprintln!(
            "[agent] trust material refreshed (root v{} policy v{} approvers v{})",
            trust.root().version,
            policy.version,
            approvers.version
        );
        self.material
            .processor
            .update_material(trust.clone(), policy.clone(), approvers.clone());
        self.material.trust = trust.clone();
        self.material.policy = policy;
        self.material.approvers = approvers;
        // Rollout updaters hold their own Trust view for verifying signed
        // targets/artifacts — rebuild them on rotation so they never verify
        // against a stale root.
        let agent_id = self.material.processor.config().agent_id.clone();
        self.updater = self.cfg.targets_url.as_ref().map(|url| {
            crate::updater::ModuleUpdater::new(
                trust.clone(),
                agent_id.clone(),
                &self.cfg.state_dir,
                url,
            )
        });
        self.self_updater = if std::env::var_os(crate::selfupdate::WORKER_ENV).is_some() {
            self.cfg.targets_url.as_ref().map(|url| {
                crate::selfupdate::SelfUpdater::new(
                    trust.clone(),
                    agent_id,
                    &self.cfg.state_dir,
                    url,
                )
            })
        } else {
            None
        };
    }

    /// §12 scheduled telemetry: on `inventory_interval`, collect the host
    /// inventory and POST it to `/agent/inventory` (no job required — ingest
    /// binds the snapshot to the verified client-cert SAN). Failures are
    /// logged and retried next interval; they never fail the poll.
    async fn maybe_report_inventory(&mut self) {
        let Some(interval) = self.cfg.inventory_interval else {
            return;
        };
        let now = now();
        if now.saturating_sub(self.last_inventory_report) < interval.as_secs().max(1) as i64 {
            return;
        }
        let value = match serde_json::to_value(agent_actions::inventory::collect()) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("[agent] inventory collect: {e}");
                return;
            }
        };
        match self
            .client
            .post_json::<_, serde_json::Value>("/agent/inventory", &value)
            .await
        {
            Ok(_) => {
                self.last_inventory_report = now;
                eprintln!("[agent] inventory reported");
            }
            Err(e) => eprintln!("[agent] inventory report failed: {e}"),
        }
    }

    /// §13: upload audit entries the ingest plane has not yet accepted.
    /// Entries are sent in chain order, chunked at the ingest batch limit;
    /// the cursor is persisted only after each accepted chunk so a restart
    /// resumes exactly where the last upload left off. A rejected batch is
    /// fatal for this poll — the cursor is not advanced and the next cycle
    /// retries (a permanently broken chain needs operator attention, not a
    /// silent skip).
    async fn upload_audit(&mut self) -> std::io::Result<()> {
        let agent_id = self.material.processor.config().agent_id.clone();
        let entries = self
            .material
            .processor
            .audit()
            .entries_after(self.audit_cursor)?;
        if entries.is_empty() {
            return Ok(());
        }
        for chunk in entries.chunks(proto::audit::MAX_AUDIT_BATCH) {
            let last_seq = chunk.last().map(|e| e.seq).unwrap_or(self.audit_cursor);
            let upload = proto::AuditUpload {
                agent_id: agent_id.clone(),
                entries: chunk.to_vec(),
            };
            self.client
                .post_json::<_, serde_json::Value>("/agent/audit", &upload)
                .await
                .map_err(|e| std::io::Error::other(format!("audit upload: {e}")))?;
            self.audit_cursor = last_seq;
            write_secret_file(&self.audit_cursor_path, &last_seq.to_string())?;
        }
        Ok(())
    }

    async fn handle_envelope(&mut self, envelope: Envelope) -> std::io::Result<()> {
        let now = now();
        // Recover job identity for reporting even when the envelope is refused
        // before a JobBody parses.
        let pre_job_id = envelope
            .job_body()
            .map(|b| (b.job_id.clone(), b.action))
            .ok();
        let outcome = self.material.processor.process(&envelope, now)?;
        let report = match outcome {
            Outcome::Accepted(job) => {
                let (decision, reason, result, digest) = match execute_action(
                    &job.body,
                    &self.material.policy,
                    Some(&self.material.trust),
                    &self.snapshot_dir,
                    now,
                ) {
                    Ok(value) => {
                        let digest = Some(sha256_hex(&canonical_json(&value)));
                        self.material.processor.record_result(
                            now,
                            &job,
                            "succeeded",
                            digest.clone(),
                        )?;
                        ("succeeded".to_string(), None, Some(value), digest)
                    }
                    Err(e) => {
                        self.material
                            .processor
                            .record_result(now, &job, "failed", None)?;
                        ("failed".to_string(), Some(e), None, None)
                    }
                };
                JobResultReport {
                    job_id: job.body.job_id.clone(),
                    action: job.body.action,
                    decision,
                    reason,
                    result_digest: digest,
                    result,
                }
            }
            Outcome::Refused(refusal) => {
                let (job_id, action) =
                    pre_job_id.unwrap_or_else(|| ("unknown".to_string(), proto::Action::Inventory));
                JobResultReport {
                    job_id,
                    action,
                    decision: "refused".to_string(),
                    reason: Some(refusal.as_str().to_string()),
                    result_digest: None,
                    result: None,
                }
            }
        };
        self.client
            .post_json::<_, serde_json::Value>("/agent/result", &report)
            .await?;
        Ok(())
    }
}

/// Run the poll loop until interrupted. Logs one line per cycle to stderr.
pub async fn run(cfg: DaemonConfig) -> std::io::Result<()> {
    // Supervisor heartbeat (§11 self-update): touched from a plain thread so
    // it stays fresh even while a long-running action blocks the poll loop.
    // The supervisor requires a fresh heartbeat to commit a candidate build.
    {
        let heartbeat = cfg.state_dir.join("self-update").join("heartbeat");
        std::thread::spawn(move || loop {
            if let Some(parent) = heartbeat.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            let _ = std::fs::write(&heartbeat, now().to_string());
            std::thread::sleep(Duration::from_secs(2));
        });
    }
    let mut daemon = Daemon::new(&cfg)?;
    let agent_id = daemon.material.processor.config().agent_id.clone();
    eprintln!(
        "[agent] {agent_id} polling {} every {:?}",
        cfg.ingest_addr, cfg.poll_interval
    );
    loop {
        match daemon.poll_once().await {
            Ok(n) => {
                if n > 0 {
                    eprintln!("[agent] handled {n} job(s)");
                }
            }
            Err(e) => {
                eprintln!("[agent] poll error: {e}");
                tokio::time::sleep(Duration::from_secs(5)).await;
                continue;
            }
        }
        if daemon.exit_requested {
            return Ok(());
        }
        tokio::time::sleep(cfg.poll_interval).await;
    }
}

fn canonical_json(value: &serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_default()
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::{
        Action, ApplyPatchParams, FetchFileParams, RestartServiceParams, RollbackPatchParams,
    };
    use trust::PolicyBundle;

    fn policy() -> PolicyBundle {
        PolicyBundle {
            version: 1,
            tenant_id: "t".into(),
            env: "prod".into(),
            allowed_actions: vec![
                Action::FetchFile,
                Action::RestartService,
                Action::Inventory,
                Action::VulnAssess,
            ],
            allowed_services: vec![],
            allowed_files: vec![],
            allowed_patch_scopes: vec![],
            allowed_packages: vec![],
        }
    }

    fn body(action: Action, params: ActionParams) -> JobBody {
        JobBody {
            job_id: "j".into(),
            nonce: "n".into(),
            tenant_id: "t".into(),
            agent_id: "a".into(),
            action,
            params,
            issued_at: 1,
            expires_at: 2,
            requested_by: proto::Principal {
                kind: proto::PrincipalKind::System,
                id: "s".into(),
            },
            on_behalf_of: None,
            policy_version: 1,
            trust_version: 1,
        }
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("daemon-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn fetch_file_reads_allowlisted_file() {
        let dir = tmpdir("fetch");
        let file = std::fs::canonicalize(&dir).unwrap().join("ok.txt");
        std::fs::write(&file, b"hello").unwrap();
        let file_s = file.to_string_lossy().to_string();

        let mut pol = policy();
        pol.allowed_files = vec![file_s.clone()];
        let b = body(
            Action::FetchFile,
            ActionParams::FetchFile(FetchFileParams { path: file_s }),
        );
        let out = execute_action(&b, &pol, None, &dir, 1).unwrap();
        assert_eq!(out["size"], 5);
        assert_eq!(out["content_b64"], proto::b64_encode(b"hello"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fetch_file_denied_outside_allowlist() {
        let dir = tmpdir("fetch-deny");
        let b = body(
            Action::FetchFile,
            ActionParams::FetchFile(FetchFileParams {
                path: "/etc/shadow".into(),
            }),
        );
        let err = execute_action(&b, &policy(), None, &dir, 1).unwrap_err();
        assert!(
            err.contains("not allowed") || err.contains("denied"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn restart_service_denied_by_policy_never_runs_systemctl() {
        let dir = tmpdir("svc-deny");
        let b = body(
            Action::RestartService,
            ActionParams::RestartService(RestartServiceParams {
                name: "nginx".into(),
            }),
        );
        let err = execute_action(&b, &policy(), None, &dir, 1).unwrap_err();
        assert!(err.contains("nginx"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_patch_rejects_unsafe_cve_id() {
        let dir = tmpdir("apply-bad");
        let b = body(
            Action::ApplyPatch,
            ActionParams::ApplyPatch(ApplyPatchParams {
                cve_id: "CVE-1; rm -rf /".into(),
                packages: vec!["openssl".into()],
            }),
        );
        let err = execute_action(&b, &policy(), None, &dir, 1).unwrap_err();
        assert!(err.contains("param_invalid"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_patch_rejects_path_traversal() {
        let dir = tmpdir("rollback-traversal");
        for bad in ["../escape", "a/b", "with.dots"] {
            let b = body(
                Action::RollbackPatch,
                ActionParams::RollbackPatch(RollbackPatchParams {
                    snapshot_id: bad.into(),
                }),
            );
            let err = execute_action(&b, &policy(), None, &dir, 1).unwrap_err();
            assert!(
                err.contains("Unsafe") || err.contains("unsafe"),
                "{bad}: {err}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_patch_rechecks_packages_against_live_policy() {
        // Regression: a snapshot taken before a policy rotation must not
        // restore packages the current policy no longer allows.
        let dir = tmpdir("rollback-policy");
        let snap_dir = dir.join("snapshots");
        std::fs::create_dir_all(&snap_dir).unwrap();
        let snap = patch::SnapshotRecord {
            snapshot_id: "abc-123".into(),
            created_at: 1,
            manager: patch::PackageManager::Apt,
            packages: vec![patch::PackageVersion {
                name: "evilpkg".into(),
                version: "1.0".into(),
            }],
            configs: vec![],
            changed: vec![],
        };
        std::fs::write(
            snap_dir.join("abc-123.json"),
            serde_json::to_vec(&snap).unwrap(),
        )
        .unwrap();

        let mut pol = policy();
        pol.allowed_packages = vec!["nginx".to_string()];
        let b = body(
            Action::RollbackPatch,
            ActionParams::RollbackPatch(RollbackPatchParams {
                snapshot_id: "abc-123".into(),
            }),
        );
        let err = execute_action(&b, &pol, None, &snap_dir, 1).unwrap_err();
        assert!(err.contains("policy_denied"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn inventory_and_vuln_assess_return_collected_data() {
        let dir = tmpdir("inv");
        for params in [
            ActionParams::Inventory(proto::InventoryParams {}),
            ActionParams::VulnAssess(proto::VulnAssessParams {}),
        ] {
            let action = params.action();
            let b = body(action, params);
            let out = execute_action(&b, &policy(), None, &dir, 1).unwrap();
            assert!(
                out.get("os").is_some() || out.get("packages").is_some(),
                "{out}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
