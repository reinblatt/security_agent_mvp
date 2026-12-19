//! Agent-side module rollout loop (§11, Phase 7).
//!
//! Each check cycle the daemon fetches the signed `targets.json` from the
//! configured URL (the artifact mirror in the lab; a control-plane endpoint
//! in production — the URL is a bootstrap hint only, integrity comes from the
//! `module-signer` signature verified against the on-disk root), evaluates
//! every published module release through the deterministic ring logic, and
//! for each module name:
//!
//! * `Update` — fetch the artifact bytes (sha256/length pin verified by
//!   [`ArtifactFetcher`]), load them into the wasmtime sandbox, and run the
//!   module's `run` export as a health check. The new version is adopted
//!   **only** after the health check passes; a bad build is reported as
//!   `failed` and the agent stays on the previous version.
//! * `Rollback` — the running version was revoked (fleet kill switch): the
//!   previous known-good version is re-fetched, re-verified, re-checked, and
//!   adopted.
//! * `UpToDate` — reported so the control plane sees a healthy denominator
//!   for the canary error-rate halt threshold.
//!
//! Outcomes are returned to the daemon, which posts them to ingest
//! (`POST /agent/module-report`) for aggregation into the canary error rate.
//! Agent *binary* self-update is intentionally not implemented here: it needs
//! self-replacement plus a restart/health-check cycle, tracked separately.

use crate::fetch::ArtifactFetcher;
use crate::updates::{WasmtimeExecutor, WasmExecutor, DEFAULT_MODULE_FUEL};
use proto::{ModuleStatus, ModuleReport};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use trust::{RolloutDecision, SignedMetadata, TargetKind, TargetRelease, TargetsMetadata, Trust};

/// Per-module rollout state persisted under `{state_dir}/modules/`.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
struct ModuleState {
    /// Currently adopted version (`""` = never adopted).
    current: String,
    /// Version adopted before `current` (rollback target).
    previous: String,
}

impl Default for ModuleState {
    fn default() -> Self {
        Self {
            current: String::new(),
            previous: String::new(),
        }
    }
}

pub struct ModuleUpdater {
    trust: Trust,
    agent_id: String,
    /// `{state_dir}/modules` — one `<name>.json` per module.
    modules_dir: PathBuf,
    targets_url: String,
    fetcher: ArtifactFetcher,
    fuel: u64,
}

impl ModuleUpdater {
    pub fn new(
        trust: Trust,
        agent_id: impl Into<String>,
        state_dir: &Path,
        targets_url: impl Into<String>,
    ) -> Self {
        Self {
            trust,
            agent_id: agent_id.into(),
            modules_dir: state_dir.join("modules"),
            targets_url: targets_url.into(),
            fetcher: ArtifactFetcher::default(),
            fuel: DEFAULT_MODULE_FUEL,
        }
    }

    /// Run one update-check cycle: fetch + verify `targets.json`, evaluate
    /// every module target, adopt/rollback as decided, and return the
    /// per-module outcomes to report. A transport or metadata failure is an
    /// `Err` — the daemon logs it and tries again next interval; no state is
    /// touched on failure (fail closed).
    pub async fn check_once(
        &self,
        tls: Option<Arc<rustls::ClientConfig>>,
    ) -> Result<Vec<ModuleStatus>, String> {
        let bytes = self
            .fetcher
            .get_bytes(tls.clone(), &self.targets_url)
            .await
            .map_err(|e| format!("targets fetch: {e}"))?;
        let signed: SignedMetadata = serde_json::from_slice(&bytes)
            .map_err(|e| format!("targets parse: {e}"))?;
        let meta = self
            .trust
            .targets_metadata(&signed)
            .map_err(|e| format!("targets verify: {e}"))?;
        let now = now_unix();
        meta.validate(now).map_err(|e| format!("targets validate: {e}"))?;

        // Every distinct module name published becomes a managed module.
        let names: BTreeSet<String> = meta
            .releases
            .iter()
            .filter(|r| r.kind == TargetKind::Module)
            .map(|r| r.name.clone())
            .collect();

        let mut statuses = Vec::with_capacity(names.len());
        for name in names {
            statuses.push(self.check_module(tls.clone(), &meta, &name).await);
        }
        Ok(statuses)
    }

    async fn check_module(
        &self,
        tls: Option<Arc<rustls::ClientConfig>>,
        meta: &TargetsMetadata,
        name: &str,
    ) -> ModuleStatus {
        let state = self.load_state(name);
        match meta.select(TargetKind::Module, name, &self.agent_id, &state.current) {
            RolloutDecision::UpToDate => {
                if state.current.is_empty() {
                    // Nothing adopted and nothing offered (e.g. canary-only
                    // release this agent's ring cannot take): nothing to report.
                    ModuleStatus {
                        name: name.to_string(),
                        version: String::new(),
                        outcome: "ok".into(),
                        detail: Some("no_adopted_version".into()),
                    }
                } else {
                    ModuleStatus {
                        name: name.to_string(),
                        version: state.current.clone(),
                        outcome: "ok".into(),
                        detail: None,
                    }
                }
            }
            RolloutDecision::Update(release) => {
                self.try_adopt(tls, meta, &release, state.previous.clone())
                    .await
            }
            RolloutDecision::Rollback => {
                let Some(prev) = self.rollback_release(meta, name, &state) else {
                    return ModuleStatus {
                        name: name.to_string(),
                        version: state.current.clone(),
                        outcome: "failed".into(),
                        detail: Some("rollback: no eligible previous release".into()),
                    };
                };
                // The revoked version can never be a fallback again.
                self.try_adopt(tls, meta, &prev, String::new()).await
            }
        }
    }

    /// Find the release matching the state's `previous` version. It must
    /// still be published, unrevoked, and ring-eligible — rolling "back" must
    /// never install a version the agent's ring gates forbid.
    fn rollback_release(
        &self,
        meta: &TargetsMetadata,
        name: &str,
        state: &ModuleState,
    ) -> Option<TargetRelease> {
        if state.previous.is_empty() {
            return None;
        }
        meta.releases
            .iter()
            .find(|r| {
                r.kind == TargetKind::Module
                    && r.name == name
                    && r.version == state.previous
                    && !r.revoked
                    && meta.release_eligible_for(r, &self.agent_id)
            })
            .cloned()
    }

    /// Fetch → pin-verify → sandbox load → `run` health check → persist
    /// state. Any failure leaves the previous state untouched.
    async fn try_adopt(
        &self,
        tls: Option<Arc<rustls::ClientConfig>>,
        meta: &TargetsMetadata,
        release: &TargetRelease,
        previous: String,
    ) -> ModuleStatus {
        let fail = |detail: String| ModuleStatus {
            name: release.name.clone(),
            version: release.version.clone(),
            outcome: "failed".into(),
            detail: Some(detail),
        };
        let bytes = match self.fetcher.fetch(tls, meta, release).await {
            Ok(b) => b,
            Err(e) => return fail(format!("fetch: {e}")),
        };
        let mut exec = WasmtimeExecutor::new(self.fuel);
        if let Err(e) = exec.load_verified(release, &bytes) {
            return fail(format!("load: {e:?}"));
        }
        if let Err(e) = exec.call("run") {
            return fail(format!("health check: {e:?}"));
        }
        let state = ModuleState {
            current: release.version.clone(),
            previous,
        };
        if let Err(e) = self.save_state(&release.name, &state) {
            return fail(format!("persist: {e}"));
        }
        ModuleStatus {
            name: release.name.clone(),
            version: release.version.clone(),
            outcome: "ok".into(),
            detail: None,
        }
    }

    fn state_path(&self, name: &str) -> PathBuf {
        self.modules_dir.join(format!("{name}.json"))
    }

    fn load_state(&self, name: &str) -> ModuleState {
        std::fs::read(&self.state_path(name))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    fn save_state(&self, name: &str, state: &ModuleState) -> std::io::Result<()> {
        std::fs::create_dir_all(&self.modules_dir)?;
        let path = self.state_path(name);
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_vec(state).map_err(std::io::Error::other)?)?;
        std::fs::rename(&tmp, &path)
    }
}

/// Wrap statuses into the wire report, dropping the internal
/// `no_adopted_version` placeholder (it carries no rollout signal).
pub fn report_for(statuses: Vec<ModuleStatus>) -> ModuleReport {
    ModuleReport {
        modules: statuses
            .into_iter()
            .filter(|s| s.detail.as_deref() != Some("no_adopted_version"))
            .collect(),
    }
}

fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
