//! Agent binary self-update (§11, Phase 7).
//!
//! `agent run` is split into a **supervisor** (this module, always PID 1 of
//! the agent process tree) and a **worker** (the same binary re-executed with
//! `SAFE_ENDPOINT_AGENT_WORKER=1`, running the normal daemon loop). The split
//! exists because a candidate build cannot supervise itself: a bad build may
//! crash on startup or hang without ever running health-check code, so the
//! trusted *old* binary must own the swap/rollback decision.
//!
//! Layout under `{state_dir}/self-update/`:
//!
//! * `bin/active` — the binary the worker is spawned from (first boot copies
//!   the invoking `current_exe` here, so the deployed image path is never
//!   modified).
//! * `bin/prev` — backup of the pre-update binary; the rollback target.
//! * `state.json` — `{current_version, previous_version, suppressed}`.
//!   `current_version` is the *deployed* version label from signed targets
//!   metadata, not the compile-time crate version (all builds share it).
//! * `pending.json` — worker → supervisor: "candidate staged, swap it in".
//! * `evaluating.json` — supervisor → itself: "candidate installed, health
//!   window armed" (`attempts`, `deadline_unix`, `from_version`).
//! * `rollback-request.json` — worker → supervisor: "running version was
//!   revoked; restore `bin/prev` and respawn".
//! * `heartbeat` — worker touches every 2 s; supervisor requires it fresh at
//!   the health deadline.
//!
//! Flow: worker's [`SelfUpdater`] fetches signed `targets.json`, evaluates
//! `TargetKind::Agent` releases through the same ring logic as modules, and
//! on `Update` fetches the artifact (sha256/length pin verified), sanity-
//! checks the ELF magic, stages it as `candidate`, and writes `pending.json`.
//! The supervisor re-verifies the candidate hash, backs up `active`→`prev`,
//! atomically installs the candidate, kills the worker, and respawns. If the
//! new worker stays alive with a fresh heartbeat until the deadline the
//! update commits (`state.current_version` advances); otherwise the
//! supervisor restores `prev`, records the version in `suppressed` (so the
//! worker never retries it), and respawns the old binary. A revoked running
//! version triggers the same restore path via `rollback-request.json`.

use crate::fetch::ArtifactFetcher;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use trust::{RolloutDecision, SignedMetadata, TargetKind, TargetsMetadata, Trust};

/// Release `name` agents look up under `TargetKind::Agent`.
pub const AGENT_TARGET_NAME: &str = "safe-endpoint-agent";
/// Environment marker set by the supervisor on the worker child.
pub const WORKER_ENV: &str = "SAFE_ENDPOINT_AGENT_WORKER";
/// Health-window override (seconds) read once by the supervisor.
const HEALTH_ENV: &str = "SAFE_ENDPOINT_HEALTH_SECS";
const DEFAULT_HEALTH_SECS: u64 = 30;
/// Worker heartbeats every 2 s; older than this means hung/dead.
const HEARTBEAT_STALE_SECS: u64 = 15;
/// Candidate spawn/health failures tolerated before rollback.
const MAX_ATTEMPTS: u32 = 3;
const SUPERVISOR_TICK: Duration = Duration::from_millis(500);
/// Cap on remembered suppressed versions.
const MAX_SUPPRESSED: usize = 32;

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SelfUpdateState {
    /// Deployed version label (from signed targets metadata).
    pub current_version: String,
    /// Version `bin/prev` can restore (rollback target).
    pub previous_version: String,
    /// Versions that failed health evaluation — never offered again.
    #[serde(default)]
    pub suppressed: Vec<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct PendingUpdate {
    version: String,
    sha256: String,
    from_version: String,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Evaluating {
    version: String,
    from_version: String,
    attempts: u32,
    deadline_unix: i64,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct RollbackRequest {
    version: String,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn write_json_atomic<T: serde::Serialize>(path: &Path, value: &T) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(
        &tmp,
        serde_json::to_vec(value).map_err(std::io::Error::other)?,
    )?;
    std::fs::rename(&tmp, path)
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Option<T> {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
}

/// Worker-side self-update check. Runs inside the daemon's update cycle; only
/// active when `WORKER_ENV` is set (i.e. under the supervisor).
pub struct SelfUpdater {
    trust: Trust,
    agent_id: String,
    dir: PathBuf,
    targets_url: String,
    fetcher: ArtifactFetcher,
}

/// What the worker should do after a check cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SelfUpdateOutcome {
    /// Keep running.
    Continue,
    /// A rollback was staged; the worker should exit so the supervisor can
    /// restore `bin/prev` and respawn.
    ExitRequested,
}

impl SelfUpdater {
    pub fn new(
        trust: Trust,
        agent_id: impl Into<String>,
        state_dir: &Path,
        targets_url: impl Into<String>,
    ) -> Self {
        Self {
            trust,
            agent_id: agent_id.into(),
            dir: state_dir.join("self-update"),
            targets_url: targets_url.into(),
            fetcher: ArtifactFetcher::default(),
        }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join("state.json")
    }

    pub fn load_state(&self) -> SelfUpdateState {
        read_json(&self.state_path()).unwrap_or_default()
    }

    fn current_version(&self, state: &SelfUpdateState) -> String {
        if state.current_version.is_empty() {
            env!("CARGO_PKG_VERSION").to_string()
        } else {
            state.current_version.clone()
        }
    }

    /// One check cycle. Returns `Err` on transport/metadata failure (daemon
    /// logs and retries); state files are only touched on verified decisions.
    pub async fn check_once(
        &self,
        tls: Option<Arc<rustls::ClientConfig>>,
    ) -> Result<SelfUpdateOutcome, String> {
        // An update is already in flight (staged or evaluating): never
        // double-stage. The candidate worker sees the same files after a
        // respawn and stays quiet until the supervisor commits/rolls back.
        if self.dir.join("pending.json").exists() || self.dir.join("evaluating.json").exists() {
            return Ok(SelfUpdateOutcome::Continue);
        }
        let state = self.load_state();
        let current = self.current_version(&state);

        let bytes = self
            .fetcher
            .get_bytes(tls.clone(), &self.targets_url)
            .await
            .map_err(|e| format!("targets fetch: {e}"))?;
        let signed: SignedMetadata =
            serde_json::from_slice(&bytes).map_err(|e| format!("targets parse: {e}"))?;
        let meta = self
            .trust
            .targets_metadata(&signed)
            .map_err(|e| format!("targets verify: {e}"))?;
        let now = now_unix();
        meta.validate(now)
            .map_err(|e| format!("targets validate: {e}"))?;

        match meta.select(
            TargetKind::Agent,
            AGENT_TARGET_NAME,
            &self.agent_id,
            &current,
        ) {
            RolloutDecision::UpToDate => Ok(SelfUpdateOutcome::Continue),
            RolloutDecision::Update(release) => {
                if state.suppressed.iter().any(|v| v == &release.version) {
                    return Ok(SelfUpdateOutcome::Continue);
                }
                self.stage(tls, &meta, &release, &current).await?;
                Ok(SelfUpdateOutcome::Continue)
            }
            RolloutDecision::Rollback => {
                let Some(target) = rollback_target(&meta, &state, &self.agent_id) else {
                    // No eligible previous version: stay on the revoked build
                    // rather than exit into a supervisor that cannot help.
                    return Ok(SelfUpdateOutcome::Continue);
                };
                let req = RollbackRequest { version: target };
                std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
                write_json_atomic(&self.dir.join("rollback-request.json"), &req)
                    .map_err(|e| e.to_string())?;
                Ok(SelfUpdateOutcome::ExitRequested)
            }
        }
    }

    /// Fetch → pin-verify → ELF sanity → stage `candidate` → `pending.json`.
    /// The supervisor performs the actual swap after re-verifying the hash.
    async fn stage(
        &self,
        tls: Option<Arc<rustls::ClientConfig>>,
        meta: &TargetsMetadata,
        release: &trust::TargetRelease,
        from_version: &str,
    ) -> Result<(), String> {
        let bytes = self
            .fetcher
            .fetch(tls, meta, release)
            .await
            .map_err(|e| format!("fetch: {e}"))?;
        // Cheap sanity gate before staging ~tens of MB: a published "agent"
        // release must at least look like an ELF executable. The real health
        // check is the supervised restart.
        if bytes.len() < 4 || &bytes[..4] != b"\x7fELF" {
            return Err("candidate is not an ELF executable".into());
        }
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        let candidate = self.dir.join("candidate");
        let tmp = self.dir.join("candidate.tmp");
        std::fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))
                .map_err(|e| e.to_string())?;
        }
        std::fs::rename(&tmp, &candidate).map_err(|e| e.to_string())?;
        let pending = PendingUpdate {
            version: release.version.clone(),
            sha256: release.sha256.clone(),
            from_version: from_version.to_string(),
        };
        write_json_atomic(&self.dir.join("pending.json"), &pending).map_err(|e| e.to_string())
    }
}

/// Pick the rollback target version for a `Rollback` decision: the recorded
/// `previous_version`, provided it is not itself revoked and — when its
/// release is still published — is ring-eligible for this agent. A missing
/// release entry is allowed: `bin/prev` is a local restore of a build that
/// previously ran here.
fn rollback_target(
    meta: &TargetsMetadata,
    state: &SelfUpdateState,
    agent_id: &str,
) -> Option<String> {
    let prev = state.previous_version.clone();
    if prev.is_empty() || meta.is_revoked(TargetKind::Agent, AGENT_TARGET_NAME, &prev) {
        return None;
    }
    if let Some(release) = meta
        .releases
        .iter()
        .find(|r| r.kind == TargetKind::Agent && r.name == AGENT_TARGET_NAME && r.version == prev)
    {
        if !meta.release_eligible_for(release, agent_id) {
            return None;
        }
    }
    Some(prev)
}

/// Supervisor entry point, called by `agent run` when `WORKER_ENV` is not set.
/// `worker_args` is the original `run` argv (`["run", "--key", ...]`) re-used
/// for every worker spawn; `state_dir` locates the self-update directory.
pub fn supervise(worker_args: &[String], state_dir: &Path) -> std::process::ExitCode {
    let dir = state_dir.join("self-update");
    let bin_dir = dir.join("bin");
    let active = bin_dir.join("active");
    let prev = bin_dir.join("prev");
    let candidate = dir.join("candidate");
    let pending_path = dir.join("pending.json");
    let evaluating_path = dir.join("evaluating.json");
    let rollback_path = dir.join("rollback-request.json");
    let heartbeat_path = dir.join("heartbeat");
    let state_path = dir.join("state.json");

    if let Err(e) = std::fs::create_dir_all(&bin_dir) {
        eprintln!("[supervisor] create {}: {e}", bin_dir.display());
        return std::process::ExitCode::FAILURE;
    }
    // First boot: adopt the invoking binary as the active build. The deployed
    // image path is never modified — all updates live under state_dir.
    if !active.exists() {
        let exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("[supervisor] current_exe: {e}");
                return std::process::ExitCode::FAILURE;
            }
        };
        if let Err(e) = std::fs::copy(&exe, &active) {
            eprintln!("[supervisor] seed active binary: {e}");
            return std::process::ExitCode::FAILURE;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&active, std::fs::Permissions::from_mode(0o755));
        }
        eprintln!("[supervisor] seeded active binary from {}", exe.display());
    }

    let health_secs = std::env::var(HEALTH_ENV)
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|s| *s > 0)
        .unwrap_or(DEFAULT_HEALTH_SECS);

    let mut child: Option<Child> = None;
    let mut last_spawn = Instant::now() - Duration::from_secs(3600);
    let mut rapid_exits = 0u32;

    let spawn_worker = |active: &Path, worker_args: &[String]| -> Option<Child> {
        match Command::new(active)
            .args(worker_args)
            .env(WORKER_ENV, "1")
            .spawn()
        {
            Ok(c) => Some(c),
            Err(e) => {
                eprintln!("[supervisor] spawn {}: {e}", active.display());
                None
            }
        }
    };

    // Resume any in-flight state from before a supervisor restart.
    let mut evaluating = read_json::<Evaluating>(&evaluating_path);
    if evaluating.is_some() {
        eprintln!(
            "[supervisor] resuming evaluation of {:?}",
            evaluating.as_ref().map(|e| &e.version)
        );
    }

    loop {
        // --- worker-requested rollback (running version revoked) ---
        if let Some(req) = read_json::<RollbackRequest>(&rollback_path) {
            if prev.exists() {
                eprintln!("[supervisor] rollback requested to {}", req.version);
                kill_child(&mut child);
                if let Err(e) = install_file(&prev, &active) {
                    eprintln!("[supervisor] restore prev: {e}");
                } else {
                    commit_state(
                        &state_path,
                        &SelfUpdateState {
                            current_version: req.version.clone(),
                            // bin/prev still holds this same binary.
                            previous_version: req.version.clone(),
                            suppressed: load_suppressed(&state_path),
                        },
                    );
                }
            } else {
                eprintln!("[supervisor] rollback requested but no prev binary; ignoring");
            }
            let _ = std::fs::remove_file(&rollback_path);
            let _ = std::fs::remove_file(&evaluating_path);
            let _ = std::fs::remove_file(&pending_path);
            evaluating = None;
        }

        // --- staged candidate: verify, back up, install, evaluate ---
        if evaluating.is_none() {
            if let Some(pending) = read_json::<PendingUpdate>(&pending_path) {
                // Consume the request up front: the candidate file is the
                // source of truth from here on, and a stale pending.json
                // must never be re-installed after commit/rollback.
                let _ = std::fs::remove_file(&pending_path);
                match install_candidate(&candidate, &active, &prev, &pending) {
                    Ok(()) => {
                        let eval = Evaluating {
                            version: pending.version.clone(),
                            from_version: pending.from_version.clone(),
                            attempts: 0,
                            deadline_unix: now_unix() + health_secs as i64,
                        };
                        if write_json_atomic(&evaluating_path, &eval).is_ok() {
                            evaluating = Some(eval);
                            eprintln!("[supervisor] evaluating candidate {}", pending.version);
                            kill_child(&mut child);
                            // Remove any stale heartbeat so freshness is
                            // measured against this spawn only.
                            let _ = std::fs::remove_file(&heartbeat_path);
                            last_spawn = Instant::now();
                            child = spawn_worker(&active, worker_args);
                            // spawn_worker borrows nothing; fallthrough handles
                            // a failed spawn as an attempt below.
                            if child.is_none() {
                                fail_attempt(
                                    &evaluating_path,
                                    &mut evaluating,
                                    &active,
                                    &prev,
                                    &state_path,
                                    &heartbeat_path,
                                    &mut child,
                                    worker_args,
                                    &mut last_spawn,
                                );
                            }
                        } else {
                            eprintln!("[supervisor] write evaluating.json failed");
                        }
                    }
                    Err(e) => {
                        eprintln!("[supervisor] candidate rejected: {e}");
                        let _ = std::fs::remove_file(&pending_path);
                        let _ = std::fs::remove_file(&candidate);
                    }
                }
            }
        }

        // --- spawn worker if none ---
        // Also covers supervisor-restart resume: evaluating.json may exist
        // with no child — the candidate must be respawned to finish its
        // health window.
        if child.is_none() {
            // Back off after rapid crash loops.
            if rapid_exits > 0 {
                std::thread::sleep(Duration::from_secs((rapid_exits.min(5)) as u64));
            }
            let _ = std::fs::remove_file(&heartbeat_path);
            last_spawn = Instant::now();
            child = spawn_worker(&active, worker_args);
        }

        // --- monitor child ---
        if let Some(c) = child.as_mut() {
            match c.try_wait() {
                Ok(Some(status)) => {
                    eprintln!("[supervisor] worker exited: {status}");
                    child = None;
                    rapid_exits += 1;
                    if evaluating.is_some() {
                        fail_attempt(
                            &evaluating_path,
                            &mut evaluating,
                            &active,
                            &prev,
                            &state_path,
                            &heartbeat_path,
                            &mut child,
                            worker_args,
                            &mut last_spawn,
                        );
                    }
                }
                Ok(None) => {
                    // Alive: heartbeat freshness + health deadline. A fresh
                    // spawn gets a grace window — the worker needs a few
                    // seconds to boot before its first heartbeat write.
                    let grace_over =
                        last_spawn.elapsed() > Duration::from_secs(HEARTBEAT_STALE_SECS);
                    let stale = grace_over && heartbeat_stale(&heartbeat_path);
                    if stale {
                        eprintln!("[supervisor] worker heartbeat stale; restarting");
                        kill_child(&mut child);
                        rapid_exits += 1;
                        if evaluating.is_some() {
                            fail_attempt(
                                &evaluating_path,
                                &mut evaluating,
                                &active,
                                &prev,
                                &state_path,
                                &heartbeat_path,
                                &mut child,
                                worker_args,
                                &mut last_spawn,
                            );
                        } else {
                            std::thread::sleep(Duration::from_secs(1));
                        }
                    } else if let Some(eval) = &evaluating {
                        if now_unix() >= eval.deadline_unix {
                            // Healthy: commit the new version.
                            commit_state(
                                &state_path,
                                &SelfUpdateState {
                                    current_version: eval.version.clone(),
                                    previous_version: eval.from_version.clone(),
                                    suppressed: load_suppressed(&state_path),
                                },
                            );
                            eprintln!(
                                "[supervisor] committed {} (previous {})",
                                eval.version, eval.from_version
                            );
                            let _ = std::fs::remove_file(&evaluating_path);
                            let _ = std::fs::remove_file(&candidate);
                            evaluating = None;
                            rapid_exits = 0;
                        }
                    }
                }
                Err(e) => {
                    eprintln!("[supervisor] try_wait: {e}");
                }
            }
        }

        std::thread::sleep(SUPERVISOR_TICK);
    }
}

fn kill_child(child: &mut Option<Child>) {
    if let Some(c) = child.as_mut() {
        let _ = c.kill();
        let _ = c.wait();
    }
    *child = None;
}

/// Copy `src` over `dst` via temp + rename (atomic on the same filesystem).
fn install_file(src: &Path, dst: &Path) -> std::io::Result<()> {
    let tmp = dst.with_extension("tmp");
    std::fs::copy(src, &tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::rename(&tmp, dst)
}

/// Re-verify the staged candidate against the pending hash, back up the
/// current active binary to `prev`, and install the candidate as `active`.
fn install_candidate(
    candidate: &Path,
    active: &Path,
    prev: &Path,
    pending: &PendingUpdate,
) -> Result<(), String> {
    let bytes = std::fs::read(candidate).map_err(|e| format!("read candidate: {e}"))?;
    let digest = crypto::sha256(&bytes);
    if hex::encode(digest) != pending.sha256 {
        return Err("candidate sha256 mismatch".into());
    }
    install_file(active, prev).map_err(|e| format!("backup active: {e}"))?;
    install_file(candidate, active).map_err(|e| format!("install candidate: {e}"))?;
    let _ = std::fs::remove_file(candidate);
    Ok(())
}

/// One failed candidate attempt: respawn while under the cap, else roll back
/// to `prev`, suppress the version, and respawn the old binary.
#[allow(clippy::too_many_arguments)]
fn fail_attempt(
    evaluating_path: &Path,
    evaluating: &mut Option<Evaluating>,
    active: &Path,
    prev: &Path,
    state_path: &Path,
    heartbeat_path: &Path,
    child: &mut Option<Child>,
    worker_args: &[String],
    last_spawn: &mut Instant,
) {
    let Some(mut eval) = evaluating.take() else {
        return;
    };
    eval.attempts += 1;
    if eval.attempts < MAX_ATTEMPTS {
        eprintln!(
            "[supervisor] candidate {} attempt {} failed; retrying",
            eval.version, eval.attempts
        );
        let _ = write_json_atomic(evaluating_path, &eval);
        *evaluating = Some(eval);
        let _ = std::fs::remove_file(heartbeat_path);
        *last_spawn = Instant::now();
        *child = Command::new(active)
            .args(worker_args)
            .env(WORKER_ENV, "1")
            .spawn()
            .ok();
        return;
    }
    eprintln!(
        "[supervisor] candidate {} failed {} attempts; rolling back",
        eval.version, eval.attempts
    );
    if prev.exists() {
        if let Err(e) = install_file(prev, active) {
            eprintln!("[supervisor] rollback install: {e}");
        }
    }
    let mut suppressed = load_suppressed(state_path);
    if !suppressed.iter().any(|v| v == &eval.version) {
        suppressed.push(eval.version.clone());
        // Keep only the most recent MAX_SUPPRESSED entries.
        let excess = suppressed.len().saturating_sub(MAX_SUPPRESSED);
        suppressed.drain(..excess);
    }
    commit_state(
        state_path,
        &SelfUpdateState {
            current_version: eval.from_version.clone(),
            // bin/prev still holds the from_version binary — it remains the
            // restore target.
            previous_version: eval.from_version.clone(),
            suppressed,
        },
    );
    let _ = std::fs::remove_file(evaluating_path);
    let _ = std::fs::remove_file(active.with_file_name("candidate"));
    let _ = std::fs::remove_file(heartbeat_path);
    *last_spawn = Instant::now();
    *child = Command::new(active)
        .args(worker_args)
        .env(WORKER_ENV, "1")
        .spawn()
        .ok();
}

fn commit_state(path: &Path, state: &SelfUpdateState) {
    if let Err(e) = write_json_atomic(path, state) {
        eprintln!("[supervisor] write state.json: {e}");
    }
}

fn load_suppressed(path: &Path) -> Vec<String> {
    read_json::<SelfUpdateState>(path)
        .map(|s| s.suppressed)
        .unwrap_or_default()
}

/// The supervisor deletes `heartbeat` before every worker spawn, so any
/// existing file was written by the *current* worker. Stale = missing or
/// older than [`HEARTBEAT_STALE_SECS`].
fn heartbeat_stale(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return true;
    };
    meta.modified()
        .ok()
        .and_then(|m| SystemTime::now().duration_since(m).ok())
        .is_none_or(|age| age > Duration::from_secs(HEARTBEAT_STALE_SECS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use trust::{Ring, RolloutPlan, TargetRelease};

    fn release(version: &str, ring: Ring, revoked: bool) -> TargetRelease {
        TargetRelease {
            name: AGENT_TARGET_NAME.into(),
            version: version.into(),
            sha256: "aa".repeat(32),
            length: 1,
            kind: TargetKind::Agent,
            ring,
            revoked,
        }
    }

    fn meta(releases: Vec<TargetRelease>) -> TargetsMetadata {
        TargetsMetadata {
            version: 1,
            expires_at: 4_102_444_800,
            plan: RolloutPlan {
                canary_permille: 0,
                staged_permille: 0,
                canary_halt_permille: 20,
            },
            repository_base: None,
            releases,
        }
    }

    #[test]
    fn state_roundtrip() {
        let dir = std::env::temp_dir().join(format!("su-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state.json");
        let state = SelfUpdateState {
            current_version: "1.2.0".into(),
            previous_version: "1.1.0".into(),
            suppressed: vec!["1.3.0-bad".into()],
        };
        write_json_atomic(&path, &state).unwrap();
        let loaded: SelfUpdateState = read_json(&path).unwrap();
        assert_eq!(loaded, state);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rollback_target_rules() {
        let state = SelfUpdateState {
            current_version: "2.0.0".into(),
            previous_version: "1.0.0".into(),
            suppressed: vec![],
        };
        // Unpublished previous version: allowed (local restore).
        let m = meta(vec![]);
        assert_eq!(rollback_target(&m, &state, "A"), Some("1.0.0".to_string()));
        // Revoked previous version: refused.
        let m = meta(vec![release("1.0.0", Ring::Stable, true)]);
        assert_eq!(rollback_target(&m, &state, "A"), None);
        // Ring-gated previous version: refused for this agent (stable ring,
        // canary-only release).
        let m = meta(vec![release("1.0.0", Ring::Canary, false)]);
        assert_eq!(rollback_target(&m, &state, "A"), None);
        // Empty previous: refused.
        let state = SelfUpdateState {
            previous_version: String::new(),
            ..state
        };
        assert_eq!(rollback_target(&meta(vec![]), &state, "A"), None);
    }
}
