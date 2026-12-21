//! Durable state snapshot for restart survival (§8 enrollment records, §13
//! audit chain continuity, §11 job queue/results).
//!
//! `IngestService` stays the authoritative in-memory store; when `--state-dir`
//! is configured every mutating call writes an atomic JSON snapshot
//! (`ingest-state.json.tmp` → rename). On startup the snapshot is loaded before
//! bootstrap records are applied.
//!
//! Scope: enrollment store, cert-serial counter, pending job queue, result
//! records, audit heads/entries, and latest inventory snapshots are durable.
//! `module_stats` is deliberately excluded — it is a rolling rollout-health
//! window, not evidence, and resetting it can only delay an automatic-halt
//! decision, never fabricate health.
//!
//! Job delivery is at-least-once across restart: `pending_jobs` drains the
//! in-memory queue but is *not* persisted, so a crash may redeliver envelopes
//! that were already handed out. Agents deduplicate by `job_id`/nonce in their
//! seen-set (§11 replay protection), so redelivery is safe.
//!
//! Limitation (documented MVP scope): the snapshot is a full-state JSON rewrite
//! per mutation — O(state size). Production hardening is a normalized schema
//! (Postgres, like the API store) with append-only audit tables; the file
//! snapshot is sufficient for single-instance durability.

use crate::audit::AuditHead;
use crate::InventorySnapshot;
use pki::EnrollmentStore;
use proto::{audit::AuditEntry, Envelope, JobResultReport};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize)]
pub(crate) struct PersistedState {
    pub store: EnrollmentStore,
    pub next_serial: u64,
    pub jobs: BTreeMap<String, VecDeque<Envelope>>,
    pub job_agents: BTreeMap<String, String>,
    pub results: BTreeMap<String, JobResultReport>,
    pub audit_heads: BTreeMap<String, AuditHead>,
    pub audit_entries: BTreeMap<String, Vec<AuditEntry>>,
    pub inventory: BTreeMap<String, InventorySnapshot>,
}

fn state_file(dir: &Path) -> PathBuf {
    dir.join("ingest-state.json")
}

/// Load the snapshot if present; `Ok(None)` when no state file exists yet.
pub(crate) fn load(dir: &Path) -> io::Result<Option<PersistedState>> {
    let path = state_file(dir);
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Atomically replace the snapshot (write tmp, fsync-free rename).
pub(crate) fn save(dir: &Path, state: &PersistedState) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join("ingest-state.json.tmp");
    let bytes = serde_json::to_vec(state).map_err(io::Error::other)?;
    std::fs::write(&tmp, &bytes)?;
    std::fs::rename(&tmp, state_file(dir))
}
