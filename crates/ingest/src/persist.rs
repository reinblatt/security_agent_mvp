//! Durable state backends for restart survival (§8 enrollment records, §13
//! audit chain continuity, §11 job queue/results).
//!
//! `IngestService` stays the authoritative in-memory store; when a backend is
//! configured (`--state-dir` file snapshot or `--database-url` Postgres) every
//! mutating call write-throughs the full state. On startup the snapshot is
//! loaded before bootstrap records are applied.
//!
//! Scope: enrollment store, cert-serial counter, pending job queue, result
//! records, audit heads/entries, and latest inventory snapshots are durable.
//! `module_stats` is deliberately excluded — it is a rolling rollout-health
//! window, not evidence, and resetting it can only delay an automatic-halt
//! decision, never fabricate health.
//!
//! Job delivery is at-least-once: `GET /agent/jobs` clones the queue without
//! draining, and an envelope is dequeued only when the agent's result report
//! is recorded. Persisted queues therefore include delivered-but-unacked
//! jobs, which are safely redelivered after a restart — agents deduplicate
//! by `job_id`/nonce in their seen-set (§11 replay protection), and a
//! replay-refusal still acknowledges the queue entry.
//!
//! Backends:
//! - `Dir`: atomic JSON snapshot (`ingest-state.json.tmp` → rename). Simple,
//!   single-file; fine for tests and small deployments.
//! - `Pg`: the same `PersistedState` JSON in a single-row `ingest_state`
//!   table. Writes go through a dedicated writer thread so the synchronous
//!   service API stays unchanged. Limitation (documented MVP scope): this is
//!   still a full-state rewrite per mutation — O(state size). A normalized
//!   schema (per-table rows, append-only audit) is production hardening.

use crate::audit::AuditHead;
use crate::InventorySnapshot;
use pki::EnrollmentStore;
use proto::{audit::AuditEntry, Envelope, JobResultReport};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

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
    /// Highest §13 checkpoint version published per tenant.
    #[serde(default)]
    pub checkpoint_versions: BTreeMap<String, u64>,
}

/// Durable-state backend selected by `--state-dir` or `--database-url`.
pub(crate) enum Backend {
    Dir(PathBuf),
    Pg(PgWriter),
}

impl Backend {
    pub(crate) fn load(&self) -> io::Result<Option<PersistedState>> {
        match self {
            Backend::Dir(dir) => load_file(dir),
            Backend::Pg(pg) => pg.load(),
        }
    }

    pub(crate) fn save(&self, state: &PersistedState) -> io::Result<()> {
        match self {
            Backend::Dir(dir) => save_file(dir, state),
            Backend::Pg(pg) => pg.save(state),
        }
    }
}

// ---------------------------------------------------------------------------
// File backend
// ---------------------------------------------------------------------------

fn state_file(dir: &Path) -> PathBuf {
    dir.join("ingest-state.json")
}

/// Load the snapshot if present; `Ok(None)` when no state file exists yet.
fn load_file(dir: &Path) -> io::Result<Option<PersistedState>> {
    let path = state_file(dir);
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Atomically replace the snapshot (write tmp, rename).
fn save_file(dir: &Path, state: &PersistedState) -> io::Result<()> {
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join("ingest-state.json.tmp");
    let bytes = serde_json::to_vec(state).map_err(io::Error::other)?;
    std::fs::write(&tmp, &bytes)?;
    std::fs::rename(&tmp, state_file(dir))
}

// ---------------------------------------------------------------------------
// Postgres backend
// ---------------------------------------------------------------------------
//
// `IngestService` mutation methods are synchronous, so Postgres writes run on
// a dedicated OS thread owning a current-thread tokio runtime + PgPool.
// Commands are request/reply over std::sync::mpsc; `save` blocks the caller
// until the write is acknowledged (or errors), preserving the fail-closed
// write-through guarantee.

const PG_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

pub(crate) struct PgWriter {
    tx: mpsc::Sender<PgCmd>,
}

enum PgCmd {
    Load(mpsc::Sender<io::Result<Option<String>>>),
    Save(String, mpsc::Sender<io::Result<()>>),
}

impl PgWriter {
    /// Connect, create the state table if needed, and return a writer handle.
    /// Fails if the database is unreachable within `PG_CONNECT_TIMEOUT`.
    pub(crate) fn connect(url: &str) -> io::Result<Self> {
        let (tx, rx) = mpsc::channel::<PgCmd>();
        let (ready_tx, ready_rx) = mpsc::channel::<io::Result<()>>();
        let url = url.to_string();
        std::thread::Builder::new()
            .name("ingest-pg-writer".into())
            .spawn(move || pg_writer_main(url, rx, ready_tx))
            .map_err(io::Error::other)?;
        ready_rx
            .recv_timeout(PG_CONNECT_TIMEOUT)
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "postgres connect timed out"))??;
        Ok(Self { tx })
    }

    fn load(&self) -> io::Result<Option<PersistedState>> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(PgCmd::Load(reply))
            .map_err(|_| io::Error::other("postgres writer thread gone"))?;
        let json = rx
            .recv()
            .map_err(|_| io::Error::other("postgres writer thread gone"))??;
        json.map(|s| {
            serde_json::from_str(&s).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
        })
        .transpose()
    }

    fn save(&self, state: &PersistedState) -> io::Result<()> {
        let json = serde_json::to_string(state).map_err(io::Error::other)?;
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(PgCmd::Save(json, reply))
            .map_err(|_| io::Error::other("postgres writer thread gone"))?;
        rx.recv()
            .map_err(|_| io::Error::other("postgres writer thread gone"))?
    }
}

fn pg_writer_main(url: String, rx: mpsc::Receiver<PgCmd>, ready: mpsc::Sender<io::Result<()>>) {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            let _ = ready.send(Err(io::Error::other(e)));
            return;
        }
    };
    rt.block_on(async move {
        let pool = match sqlx::postgres::PgPool::connect(&url).await {
            Ok(p) => p,
            Err(e) => {
                let _ = ready.send(Err(io::Error::other(format!("postgres connect: {e}"))));
                return;
            }
        };
        if let Err(e) = sqlx::query(
            "CREATE TABLE IF NOT EXISTS ingest_state (
                id SMALLINT PRIMARY KEY CHECK (id = 1),
                snapshot JSONB NOT NULL,
                updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
            )",
        )
        .execute(&pool)
        .await
        {
            let _ = ready.send(Err(io::Error::other(format!("postgres schema: {e}"))));
            return;
        }
        let _ = ready.send(Ok(()));
        while let Ok(cmd) = rx.recv() {
            match cmd {
                PgCmd::Load(reply) => {
                    let res = sqlx::query_scalar::<_, String>(
                        "SELECT snapshot::text FROM ingest_state WHERE id = 1",
                    )
                    .fetch_optional(&pool)
                    .await
                    .map_err(|e| io::Error::other(format!("postgres load: {e}")));
                    let _ = reply.send(res);
                }
                PgCmd::Save(json, reply) => {
                    let res = sqlx::query(
                        "INSERT INTO ingest_state (id, snapshot) VALUES (1, $1::jsonb)
                         ON CONFLICT (id) DO UPDATE
                         SET snapshot = EXCLUDED.snapshot, updated_at = now()",
                    )
                    .bind(&json)
                    .execute(&pool)
                    .await
                    .map(|_| ())
                    .map_err(|e| io::Error::other(format!("postgres save: {e}")));
                    let _ = reply.send(res);
                }
            }
        }
    });
}
