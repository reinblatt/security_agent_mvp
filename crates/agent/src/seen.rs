//! Replay protection: a persisted set of seen `job_id`/`nonce` values (§9.4
//! step 4). Entries are retained until `expires_at + 120` so a replay cannot
//! succeed after an agent restart, and the set is periodically pruned.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

/// Grace period after `expires_at` before a seen entry may be pruned.
pub const REPLAY_RETENTION_GRACE_SECS: i64 = 120;

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Persisted {
    #[serde(default)]
    entries: BTreeMap<String, i64>,
}

pub struct SeenSet {
    path: PathBuf,
    entries: BTreeMap<String, i64>,
    dirty: bool,
}

impl SeenSet {
    /// Load an existing seen-set, or start empty. Does not create the file until
    /// a commit is requested.
    pub fn open(path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        let entries = if path.exists() {
            let raw = std::fs::read(&path)?;
            let persisted: Persisted = serde_json::from_slice(&raw)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            persisted.entries
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            path,
            entries,
            dirty: false,
        })
    }

    fn job_key(id: &str) -> String {
        format!("job:{id}")
    }

    fn nonce_key(nonce: &str) -> String {
        format!("nonce:{nonce}")
    }

    pub fn contains_job(&self, job_id: &str) -> bool {
        self.entries.contains_key(&Self::job_key(job_id))
    }

    pub fn contains_nonce(&self, nonce: &str) -> bool {
        self.entries.contains_key(&Self::nonce_key(nonce))
    }

    /// Insert a job/nonce pair. Idempotent; retention is `expires_at + grace`.
    pub fn record(&mut self, job_id: &str, nonce: &str, expires_at: i64) {
        let until = expires_at.saturating_add(REPLAY_RETENTION_GRACE_SECS);
        self.entries.insert(Self::job_key(job_id), until);
        self.entries.insert(Self::nonce_key(nonce), until);
        self.dirty = true;
    }

    /// Drop entries whose retention has elapsed.
    pub fn prune(&mut self, now: i64) {
        let before = self.entries.len();
        self.entries.retain(|_, until| *until >= now);
        if self.entries.len() != before {
            self.dirty = true;
        }
    }

    /// Atomically persist to disk (0600). No-op if clean.
    pub fn commit(&mut self) -> io::Result<()> {
        if !self.dirty {
            return Ok(());
        }
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
            set_private_dir(parent)?;
        }
        let data = serde_json::to_vec(&Persisted {
            entries: self.entries.clone(),
        })
        .map_err(io::Error::other)?;
        write_atomic_private(&self.path, &data)?;
        self.dirty = false;
        Ok(())
    }
}

fn set_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    let _ = path;
    Ok(())
}

fn write_atomic_private(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(data)?;
            f.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(data)?;
            f.sync_all()?;
        }
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_detection_and_pruning() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let job_id = hex::encode(rand::random::<[u8; 16]>());
        let nonce = hex::encode(rand::random::<[u8; 16]>());
        let dir_suffix = hex::encode(rand::random::<[u8; 16]>());
        let dir = std::env::temp_dir().join(format!("seen-{dir_suffix}"));
        let path = dir.join("seen.json");
        let _ = std::fs::remove_dir_all(&dir);

        let mut set = SeenSet::open(&path).unwrap();
        assert!(!set.contains_job(&job_id));
        set.record(&job_id, &nonce, now);
        assert!(set.contains_job(&job_id));
        assert!(set.contains_nonce(&nonce));
        set.commit().unwrap();

        // Reopen: replay protection survives restart.
        let mut set = SeenSet::open(&path).unwrap();
        assert!(set.contains_job(&job_id));

        // Prune once retention has elapsed.
        set.prune(now + REPLAY_RETENTION_GRACE_SECS + 1);
        assert!(!set.contains_job(&job_id));
        set.commit().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
