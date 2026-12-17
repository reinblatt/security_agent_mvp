//! Append-only, agent-signed, hash-chained audit log (§13).
//!
//! Each entry stores `prev_hash` and is signed by the agent's hybrid identity key
//! over `AUDIT_SIGNING_PREFIX || entry_hash`, where `entry_hash` is SHA-256 of
//! the canonical entry fields (excluding the signature). Editing or deleting an
//! entry breaks chain verification at ingest. The wire types live in
//! [`proto::audit`] so ingest verifies the exact same bytes; this module owns
//! the local append-only log and full-chain verification.

use crypto::{HybridPublicKey, HybridSecretKey};
use proto::audit::{decode_entry_sigs, encode_entry_sigs, EntrySig, GENESIS_HASH};
use std::io;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub use proto::audit::AUDIT_SIGNING_PREFIX;
pub use proto::AuditEntry;

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("audit chain broken at seq {0}")]
    ChainBroken(u64),
    #[error("audit sequence gap: expected {expected}, found {found}")]
    Sequence { expected: u64, found: u64 },
    #[error("audit signature invalid at seq {0}")]
    BadSignature(u64),
    #[error("audit signature encoding invalid at seq {0}")]
    BadEncoding(u64),
}

fn encode_sigs(sigs: &[crypto::HybridSignature]) -> String {
    let wire: Vec<EntrySig> = sigs
        .iter()
        .map(|s| EntrySig {
            alg: s.alg,
            key_id: s.key_id.clone(),
            sig: s.sig.clone(),
        })
        .collect();
    encode_entry_sigs(&wire)
}

fn decode_sigs(encoded: &str, seq: u64) -> Result<Vec<crypto::HybridSignature>, AuditError> {
    let wire = decode_entry_sigs(encoded).map_err(|_| AuditError::BadEncoding(seq))?;
    Ok(wire
        .into_iter()
        .map(|w| crypto::HybridSignature {
            alg: w.alg,
            key_id: w.key_id,
            sig: w.sig,
        })
        .collect())
}

/// Input to [`AuditLog::append`].
pub struct AuditRecord {
    pub time: i64,
    pub job_id: String,
    pub action: String,
    pub decision: String,
    pub reason: Option<String>,
    pub requested_by: String,
    pub on_behalf_of: Option<String>,
    pub approvers: Vec<String>,
    pub result_digest: Option<String>,
}

pub struct AuditLog {
    path: PathBuf,
    agent_id: String,
    identity: HybridSecretKey,
    last_seq: u64,
    last_hash: String,
}

impl AuditLog {
    /// Open (or create) the log and verify the existing chain against the agent
    /// identity key. A broken chain is a hard error (§13, §15).
    pub fn open(
        path: impl Into<PathBuf>,
        agent_id: impl Into<String>,
        identity: HybridSecretKey,
    ) -> io::Result<Self> {
        let path = path.into();
        let mut last_seq = 0u64;
        let mut last_hash = GENESIS_HASH.to_string();
        let mut entries = Vec::new();
        if path.exists() {
            let raw = std::fs::read_to_string(&path)?;
            for line in raw.lines().filter(|l| !l.trim().is_empty()) {
                let entry: AuditEntry = serde_json::from_str(line)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                entries.push(entry);
            }
            let public = identity.public_key();
            verify_chain(&entries, &public)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if let Some(last) = entries.last() {
                last_seq = last.seq;
                last_hash = hex::encode(last.entry_hash());
            }
        }
        Ok(Self {
            path,
            agent_id: agent_id.into(),
            identity,
            last_seq,
            last_hash,
        })
    }

    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    pub fn last_hash(&self) -> &str {
        &self.last_hash
    }

    /// Entries with `seq > after_seq`, in chain order. The log was verified at
    /// [`AuditLog::open`] and only [`AuditLog::append`] writes to it, so the
    /// returned tail is trusted without re-verification.
    pub fn entries_after(&self, after_seq: u64) -> io::Result<Vec<AuditEntry>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let raw = std::fs::read_to_string(&self.path)?;
        let mut out = Vec::new();
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            let entry: AuditEntry = serde_json::from_str(line)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if entry.seq > after_seq {
                out.push(entry);
            }
        }
        Ok(out)
    }

    /// Append one entry, signing and chaining it. Returns the stored entry.
    pub fn append(&mut self, record: AuditRecord) -> io::Result<AuditEntry> {
        let mut entry = AuditEntry {
            seq: self.last_seq + 1,
            prev_hash: self.last_hash.clone(),
            time: record.time,
            agent_id: self.agent_id.clone(),
            job_id: record.job_id,
            action: record.action,
            decision: record.decision,
            reason: record.reason,
            requested_by: record.requested_by,
            on_behalf_of: record.on_behalf_of,
            approvers: record.approvers,
            result_digest: record.result_digest,
            sig: String::new(),
        };
        let message = entry.signing_message();
        entry.sig = encode_sigs(&self.identity.sign(&message));

        // Append-only write, creating with 0600 if absent.
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut line = serde_json::to_string(&entry).map_err(io::Error::other)?;
        line.push('\n');
        {
            use std::io::Write;
            #[cfg(unix)]
            let file = {
                use std::os::unix::fs::OpenOptionsExt;
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .mode(0o600)
                    .open(&self.path)?
            };
            #[cfg(not(unix))]
            let file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            let mut f = file;
            f.write_all(line.as_bytes())?;
            f.sync_all()?;
        }
        self.last_seq = entry.seq;
        self.last_hash = hex::encode(entry.entry_hash());
        Ok(entry)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Verify sequence numbers, `prev_hash` links, and per-entry hybrid signatures.
pub fn verify_chain(entries: &[AuditEntry], public: &HybridPublicKey) -> Result<(), AuditError> {
    let mut prev = GENESIS_HASH.to_string();
    for (index, entry) in entries.iter().enumerate() {
        let expected_seq = index as u64 + 1;
        if entry.seq != expected_seq {
            return Err(AuditError::Sequence {
                expected: expected_seq,
                found: entry.seq,
            });
        }
        if entry.prev_hash != prev {
            return Err(AuditError::ChainBroken(entry.seq));
        }
        let sigs = decode_sigs(&entry.sig, entry.seq)?;
        public
            .verify_hybrid(&entry.signing_message(), &sigs)
            .map_err(|_| AuditError::BadSignature(entry.seq))?;
        prev = hex::encode(entry.entry_hash());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tempdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("audit-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn rec(job: &str, decision: &str) -> AuditRecord {
        AuditRecord {
            time: 1_700_000_000,
            job_id: job.into(),
            action: "diagnose_host".into(),
            decision: decision.into(),
            reason: None,
            requested_by: "ai-1".into(),
            on_behalf_of: Some("alice".into()),
            approvers: vec![],
            result_digest: None,
        }
    }

    #[test]
    fn chain_roundtrip_and_tamper_detection() {
        let dir = tempdir("roundtrip");
        let path = dir.join("audit.log");
        let key = crypto::HybridSecretKey::generate();
        let mut log = AuditLog::open(&path, "AGENT", key.clone()).unwrap();
        log.append(rec("j1", "accepted")).unwrap();
        log.append(rec("j2", "refused")).unwrap();
        assert_eq!(log.last_seq(), 2);

        // Reopen verifies the chain.
        let _ = AuditLog::open(&path, "AGENT", key.clone()).unwrap();

        // Tamper with the first entry -> verification fails.
        let raw = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = raw.lines().map(|s| s.to_string()).collect();
        lines[0] = lines[0].replace("diagnose_host", "restart_service");
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();
        assert!(AuditLog::open(&path, "AGENT", key).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn deletion_breaks_chain() {
        let dir = tempdir("delete");
        let path = dir.join("audit.log");
        let key = crypto::HybridSecretKey::generate();
        let mut log = AuditLog::open(&path, "AGENT", key.clone()).unwrap();
        log.append(rec("j1", "accepted")).unwrap();
        log.append(rec("j2", "accepted")).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<String> = raw.lines().map(|s| s.to_string()).collect();
        // Keep only the second entry: its prev_hash no longer points to genesis.
        std::fs::write(&path, lines[1].clone() + "\n").unwrap();
        assert!(AuditLog::open(&path, "AGENT", key).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn entries_after_returns_tail() {
        let dir = tempdir("tail");
        let path = dir.join("audit.log");
        let key = crypto::HybridSecretKey::generate();
        let mut log = AuditLog::open(&path, "AGENT", key).unwrap();
        log.append(rec("j1", "accepted")).unwrap();
        log.append(rec("j2", "refused")).unwrap();
        log.append(rec("j3", "succeeded")).unwrap();

        assert!(log.entries_after(3).unwrap().is_empty());
        let tail = log.entries_after(1).unwrap();
        assert_eq!(tail.len(), 2);
        assert_eq!(tail[0].seq, 2);
        assert_eq!(tail[1].seq, 3);
        assert_eq!(tail[1].prev_hash, hex::encode(tail[0].entry_hash()));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
