//! Artifact/module update evaluation (Phase 7).
//!
//! Verifies signed targets metadata via `trust`, then applies staged rollout
//! decisions. This does **not** perform binary self-replacement; it only
//! decides what to fetch/apply next.

use trust::{RolloutDecision, TargetKind, TargetRelease, TargetsMetadata, Trust, TrustError};

#[derive(Debug, Clone)]
pub struct UpdateEvaluator {
    pub agent_id: String,
    pub current_agent_version: String,
}

impl UpdateEvaluator {
    pub fn new(agent_id: impl Into<String>, current_agent_version: impl Into<String>) -> Self {
        Self {
            agent_id: agent_id.into(),
            current_agent_version: current_agent_version.into(),
        }
    }

    /// Verify signed targets metadata and decide whether to update the agent
    /// artifact. Returns `None` if metadata is invalid/expired.
    pub fn evaluate_agent(
        &self,
        trust: &Trust,
        signed_targets: &trust::SignedMetadata,
        now: i64,
    ) -> Result<RolloutDecision, TrustError> {
        let meta = trust.targets_metadata(signed_targets)?;
        meta.validate(now)?;
        Ok(meta.select(
            TargetKind::Agent,
            "safe-endpoint-agent",
            &self.agent_id,
            &self.current_agent_version,
        ))
    }

    /// Decide for a named module target.
    pub fn evaluate_module(
        &self,
        trust: &Trust,
        signed_targets: &trust::SignedMetadata,
        module_name: &str,
        current_version: &str,
        now: i64,
    ) -> Result<RolloutDecision, TrustError> {
        let meta = trust.targets_metadata(signed_targets)?;
        meta.validate(now)?;
        Ok(meta.select(
            TargetKind::Module,
            module_name,
            &self.agent_id,
            current_version,
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WasmLoadError {
    NotVerified,
    InvalidModule(String),
}

pub trait WasmExecutor {
    fn load_verified(&mut self, release: &TargetRelease, bytes: &[u8])
        -> Result<(), WasmLoadError>;
    fn call(&mut self, func: &str) -> Result<(), WasmLoadError>;
}

/// Stub executor: verifies hash/length only (real wasmtime sandbox comes later).
pub struct StubWasmExecutor {
    loaded: Option<(String, String)>, // (name, version)
}

impl StubWasmExecutor {
    pub fn new() -> Self {
        Self { loaded: None }
    }

    pub fn loaded(&self) -> Option<(&str, &str)> {
        self.loaded.as_ref().map(|(n, v)| (n.as_str(), v.as_str()))
    }
}

impl Default for StubWasmExecutor {
    fn default() -> Self {
        Self::new()
    }
}

impl WasmExecutor for StubWasmExecutor {
    fn load_verified(
        &mut self,
        release: &TargetRelease,
        bytes: &[u8],
    ) -> Result<(), WasmLoadError> {
        if release.kind != TargetKind::Module {
            return Err(WasmLoadError::NotVerified);
        }
        let digest = crypto::sha256(bytes);
        let hex_digest = hex::encode(digest);
        if hex_digest != release.sha256 {
            return Err(WasmLoadError::InvalidModule("sha256 mismatch".into()));
        }
        if bytes.len() as u64 != release.length {
            return Err(WasmLoadError::InvalidModule("length mismatch".into()));
        }
        self.loaded = Some((release.name.clone(), release.version.clone()));
        Ok(())
    }

    fn call(&mut self, _func: &str) -> Result<(), WasmLoadError> {
        if self.loaded.is_none() {
            return Err(WasmLoadError::NotVerified);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use trust::{
        RoleKeys, RolloutPlan, RootMetadata, SignedMetadata, TargetsMetadata, ROLE_MODULE_SIGNER,
        ROLE_ROOT,
    };

    fn setup() -> (Trust, crypto::HybridSecretKey) {
        let root_key = crypto::HybridSecretKey::generate();
        let module_key = crypto::HybridSecretKey::generate();
        let mut roles = BTreeMap::new();
        roles.insert(
            ROLE_ROOT.to_string(),
            RoleKeys::single_hybrid(&root_key.public_key()),
        );
        roles.insert(
            ROLE_MODULE_SIGNER.to_string(),
            RoleKeys::single_hybrid(&module_key.public_key()),
        );
        let root = RootMetadata {
            version: 1,
            expires_at: 4_102_444_800,
            roles,
            tls_spki_pins: vec![],
        };
        let signed_root = SignedMetadata::sign(&root, ROLE_ROOT, &[root_key]).unwrap();
        let trust = Trust::new(&signed_root, 1_700_000_000).unwrap();
        (trust, module_key)
    }

    #[test]
    fn evaluates_agent_update_and_rollback() {
        let (trust, module_key) = setup();
        let eval = UpdateEvaluator::new("AGENT", "1.0.0");
        let meta = TargetsMetadata {
            version: 1,
            expires_at: 4_102_444_800,
            plan: RolloutPlan {
                canary_permille: 1000,
                staged_permille: 1000,
                canary_halt_permille: 20,
            },
            releases: vec![trust::TargetRelease {
                name: "safe-endpoint-agent".into(),
                version: "1.1.0".into(),
                sha256: "aa".repeat(32),
                length: 10,
                kind: TargetKind::Agent,
                ring: trust::Ring::Canary,
                revoked: false,
            }],
        };
        let signed = meta.sign(std::slice::from_ref(&module_key)).unwrap();
        match eval.evaluate_agent(&trust, &signed, 1_700_000_000).unwrap() {
            RolloutDecision::Update(r) => assert_eq!(r.version, "1.1.0"),
            other => panic!("expected update, got {other:?}"),
        }

        // revoked -> rollback
        let meta2 = TargetsMetadata {
            version: 2,
            expires_at: 4_102_444_800,
            plan: RolloutPlan {
                canary_permille: 1000,
                staged_permille: 1000,
                canary_halt_permille: 20,
            },
            releases: vec![trust::TargetRelease {
                name: "safe-endpoint-agent".into(),
                version: "1.1.0".into(),
                sha256: "aa".repeat(32),
                length: 10,
                kind: TargetKind::Agent,
                ring: trust::Ring::Canary,
                revoked: true,
            }],
        };
        let signed2 = meta2.sign(&[module_key]).unwrap();
        let eval2 = UpdateEvaluator::new("AGENT", "1.1.0");
        assert_eq!(
            eval2
                .evaluate_agent(&trust, &signed2, 1_700_000_000)
                .unwrap(),
            RolloutDecision::Rollback
        );
    }

    #[test]
    fn stub_wasm_executor_verifies_hash() {
        let mut exec = StubWasmExecutor::new();
        let bytes = b"wasm-bytes";
        let release = trust::TargetRelease {
            name: "mod".into(),
            version: "1.0.0".into(),
            sha256: hex::encode(crypto::sha256(bytes)),
            length: bytes.len() as u64,
            kind: TargetKind::Module,
            ring: trust::Ring::Stable,
            revoked: false,
        };
        exec.load_verified(&release, bytes).unwrap();
        assert_eq!(exec.loaded(), Some(("mod", "1.0.0")));
        exec.call("run").unwrap();
    }
}
