//! Artifact/module update evaluation (Phase 7).
//!
//! Verifies signed targets metadata via `trust`, then applies staged rollout
//! decisions. This does **not** perform binary self-replacement; it only
//! decides what to fetch/apply next.

use trust::{RolloutDecision, TargetKind, TargetRelease, Trust, TrustError};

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
    /// The module verified and compiled, but execution trapped (e.g. fuel
    /// exhaustion, unreachable, or a failed WASI call).
    Trap(String),
}

/// Verify the release pin (kind, sha256, length) before any executor loads
/// module bytes. Shared by the stub and the real sandbox.
fn verify_release(release: &TargetRelease, bytes: &[u8]) -> Result<(), WasmLoadError> {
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
    Ok(())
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
        verify_release(release, bytes)?;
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

// ---------------------------------------------------------------------------
// Real sandbox: wasmtime + WASI preview1 (§11, P9)
// ---------------------------------------------------------------------------

/// Default fuel budget per module call. Wasmtime fuel is consumed roughly
/// per executed instruction; 50M bounds a runaway module to well under a
/// second of CPU on typical hardware.
pub const DEFAULT_MODULE_FUEL: u64 = 50_000_000;

/// A `(host_dir, guest_path)` pair preopened into the module's WASI
/// filesystem. The set of preopens *is* the filesystem capability grant —
/// nothing else is reachable.
#[derive(Clone, Debug)]
pub struct WasiPreopen {
    pub host: std::path::PathBuf,
    pub guest: String,
}

/// Executes signed module releases inside a wasmtime sandbox.
///
/// Guarantees per call:
/// * module bytes are pinned by the signed `TargetRelease` (sha256+length)
///   before compilation;
/// * execution is fuel-limited ([`DEFAULT_MODULE_FUEL`] unless overridden);
/// * WASI gets **no** inherited stdio/env/args/network — only the explicitly
///   configured [`WasiPreopen`] directories;
/// * each call runs in a fresh store/instance, so module state cannot leak
///   between invocations.
pub struct WasmtimeExecutor {
    engine: wasmtime::Engine,
    module: Option<wasmtime::Module>,
    loaded: Option<(String, String)>,
    preopens: Vec<WasiPreopen>,
    fuel: u64,
}

impl WasmtimeExecutor {
    pub fn new(fuel: u64) -> Self {
        let mut config = wasmtime::Config::new();
        config.consume_fuel(true);
        let engine = wasmtime::Engine::new(&config)
            .expect("wasmtime engine init (cranelift+runtime features)");
        Self {
            engine,
            module: None,
            loaded: None,
            preopens: Vec::new(),
            fuel,
        }
    }

    /// Grant the module read/write access to a host directory, visible inside
    /// the sandbox at `guest` (e.g. `/data`).
    pub fn with_preopen(
        mut self,
        host: impl Into<std::path::PathBuf>,
        guest: impl Into<String>,
    ) -> Self {
        self.preopens.push(WasiPreopen {
            host: host.into(),
            guest: guest.into(),
        });
        self
    }

    pub fn loaded(&self) -> Option<(&str, &str)> {
        self.loaded.as_ref().map(|(n, v)| (n.as_str(), v.as_str()))
    }
}

impl WasmExecutor for WasmtimeExecutor {
    fn load_verified(
        &mut self,
        release: &TargetRelease,
        bytes: &[u8],
    ) -> Result<(), WasmLoadError> {
        verify_release(release, bytes)?;
        let module = wasmtime::Module::new(&self.engine, bytes)
            .map_err(|e| WasmLoadError::InvalidModule(format!("compile: {e}")))?;
        self.module = Some(module);
        self.loaded = Some((release.name.clone(), release.version.clone()));
        Ok(())
    }

    fn call(&mut self, func: &str) -> Result<(), WasmLoadError> {
        let module = self.module.as_ref().ok_or(WasmLoadError::NotVerified)?;

        let mut wasi = wasmtime_wasi::WasiCtxBuilder::new();
        for pre in &self.preopens {
            wasi.preopened_dir(
                &pre.host,
                &pre.guest,
                wasmtime_wasi::DirPerms::all(),
                wasmtime_wasi::FilePerms::all(),
            )
            .map_err(|e| WasmLoadError::InvalidModule(format!("preopen {}: {e}", pre.guest)))?;
        }
        let wasi_ctx = wasi.build_p1();

        let mut linker: wasmtime::Linker<wasmtime_wasi::preview1::WasiP1Ctx> =
            wasmtime::Linker::new(&self.engine);
        wasmtime_wasi::preview1::add_to_linker_sync(&mut linker, |t| t)
            .map_err(|e| WasmLoadError::InvalidModule(format!("wasi linker: {e}")))?;

        let mut store = wasmtime::Store::new(&self.engine, wasi_ctx);
        store
            .set_fuel(self.fuel)
            .map_err(|e| WasmLoadError::Trap(format!("fuel: {e}")))?;
        let instance = linker
            .instantiate(&mut store, module)
            .map_err(|e| WasmLoadError::InvalidModule(format!("instantiate: {e}")))?;
        let f = instance
            .get_typed_func::<(), ()>(&mut store, func)
            .map_err(|e| WasmLoadError::InvalidModule(format!("export {func}: {e}")))?;
        f.call(&mut store, ())
            .map_err(|e| WasmLoadError::Trap(format!("{func}: {e}")))?;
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
            repository_base: None,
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
            repository_base: None,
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

    fn module_release(bytes: &[u8]) -> trust::TargetRelease {
        trust::TargetRelease {
            name: "mod".into(),
            version: "1.0.0".into(),
            sha256: hex::encode(crypto::sha256(bytes)),
            length: bytes.len() as u64,
            kind: TargetKind::Module,
            ring: trust::Ring::Stable,
            revoked: false,
        }
    }

    #[test]
    fn wasmtime_executor_runs_and_fuel_limits() {
        // A trivial module that returns immediately.
        let ok_wat = br#"(module (func (export "run") nop))"#;
        let mut exec = WasmtimeExecutor::new(DEFAULT_MODULE_FUEL);
        exec.load_verified(&module_release(ok_wat), ok_wat).unwrap();
        assert_eq!(exec.loaded(), Some(("mod", "1.0.0")));
        exec.call("run").unwrap();

        // A module that spins forever must be stopped by the fuel budget.
        let loop_wat = br#"(module (func (export "run") (loop (br 0))))"#;
        let mut exec = WasmtimeExecutor::new(10_000);
        exec.load_verified(&module_release(loop_wat), loop_wat)
            .unwrap();
        let err = exec.call("run").unwrap_err();
        assert!(matches!(err, WasmLoadError::Trap(_)), "got {err:?}");
    }

    #[test]
    fn wasmtime_executor_rejects_bad_bytes_and_missing_export() {
        // sha256 mismatch -> InvalidModule before compile.
        let mut exec = WasmtimeExecutor::new(DEFAULT_MODULE_FUEL);
        let mut release = module_release(b"not wasm");
        release.sha256 = "00".repeat(32);
        assert!(matches!(
            exec.load_verified(&release, b"not wasm"),
            Err(WasmLoadError::InvalidModule(_))
        ));

        // Valid hash but not a wasm module -> compile error.
        let junk = b"definitely not a wasm binary";
        let mut exec = WasmtimeExecutor::new(DEFAULT_MODULE_FUEL);
        assert!(matches!(
            exec.load_verified(&module_release(junk), junk),
            Err(WasmLoadError::InvalidModule(_))
        ));

        // Module without the requested export -> error, not panic.
        let wat = br#"(module (func (export "other") nop))"#;
        let mut exec = WasmtimeExecutor::new(DEFAULT_MODULE_FUEL);
        exec.load_verified(&module_release(wat), wat).unwrap();
        assert!(matches!(
            exec.call("run"),
            Err(WasmLoadError::InvalidModule(_))
        ));
    }
}
