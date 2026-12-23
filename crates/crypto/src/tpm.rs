//! TPM-sealed [`KeyStore`] implementation (§6.2, Phase 9).
//!
//! The agent's 64-byte identity seed (Ed25519 || ML-DSA) is sealed into a TPM
//! sealed-data object parented to a deterministic storage-root key (SRK)
//! recreated under the Owner hierarchy on every load. The seed never touches
//! disk in cleartext: only the sealed object's private/public blobs are
//! persisted (0600), and they are useless without the same physical TPM.
//!
//! Requires a TPM 2.0 device reachable via the TCTI named by `TCTI` /
//! `TPM2TOOLS_TCTI` (default `device:/dev/tpmrm0`) and the `tpm-keystore`
//! feature. This module is not compiled on non-Linux targets or without the
//! feature — callers must provide another [`KeyStore`] there.

#![cfg(all(feature = "tpm-keystore", target_os = "linux"))]

use crate::{CryptoError, HybridSecretKey, KeyStore};
use std::path::PathBuf;

const SEED_LEN: usize = 64;
const DEFAULT_TCTI: &str = "device:/dev/tpmrm0";

/// Default path of the persisted sealed-object blob.
pub const DEFAULT_KEY_PATH: &str = "/var/lib/safe-endpoint/agent/tpm-seed.sealed.json";

/// A TPM-sealed [`KeyStore`]. The sealed object is bound to the TPM's Owner
/// hierarchy; unsealing requires the same TPM (PCR policies may be added
/// later without changing the on-disk format).
pub struct TpmKeyStore {
    path: PathBuf,
}

impl TpmKeyStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }
}

fn err(e: impl std::fmt::Display) -> CryptoError {
    CryptoError::Keystore(e.to_string())
}

/// Recreate the deterministic SRK under the Owner hierarchy. The template is
/// fixed, so the same primary key is derived on every boot of the same TPM —
/// sealed blobs stay unsealable across reboots and service restarts.
fn create_srk(
    context: &mut tss_esapi::Context,
) -> tss_esapi::Result<tss_esapi::structures::CreatePrimaryKeyResult> {
    use tss_esapi::{
        attributes::ObjectAttributesBuilder,
        interface_types::{
            algorithm::{HashingAlgorithm, PublicAlgorithm},
            resource_handles::Hierarchy,
        },
        structures::{Digest, PublicBuilder, SymmetricCipherParameters, SymmetricDefinitionObject},
    };

    let object_attributes = ObjectAttributesBuilder::new()
        .with_fixed_tpm(true)
        .with_fixed_parent(true)
        .with_st_clear(false)
        .with_sensitive_data_origin(true)
        .with_user_with_auth(true)
        .with_decrypt(true)
        .with_restricted(true)
        .build()?;

    let primary_pub = PublicBuilder::new()
        .with_public_algorithm(PublicAlgorithm::SymCipher)
        .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
        .with_object_attributes(object_attributes)
        .with_symmetric_cipher_parameters(SymmetricCipherParameters::new(
            SymmetricDefinitionObject::AES_128_CFB,
        ))
        .with_symmetric_cipher_unique_identifier(Digest::default())
        .build()?;

    context.execute_with_nullauth_session(|ctx| {
        ctx.create_primary(Hierarchy::Owner, primary_pub, None, None, None, None)
    })
}

impl KeyStore for TpmKeyStore {
    fn load_or_create(&self) -> Result<HybridSecretKey, CryptoError> {
        use tss_esapi::{
            attributes::ObjectAttributesBuilder,
            interface_types::algorithm::{HashingAlgorithm, PublicAlgorithm},
            structures::{
                Digest, KeyedHashScheme, Private, Public, PublicBuilder,
                PublicKeyedHashParameters, SensitiveData,
            },
            traits::{Marshall, UnMarshall},
            Context, TctiNameConf,
        };

        // Honour the standard TCTI environment variables; fall back to the
        // kernel resource manager device node.
        let tcti = TctiNameConf::from_environment_variable()
            .or_else(|_| DEFAULT_TCTI.parse())
            .map_err(err)?;
        let mut context = Context::new(tcti).map_err(err)?;
        let primary = create_srk(&mut context).map_err(err)?;

        #[derive(serde::Serialize, serde::Deserialize)]
        struct SealedBlob {
            private: String,
            public: String,
        }

        if self.path.exists() {
            let data = std::fs::read_to_string(&self.path).map_err(err)?;
            let blob: SealedBlob = serde_json::from_str(&data).map_err(err)?;
            let private =
                Private::try_from(hex::decode(&blob.private).map_err(err)?).map_err(err)?;
            let public = Public::unmarshall(&hex::decode(&blob.public).map_err(err)?)
                .map_err(err)?;
            let unsealed = context
                .execute_with_nullauth_session(|ctx| {
                    let handle = ctx.load(primary.key_handle, private, public)?;
                    ctx.unseal(handle.into())
                })
                .map_err(err)?;
            let seeds = unsealed.value();
            if seeds.len() != SEED_LEN {
                return Err(CryptoError::Keystore(format!(
                    "unsealed seed has {} bytes, expected {SEED_LEN}",
                    seeds.len()
                )));
            }
            let ed: [u8; 32] = seeds[..32].try_into().unwrap();
            let ml: [u8; 32] = seeds[32..].try_into().unwrap();
            return Ok(HybridSecretKey::from_seeds(&ed, &ml));
        }

        // First run: generate the identity key and seal its seed.
        let key = HybridSecretKey::generate();
        let mut seeds = Vec::with_capacity(SEED_LEN);
        seeds.extend_from_slice(&key.ed25519.to_seed());
        seeds.extend_from_slice(&key.ml_dsa.to_seed());
        let sensitive =
            SensitiveData::try_from(seeds).map_err(|e| CryptoError::Keystore(e.to_string()))?;

        // Sealed-data object: a keyedHash object with NULL scheme and no
        // sign/decrypt/restricted attributes (per the TCG sealing pattern).
        let object_attributes = ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_st_clear(true)
            .with_user_with_auth(true)
            .build()
            .map_err(err)?;
        let key_pub = PublicBuilder::new()
            .with_public_algorithm(PublicAlgorithm::KeyedHash)
            .with_name_hashing_algorithm(HashingAlgorithm::Sha256)
            .with_object_attributes(object_attributes)
            .with_keyed_hash_parameters(PublicKeyedHashParameters::new(KeyedHashScheme::Null))
            .with_keyed_hash_unique_identifier(Digest::default())
            .build()
            .map_err(err)?;

        let (private, public) = context
            .execute_with_nullauth_session(|ctx| {
                ctx.create(
                    primary.key_handle,
                    key_pub,
                    None,
                    Some(sensitive),
                    None,
                    None,
                )
                .map(|r| (r.out_private, r.out_public))
            })
            .map_err(err)?;

        let blob = SealedBlob {
            private: hex::encode(private.value()),
            public: hex::encode(public.marshall().map_err(err)?),
        };
        let data = serde_json::to_string(&blob).map_err(err)?;

        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(err)?;
        }
        {
            use std::io::Write;
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                let mut f = std::fs::OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&self.path)
                    .map_err(err)?;
                f.write_all(data.as_bytes()).map_err(err)?;
            }
            #[cfg(not(unix))]
            {
                let mut f =
                    std::fs::File::create(&self.path).map_err(err)?;
                f.write_all(data.as_bytes()).map_err(err)?;
            }
        }
        Ok(key)
    }
}
