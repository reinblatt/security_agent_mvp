//! Offline NVD seed and patch-catalog loading (§12.3).
//!
//! NVD does not ship patch availability or hot-patch/reboot flags, so the seed
//! (CVE data) and the curated patch catalog are loaded separately. Both are
//! untrusted-on-disk until parsed and validated here; this module stays pure so
//! the loader is testable without network or filesystem access.

use crate::vuln::{self, CveRecord, Finding, Package, PatchCandidate, PatchEntry, Severity};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeSet;
use thiserror::Error;

/// Upper bound on an in-memory seed to bound parser work.
pub const MAX_SEED_BYTES: usize = 16 * 1024 * 1024;
/// Entry-count caps (CodeQL rust/unsafe-deserialization): the byte cap alone
/// still permits ~10^5 minimal records. Real seeds stay far below these.
const MAX_CVE_ENTRIES: usize = 100_000;
const MAX_PATCH_ENTRIES: usize = 100_000;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SeedError {
    #[error("seed exceeds {MAX_SEED_BYTES} bytes")]
    TooLarge,
    #[error("seed is not valid JSON: {0}")]
    Json(String),
    #[error("seed is invalid: {0}")]
    Invalid(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NvdSeed {
    pub version: u64,
    #[serde(default)]
    pub generated_at: Option<i64>,
    pub cves: Vec<CveRecord>,
}

impl NvdSeed {
    pub fn from_json(bytes: &[u8]) -> Result<Self, SeedError> {
        if bytes.len() > MAX_SEED_BYTES {
            return Err(SeedError::TooLarge);
        }
        let seed: Self =
            serde_json::from_slice(bytes).map_err(|e| SeedError::Json(e.to_string()))?;
        seed.validate()?;
        Ok(seed)
    }

    pub fn validate(&self) -> Result<(), SeedError> {
        if self.version == 0 {
            return Err(SeedError::Invalid("version must be non-zero".into()));
        }
        if self.cves.len() > MAX_CVE_ENTRIES {
            return Err(SeedError::Invalid(format!(
                "too many CVE entries ({} > {MAX_CVE_ENTRIES})",
                self.cves.len()
            )));
        }
        let mut seen = BTreeSet::new();
        for cve in &self.cves {
            if cve.id.trim().is_empty() {
                return Err(SeedError::Invalid("empty CVE id".into()));
            }
            if cve.cvss_x10 > 100 {
                return Err(SeedError::Invalid(format!(
                    "CVE {} has CVSS {} (> 100)",
                    cve.id, cve.cvss_x10
                )));
            }
            if !seen.insert(cve.id.clone()) {
                return Err(SeedError::Invalid(format!("duplicate CVE {}", cve.id)));
            }
            for range in &cve.affects {
                if range.package.trim().is_empty() {
                    return Err(SeedError::Invalid(format!(
                        "CVE {} has an empty package",
                        cve.id
                    )));
                }
                if let (Some(introduced), Some(fixed)) = (&range.introduced, &range.fixed) {
                    if vuln::compare_versions(introduced, fixed) != Ordering::Less {
                        return Err(SeedError::Invalid(format!(
                            "CVE {} range {introduced}..{fixed} is empty",
                            cve.id
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    /// Match an inventory against this seed. Sorting/dedup is handled by
    /// [`vuln::assess`].
    pub fn assess(&self, inventory: &[Package]) -> Vec<Finding> {
        vuln::assess(inventory, &self.cves)
    }

    /// Highest severity present in a set of findings, if any.
    pub fn max_severity(findings: &[Finding]) -> Option<Severity> {
        findings
            .iter()
            .map(|f| f.severity)
            .max_by_key(|severity| severity.rank())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchCatalog {
    pub version: u64,
    #[serde(default)]
    pub generated_at: Option<i64>,
    pub patches: Vec<PatchEntry>,
}

impl PatchCatalog {
    pub fn from_json(bytes: &[u8]) -> Result<Self, SeedError> {
        if bytes.len() > MAX_SEED_BYTES {
            return Err(SeedError::TooLarge);
        }
        let catalog: Self =
            serde_json::from_slice(bytes).map_err(|e| SeedError::Json(e.to_string()))?;
        catalog.validate()?;
        Ok(catalog)
    }

    pub fn validate(&self) -> Result<(), SeedError> {
        if self.version == 0 {
            return Err(SeedError::Invalid("version must be non-zero".into()));
        }
        if self.patches.len() > MAX_PATCH_ENTRIES {
            return Err(SeedError::Invalid(format!(
                "too many patch entries ({} > {MAX_PATCH_ENTRIES})",
                self.patches.len()
            )));
        }
        let mut seen = BTreeSet::new();
        for patch in &self.patches {
            if patch.cve_id.trim().is_empty() || patch.package.trim().is_empty() {
                return Err(SeedError::Invalid(
                    "patch entry has an empty cve_id or package".into(),
                ));
            }
            if patch.fixed_version.trim().is_empty() {
                return Err(SeedError::Invalid(format!(
                    "patch {}/{} has an empty fixed_version",
                    patch.cve_id, patch.package
                )));
            }
            if !seen.insert((
                patch.cve_id.clone(),
                patch.package.clone(),
                patch.fixed_version.clone(),
            )) {
                return Err(SeedError::Invalid(format!(
                    "duplicate patch for {}/{} {}",
                    patch.cve_id, patch.package, patch.fixed_version
                )));
            }
        }
        Ok(())
    }

    pub fn candidates(&self, findings: &[Finding]) -> Vec<PatchCandidate> {
        vuln::patch_candidates(findings, &self.patches)
    }

    /// Findings followed by the best available patch for each.
    pub fn assess_and_plan(
        &self,
        seed: &NvdSeed,
        inventory: &[Package],
    ) -> (Vec<Finding>, Vec<PatchCandidate>) {
        let findings = seed.assess(inventory);
        let candidates = self.candidates(&findings);
        (findings, candidates)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SEED: &str = include_str!("../testdata/nvd_seed.json");
    const CATALOG: &str = include_str!("../testdata/patch_catalog.json");

    fn pkg(name: &str, version: &str) -> Package {
        Package {
            name: name.into(),
            version: version.into(),
        }
    }

    #[test]
    fn loads_seed_and_catalog_fixtures() {
        let seed = NvdSeed::from_json(SEED.as_bytes()).unwrap();
        let catalog = PatchCatalog::from_json(CATALOG.as_bytes()).unwrap();
        assert_eq!(seed.version, 1);
        assert_eq!(catalog.version, 1);
        assert!(!seed.cves.is_empty());
        assert!(!catalog.patches.is_empty());
    }

    #[test]
    fn end_to_end_assess_and_plan() {
        let seed = NvdSeed::from_json(SEED.as_bytes()).unwrap();
        let catalog = PatchCatalog::from_json(CATALOG.as_bytes()).unwrap();
        let inventory = vec![
            pkg("openssl", "3.0.2"),
            pkg("libfoo", "1.4.0"),
            pkg("bash", "5.2.15"),
        ];
        let (findings, candidates) = catalog.assess_and_plan(&seed, &inventory);
        assert_eq!(findings.len(), 2);
        assert_eq!(NvdSeed::max_severity(&findings), Some(Severity::Critical));
        assert_eq!(candidates.len(), 2);
        assert!(candidates.iter().any(|c| c.package == "openssl"
            && c.target_version == "3.0.6"
            && c.hot_patch
            && !c.reboot_required));
    }

    #[test]
    fn rejects_unknown_fields() {
        let json = br#"{"version":1,"cves":[],"surprise":true}"#;
        assert!(matches!(NvdSeed::from_json(json), Err(SeedError::Json(_))));
    }

    #[test]
    fn rejects_oversized_seed() {
        let bytes = vec![b' '; MAX_SEED_BYTES + 1];
        assert_eq!(NvdSeed::from_json(&bytes), Err(SeedError::TooLarge));
        assert_eq!(PatchCatalog::from_json(&bytes), Err(SeedError::TooLarge));
    }

    #[test]
    fn rejects_duplicate_cve() {
        let json = br#"{"version":1,"cves":[
            {"id":"CVE-1","cvss_x10":10,"severity":"low","affects":[]},
            {"id":"CVE-1","cvss_x10":10,"severity":"low","affects":[]}
        ]}"#;
        assert!(matches!(
            NvdSeed::from_json(json),
            Err(SeedError::Invalid(_))
        ));
    }

    #[test]
    fn rejects_bad_cvss_and_empty_range() {
        let bad_cvss = br#"{"version":1,"cves":[
            {"id":"CVE-1","cvss_x10":101,"severity":"critical","affects":[]}
        ]}"#;
        assert!(matches!(
            NvdSeed::from_json(bad_cvss),
            Err(SeedError::Invalid(_))
        ));

        let empty_range = br#"{"version":1,"cves":[
            {"id":"CVE-1","cvss_x10":10,"severity":"low","affects":[
                {"package":"a","introduced":"2.0","fixed":"1.0"}
            ]}
        ]}"#;
        assert!(matches!(
            NvdSeed::from_json(empty_range),
            Err(SeedError::Invalid(_))
        ));
    }

    #[test]
    fn rejects_zero_version_and_duplicate_patch() {
        let zero = br#"{"version":0,"cves":[]}"#;
        assert!(matches!(
            NvdSeed::from_json(zero),
            Err(SeedError::Invalid(_))
        ));

        let dup = br#"{"version":1,"patches":[
            {"cve_id":"CVE-1","package":"a","fixed_version":"1.0","hot_patch":false,"reboot_required":false},
            {"cve_id":"CVE-1","package":"a","fixed_version":"1.0","hot_patch":false,"reboot_required":false}
        ]}"#;
        assert!(matches!(
            PatchCatalog::from_json(dup),
            Err(SeedError::Invalid(_))
        ));
    }
}
