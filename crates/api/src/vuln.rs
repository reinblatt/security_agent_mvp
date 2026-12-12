//! Vulnerability matching and patch catalog (§12.3, §10.2).
//!
//! `vuln_assess` returns the package inventory; matching happens server-side
//! against CVE data keyed by package name and version ranges. A curated patch
//! catalog supplies availability and hot-patch/reboot flags that NVD lacks.
//!
//! Scores are stored as integers (tenths) so no floats ever enter signed or
//! persisted structures (§9.2, §17 lesson 8).

use proto::ApplyPatchParams;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::BTreeMap;

// ---------------------------------------------------------------------------
// Version comparison
// ---------------------------------------------------------------------------

#[derive(PartialEq, Eq)]
enum Token {
    Numeric(String),
    Alpha(String),
}

fn tokenize(version: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let mut chars = version.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_ascii_digit() {
            let mut digits = String::new();
            while let Some(&d) = chars.peek() {
                if d.is_ascii_digit() {
                    digits.push(d);
                    chars.next();
                } else {
                    break;
                }
            }
            let trimmed = digits.trim_start_matches('0');
            out.push(Token::Numeric(if trimmed.is_empty() {
                "0".to_string()
            } else {
                trimmed.to_string()
            }));
        } else if c.is_ascii_alphabetic() {
            let mut alpha = String::new();
            while let Some(&d) = chars.peek() {
                if d.is_ascii_alphabetic() {
                    alpha.push(d.to_ascii_lowercase());
                    chars.next();
                } else {
                    break;
                }
            }
            out.push(Token::Alpha(alpha));
        } else {
            chars.next();
        }
    }
    out
}

fn cmp_numeric(a: &str, b: &str) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn cmp_token(a: &Token, b: &Token) -> Ordering {
    match (a, b) {
        (Token::Numeric(x), Token::Numeric(y)) => cmp_numeric(x, y),
        (Token::Alpha(x), Token::Alpha(y)) => x.cmp(y),
        // A numeric part sorts before an alphabetic qualifier (`1.0` < `1.0a`).
        (Token::Numeric(_), Token::Alpha(_)) => Ordering::Less,
        (Token::Alpha(_), Token::Numeric(_)) => Ordering::Greater,
    }
}

fn token_is_zero(t: &Token) -> bool {
    matches!(t, Token::Numeric(n) if n == "0")
}

/// Compare two version strings. Numeric components compare numerically, alpha
/// qualifiers lexically. Trailing zero components are insignificant
/// (`1.0 == 1.0.0`).
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let left = tokenize(a);
    let right = tokenize(b);
    let mut i = 0;
    loop {
        match (left.get(i), right.get(i)) {
            (None, None) => return Ordering::Equal,
            (Some(x), None) => {
                if token_is_zero(x) {
                    i += 1;
                    continue;
                }
                return Ordering::Greater;
            }
            (None, Some(y)) => {
                if token_is_zero(y) {
                    i += 1;
                    continue;
                }
                return Ordering::Less;
            }
            (Some(x), Some(y)) => {
                let ord = cmp_token(x, y);
                if ord != Ordering::Equal {
                    return ord;
                }
                i += 1;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// CVE data and findings
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn from_cvss_x10(score: u16) -> Self {
        match score {
            0..=39 => Severity::Low,
            40..=69 => Severity::Medium,
            70..=89 => Severity::High,
            _ => Severity::Critical,
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Severity::Low => 0,
            Severity::Medium => 1,
            Severity::High => 2,
            Severity::Critical => 3,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub name: String,
    pub version: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageRange {
    pub package: String,
    #[serde(default)]
    pub introduced: Option<String>,
    #[serde(default)]
    pub fixed: Option<String>,
}

impl PackageRange {
    fn affects(&self, installed: &str) -> bool {
        if let Some(introduced) = &self.introduced {
            if compare_versions(installed, introduced) == Ordering::Less {
                return false;
            }
        }
        if let Some(fixed) = &self.fixed {
            if compare_versions(installed, fixed) != Ordering::Less {
                return false;
            }
        }
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CveRecord {
    pub id: String,
    /// CVSS base score in tenths (e.g. `99` = 9.9).
    pub cvss_x10: u16,
    pub severity: Severity,
    pub affects: Vec<PackageRange>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub cve_id: String,
    pub package: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    pub severity: Severity,
    pub cvss_x10: u16,
}

/// Match an inventory against CVE data, deduplicating per `(cve, package)` and
/// choosing the lowest fixing version among matching ranges.
pub fn assess(inventory: &[Package], cves: &[CveRecord]) -> Vec<Finding> {
    let mut findings: BTreeMap<(String, String), Finding> = BTreeMap::new();

    for cve in cves {
        for pkg in inventory {
            let mut matched = false;
            let mut fixed: Option<String> = None;
            for range in cve.affects.iter().filter(|r| r.package == pkg.name) {
                if !range.affects(&pkg.version) {
                    continue;
                }
                matched = true;
                if let Some(candidate) = &range.fixed {
                    fixed = Some(match fixed {
                        Some(current)
                            if compare_versions(&current, candidate) == Ordering::Less =>
                        {
                            current
                        }
                        _ => candidate.clone(),
                    });
                }
            }
            if matched {
                findings
                    .entry((cve.id.clone(), pkg.name.clone()))
                    .or_insert_with(|| Finding {
                        cve_id: cve.id.clone(),
                        package: pkg.name.clone(),
                        installed_version: pkg.version.clone(),
                        fixed_version: fixed,
                        severity: cve.severity,
                        cvss_x10: cve.cvss_x10,
                    });
            }
        }
    }

    let mut out: Vec<Finding> = findings.into_values().collect();
    out.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| b.cvss_x10.cmp(&a.cvss_x10))
            .then_with(|| a.cve_id.cmp(&b.cve_id))
            .then_with(|| a.package.cmp(&b.package))
    });
    out
}

// ---------------------------------------------------------------------------
// Patch catalog
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PatchEntry {
    pub cve_id: String,
    pub package: String,
    pub fixed_version: String,
    pub hot_patch: bool,
    pub reboot_required: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PatchCandidate {
    pub cve_id: String,
    pub package: String,
    pub installed_version: String,
    pub target_version: String,
    pub hot_patch: bool,
    pub reboot_required: bool,
}

impl PatchCandidate {
    pub fn apply_params(&self) -> ApplyPatchParams {
        ApplyPatchParams {
            cve_id: self.cve_id.clone(),
            packages: vec![self.package.clone()],
        }
    }
}

/// Choose one patch per finding: prefer a hot patch, then no reboot, then the
/// lowest version that is strictly newer than what is installed.
pub fn patch_candidates(findings: &[Finding], catalog: &[PatchEntry]) -> Vec<PatchCandidate> {
    let mut out = Vec::new();
    for finding in findings {
        let best = catalog
            .iter()
            .filter(|entry| {
                entry.cve_id == finding.cve_id
                    && entry.package == finding.package
                    && compare_versions(&entry.fixed_version, &finding.installed_version)
                        == Ordering::Greater
            })
            .min_by(|a, b| {
                (!a.hot_patch)
                    .cmp(&(!b.hot_patch))
                    .then_with(|| a.reboot_required.cmp(&b.reboot_required))
                    .then_with(|| compare_versions(&a.fixed_version, &b.fixed_version))
                    .then_with(|| a.fixed_version.cmp(&b.fixed_version))
            });
        if let Some(entry) = best {
            out.push(PatchCandidate {
                cve_id: finding.cve_id.clone(),
                package: finding.package.clone(),
                installed_version: finding.installed_version.clone(),
                target_version: entry.fixed_version.clone(),
                hot_patch: entry.hot_patch,
                reboot_required: entry.reboot_required,
            });
        }
    }
    out.sort_by(|a, b| {
        a.cve_id
            .cmp(&b.cve_id)
            .then_with(|| a.package.cmp(&b.package))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pkg(name: &str, version: &str) -> Package {
        Package {
            name: name.into(),
            version: version.into(),
        }
    }

    #[test]
    fn version_ordering() {
        assert_eq!(compare_versions("1.2.10", "1.2.9"), Ordering::Greater);
        assert_eq!(compare_versions("1.0", "1.0.0"), Ordering::Equal);
        assert_eq!(compare_versions("1.0.1", "1.0"), Ordering::Greater);
        assert_eq!(compare_versions("1.0a", "1.0"), Ordering::Greater);
        assert_eq!(compare_versions("2.0", "10.0"), Ordering::Less);
        assert_eq!(compare_versions("1.0-2", "1.0.2"), Ordering::Equal);
    }

    #[test]
    fn severity_thresholds() {
        assert_eq!(Severity::from_cvss_x10(0), Severity::Low);
        assert_eq!(Severity::from_cvss_x10(40), Severity::Medium);
        assert_eq!(Severity::from_cvss_x10(70), Severity::High);
        assert_eq!(Severity::from_cvss_x10(90), Severity::Critical);
    }

    #[test]
    fn assess_matches_ranges_and_excludes_fixed() {
        let cve = CveRecord {
            id: "CVE-2024-0001".into(),
            cvss_x10: 99,
            severity: Severity::Critical,
            affects: vec![PackageRange {
                package: "openssl".into(),
                introduced: Some("3.0.0".into()),
                fixed: Some("3.0.5".into()),
            }],
        };
        let findings = assess(&[pkg("openssl", "3.0.2"), pkg("openssl", "3.0.6")], &[cve]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].installed_version, "3.0.2");
        assert_eq!(findings[0].fixed_version.as_deref(), Some("3.0.5"));
    }

    #[test]
    fn assess_dedups_and_picks_lowest_fix() {
        let cve = CveRecord {
            id: "CVE-2024-0002".into(),
            cvss_x10: 75,
            severity: Severity::High,
            affects: vec![
                PackageRange {
                    package: "libfoo".into(),
                    introduced: None,
                    fixed: Some("2.0.0".into()),
                },
                PackageRange {
                    package: "libfoo".into(),
                    introduced: None,
                    fixed: Some("1.5.0".into()),
                },
            ],
        };
        let findings = assess(&[pkg("libfoo", "1.0.0")], &[cve]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].fixed_version.as_deref(), Some("1.5.0"));
    }

    #[test]
    fn assess_without_fix_is_still_reported() {
        let cve = CveRecord {
            id: "CVE-2024-0003".into(),
            cvss_x10: 55,
            severity: Severity::Medium,
            affects: vec![PackageRange {
                package: "bar".into(),
                introduced: None,
                fixed: None,
            }],
        };
        let findings = assess(&[pkg("bar", "9.9")], &[cve]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].fixed_version, None);
    }

    #[test]
    fn findings_sorted_by_severity() {
        let low = CveRecord {
            id: "CVE-1".into(),
            cvss_x10: 30,
            severity: Severity::Low,
            affects: vec![PackageRange {
                package: "a".into(),
                introduced: None,
                fixed: None,
            }],
        };
        let crit = CveRecord {
            id: "CVE-2".into(),
            cvss_x10: 95,
            severity: Severity::Critical,
            affects: vec![PackageRange {
                package: "b".into(),
                introduced: None,
                fixed: None,
            }],
        };
        let findings = assess(&[pkg("a", "1"), pkg("b", "1")], &[low, crit]);
        assert_eq!(findings[0].cve_id, "CVE-2");
        assert_eq!(findings[1].cve_id, "CVE-1");
    }

    #[test]
    fn patch_candidate_prefers_hot_patch_then_no_reboot() {
        let finding = Finding {
            cve_id: "CVE-2024-0001".into(),
            package: "openssl".into(),
            installed_version: "3.0.2".into(),
            fixed_version: Some("3.0.5".into()),
            severity: Severity::Critical,
            cvss_x10: 99,
        };
        let catalog = vec![
            PatchEntry {
                cve_id: "CVE-2024-0001".into(),
                package: "openssl".into(),
                fixed_version: "3.0.5".into(),
                hot_patch: false,
                reboot_required: true,
            },
            PatchEntry {
                cve_id: "CVE-2024-0001".into(),
                package: "openssl".into(),
                fixed_version: "3.0.6".into(),
                hot_patch: true,
                reboot_required: false,
            },
        ];
        let candidates = patch_candidates(&[finding], &catalog);
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].target_version, "3.0.6");
        assert!(candidates[0].hot_patch);
        assert!(!candidates[0].reboot_required);
        let params = candidates[0].apply_params();
        assert_eq!(params.cve_id, "CVE-2024-0001");
        assert_eq!(params.packages, vec!["openssl".to_string()]);
    }

    #[test]
    fn patch_catalog_never_downgrades() {
        let finding = Finding {
            cve_id: "CVE-2024-0001".into(),
            package: "openssl".into(),
            installed_version: "3.0.9".into(),
            fixed_version: Some("3.0.5".into()),
            severity: Severity::High,
            cvss_x10: 80,
        };
        let catalog = vec![PatchEntry {
            cve_id: "CVE-2024-0001".into(),
            package: "openssl".into(),
            fixed_version: "3.0.5".into(),
            hot_patch: true,
            reboot_required: false,
        }];
        assert!(patch_candidates(&[finding], &catalog).is_empty());
    }
}
