//! `fetch_file`: read a small file from a policy-allowlisted path with no
//! symlink traversal and a hard size cap (§10).

use crate::ActionError;
use std::path::Path;
use trust::PolicyBundle;

/// 1 MiB, per §10.
pub const MAX_FETCH_BYTES: u64 = 1024 * 1024;

/// Result of a successful fetch.
#[derive(Debug)]
pub struct FetchedFile {
    pub path: String,
    pub contents: Vec<u8>,
    pub sha256: [u8; 32],
}

/// Fetch `path` if and only if the signed policy allows it and no symlink is
/// involved. The policy check is applied both to the requested and the
/// canonicalized path.
pub fn fetch_file(policy: &PolicyBundle, path: &str) -> Result<FetchedFile, ActionError> {
    if !policy.file_allowed(path) {
        return Err(ActionError::PathDenied);
    }
    let requested = Path::new(path);
    let meta = std::fs::symlink_metadata(requested)?;
    if meta.file_type().is_symlink() {
        return Err(ActionError::SymlinkDenied);
    }
    if !meta.is_file() {
        return Err(ActionError::NotAFile);
    }
    // Canonicalize and re-check: catches symlinked parent directories that
    // would escape the allowlisted subtree.
    let canonical = std::fs::canonicalize(requested)?;
    let canonical_str = canonical.to_string_lossy().to_string();
    if canonical_str != path || !policy.file_allowed(&canonical_str) {
        return Err(ActionError::SymlinkDenied);
    }
    let size = meta.len();
    if size > MAX_FETCH_BYTES {
        return Err(ActionError::TooLarge {
            size,
            max: MAX_FETCH_BYTES,
        });
    }
    let contents = std::fs::read(&canonical)?;
    if contents.len() as u64 > MAX_FETCH_BYTES {
        return Err(ActionError::TooLarge {
            size: contents.len() as u64,
            max: MAX_FETCH_BYTES,
        });
    }
    Ok(FetchedFile {
        path: canonical_str,
        sha256: crypto_sha256(&contents),
        contents,
    })
}

fn crypto_sha256(data: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::Action;

    fn policy(files: Vec<&str>) -> PolicyBundle {
        PolicyBundle {
            version: 1,
            tenant_id: "t".into(),
            env: "prod".into(),
            allowed_actions: vec![Action::FetchFile],
            allowed_services: vec![],
            allowed_files: files.into_iter().map(|s| s.to_string()).collect(),
            allowed_patch_scopes: vec![],
            allowed_packages: vec![],
        }
    }

    #[test]
    fn allowlisted_file_read() {
        let dir = std::env::temp_dir().join(format!("fetch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("os-release");
        std::fs::write(&file, b"NAME=Test\n").unwrap();
        // Use canonical path so the test is stable on Windows (verbatim prefix).
        let file = std::fs::canonicalize(&file).unwrap();
        let file_s = file.to_string_lossy().to_string();
        let p = policy(vec![&file_s]);
        let out = fetch_file(&p, &file_s).unwrap();
        assert_eq!(out.contents, b"NAME=Test\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_allowlisted_rejected() {
        let p = policy(vec!["/etc/os-release"]);
        assert!(matches!(
            fetch_file(&p, "/etc/shadow"),
            Err(ActionError::PathDenied)
        ));
    }

    #[test]
    fn symlink_rejected() {
        #[cfg(unix)]
        {
            let dir = std::env::temp_dir().join(format!("fetch-sym-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let target = dir.join("secret");
            std::fs::write(&target, b"secret").unwrap();
            let link = dir.join("link");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            let p = policy(vec![&link.to_string_lossy()]);
            assert!(matches!(
                fetch_file(&p, &link.to_string_lossy()),
                Err(ActionError::SymlinkDenied)
            ));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
