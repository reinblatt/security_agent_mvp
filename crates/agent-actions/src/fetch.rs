//! `fetch_file`: read a small file from a policy-allowlisted path with no
//! symlink traversal and a hard size cap (§10).

use crate::ActionError;
use std::io::Read;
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

/// Open `path` without following a final-component symlink. On Unix this uses
/// `O_NOFOLLOW`; other platforms get a plain open (documented residual risk —
/// deployment targets are Linux).
fn open_no_follow(path: &Path) -> Result<std::fs::File, ActionError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return ActionError::SymlinkDenied;
        }
        ActionError::Io(e.to_string())
    })
}

/// Fetch `path` if the signed policy allows its canonical location and no
/// symlink is involved. The authoritative check is the canonicalized path:
/// non-canonical spellings of an allowlisted file (`/etc/./os-release`) are
/// accepted, while a symlink — final component or parent — that resolves
/// outside the allowlist is refused. The file is opened `O_NOFOLLOW` and read
/// through the same descriptor, shrinking the check/use race window.
pub fn fetch_file(policy: &PolicyBundle, path: &str) -> Result<FetchedFile, ActionError> {
    let requested = Path::new(path);
    let requested_allowed = policy.file_allowed(path);
    // Resolve first so the policy decision is about the file actually read.
    // A missing path surfaces as an I/O error when the spelling was
    // allowlisted, and as PathDenied otherwise (fail closed, no fs probing).
    let canonical = match std::fs::canonicalize(requested) {
        Ok(c) => c,
        Err(e) => {
            return Err(if requested_allowed {
                ActionError::Io(e.to_string())
            } else {
                ActionError::PathDenied
            });
        }
    };
    let canonical_str = canonical.to_string_lossy().into_owned();
    if !policy.file_allowed(&canonical_str) {
        return Err(if requested_allowed {
            // Allowlisted spelling that resolves elsewhere: symlink escape.
            ActionError::SymlinkDenied
        } else {
            ActionError::PathDenied
        });
    }

    let file = open_no_follow(requested)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(ActionError::NotAFile);
    }
    if meta.len() > MAX_FETCH_BYTES {
        return Err(ActionError::TooLarge {
            size: meta.len(),
            max: MAX_FETCH_BYTES,
        });
    }
    // Read through the opened descriptor (not the path) so a swapped path
    // cannot redirect the read; still hard-capped.
    let mut contents = Vec::new();
    file.take(MAX_FETCH_BYTES + 1).read_to_end(&mut contents)?;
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

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("fetch-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::canonicalize(&dir).unwrap()
    }

    #[test]
    fn allowlisted_file_read() {
        let dir = tmpdir("allow");
        let file = dir.join("os-release");
        std::fs::write(&file, b"NAME=Test\n").unwrap();
        let file_s = file.to_string_lossy().to_string();
        let p = policy(vec![&file_s]);
        let out = fetch_file(&p, &file_s).unwrap();
        assert_eq!(out.contents, b"NAME=Test\n");
        assert_eq!(out.path, file_s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_canonical_spelling_of_allowlisted_path_works() {
        let dir = tmpdir("noncanon");
        let file = dir.join("os-release");
        std::fs::write(&file, b"NAME=Test\n").unwrap();
        let file_s = file.to_string_lossy().to_string();
        // "/./" segment resolves to the same canonical file.
        let detoured = dir.join(".").join("os-release");
        let detoured = detoured.to_string_lossy().to_string();
        let p = policy(vec![&file_s]);
        let out = fetch_file(&p, &detoured).unwrap();
        assert_eq!(out.path, file_s);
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
    fn allowlisted_symlink_escape_rejected() {
        #[cfg(unix)]
        {
            let dir = tmpdir("sym-escape");
            let outside = dir.join("outside");
            std::fs::write(&outside, b"secret").unwrap();
            let link = dir.join("link");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            // Only the symlink spelling is allowlisted; its target is not.
            let p = policy(vec![&link.to_string_lossy()]);
            assert!(matches!(
                fetch_file(&p, &link.to_string_lossy()),
                Err(ActionError::SymlinkDenied)
            ));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn symlink_rejected() {
        #[cfg(unix)]
        {
            let dir = tmpdir("sym");
            let target = dir.join("secret");
            std::fs::write(&target, b"secret").unwrap();
            let link = dir.join("link");
            std::os::unix::fs::symlink(&target, &link).unwrap();
            // Allowlist covers the whole dir so the canonical target is also
            // allowed — the final-component symlink must still be refused.
            let p = policy(vec![&format!("{}/*", dir.display())]);
            assert!(matches!(
                fetch_file(&p, &link.to_string_lossy()),
                Err(ActionError::SymlinkDenied)
            ));
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn missing_file_is_io_error() {
        let dir = tmpdir("missing");
        let missing = dir.join("nope");
        let p = policy(vec![&missing.to_string_lossy()]);
        assert!(matches!(
            fetch_file(&p, &missing.to_string_lossy()),
            Err(ActionError::Io(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
