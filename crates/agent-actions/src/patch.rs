//! `patch_host` / `apply_patch` / `rollback_patch` (§10.1).
//!
//! All package-manager commands are constructed as explicit `argv` vectors (no
//! shell) and executed through a [`CommandRunner`], which makes the exact
//! command line testable and auditable. A snapshot of installed package versions
//! is recorded before applying so a failed health check can be rolled back.

use crate::ActionError;
use proto::PatchScope;
use serde::{Deserialize, Serialize};
use std::path::Path;
use trust::PolicyBundle;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageManager {
    Apt,
    Dnf,
}

impl PackageManager {
    pub fn detect() -> Option<Self> {
        if Path::new("/usr/bin/apt-get").exists() || Path::new("/usr/bin/apt").exists() {
            Some(PackageManager::Apt)
        } else if Path::new("/usr/bin/dnf").exists() {
            Some(PackageManager::Dnf)
        } else {
            None
        }
    }

    pub fn program(self) -> &'static str {
        match self {
            PackageManager::Apt => "apt-get",
            PackageManager::Dnf => "dnf",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageVersion {
    pub name: String,
    pub version: String,
}

/// One package whose installed state differs between the pre-patch snapshot
/// and the post-apply inventory. `old_version`/`new_version` are `None` when
/// the package was absent on that side (install vs removal).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageChange {
    pub name: String,
    pub old_version: Option<String>,
    pub new_version: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub snapshot_id: String,
    pub created_at: i64,
    pub manager: PackageManager,
    pub packages: Vec<PackageVersion>,
    /// Config files captured for restore (best effort).
    pub configs: Vec<String>,
    /// Packages actually changed by the apply step, recorded after the fact.
    /// Empty for snapshots taken before this field existed or when the apply
    /// step changed nothing; [`plan_rollback`] falls back to `packages` then.
    #[serde(default)]
    pub changed: Vec<PackageChange>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PatchReport {
    pub snapshot_id: String,
    pub commands: Vec<CommandSpec>,
    pub health_ok: bool,
    pub rolled_back: bool,
    pub reboot_required: bool,
}

/// Abstraction so tests can capture argv without executing anything.
pub trait CommandRunner {
    fn run(&self, program: &str, args: &[String]) -> Result<String, ActionError>;
}

pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, program: &str, args: &[String]) -> Result<String, ActionError> {
        let out = std::process::Command::new(program)
            .args(args)
            // The daemon runs without a TTY; never let package maintainer
            // scripts block on interactive debconf/conffile prompts.
            .env("DEBIAN_FRONTEND", "noninteractive")
            .env("DEBCONF_NONINTERACTIVE_SEEN", "true")
            .output()
            .map_err(|e| ActionError::Command {
                program: program.to_string(),
                message: if e.kind() == std::io::ErrorKind::NotFound {
                    format!("{program} not found on PATH (required package not installed?)")
                } else {
                    e.to_string()
                },
            })?;
        if !out.status.success() {
            return Err(ActionError::Command {
                program: program.to_string(),
                message: String::from_utf8_lossy(&out.stderr).to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&out.stdout).to_string())
    }
}

fn apt_safe_opts() -> Vec<String> {
    vec![
        "-o".into(),
        "Dpkg::Options::=--force-confold".into(),
        "-o".into(),
        "Dpkg::Options::=--force-confdef".into(),
        "-o".into(),
        "DPkg::Lock::Timeout=120".into(),
    ]
}

/// Plan the package-manager invocations for a scope. `explicit` restricts the
/// operation to specific packages (used by `apply_patch`).
pub fn plan(
    manager: PackageManager,
    scope: PatchScope,
    explicit: Option<&[String]>,
) -> Vec<CommandSpec> {
    match manager {
        PackageManager::Apt => {
            let mut args = apt_safe_opts();
            args.push("-y".into());
            match (scope, explicit) {
                (_, Some(pkgs)) => {
                    args.push("install".into());
                    args.push("--only-upgrade".into());
                    args.extend(pkgs.iter().cloned());
                }
                (PatchScope::Security, None) => {
                    // apt has no native security-only upgrade. `unattended-upgrade`
                    // is the supported path: its default origins pattern only
                    // installs security-pocket updates. If the package is absent
                    // the command fails and the job reports `failed` (fail closed).
                    return vec![CommandSpec {
                        program: "unattended-upgrade".into(),
                        args: Vec::new(),
                    }];
                }
                (PatchScope::All, None) => {
                    args.push("upgrade".into());
                }
            }
            vec![CommandSpec {
                program: "apt-get".into(),
                args,
            }]
        }
        PackageManager::Dnf => {
            let mut args = vec!["-y".to_string()];
            match (scope, explicit) {
                (_, Some(pkgs)) => {
                    args.push("install".into());
                    args.extend(pkgs.iter().cloned());
                }
                (PatchScope::Security, None) => {
                    args.push("--security".into());
                    args.push("update".into());
                }
                (PatchScope::All, None) => {
                    args.push("update".into());
                }
            }
            vec![CommandSpec {
                program: "dnf".into(),
                args,
            }]
        }
    }
}

fn list_installed(
    runner: &dyn CommandRunner,
    manager: PackageManager,
) -> Result<Vec<PackageVersion>, ActionError> {
    let out = match manager {
        PackageManager::Apt => runner.run(
            "dpkg-query",
            &["-W".into(), "-f=${Package} ${Version}\n".into()],
        )?,
        PackageManager::Dnf => runner.run(
            "rpm",
            &[
                "-qa".into(),
                "--qf".into(),
                "%{NAME} %{VERSION}-%{RELEASE}\n".into(),
            ],
        )?,
    };
    Ok(out
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let name = it.next()?.to_string();
            let version = it.next().unwrap_or("").to_string();
            Some(PackageVersion { name, version })
        })
        .collect())
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn snapshot_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{:x}-{:x}", std::process::id(), nanos)
}

/// Capture the current package versions to a 0600 JSON file under `dir`.
pub fn create_snapshot(
    runner: &dyn CommandRunner,
    manager: PackageManager,
    dir: &Path,
) -> Result<SnapshotRecord, ActionError> {
    let packages = list_installed(runner, manager)?;
    let record = SnapshotRecord {
        snapshot_id: snapshot_id(),
        created_at: now_secs(),
        manager,
        packages,
        configs: Vec::new(),
        changed: Vec::new(),
    };
    save_snapshot(dir, &record)?;
    Ok(record)
}

fn write_private(path: &Path, data: &[u8]) -> Result<(), ActionError> {
    use std::io::Write;
    #[cfg(unix)]
    let mut f = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?
    };
    #[cfg(not(unix))]
    let mut f = std::fs::File::create(path)?;
    f.write_all(data)?;
    Ok(())
}

/// Diff two installed-package inventories into the set of changes a rollback
/// must undo. Order follows `before` then new installs in `after` order.
pub fn diff_packages(before: &[PackageVersion], after: &[PackageVersion]) -> Vec<PackageChange> {
    let mut changes = Vec::new();
    for old in before {
        match after.iter().find(|p| p.name == old.name) {
            Some(new) if new.version != old.version => changes.push(PackageChange {
                name: old.name.clone(),
                old_version: Some(old.version.clone()),
                new_version: Some(new.version.clone()),
            }),
            Some(_) => {}
            None => changes.push(PackageChange {
                name: old.name.clone(),
                old_version: Some(old.version.clone()),
                new_version: None,
            }),
        }
    }
    for new in after {
        if !before.iter().any(|p| p.name == new.name) {
            changes.push(PackageChange {
                name: new.name.clone(),
                old_version: None,
                new_version: Some(new.version.clone()),
            });
        }
    }
    changes
}

/// Persist (or update) a snapshot record under `dir`.
fn save_snapshot(dir: &Path, record: &SnapshotRecord) -> Result<(), ActionError> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(format!("{}.json", record.snapshot_id));
    let data = serde_json::to_vec_pretty(record).map_err(|e| ActionError::Io(e.to_string()))?;
    write_private(&path, &data)
}

/// Plan the downgrade/restore commands for a snapshot. When the apply step
/// recorded `changed`, only those packages are touched — pinning every
/// installed package to its pre-patch version fails as soon as any old
/// version leaves the repository. Snapshots without `changed` (legacy)
/// fall back to the full package list.
pub fn plan_rollback(snapshot: &SnapshotRecord) -> Vec<CommandSpec> {
    let changed = if snapshot.changed.is_empty() {
        snapshot
            .packages
            .iter()
            .map(|p| PackageChange {
                name: p.name.clone(),
                old_version: if p.version.is_empty() {
                    None
                } else {
                    Some(p.version.clone())
                },
                new_version: None,
            })
            .collect::<Vec<_>>()
    } else {
        snapshot.changed.clone()
    };
    // Packages to restore to their old version (or reinstall if removed)
    // versus packages that were newly installed and must be removed.
    let restore: Vec<&PackageChange> = changed.iter().filter(|c| c.old_version.is_some()).collect();
    let remove: Vec<&PackageChange> = changed.iter().filter(|c| c.old_version.is_none()).collect();
    let mut specs = Vec::new();
    match snapshot.manager {
        PackageManager::Apt => {
            if !restore.is_empty() {
                let mut args = apt_safe_opts();
                args.push("-y".into());
                args.push("install".into());
                args.push("--allow-downgrades".into());
                for c in &restore {
                    args.push(format!(
                        "{}={}",
                        c.name,
                        c.old_version.as_deref().unwrap_or("")
                    ));
                }
                specs.push(CommandSpec {
                    program: "apt-get".into(),
                    args,
                });
            }
            if !remove.is_empty() {
                let mut args = apt_safe_opts();
                args.push("-y".into());
                args.push("remove".into());
                args.extend(remove.iter().map(|c| c.name.clone()));
                specs.push(CommandSpec {
                    program: "apt-get".into(),
                    args,
                });
            }
        }
        PackageManager::Dnf => {
            if !restore.is_empty() {
                let mut args = vec!["-y".to_string(), "downgrade".to_string()];
                for c in &restore {
                    args.push(format!(
                        "{}-{}",
                        c.name,
                        c.old_version.as_deref().unwrap_or("")
                    ));
                }
                specs.push(CommandSpec {
                    program: "dnf".into(),
                    args,
                });
            }
            if !remove.is_empty() {
                let mut args = vec!["-y".to_string(), "remove".to_string()];
                args.extend(remove.iter().map(|c| c.name.clone()));
                specs.push(CommandSpec {
                    program: "dnf".into(),
                    args,
                });
            }
        }
    }
    specs
}

/// Re-inventory after the apply step and persist the changed-package set into
/// the snapshot so [`plan_rollback`] (and a later `rollback_patch` job) only
/// touches what actually changed.
fn record_changes(
    runner: &dyn CommandRunner,
    manager: PackageManager,
    dir: &Path,
    snapshot: &mut SnapshotRecord,
) -> Result<(), ActionError> {
    let after = list_installed(runner, manager)?;
    snapshot.changed = diff_packages(&snapshot.packages, &after);
    if !snapshot.changed.is_empty() {
        save_snapshot(dir, snapshot)?;
    }
    Ok(())
}

fn health_ok(runner: &dyn CommandRunner, services: &[String]) -> bool {
    // No configured services means "trust the package manager exit status".
    if services.is_empty() {
        return true;
    }
    for svc in services {
        match runner.run("systemctl", &["is-active".into(), svc.clone()]) {
            Ok(out) => {
                if out.trim() != "active" {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
    true
}

/// `apply_patch` variant: install only the named packages (§10), with the same
/// snapshot / health-check / rollback discipline as [`apply_with_rollback`].
pub fn apply_packages_with_rollback(
    runner: &dyn CommandRunner,
    policy: &PolicyBundle,
    manager: PackageManager,
    packages: &[String],
    snapshot_dir: &Path,
    health_services: &[String],
) -> Result<PatchReport, ActionError> {
    if packages.is_empty() {
        return Err(ActionError::UnsafeToken("empty package list".into()));
    }
    // Re-check the live policy at execution time: a job accepted under an
    // older policy version must not apply packages a rotated policy removed.
    if !policy.allowed_packages.is_empty() {
        for pkg in packages {
            if !policy.allowed_packages.iter().any(|a| a == pkg) {
                return Err(ActionError::PolicyDenied(format!(
                    "package not allowed: {pkg}"
                )));
            }
        }
    }
    for pkg in packages {
        if !crate::safe_package_name(pkg) {
            return Err(ActionError::UnsafeToken(pkg.clone()));
        }
    }
    let mut snapshot = create_snapshot(runner, manager, snapshot_dir)?;
    let commands = plan(manager, PatchScope::Security, Some(packages));
    for cmd in &commands {
        runner.run(&cmd.program, &cmd.args)?;
    }
    record_changes(runner, manager, snapshot_dir, &mut snapshot)?;
    let ok = health_ok(runner, health_services);
    let mut rolled_back = false;
    if !ok {
        for cmd in plan_rollback(&snapshot) {
            runner.run(&cmd.program, &cmd.args)?;
        }
        rolled_back = true;
    }
    Ok(PatchReport {
        snapshot_id: snapshot.snapshot_id,
        commands,
        health_ok: ok,
        rolled_back,
        reboot_required: !ok,
    })
}

/// Load a snapshot previously written by [`create_snapshot`]. The id comes from
/// a signed job parameter, so it is restricted to a safe single path segment —
/// no traversal outside `dir` is possible.
pub fn load_snapshot(dir: &Path, snapshot_id: &str) -> Result<SnapshotRecord, ActionError> {
    if !crate::safe_snapshot_id(snapshot_id) {
        return Err(ActionError::UnsafeToken(snapshot_id.to_string()));
    }
    let path = dir.join(format!("{snapshot_id}.json"));
    let data = std::fs::read(&path)?;
    serde_json::from_slice(&data).map_err(|e| ActionError::Io(e.to_string()))
}

/// Snapshot, apply, health-check, and roll back on failure (§10.1).
pub fn apply_with_rollback(
    runner: &dyn CommandRunner,
    policy: &PolicyBundle,
    manager: PackageManager,
    scope: PatchScope,
    snapshot_dir: &Path,
    health_services: &[String],
) -> Result<PatchReport, ActionError> {
    // Re-check the live policy at execution time (see apply_packages_*).
    if !policy.patch_scope_allowed(scope) {
        return Err(ActionError::PolicyDenied(format!(
            "patch scope not allowed: {scope:?}"
        )));
    }
    let mut snapshot = create_snapshot(runner, manager, snapshot_dir)?;
    let commands = plan(manager, scope, None);
    for cmd in &commands {
        runner.run(&cmd.program, &cmd.args)?;
    }
    record_changes(runner, manager, snapshot_dir, &mut snapshot)?;
    let ok = health_ok(runner, health_services);
    let mut rolled_back = false;
    if !ok {
        for cmd in plan_rollback(&snapshot) {
            runner.run(&cmd.program, &cmd.args)?;
        }
        rolled_back = true;
    }
    Ok(PatchReport {
        snapshot_id: snapshot.snapshot_id,
        commands,
        health_ok: ok,
        rolled_back,
        reboot_required: !ok,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct RecordingRunner {
        calls: RefCell<Vec<(String, Vec<String>)>>,
        health_active: bool,
    }

    impl CommandRunner for RecordingRunner {
        fn run(&self, program: &str, args: &[String]) -> Result<String, ActionError> {
            self.calls
                .borrow_mut()
                .push((program.to_string(), args.to_vec()));
            match program {
                "dpkg-query" => Ok("nginx 1.24.0\nopenssl 3.0.2\n".into()),
                "systemctl" => Ok(if self.health_active {
                    "active\n".into()
                } else {
                    "failed\n".into()
                }),
                _ => Ok(String::new()),
            }
        }
    }

    #[test]
    fn apt_plan_has_no_shell_and_force_confold() {
        let cmds = plan(PackageManager::Apt, PatchScope::All, None);
        let cmd = &cmds[0];
        assert_eq!(cmd.program, "apt-get");
        assert!(!cmd
            .args
            .iter()
            .any(|a| a == "-c" || a == "sh" || a == "bash"));
        assert!(cmd.args.iter().any(|a| a.contains("--force-confold")));
    }

    #[test]
    fn snapshot_then_rollback_on_failed_health() {
        let dir = std::env::temp_dir().join(format!("patch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let runner = RecordingRunner {
            calls: RefCell::new(Vec::new()),
            health_active: false,
        };
        let policy = PolicyBundle {
            version: 1,
            tenant_id: "t".into(),
            env: "prod".into(),
            allowed_actions: vec![proto::Action::PatchHost],
            allowed_services: vec![],
            allowed_files: vec![],
            allowed_patch_scopes: vec![PatchScope::All],
            allowed_packages: vec![],
        };
        let report = apply_with_rollback(
            &runner,
            &policy,
            PackageManager::Apt,
            PatchScope::All,
            &dir,
            &["nginx.service".to_string()],
        )
        .unwrap();
        assert!(!report.health_ok);
        assert!(report.rolled_back);

        // A rollback install command pinning exact versions must have run.
        let calls = runner.calls.borrow();
        let rolled = calls
            .iter()
            .any(|(p, a)| p == "apt-get" && a.iter().any(|x| x == "--allow-downgrades"));
        assert!(rolled, "expected rollback command, got {calls:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_written_private_json() {
        let dir = std::env::temp_dir().join(format!("patch-snap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let runner = RecordingRunner {
            calls: RefCell::new(Vec::new()),
            health_active: true,
        };
        let snap = create_snapshot(&runner, PackageManager::Apt, &dir).unwrap();
        let path = dir.join(format!("{}.json", snap.snapshot_id));
        assert!(path.exists());
        let back: SnapshotRecord = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(back.packages.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_packages_uses_explicit_package_list() {
        let dir = std::env::temp_dir().join(format!("patch-explicit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let runner = RecordingRunner {
            calls: RefCell::new(Vec::new()),
            health_active: true,
        };
        let policy = PolicyBundle {
            version: 1,
            tenant_id: "t".into(),
            env: "prod".into(),
            allowed_actions: vec![proto::Action::ApplyPatch],
            allowed_services: vec![],
            allowed_files: vec![],
            allowed_patch_scopes: vec![],
            allowed_packages: vec![],
        };
        let pkgs = vec!["openssl".to_string(), "curl".to_string()];
        let report =
            apply_packages_with_rollback(&runner, &policy, PackageManager::Apt, &pkgs, &dir, &[])
                .unwrap();
        assert!(report.health_ok);
        assert!(!report.rolled_back);
        let calls = runner.calls.borrow();
        let install = calls
            .iter()
            .find(|(p, a)| p == "apt-get" && a.iter().any(|x| x == "install"))
            .expect("expected apt-get install");
        assert!(install.1.iter().any(|a| a == "openssl"));
        assert!(install.1.iter().any(|a| a == "curl"));
        assert!(install.1.iter().any(|a| a == "--only-upgrade"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// dpkg-query answers differ between the pre-apply snapshot and the
    /// post-apply re-inventory, simulating a real upgrade + new install.
    struct ChangingRunner {
        calls: RefCell<Vec<(String, Vec<String>)>>,
        dpkg_calls: std::cell::Cell<usize>,
    }

    impl CommandRunner for ChangingRunner {
        fn run(&self, program: &str, args: &[String]) -> Result<String, ActionError> {
            self.calls
                .borrow_mut()
                .push((program.to_string(), args.to_vec()));
            match program {
                "dpkg-query" => {
                    let n = self.dpkg_calls.get();
                    self.dpkg_calls.set(n + 1);
                    Ok(if n == 0 {
                        "nginx 1.0\nother 9.9\n".into()
                    } else {
                        "nginx 2.0\nother 9.9\ncurl 1.0\n".into()
                    })
                }
                "systemctl" => Ok("failed\n".into()),
                _ => Ok(String::new()),
            }
        }
    }

    #[test]
    fn rollback_only_touches_changed_packages() {
        let dir = std::env::temp_dir().join(format!("patch-diff-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let runner = ChangingRunner {
            calls: RefCell::new(Vec::new()),
            dpkg_calls: std::cell::Cell::new(0),
        };
        let policy = PolicyBundle {
            version: 1,
            tenant_id: "t".into(),
            env: "prod".into(),
            allowed_actions: vec![],
            allowed_services: vec![],
            allowed_files: vec![],
            allowed_patch_scopes: vec![],
            allowed_packages: vec![],
        };
        let pkgs = vec!["nginx".to_string(), "curl".to_string()];
        let report = apply_packages_with_rollback(
            &runner,
            &policy,
            PackageManager::Apt,
            &pkgs,
            &dir,
            &["must-fail.service".to_string()],
        )
        .unwrap();
        assert!(report.rolled_back);

        let calls = runner.calls.borrow();
        // Downgrade pin covers only the upgraded package at its old version.
        let restore = calls
            .iter()
            .find(|(p, a)| p == "apt-get" && a.iter().any(|x| x == "--allow-downgrades"))
            .expect("expected downgrade command");
        assert!(restore.1.iter().any(|a| a == "nginx=1.0"));
        assert!(!restore.1.iter().any(|a| a.contains("other=")));
        // The newly installed package is removed, not pinned.
        let remove = calls
            .iter()
            .find(|(p, a)| p == "apt-get" && a.iter().any(|x| x == "remove"))
            .expect("expected remove command");
        assert!(remove.1.iter().any(|a| a == "curl"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_packages_rejects_empty_and_unsafe() {
        let dir = std::env::temp_dir().join(format!("patch-explicit-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let runner = RecordingRunner {
            calls: RefCell::new(Vec::new()),
            health_active: true,
        };
        let policy = PolicyBundle {
            version: 1,
            tenant_id: "t".into(),
            env: "prod".into(),
            allowed_actions: vec![],
            allowed_services: vec![],
            allowed_files: vec![],
            allowed_patch_scopes: vec![],
            allowed_packages: vec![],
        };
        assert!(apply_packages_with_rollback(
            &runner,
            &policy,
            PackageManager::Apt,
            &[],
            &dir,
            &[],
        )
        .is_err());
        assert!(apply_packages_with_rollback(
            &runner,
            &policy,
            PackageManager::Apt,
            &["bad;rm".to_string()],
            &dir,
            &[],
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_packages_rechecks_policy_at_execution() {
        // Regression: policy rotated after acceptance — a package removed from
        // the allowlist must be refused before any command runs.
        let dir = std::env::temp_dir().join(format!("patch-rot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let runner = RecordingRunner {
            calls: RefCell::new(Vec::new()),
            health_active: true,
        };
        let policy = PolicyBundle {
            version: 2,
            tenant_id: "t".into(),
            env: "prod".into(),
            allowed_actions: vec![],
            allowed_services: vec![],
            allowed_files: vec![],
            allowed_patch_scopes: vec![],
            allowed_packages: vec!["openssl".to_string()],
        };
        let err = apply_packages_with_rollback(
            &runner,
            &policy,
            PackageManager::Apt,
            &["curl".to_string()],
            &dir,
            &[],
        )
        .unwrap_err();
        assert!(matches!(err, ActionError::PolicyDenied(_)), "{err}");
        assert!(runner.calls.borrow().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_with_rollback_rechecks_scope_at_execution() {
        let dir = std::env::temp_dir().join(format!("patch-scope-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let runner = RecordingRunner {
            calls: RefCell::new(Vec::new()),
            health_active: true,
        };
        let policy = PolicyBundle {
            version: 2,
            tenant_id: "t".into(),
            env: "prod".into(),
            allowed_actions: vec![],
            allowed_services: vec![],
            allowed_files: vec![],
            allowed_patch_scopes: vec![PatchScope::Security],
            allowed_packages: vec![],
        };
        let err = apply_with_rollback(
            &runner,
            &policy,
            PackageManager::Apt,
            PatchScope::All,
            &dir,
            &[],
        )
        .unwrap_err();
        assert!(matches!(err, ActionError::PolicyDenied(_)), "{err}");
        assert!(runner.calls.borrow().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apt_security_scope_uses_unattended_upgrade() {
        let cmds = plan(PackageManager::Apt, PatchScope::Security, None);
        assert_eq!(cmds[0].program, "unattended-upgrade");
    }

    #[test]
    fn load_snapshot_roundtrip_and_traversal() {
        let dir = std::env::temp_dir().join(format!("patch-load-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let runner = RecordingRunner {
            calls: RefCell::new(Vec::new()),
            health_active: true,
        };
        let snap = create_snapshot(&runner, PackageManager::Apt, &dir).unwrap();
        let back = load_snapshot(&dir, &snap.snapshot_id).unwrap();
        assert_eq!(back.snapshot_id, snap.snapshot_id);

        for bad in ["../x", "a/b", "with.dot", ""] {
            assert!(
                load_snapshot(&dir, bad).is_err(),
                "{bad} should be rejected"
            );
        }
        assert!(load_snapshot(&dir, "nonexistent-id").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
