//! `restart_service`: restart a policy-allowlisted systemd service via argv
//! (never a shell), then verify it came back up.

use crate::ActionError;
use serde::Serialize;
use trust::PolicyBundle;

#[derive(Debug, Serialize)]
pub struct RestartResult {
    pub service: String,
    pub restarted: bool,
    pub active: bool,
    pub detail: String,
}

/// Restart `name` if the policy allowlists it and the name is a safe token.
pub fn restart_service(policy: &PolicyBundle, name: &str) -> Result<RestartResult, ActionError> {
    if !crate::safe_argument(name) || name.contains('/') {
        return Err(ActionError::UnsafeToken(name.to_string()));
    }
    if !policy.service_allowed(name) {
        return Err(ActionError::ServiceDenied(name.to_string()));
    }

    let status = std::process::Command::new("systemctl")
        .args(["restart", name])
        .status()
        .map_err(|e| ActionError::Command {
            program: "systemctl".into(),
            message: e.to_string(),
        })?;
    if !status.success() {
        return Err(ActionError::Command {
            program: "systemctl".into(),
            message: format!("restart exited with {status}"),
        });
    }

    let active_out = std::process::Command::new("systemctl")
        .args(["is-active", name])
        .output()
        .map_err(|e| ActionError::Command {
            program: "systemctl".into(),
            message: e.to_string(),
        })?;
    let detail = String::from_utf8_lossy(&active_out.stdout)
        .trim()
        .to_string();
    Ok(RestartResult {
        service: name.to_string(),
        restarted: true,
        active: detail == "active",
        detail,
    })
}
