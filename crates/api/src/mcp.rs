//! MCP-style typed tool registry (§12.2).
//!
//! Tools expose JSON Schemas and map to a closed `Action`. Mutating tools return
//! `awaiting_approval` and never block on approval; read-only tools move straight
//! to `approved`. This module is pure: it validates and shapes requests, and
//! leaves persistence, signing and dispatch to the caller.

use crate::jobs::JobState;
use proto::{Action, ActionParams};
use serde::Serialize;
use serde_json::{json, Value};
use thiserror::Error;

#[derive(Clone, Debug, Serialize)]
pub struct ToolSpec {
    pub name: &'static str,
    pub action: Action,
    pub mutating: bool,
    pub description: &'static str,
    pub input_schema: Value,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum McpError {
    #[error("unknown tool {0}")]
    UnknownTool(String),
    #[error("invalid params for tool {0}: {1}")]
    InvalidParams(String, String),
}

#[derive(Clone, Debug)]
pub struct ToolRequest {
    pub tool: String,
    pub action: Action,
    pub params: ActionParams,
    pub mutating: bool,
    /// State a newly proposed job moves to once policy allows it.
    pub state_after_policy: JobState,
}

fn object(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    })
}

fn schema(
    name: &'static str,
    properties: Value,
    required: &[&str],
    description: &'static str,
) -> ToolSpec {
    let action = match name {
        "diagnose_host" => Action::DiagnoseHost,
        "fetch_file" => Action::FetchFile,
        "inventory" => Action::Inventory,
        "vuln_assess" => Action::VulnAssess,
        "patch_host" => Action::PatchHost,
        "apply_patch" => Action::ApplyPatch,
        "rollback_patch" => Action::RollbackPatch,
        "restart_service" => Action::RestartService,
        "deploy_upatch" => Action::DeployUpatch,
        other => unreachable!("unregistered tool name {other}"),
    };
    ToolSpec {
        name,
        action,
        mutating: action.is_mutating(),
        description,
        input_schema: object(properties, required),
    }
}

/// The v1 tool set (§10).
pub fn tools() -> Vec<ToolSpec> {
    vec![
        schema(
            "diagnose_host",
            json!({ "symptom": { "type": ["string", "null"] } }),
            &[],
            "Collect a structured diagnostic bundle",
        ),
        schema(
            "fetch_file",
            json!({ "path": { "type": "string" } }),
            &["path"],
            "Read an allowlisted file (1 MiB cap)",
        ),
        schema(
            "inventory",
            json!({}),
            &[],
            "Collect packages, OS, kernel, ports, users, services",
        ),
        schema(
            "vuln_assess",
            json!({}),
            &[],
            "Return package inventory for server-side CVE matching",
        ),
        schema(
            "patch_host",
            json!({
                "scope": { "type": "string", "enum": ["security", "all"] },
                "window": { "type": ["integer", "null"] }
            }),
            &["scope"],
            "Patch the host with automatic rollback",
        ),
        schema(
            "apply_patch",
            json!({
                "cve_id": { "type": "string" },
                "packages": { "type": "array", "items": { "type": "string" }, "minItems": 1 }
            }),
            &["cve_id", "packages"],
            "Apply a specific CVE fix",
        ),
        schema(
            "rollback_patch",
            json!({ "snapshot_id": { "type": "string" } }),
            &["snapshot_id"],
            "Roll back to an agent-owned snapshot",
        ),
        schema(
            "restart_service",
            json!({ "name": { "type": "string" } }),
            &["name"],
            "Restart an allowlisted service",
        ),
        schema(
            "deploy_upatch",
            json!({ "manifest": { "type": "string" } }),
            &["manifest"],
            "Deploy a module-signer-signed hot patch manifest",
        ),
    ]
}

pub fn find(name: &str) -> Option<ToolSpec> {
    tools().into_iter().find(|t| t.name == name)
}

/// Validate tool params and shape the resulting job request.
pub fn prepare(name: &str, params: Value) -> Result<ToolRequest, McpError> {
    let spec = find(name).ok_or_else(|| McpError::UnknownTool(name.to_string()))?;
    let params = ActionParams::from_value(spec.action, params)
        .map_err(|e| McpError::InvalidParams(name.to_string(), e.to_string()))?;
    let state_after_policy = if spec.mutating {
        JobState::AwaitingApproval
    } else {
        JobState::Approved
    };
    Ok(ToolRequest {
        tool: name.to_string(),
        action: spec.action,
        params,
        mutating: spec.mutating,
        state_after_policy,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proto::Action;

    #[test]
    fn registry_covers_every_action_exactly_once() {
        let tools = tools();
        assert_eq!(tools.len(), 9);
        let mut actions: Vec<&str> = tools.iter().map(|t| t.action.as_str()).collect();
        actions.sort_unstable();
        actions.dedup();
        assert_eq!(actions.len(), 9);
        for tool in &tools {
            assert_eq!(
                tool.mutating,
                tool.action.is_mutating(),
                "{} mutating flag mismatch",
                tool.name
            );
        }
    }

    #[test]
    fn read_only_prepares_approved() {
        let req = prepare("inventory", json!({})).unwrap();
        assert_eq!(req.action, Action::Inventory);
        assert!(!req.mutating);
        assert_eq!(req.state_after_policy, JobState::Approved);
    }

    #[test]
    fn mutating_prepares_awaiting_approval() {
        let req = prepare("restart_service", json!({ "name": "nginx" })).unwrap();
        assert_eq!(req.action, Action::RestartService);
        assert!(req.mutating);
        assert_eq!(req.state_after_policy, JobState::AwaitingApproval);
    }

    #[test]
    fn rejects_unknown_tool_and_bad_params() {
        assert!(matches!(
            prepare("rm_rf", json!({})),
            Err(McpError::UnknownTool(_))
        ));
        // Missing required field.
        assert!(matches!(
            prepare("fetch_file", json!({})),
            Err(McpError::InvalidParams(_, _))
        ));
        // Unknown/extra field is rejected by deny_unknown_fields.
        assert!(matches!(
            prepare(
                "fetch_file",
                json!({ "path": "/etc/os-release", "extra": 1 })
            ),
            Err(McpError::InvalidParams(_, _))
        ));
    }

    #[test]
    fn patch_host_requires_valid_scope() {
        let ok = prepare("patch_host", json!({ "scope": "security" })).unwrap();
        assert_eq!(ok.action, Action::PatchHost);
        assert!(matches!(
            prepare("patch_host", json!({ "scope": "everything" })),
            Err(McpError::InvalidParams(_, _))
        ));
    }
}
