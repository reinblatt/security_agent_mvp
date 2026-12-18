//! Role-based access control (§12.1).
//!
//! Permissions are scoped per tool and per environment. Two invariants are
//! enforced here independently of the agent:
//!
//! * **AI agents can never hold `jobs.approve`** — such a grant is rejected and
//!   authorization fails even if a grant were somehow present.
//! * Approval is a human action; `System` principals are likewise not approvers.

use proto::{Action, Principal, PrincipalKind};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    /// `jobs.propose:<action>`.
    Propose(Action),
    /// `jobs.approve:<action>:<env>`; `env == "*"` grants all environments.
    Approve {
        action: Action,
        env: String,
    },
    AgentsReset,
    TokensCreate,
    PolicyEdit,
    /// `vuln_data.edit`: ingest/replace the NVD seed or patch catalog (§12.3).
    VulnDataEdit,
    AuditRead,
}

impl Permission {
    pub fn approve(action: Action, env: impl Into<String>) -> Self {
        Permission::Approve {
            action,
            env: env.into(),
        }
    }

    pub fn approve_all_envs(action: Action) -> Self {
        Permission::Approve {
            action,
            env: "*".into(),
        }
    }

    pub fn is_approval(&self) -> bool {
        matches!(self, Permission::Approve { .. })
    }

    /// Whether `self` (a held permission) satisfies `requested`.
    pub fn satisfies(&self, requested: &Permission) -> bool {
        match (self, requested) {
            (
                Permission::Approve { action: a, env: e },
                Permission::Approve {
                    action: ra,
                    env: re,
                },
            ) => a == ra && (e == "*" || e == re),
            (held, wanted) => held == wanted,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RbacError {
    #[error("ai/system principals can never hold approval permissions")]
    NonHumanApprover,
    #[error("permission denied")]
    Denied,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub principal: Principal,
    pub permission: Permission,
}

#[derive(Clone, Default)]
pub struct Rbac {
    grants: Vec<Grant>,
}

impl Rbac {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_grants(grants: impl IntoIterator<Item = Grant>) -> Result<Self, RbacError> {
        let mut rbac = Self::new();
        for grant in grants {
            rbac.grant(grant.principal, grant.permission)?;
        }
        Ok(rbac)
    }

    /// Add a grant. Approval permissions are refused for non-human principals.
    pub fn grant(&mut self, principal: Principal, permission: Permission) -> Result<(), RbacError> {
        if permission.is_approval() && principal.kind != PrincipalKind::Human {
            return Err(RbacError::NonHumanApprover);
        }
        self.grants.push(Grant {
            principal,
            permission,
        });
        Ok(())
    }

    pub fn authorize(
        &self,
        principal: &Principal,
        requested: &Permission,
    ) -> Result<(), RbacError> {
        // Defense in depth: even a misconfigured store cannot let an AI approve.
        if requested.is_approval() && principal.kind != PrincipalKind::Human {
            return Err(RbacError::Denied);
        }
        let allowed = self
            .grants
            .iter()
            .any(|g| &g.principal == principal && g.permission.satisfies(requested));
        if allowed {
            Ok(())
        } else {
            Err(RbacError::Denied)
        }
    }

    pub fn can(&self, principal: &Principal, requested: &Permission) -> bool {
        self.authorize(principal, requested).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ai() -> Principal {
        Principal {
            kind: PrincipalKind::AiAgent,
            id: "ai-1".into(),
        }
    }

    fn human(id: &str) -> Principal {
        Principal {
            kind: PrincipalKind::Human,
            id: id.into(),
        }
    }

    #[test]
    fn ai_cannot_be_granted_approval() {
        let mut rbac = Rbac::new();
        let err = rbac
            .grant(ai(), Permission::approve(Action::PatchHost, "prod"))
            .unwrap_err();
        assert_eq!(err, RbacError::NonHumanApprover);
    }

    #[test]
    fn ai_can_propose_within_scope() {
        let mut rbac = Rbac::new();
        rbac.grant(ai(), Permission::Propose(Action::DiagnoseHost))
            .unwrap();
        assert!(rbac.can(&ai(), &Permission::Propose(Action::DiagnoseHost)));
        assert!(!rbac.can(&ai(), &Permission::Propose(Action::PatchHost)));
    }

    #[test]
    fn approval_is_env_scoped() {
        let mut rbac = Rbac::new();
        let alice = human("alice@tenant");
        rbac.grant(
            alice.clone(),
            Permission::approve(Action::PatchHost, "prod"),
        )
        .unwrap();
        assert!(rbac.can(&alice, &Permission::approve(Action::PatchHost, "prod")));
        assert!(!rbac.can(&alice, &Permission::approve(Action::PatchHost, "staging")));
        assert!(!rbac.can(&alice, &Permission::approve(Action::RestartService, "prod")));
    }

    #[test]
    fn wildcard_env_grants_all() {
        let mut rbac = Rbac::new();
        let alice = human("alice@tenant");
        rbac.grant(
            alice.clone(),
            Permission::approve_all_envs(Action::RestartService),
        )
        .unwrap();
        assert!(rbac.can(&alice, &Permission::approve(Action::RestartService, "prod")));
        assert!(rbac.can(
            &alice,
            &Permission::approve(Action::RestartService, "staging")
        ));
    }

    #[test]
    fn ai_authorization_fails_even_if_grant_slips_through() {
        let mut rbac = Rbac::new();
        rbac.grants.push(Grant {
            principal: ai(),
            permission: Permission::approve(Action::PatchHost, "prod"),
        });
        assert_eq!(
            rbac.authorize(&ai(), &Permission::approve(Action::PatchHost, "prod")),
            Err(RbacError::Denied)
        );
    }

    #[test]
    fn unprivileged_principal_is_denied() {
        let rbac = Rbac::new();
        assert_eq!(
            rbac.authorize(&human("bob@tenant"), &Permission::AgentsReset),
            Err(RbacError::Denied)
        );
    }
}
