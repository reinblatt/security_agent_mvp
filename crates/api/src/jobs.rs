//! Job lifecycle state machine (§9.5).
//!
//! `proposed → awaiting_approval → approved → dispatched → running →
//! {succeeded | failed | rolled_back | refused | expired}`.
//!
//! Read-only actions skip straight from `proposed` to `approved`; mutating
//! actions can only reach `approved` after passing through `awaiting_approval`.
//! The state machine itself enforces that a mutating job can never be approved
//! on the control plane without an approval step, independent of RBAC (§12.1).

use proto::Action;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Proposed,
    AwaitingApproval,
    Approved,
    Dispatched,
    Running,
    Succeeded,
    Failed,
    RolledBack,
    Refused,
    Expired,
}

impl JobState {
    pub fn as_str(self) -> &'static str {
        match self {
            JobState::Proposed => "proposed",
            JobState::AwaitingApproval => "awaiting_approval",
            JobState::Approved => "approved",
            JobState::Dispatched => "dispatched",
            JobState::Running => "running",
            JobState::Succeeded => "succeeded",
            JobState::Failed => "failed",
            JobState::RolledBack => "rolled_back",
            JobState::Refused => "refused",
            JobState::Expired => "expired",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "proposed" => Some(JobState::Proposed),
            "awaiting_approval" => Some(JobState::AwaitingApproval),
            "approved" => Some(JobState::Approved),
            "dispatched" => Some(JobState::Dispatched),
            "running" => Some(JobState::Running),
            "succeeded" => Some(JobState::Succeeded),
            "failed" => Some(JobState::Failed),
            "rolled_back" => Some(JobState::RolledBack),
            "refused" => Some(JobState::Refused),
            "expired" => Some(JobState::Expired),
            _ => None,
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            JobState::Succeeded
                | JobState::Failed
                | JobState::RolledBack
                | JobState::Refused
                | JobState::Expired
        )
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum JobError {
    #[error("illegal transition {} -> {}", from.as_str(), to.as_str())]
    IllegalTransition { from: JobState, to: JobState },
    #[error("job is already terminal ({})", .0.as_str())]
    Terminal(JobState),
}

fn transition_allowed(from: JobState, to: JobState, mutating: bool) -> bool {
    use JobState::*;
    match (from, to) {
        (Proposed, AwaitingApproval) => mutating,
        (Proposed, Approved) => !mutating,
        (Proposed, Refused | Expired) => true,
        (AwaitingApproval, Approved | Refused | Expired) => true,
        (Approved, Dispatched | Refused | Expired) => true,
        (Dispatched, Running | Failed | Expired) => true,
        (Running, Succeeded | Failed | RolledBack) => true,
        _ => false,
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Transition {
    pub from: JobState,
    pub to: JobState,
    pub at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Job {
    id: String,
    action: Action,
    mutating: bool,
    state: JobState,
    created_at: i64,
    updated_at: i64,
    history: Vec<Transition>,
}

impl Job {
    pub fn new(id: impl Into<String>, action: Action, at: i64) -> Self {
        Self {
            id: id.into(),
            action,
            mutating: action.is_mutating(),
            state: JobState::Proposed,
            created_at: at,
            updated_at: at,
            history: Vec::new(),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn restore(&mut self, state: JobState, updated_at: i64, history: Vec<Transition>) {
        self.state = state;
        self.updated_at = updated_at;
        self.history = history;
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn action(&self) -> Action {
        self.action
    }

    pub fn is_mutating(&self) -> bool {
        self.mutating
    }

    pub fn state(&self) -> JobState {
        self.state
    }

    pub fn created_at(&self) -> i64 {
        self.created_at
    }

    pub fn updated_at(&self) -> i64 {
        self.updated_at
    }

    pub fn history(&self) -> &[Transition] {
        &self.history
    }

    /// Move to `to`, recording the transition. Rejects illegal or post-terminal
    /// moves.
    pub fn transition(
        &mut self,
        to: JobState,
        at: i64,
        reason: Option<String>,
    ) -> Result<(), JobError> {
        if self.state.is_terminal() {
            return Err(JobError::Terminal(self.state));
        }
        if !transition_allowed(self.state, to, self.mutating) {
            return Err(JobError::IllegalTransition {
                from: self.state,
                to,
            });
        }
        self.history.push(Transition {
            from: self.state,
            to,
            at,
            reason,
        });
        self.state = to;
        self.updated_at = at;
        Ok(())
    }

    /// Read-only jobs skip straight to `approved`; mutating jobs must pass the
    /// approval gate.
    pub fn pass_policy_gate(&mut self, at: i64) -> Result<(), JobError> {
        let to = if self.mutating {
            JobState::AwaitingApproval
        } else {
            JobState::Approved
        };
        self.transition(to, at, None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_skips_approval() {
        let mut job = Job::new("j1", Action::DiagnoseHost, 10);
        job.pass_policy_gate(11).unwrap();
        assert_eq!(job.state(), JobState::Approved);
        job.transition(JobState::Dispatched, 12, None).unwrap();
        job.transition(JobState::Running, 13, None).unwrap();
        job.transition(JobState::Succeeded, 14, None).unwrap();
        assert!(job.state().is_terminal());
        assert_eq!(job.history().len(), 4);
    }

    #[test]
    fn mutating_cannot_skip_approval() {
        let mut job = Job::new("j2", Action::PatchHost, 10);
        job.pass_policy_gate(11).unwrap();
        assert_eq!(job.state(), JobState::AwaitingApproval);
        assert_eq!(
            job.transition(JobState::Dispatched, 12, None),
            Err(JobError::IllegalTransition {
                from: JobState::AwaitingApproval,
                to: JobState::Dispatched
            })
        );
        job.transition(JobState::Approved, 13, None).unwrap();
        job.transition(JobState::Dispatched, 14, None).unwrap();
    }

    #[test]
    fn read_only_cannot_await_approval() {
        let mut job = Job::new("j3", Action::Inventory, 10);
        assert_eq!(
            job.transition(JobState::AwaitingApproval, 11, None),
            Err(JobError::IllegalTransition {
                from: JobState::Proposed,
                to: JobState::AwaitingApproval
            })
        );
    }

    #[test]
    fn terminal_jobs_are_frozen() {
        let mut job = Job::new("j4", Action::DiagnoseHost, 10);
        job.transition(JobState::Refused, 11, Some("policy_denied".into()))
            .unwrap();
        assert_eq!(
            job.transition(JobState::Approved, 12, None),
            Err(JobError::Terminal(JobState::Refused))
        );
    }

    #[test]
    fn rollback_is_a_terminal_outcome() {
        let mut job = Job::new("j5", Action::PatchHost, 10);
        job.pass_policy_gate(11).unwrap();
        job.transition(JobState::Approved, 12, None).unwrap();
        job.transition(JobState::Dispatched, 13, None).unwrap();
        job.transition(JobState::Running, 14, None).unwrap();
        job.transition(JobState::RolledBack, 15, None).unwrap();
        assert!(job.state().is_terminal());
    }
}
