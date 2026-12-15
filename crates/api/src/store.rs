use crate::jobs::{Job, JobError, JobState};
use proto::{Action, ActionParams, Envelope, Principal};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobRecord {
    pub id: String,
    pub tenant_id: String,
    pub agent_id: String,
    pub env: String,
    pub action: Action,
    pub params: ActionParams,
    pub requested_by: Principal,
    pub on_behalf_of: Option<String>,
    pub state: JobState,
    pub created_at: i64,
    pub updated_at: i64,
    pub console_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub envelope: Option<Envelope>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<crate::jobs::Transition>,
}

#[derive(Clone, Default)]
pub struct Store {
    inner: Arc<Mutex<BTreeMap<String, JobRecord>>>,
}

impl Store {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, record: JobRecord) {
        self.inner.lock().unwrap().insert(record.id.clone(), record);
    }

    pub fn get(&self, id: &str) -> Option<JobRecord> {
        self.inner.lock().unwrap().get(id).cloned()
    }

    pub fn list(&self) -> Vec<JobRecord> {
        self.inner.lock().unwrap().values().cloned().collect()
    }

    pub fn transition(
        &self,
        id: &str,
        to: JobState,
        at: i64,
        reason: Option<String>,
    ) -> Result<JobRecord, JobError> {
        let mut guard = self.inner.lock().unwrap();
        let rec = guard.get_mut(id).ok_or(JobError::IllegalTransition {
            from: JobState::Proposed,
            to,
        })?;
        let mut job = Job::from_record(rec);
        job.transition(to, at, reason)?;
        rec.state = job.state();
        rec.updated_at = job.updated_at();
        rec.history = job.history().to_vec();
        Ok(rec.clone())
    }

    pub fn set_envelope(&self, id: &str, envelope: Envelope) -> Option<JobRecord> {
        let mut guard = self.inner.lock().unwrap();
        let rec = guard.get_mut(id)?;
        rec.envelope = Some(envelope);
        Some(rec.clone())
    }
}

impl Job {
    pub fn from_record(rec: &JobRecord) -> Self {
        // Reconstruct minimal job for transition validation.
        let mut job = Job::new(rec.id.clone(), rec.action, rec.created_at);
        // Replay history states by setting internal state through transitions is not possible
        // because Job::new starts at Proposed; instead we trust stored state and only validate next step.
        // For simplicity, use a helper.
        job.restore(rec.state, rec.updated_at, rec.history.clone());
        job
    }
}
