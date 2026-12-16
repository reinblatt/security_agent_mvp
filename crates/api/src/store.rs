use crate::jobs::JobState;
use crate::rbac::{Grant, Permission};
use crate::service::{ApiError, JobRecord};
use async_trait::async_trait;
use proto::{Action, ActionParams, Approval, Envelope, JobBody, Principal, PrincipalKind};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgPool, PgPoolOptions, Row};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AuditEvent {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub at: i64,
    pub tenant_id: String,
    pub job_id: String,
    pub agent_id: String,
    pub action: Action,
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub requested_by: Principal,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on_behalf_of: Option<String>,
    pub approvers: Vec<String>,
}

impl AuditEvent {
    pub fn new(
        at: i64,
        record: &JobRecord,
        decision: impl Into<String>,
        reason: Option<String>,
        approvers: Vec<String>,
    ) -> Self {
        Self {
            id: None,
            at,
            tenant_id: record.tenant_id.clone(),
            job_id: record.id.clone(),
            agent_id: record.agent_id.clone(),
            action: record.action,
            decision: decision.into(),
            reason,
            requested_by: record.requested_by.clone(),
            on_behalf_of: record.on_behalf_of.clone(),
            approvers,
        }
    }
}

#[async_trait]
pub trait ApiStore: Send + Sync {
    async fn insert_job(&self, record: &JobRecord) -> Result<(), ApiError>;
    async fn get_job(&self, id: &str) -> Result<Option<JobRecord>, ApiError>;
    async fn list_jobs(&self) -> Result<Vec<JobRecord>, ApiError>;
    async fn update_job(&self, record: &JobRecord) -> Result<(), ApiError>;

    async fn insert_pending(&self, job_id: &str, body: &JobBody) -> Result<(), ApiError>;
    async fn get_pending(&self, job_id: &str) -> Result<Option<JobBody>, ApiError>;

    async fn insert_grant(&self, grant: &Grant) -> Result<(), ApiError>;
    async fn list_grants(&self) -> Result<Vec<Grant>, ApiError>;

    async fn insert_audit(&self, event: &AuditEvent) -> Result<(), ApiError>;
    async fn list_audit(&self, job_id: Option<&str>) -> Result<Vec<AuditEvent>, ApiError>;
}

#[derive(Default)]
pub struct MemoryStore {
    jobs: Mutex<BTreeMap<String, JobRecord>>,
    pending: Mutex<BTreeMap<String, JobBody>>,
    grants: Mutex<Vec<Grant>>,
    audit: Mutex<Vec<AuditEvent>>,
}

#[async_trait]
impl ApiStore for MemoryStore {
    async fn insert_job(&self, record: &JobRecord) -> Result<(), ApiError> {
        self.jobs
            .lock()
            .unwrap()
            .insert(record.id.clone(), record.clone());
        Ok(())
    }

    async fn get_job(&self, id: &str) -> Result<Option<JobRecord>, ApiError> {
        Ok(self.jobs.lock().unwrap().get(id).cloned())
    }

    async fn list_jobs(&self) -> Result<Vec<JobRecord>, ApiError> {
        Ok(self.jobs.lock().unwrap().values().cloned().collect())
    }

    async fn update_job(&self, record: &JobRecord) -> Result<(), ApiError> {
        self.insert_job(record).await
    }

    async fn insert_pending(&self, job_id: &str, body: &JobBody) -> Result<(), ApiError> {
        self.pending
            .lock()
            .unwrap()
            .insert(job_id.to_string(), body.clone());
        Ok(())
    }

    async fn get_pending(&self, job_id: &str) -> Result<Option<JobBody>, ApiError> {
        Ok(self.pending.lock().unwrap().get(job_id).cloned())
    }

    async fn insert_grant(&self, grant: &Grant) -> Result<(), ApiError> {
        let mut grants = self.grants.lock().unwrap();
        if !grants.contains(grant) {
            grants.push(grant.clone());
        }
        Ok(())
    }

    async fn list_grants(&self) -> Result<Vec<Grant>, ApiError> {
        Ok(self.grants.lock().unwrap().clone())
    }

    async fn insert_audit(&self, event: &AuditEvent) -> Result<(), ApiError> {
        let mut audit = self.audit.lock().unwrap();
        let mut event = event.clone();
        event.id = Some(audit.len() as i64 + 1);
        audit.push(event);
        Ok(())
    }

    async fn list_audit(&self, job_id: Option<&str>) -> Result<Vec<AuditEvent>, ApiError> {
        Ok(self
            .audit
            .lock()
            .unwrap()
            .iter()
            .filter(|e| job_id.is_none_or(|id| e.job_id == id))
            .cloned()
            .collect())
    }
}

pub struct PgStore {
    pool: PgPool,
}

impl PgStore {
    pub async fn connect(url: &str) -> Result<Self, ApiError> {
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect(url)
            .await
            .map_err(storage)?;
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(storage)?;
        Ok(Self { pool })
    }
}

#[async_trait]
impl ApiStore for PgStore {
    async fn insert_job(&self, record: &JobRecord) -> Result<(), ApiError> {
        let params = to_value(&record.params)?;
        let requested_by = to_value(&record.requested_by)?;
        let envelope = match &record.envelope {
            Some(envelope) => Some(to_value(envelope)?),
            None => None,
        };
        let approvals = to_value(&record.approvals)?;
        sqlx::query(
            "INSERT INTO jobs
             (id, tenant_id, agent_id, env, action, params, requested_by,
              on_behalf_of, state, created_at, updated_at, console_url,
              envelope, approvals)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
             ON CONFLICT (id) DO UPDATE SET
              tenant_id = EXCLUDED.tenant_id,
              agent_id = EXCLUDED.agent_id,
              env = EXCLUDED.env,
              action = EXCLUDED.action,
              params = EXCLUDED.params,
              requested_by = EXCLUDED.requested_by,
              on_behalf_of = EXCLUDED.on_behalf_of,
              state = EXCLUDED.state,
              created_at = EXCLUDED.created_at,
              updated_at = EXCLUDED.updated_at,
              console_url = EXCLUDED.console_url,
              envelope = EXCLUDED.envelope,
              approvals = EXCLUDED.approvals",
        )
        .bind(&record.id)
        .bind(&record.tenant_id)
        .bind(&record.agent_id)
        .bind(&record.env)
        .bind(record.action.as_str())
        .bind(params)
        .bind(requested_by)
        .bind(&record.on_behalf_of)
        .bind(record.state.as_str())
        .bind(record.created_at)
        .bind(record.updated_at)
        .bind(&record.console_url)
        .bind(envelope)
        .bind(approvals)
        .execute(&self.pool)
        .await
        .map_err(storage)?;
        Ok(())
    }

    async fn get_job(&self, id: &str) -> Result<Option<JobRecord>, ApiError> {
        let row = sqlx::query(
            "SELECT id, tenant_id, agent_id, env, action, params, requested_by,
                    on_behalf_of, state, created_at, updated_at, console_url,
                    envelope, approvals
             FROM jobs WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(storage)?;
        row.map(row_to_job).transpose()
    }

    async fn list_jobs(&self) -> Result<Vec<JobRecord>, ApiError> {
        let rows = sqlx::query(
            "SELECT id, tenant_id, agent_id, env, action, params, requested_by,
                    on_behalf_of, state, created_at, updated_at, console_url,
                    envelope, approvals
             FROM jobs ORDER BY created_at, id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(storage)?;
        rows.into_iter().map(row_to_job).collect()
    }

    async fn update_job(&self, record: &JobRecord) -> Result<(), ApiError> {
        self.insert_job(record).await
    }

    async fn insert_pending(&self, job_id: &str, body: &JobBody) -> Result<(), ApiError> {
        let body = to_value(body)?;
        let now = now_secs();
        sqlx::query(
            "INSERT INTO pending_approvals (job_id, body, created_at)
             VALUES ($1, $2, $3)
             ON CONFLICT (job_id) DO UPDATE SET body = EXCLUDED.body,
                                               created_at = EXCLUDED.created_at",
        )
        .bind(job_id)
        .bind(body)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(storage)?;
        Ok(())
    }

    async fn get_pending(&self, job_id: &str) -> Result<Option<JobBody>, ApiError> {
        let row = sqlx::query("SELECT body FROM pending_approvals WHERE job_id = $1")
            .bind(job_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(storage)?;
        match row {
            Some(row) => {
                let value: Value = row.try_get("body").map_err(storage)?;
                Ok(Some(from_value(value)?))
            }
            None => Ok(None),
        }
    }

    async fn insert_grant(&self, grant: &Grant) -> Result<(), ApiError> {
        let permission = to_value(&grant.permission)?;
        sqlx::query(
            "INSERT INTO rbac_grants (principal_kind, principal_id, permission)
             VALUES ($1, $2, $3)
             ON CONFLICT (principal_kind, principal_id, permission) DO NOTHING",
        )
        .bind(grant.principal.kind.as_str())
        .bind(&grant.principal.id)
        .bind(permission)
        .execute(&self.pool)
        .await
        .map_err(storage)?;
        Ok(())
    }

    async fn list_grants(&self) -> Result<Vec<Grant>, ApiError> {
        let rows = sqlx::query(
            "SELECT principal_kind, principal_id, permission FROM rbac_grants ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(storage)?;
        rows.into_iter().map(row_to_grant).collect()
    }

    async fn insert_audit(&self, event: &AuditEvent) -> Result<(), ApiError> {
        let requested_by = to_value(&event.requested_by)?;
        let approvers = to_value(&event.approvers)?;
        sqlx::query(
            "INSERT INTO audit_events
             (at, tenant_id, job_id, agent_id, action, decision, reason,
              requested_by, on_behalf_of, approvers)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(event.at)
        .bind(&event.tenant_id)
        .bind(&event.job_id)
        .bind(&event.agent_id)
        .bind(event.action.as_str())
        .bind(&event.decision)
        .bind(&event.reason)
        .bind(requested_by)
        .bind(&event.on_behalf_of)
        .bind(approvers)
        .execute(&self.pool)
        .await
        .map_err(storage)?;
        Ok(())
    }

    async fn list_audit(&self, job_id: Option<&str>) -> Result<Vec<AuditEvent>, ApiError> {
        let rows = match job_id {
            Some(id) => {
                sqlx::query(
                    "SELECT id, at, tenant_id, job_id, agent_id, action, decision,
                            reason, requested_by, on_behalf_of, approvers
                     FROM audit_events WHERE job_id = $1 ORDER BY id",
                )
                .bind(id)
                .fetch_all(&self.pool)
                .await
                .map_err(storage)?
            }
            None => {
                sqlx::query(
                    "SELECT id, at, tenant_id, job_id, agent_id, action, decision,
                            reason, requested_by, on_behalf_of, approvers
                     FROM audit_events ORDER BY id",
                )
                .fetch_all(&self.pool)
                .await
                .map_err(storage)?
            }
        };
        rows.into_iter().map(row_to_audit).collect()
    }
}

fn row_to_job(row: sqlx::postgres::PgRow) -> Result<JobRecord, ApiError> {
    let action_name: String = row.try_get("action").map_err(storage)?;
    let action = Action::from_name(&action_name)
        .ok_or_else(|| ApiError::Storage(format!("unknown action in db: {action_name}")))?;
    let state_name: String = row.try_get("state").map_err(storage)?;
    let state = JobState::from_str(&state_name)
        .ok_or_else(|| ApiError::Storage(format!("unknown job state in db: {state_name}")))?;
    let params: Value = row.try_get("params").map_err(storage)?;
    let requested_by: Value = row.try_get("requested_by").map_err(storage)?;
    let envelope: Option<Value> = row.try_get("envelope").map_err(storage)?;
    let approvals: Value = row.try_get("approvals").map_err(storage)?;
    Ok(JobRecord {
        id: row.try_get("id").map_err(storage)?,
        tenant_id: row.try_get("tenant_id").map_err(storage)?,
        agent_id: row.try_get("agent_id").map_err(storage)?,
        env: row.try_get("env").map_err(storage)?,
        action,
        params: from_value(params)?,
        requested_by: from_value(requested_by)?,
        on_behalf_of: row.try_get("on_behalf_of").map_err(storage)?,
        state,
        created_at: row.try_get("created_at").map_err(storage)?,
        updated_at: row.try_get("updated_at").map_err(storage)?,
        console_url: row.try_get("console_url").map_err(storage)?,
        envelope: envelope.map(from_value).transpose()?,
        approvals: from_value(approvals)?,
    })
}

fn row_to_grant(row: sqlx::postgres::PgRow) -> Result<Grant, ApiError> {
    let kind: String = row.try_get("principal_kind").map_err(storage)?;
    let kind = match kind.as_str() {
        "human" => PrincipalKind::Human,
        "ai_agent" => PrincipalKind::AiAgent,
        "system" => PrincipalKind::System,
        other => {
            return Err(ApiError::Storage(format!(
                "unknown principal kind in db: {other}"
            )))
        }
    };
    let permission: Value = row.try_get("permission").map_err(storage)?;
    Ok(Grant {
        principal: Principal {
            kind,
            id: row.try_get("principal_id").map_err(storage)?,
        },
        permission: from_value(permission)?,
    })
}

fn row_to_audit(row: sqlx::postgres::PgRow) -> Result<AuditEvent, ApiError> {
    let action_name: String = row.try_get("action").map_err(storage)?;
    let action = Action::from_name(&action_name)
        .ok_or_else(|| ApiError::Storage(format!("unknown action in db: {action_name}")))?;
    let requested_by: Value = row.try_get("requested_by").map_err(storage)?;
    let approvers: Value = row.try_get("approvers").map_err(storage)?;
    Ok(AuditEvent {
        id: Some(row.try_get("id").map_err(storage)?),
        at: row.try_get("at").map_err(storage)?,
        tenant_id: row.try_get("tenant_id").map_err(storage)?,
        job_id: row.try_get("job_id").map_err(storage)?,
        agent_id: row.try_get("agent_id").map_err(storage)?,
        action,
        decision: row.try_get("decision").map_err(storage)?,
        reason: row.try_get("reason").map_err(storage)?,
        requested_by: from_value(requested_by)?,
        on_behalf_of: row.try_get("on_behalf_of").map_err(storage)?,
        approvers: from_value(approvers)?,
    })
}

fn to_value<T: Serialize>(value: &T) -> Result<Value, ApiError> {
    serde_json::to_value(value).map_err(|e| ApiError::Storage(e.to_string()))
}

fn from_value<T: serde::de::DeserializeOwned>(value: Value) -> Result<T, ApiError> {
    serde_json::from_value(value).map_err(|e| ApiError::Storage(e.to_string()))
}

fn storage<E: std::fmt::Display>(error: E) -> ApiError {
    ApiError::Storage(error.to_string())
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[allow(dead_code)]
fn _assert_types() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<MemoryStore>();
    assert_send_sync::<PgStore>();
    let _ = std::marker::PhantomData::<(ActionParams, Approval, Envelope, JobBody, Permission)>;
}
