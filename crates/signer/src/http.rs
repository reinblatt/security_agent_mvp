use crate::JobSigner;
use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use proto::{Envelope, JobBody};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

#[derive(Clone)]
pub struct SignerState {
    pub signer: Arc<JobSigner>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SignRequest {
    pub body: JobBody,
    #[serde(default)]
    pub approvals: Vec<proto::Approval>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
}

pub fn router(state: SignerState) -> Router {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/sign", post(sign))
        .with_state(state)
}

async fn sign(
    State(state): State<SignerState>,
    Json(req): Json<SignRequest>,
) -> Result<Json<Envelope>, (axum::http::StatusCode, Json<ErrorResponse>)> {
    state
        .signer
        .sign_with_approvals(&req.body, req.approvals)
        .map(Json)
        .map_err(|e| {
            (
                axum::http::StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: e.to_string(),
                }),
            )
        })
}
