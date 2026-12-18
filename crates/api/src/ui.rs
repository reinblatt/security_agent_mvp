//! Operator read UI (§12): server-rendered HTML, **no JavaScript**.
//!
//! These pages are the daily-driver control plane surface: job inventory,
//! audit trail, and vuln-data status. The approval ceremony stays on the
//! strict-CSP static console (`/console`, `/jobs/{id}`); every mutating action
//! deep-links there. Pages render escaped text only and send
//! `script-src 'none'`, so there is no client-side attack surface at all.
//!
//! Auth reuses the API's `authenticated_context` (Bearer/API-key/OIDC or the
//! lab principal header). For browser navigation — which cannot set headers —
//! `lab_auth` mode additionally accepts `?principal=<json>&tenant_id=<t>`
//! query params; production deployments get identity from the authenticating
//! proxy exactly like the JSON API.

use crate::http::{browser_context, ApiState, HttpError};
use crate::jobs::JobState;
use crate::service::JobRecord;
use crate::store::AuditEvent;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse};
use std::collections::BTreeMap;

/// CSP for operator pages: no scripts, no inline anything, same-origin CSS.
const UI_CSP: &str = "default-src 'none'; style-src 'self'; img-src 'none'; font-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";

const UI_CSS: &str = r#"
body { font-family: ui-monospace, Consolas, monospace; margin: 2rem; color: #ddd; background: #16181d; }
a { color: #7ab8ff; }
h1 { font-size: 1.3rem; } h2 { font-size: 1.05rem; margin-top: 1.5rem; }
nav a { margin-right: 1rem; }
table { border-collapse: collapse; width: 100%; margin-top: .5rem; }
th, td { border: 1px solid #333; padding: .3rem .6rem; text-align: left; font-size: .85rem; }
th { background: #1f232b; }
.card { border: 1px solid #333; border-radius: 6px; padding: .8rem 1rem; margin: .6rem 0; max-width: 60rem; }
.muted { color: #888; } .warn { color: #e0b341; } .bad { color: #ff7b72; } .ok { color: #7ee787; }
pre { background: #0d0f12; padding: .8rem; overflow-x: auto; border-radius: 4px; }
code { background: #0d0f12; padding: .1rem .3rem; }
ul { list-style: none; padding-left: 0; }
"#;

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn page(title: &str, tenant: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"/>\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"/>\
         <title>{} — Safe Endpoint</title><link rel=\"stylesheet\" href=\"/ui/app.css\"/></head>\
         <body><nav><a href=\"/ui\">dashboard</a><a href=\"/ui/jobs\">jobs</a>\
         <a href=\"/ui/audit\">audit</a><span class=\"muted\">tenant: {}</span></nav>\
         {}</body></html>",
        esc(title),
        esc(tenant),
        body
    )
}

fn html_response(html: String) -> axum::response::Response {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CONTENT_SECURITY_POLICY, UI_CSP),
        ],
        Html(html),
    )
        .into_response()
}

fn unauthorized_page() -> axum::response::Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        Html("<h1>401 — authenticated principal required</h1>".to_string()),
    )
        .into_response()
}

fn jobs_path(tenant: &str) -> String {
    format!("/ui/jobs?tenant_id={}", esc(tenant))
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

pub async fn ui_index(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Result<axum::response::Response, HttpError> {
    let (_principal, tenant) = match browser_context(&headers, &state, &params) {
        Ok(ctx) => ctx,
        Err(HttpError::Unauthorized) => return Ok(unauthorized_page()),
        Err(e) => return Err(e),
    };
    let jobs = state.service.list_jobs(&tenant).await?;
    let (seed, catalog) = state.service.vuln_status();
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for j in &jobs {
        *counts.entry(j.state.as_str()).or_default() += 1;
    }
    let mut rows = String::new();
    for (state_name, n) in &counts {
        rows.push_str(&format!("<li>{} — {}</li>", esc(state_name), n));
    }
    if rows.is_empty() {
        rows = "<li class=\"muted\">no jobs</li>".into();
    }
    let vuln = match (seed, catalog) {
        (Some(s), Some(c)) => format!("seed v{s}, catalog v{c}"),
        (s, c) => format!(
            "incomplete — seed {}, catalog {}",
            s.map(|v| format!("v{v}")).unwrap_or("not loaded".into()),
            c.map(|v| format!("v{v}")).unwrap_or("not loaded".into())
        ),
    };
    let body = format!(
        "<h1>Dashboard</h1>\
         <div class=\"card\"><h2>Policy</h2>\
         <p>policy v{} · trust v{}</p></div>\
         <div class=\"card\"><h2>Vulnerability data</h2><p>{}</p></div>\
         <div class=\"card\"><h2>Jobs</h2><ul>{}</ul>\
         <p><a href=\"{}\">all jobs</a> · <a href=\"/ui/audit?tenant_id={}\">audit trail</a></p></div>",
        esc(&state.service.policy_version.to_string()),
        esc(&state.service.trust_version.to_string()),
        esc(&vuln),
        rows,
        jobs_path(&tenant),
        esc(&tenant),
    );
    Ok(html_response(page("Dashboard", &tenant, &body)))
}

pub async fn ui_jobs(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Result<axum::response::Response, HttpError> {
    let (_principal, tenant) = match browser_context(&headers, &state, &params) {
        Ok(ctx) => ctx,
        Err(HttpError::Unauthorized) => return Ok(unauthorized_page()),
        Err(e) => return Err(e),
    };
    let jobs = state.service.list_jobs(&tenant).await?;
    let mut rows = String::new();
    for j in &jobs {
        rows.push_str(&job_row(j, &tenant));
    }
    if rows.is_empty() {
        rows = "<tr><td colspan=\"7\" class=\"muted\">no jobs</td></tr>".into();
    }
    let body = format!(
        "<h1>Jobs</h1><table><tr><th>id</th><th>action</th><th>agent</th><th>env</th>\
         <th>state</th><th>requested by</th><th>updated</th></tr>{}</table>",
        rows
    );
    Ok(html_response(page("Jobs", &tenant, &body)))
}

fn job_row(j: &JobRecord, tenant: &str) -> String {
    let state_class = match j.state {
        JobState::Failed | JobState::Refused => "bad",
        JobState::Succeeded => "ok",
        JobState::AwaitingApproval => "warn",
        _ => "",
    };
    format!(
        "<tr><td><a href=\"/ui/jobs/{}?tenant_id={}\">{}</a></td><td>{}</td>\
         <td>{}</td><td>{}</td><td class=\"{}\">{}</td><td>{}</td><td>{}</td></tr>",
        esc(&j.id),
        esc(tenant),
        esc(&j.id[..j.id.len().min(12)]),
        esc(j.action.as_str()),
        esc(&j.agent_id),
        esc(&j.env),
        state_class,
        esc(j.state.as_str()),
        esc(&format!("{:?}:{}", j.requested_by.kind, j.requested_by.id)),
        esc(&j.updated_at.to_string()),
    )
}

pub async fn ui_job(
    State(state): State<ApiState>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Result<axum::response::Response, HttpError> {
    let (_principal, tenant) = match browser_context(&headers, &state, &params) {
        Ok(ctx) => ctx,
        Err(HttpError::Unauthorized) => return Ok(unauthorized_page()),
        Err(e) => return Err(e),
    };
    let rec = state
        .service
        .get_job_for_tenant(&id, &tenant)
        .await?
        .ok_or(HttpError::Api(crate::ApiError::NotFound))?;
    let approvals = if rec.approvals.is_empty() {
        "<li class=\"muted\">none</li>".to_string()
    } else {
        rec.approvals
            .iter()
            .map(|a| format!("<li>{} (key {})</li>", esc(&a.approver_id), esc(&a.key_id)))
            .collect::<Vec<_>>()
            .join("")
    };
    let body = format!(
        "<h1>Job {}</h1>\
         <div class=\"card\"><h2>Details</h2><ul>\
         <li>action: <code>{}</code></li><li>agent: {} · env: {}</li>\
         <li>tenant: {} · state: <b>{}</b></li>\
         <li>requested by: {:?}:{}</li><li>on behalf of: {}</li>\
         <li>created: {} · updated: {}</li></ul></div>\
         <div class=\"card\"><h2>Params</h2><pre>{}</pre></div>\
         <div class=\"card\"><h2>Approvals</h2><ul>{}</ul></div>\
         <p><a href=\"/jobs/{}?tenant_id={}\">open approval ceremony →</a></p>",
        esc(&rec.id),
        esc(rec.action.as_str()),
        esc(&rec.agent_id),
        esc(&rec.env),
        esc(&rec.tenant_id),
        esc(rec.state.as_str()),
        esc(&format!("{:?}", rec.requested_by.kind)),
        esc(&rec.requested_by.id),
        esc(rec.on_behalf_of.as_deref().unwrap_or("—")),
        esc(&rec.created_at.to_string()),
        esc(&rec.updated_at.to_string()),
        esc(&serde_json::to_string_pretty(&rec.params).unwrap_or_default()),
        approvals,
        esc(&rec.id),
        esc(&rec.tenant_id),
    );
    Ok(html_response(page("Job", &tenant, &body)))
}

pub async fn ui_audit(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Result<axum::response::Response, HttpError> {
    let (principal, tenant) = match browser_context(&headers, &state, &params) {
        Ok(ctx) => ctx,
        Err(HttpError::Unauthorized) => return Ok(unauthorized_page()),
        Err(e) => return Err(e),
    };
    state
        .service
        .authorize(&principal, &crate::Permission::AuditRead)?;
    let job_filter = params.get("job_id").map(String::as_str);
    let events = state.service.list_audit(job_filter).await?;
    let mut rows = String::new();
    for e in events.iter().filter(|e| e.tenant_id == tenant) {
        rows.push_str(&audit_row(e));
    }
    if rows.is_empty() {
        rows = "<tr><td colspan=\"8\" class=\"muted\">no audit events</td></tr>".into();
    }
    let filter_note = job_filter
        .map(|id| format!(" (job {})", esc(id)))
        .unwrap_or_default();
    let body = format!(
        "<h1>Audit trail{}</h1><table><tr><th>at</th><th>job</th><th>action</th>\
         <th>decision</th><th>reason</th><th>requested by</th><th>approvers</th><th>agent</th></tr>{}</table>",
        filter_note, rows
    );
    Ok(html_response(page("Audit", &tenant, &body)))
}

fn audit_row(e: &AuditEvent) -> String {
    let decision_class = if e.decision.contains("refus") || e.decision.contains("fail") {
        "bad"
    } else if e.decision.contains("approv") || e.decision.contains("accept") {
        "ok"
    } else {
        ""
    };
    format!(
        "<tr><td>{}</td><td><a href=\"/ui/jobs/{}?tenant_id={}\">{}</a></td><td>{}</td>\
         <td class=\"{}\">{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
        esc(&e.at.to_string()),
        esc(&e.job_id),
        esc(&e.tenant_id),
        esc(&e.job_id[..e.job_id.len().min(12)]),
        esc(e.action.as_str()),
        decision_class,
        esc(&e.decision),
        esc(e.reason.as_deref().unwrap_or("")),
        esc(&format!("{:?}:{}", e.requested_by.kind, e.requested_by.id)),
        esc(&e.approvers.join(", ")),
        esc(&e.agent_id),
    )
}

pub async fn ui_css() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], UI_CSS)
}

// ---------------------------------------------------------------------------
// JSON read API (§12 operator endpoints; consumed by this UI and future SPA)
// ---------------------------------------------------------------------------

pub async fn api_jobs(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Result<axum::Json<Vec<serde_json::Value>>, HttpError> {
    let (_p, tenant) = browser_context(&headers, &state, &params)?;
    let jobs = state.service.list_jobs(&tenant).await?;
    let out = jobs
        .iter()
        .map(|j| {
            let mut v = serde_json::to_value(j).unwrap_or_default();
            // Keep list payloads small: the signed envelope is detail-only.
            if let Some(obj) = v.as_object_mut() {
                obj.remove("envelope");
                obj.remove("approvals");
            }
            v
        })
        .collect();
    Ok(axum::Json(out))
}

pub async fn api_job(
    State(state): State<ApiState>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Result<axum::Json<JobRecord>, HttpError> {
    let (_p, tenant) = browser_context(&headers, &state, &params)?;
    let rec = state
        .service
        .get_job_for_tenant(&id, &tenant)
        .await?
        .ok_or(HttpError::Api(crate::ApiError::NotFound))?;
    Ok(axum::Json(rec))
}

pub async fn api_audit(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Result<axum::Json<Vec<AuditEvent>>, HttpError> {
    let (principal, tenant) = browser_context(&headers, &state, &params)?;
    state
        .service
        .authorize(&principal, &crate::Permission::AuditRead)?;
    let events = state
        .service
        .list_audit(params.get("job_id").map(String::as_str))
        .await?;
    Ok(axum::Json(
        events
            .into_iter()
            .filter(|e| e.tenant_id == tenant)
            .collect(),
    ))
}

pub async fn api_vuln_status(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Result<axum::Json<serde_json::Value>, HttpError> {
    let (_p, _t) = browser_context(&headers, &state, &params)?;
    let (seed, catalog) = state.service.vuln_status();
    Ok(axum::Json(serde_json::json!({
        "seed_version": seed,
        "catalog_version": catalog,
        "loaded": seed.is_some() && catalog.is_some(),
    })))
}

pub async fn api_policy(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(params): Query<BTreeMap<String, String>>,
) -> Result<axum::Json<serde_json::Value>, HttpError> {
    let (_p, _t) = browser_context(&headers, &state, &params)?;
    Ok(axum::Json(serde_json::json!({
        "policy_version": state.service.policy_version,
        "trust_version": state.service.trust_version,
    })))
}
