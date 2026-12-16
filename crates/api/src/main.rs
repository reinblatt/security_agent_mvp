use api::{ApiService, ApiState, Permission};
use axum::Router;
use proto::{Action, Principal, PrincipalKind};
use reqwest::Client;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use trust::{SignedMetadata, Trust};

fn arg(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

#[tokio::main]
async fn main() -> ExitCode {
    let bind: SocketAddr = arg("BIND_ADDR")
        .unwrap_or_else(|| "0.0.0.0:8080".into())
        .parse()
        .unwrap_or_else(|_| "0.0.0.0:8080".parse().unwrap());
    let signer_url = arg("SIGNER_URL").unwrap_or_else(|| "http://127.0.0.1:8081".into());
    let console_base_url = arg("CONSOLE_BASE_URL").unwrap_or_else(|| format!("http://{}", bind));
    let lab_auth = arg("LAB_AUTH").as_deref() == Some("true");
    let policy_version = arg("POLICY_VERSION")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let trust_version = arg("TRUST_VERSION")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);

    let mut service = ApiService::new(console_base_url, policy_version, trust_version);

    if lab_auth {
        let ai = Principal {
            kind: PrincipalKind::AiAgent,
            id: "ai-lab".into(),
        };
        let alice = Principal {
            kind: PrincipalKind::Human,
            id: "alice".into(),
        };
        for action in [
            Action::DiagnoseHost,
            Action::FetchFile,
            Action::Inventory,
            Action::VulnAssess,
            Action::PatchHost,
            Action::ApplyPatch,
            Action::RollbackPatch,
            Action::RestartService,
            Action::DeployUpatch,
        ] {
            service
                .grant(ai.clone(), Permission::Propose(action))
                .unwrap();
            service
                .grant(alice.clone(), Permission::Propose(action))
                .unwrap();
            service
                .grant(alice.clone(), Permission::approve_all_envs(action))
                .unwrap();
        }
    }

    // Optional: load approver set (signed, verified by root). Fail closed if
    // paths are provided but invalid.
    if let (Some(root_path), Some(approvers_path)) = (arg("ROOT_PATH"), arg("APPROVERS_PATH")) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let root: SignedMetadata = match read_json(&root_path) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("load root: {e}");
                return ExitCode::FAILURE;
            }
        };
        let trust = match Trust::new(&root, now) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("trust init: {e}");
                return ExitCode::FAILURE;
            }
        };
        let approvers_signed: SignedMetadata = match read_json(&approvers_path) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("load approvers: {e}");
                return ExitCode::FAILURE;
            }
        };
        let approver_set = match trust.approver_set(&approvers_signed) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("verify approver set: {e}");
                return ExitCode::FAILURE;
            }
        };
        service.set_approver_set(approver_set);
        eprintln!("loaded approver set (verified)");
    }

    let state = ApiState {
        service,
        signer: Arc::new(Client::new()),
        signer_url,
        lab_auth,
    };
    let app: Router = api::http::router(state);

    eprintln!("api listening on {bind} (lab_auth={lab_auth})");
    let listener = match tokio::net::TcpListener::bind(bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("serve: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn read_json<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, String> {
    let raw = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    serde_json::from_slice(&raw).map_err(|e| format!("{path}: {e}"))
}
