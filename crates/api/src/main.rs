use api::{ApiKeyRegistry, OidcConfig};
use api::{ApiService, ApiState, ApiStore, MemoryStore, Permission, PgStore};
use axum::Router;
use proto::{Action, Principal, PrincipalKind};
use reqwest::Client;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::RwLock;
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
    let api_keys = match arg("API_KEYS_PATH") {
        Some(path) => match read_json::<ApiKeyRegistry>(&path) {
            Ok(keys) => {
                if let Err(e) = keys.validate() {
                    eprintln!("invalid api keys: {e}");
                    return ExitCode::FAILURE;
                }
                Some(keys)
            }
            Err(e) => {
                eprintln!("load api keys: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    let oidc = match (
        arg("OIDC_ISSUER"),
        arg("OIDC_AUDIENCE"),
        arg("OIDC_JWKS_URL"),
    ) {
        (None, None, None) => None,
        (Some(issuer), Some(audience), Some(jwks_url)) => {
            let response = reqwest::Client::new()
                .get(&jwks_url)
                .send()
                .await
                .and_then(|r| r.error_for_status());
            match response {
                Ok(response) => match response.json::<jsonwebtoken::jwk::JwkSet>().await {
                    Ok(jwks) => {
                        let jwks = Arc::new(RwLock::new(jwks));
                        let refresh_jwks = Arc::clone(&jwks);
                        let refresh_url = jwks_url.clone();
                        let refresh_secs = arg("OIDC_JWKS_REFRESH_SECS")
                            .and_then(|s| s.parse::<u64>().ok())
                            .filter(|s| *s > 0)
                            .unwrap_or(300);
                        api::jwks::spawn_jwks_refresh(
                            refresh_jwks,
                            std::time::Duration::from_secs(refresh_secs),
                            move || {
                                let client = reqwest::Client::new();
                                let url = refresh_url.clone();
                                async move {
                                    let response = client
                                        .get(&url)
                                        .send()
                                        .await
                                        .and_then(|response| response.error_for_status())
                                        .map_err(|e| e.to_string())?;
                                    response
                                        .json::<jsonwebtoken::jwk::JwkSet>()
                                        .await
                                        .map_err(|e| e.to_string())
                                }
                            },
                        );
                        Some(OidcConfig {
                            issuer,
                            audience,
                            jwks,
                            require_tenant_memberships: arg("OIDC_REQUIRE_TENANT_MEMBERSHIP")
                                .as_deref()
                                == Some("true"),
                        })
                    }
                    Err(e) => {
                        eprintln!("load oidc jwks: {e}");
                        return ExitCode::FAILURE;
                    }
                },
                Err(e) => {
                    eprintln!("load oidc jwks: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        _ => {
            eprintln!("OIDC_ISSUER, OIDC_AUDIENCE, and OIDC_JWKS_URL must be set together");
            return ExitCode::FAILURE;
        }
    };
    if lab_auth && api_keys.is_some() {
        eprintln!("LAB_AUTH and API_KEYS_PATH are mutually exclusive");
        return ExitCode::FAILURE;
    }
    if lab_auth && oidc.is_some() || api_keys.is_some() && oidc.is_some() {
        eprintln!("OIDC cannot be combined with LAB_AUTH or API_KEYS_PATH");
        return ExitCode::FAILURE;
    }
    if !lab_auth && api_keys.is_none() && oidc.is_none() {
        eprintln!("authentication required: set LAB_AUTH=true, API_KEYS_PATH, or OIDC variables");
        return ExitCode::FAILURE;
    }
    let policy_version = arg("POLICY_VERSION")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let trust_version = arg("TRUST_VERSION")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);

    let store: Arc<dyn ApiStore> = match arg("DATABASE_URL") {
        Some(url) => match PgStore::connect(&url).await {
            Ok(s) => Arc::new(s),
            Err(e) => {
                eprintln!("database connect: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => Arc::new(MemoryStore::default()),
    };
    let mut service =
        ApiService::with_store(store, console_base_url, policy_version, trust_version);
    if let Err(e) = service.load_grants().await {
        eprintln!("load grants: {e}");
        return ExitCode::FAILURE;
    }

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
                .await
                .unwrap();
            service
                .grant(alice.clone(), Permission::Propose(action))
                .await
                .unwrap();
            service
                .grant(alice.clone(), Permission::approve_all_envs(action))
                .await
                .unwrap();
        }
        service
            .grant(alice.clone(), Permission::VulnDataEdit)
            .await
            .unwrap();
    }

    if let Some(keys) = &api_keys {
        for key in &keys.keys {
            for permission in &key.permissions {
                if let Err(e) = service
                    .grant(key.principal.clone(), permission.clone())
                    .await
                {
                    eprintln!("grant api key principal {}: {e}", key.principal.id);
                    return ExitCode::FAILURE;
                }
            }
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

    // Optional: NVD seed + patch catalog for /vuln/assess (§12.3). Each may
    // come from a local file or an HTTP(S) URL; both halves must be provided.
    // Fail closed on fetch/parse errors.
    let vuln_client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let seed_bytes = match load_vuln_source(
        &vuln_client,
        arg("NVD_SEED_PATH"),
        arg("NVD_SEED_URL"),
        "nvd seed",
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            eprintln!("vuln data: {e}");
            return ExitCode::FAILURE;
        }
    };
    let catalog_bytes = match load_vuln_source(
        &vuln_client,
        arg("PATCH_CATALOG_PATH"),
        arg("PATCH_CATALOG_URL"),
        "patch catalog",
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            eprintln!("vuln data: {e}");
            return ExitCode::FAILURE;
        }
    };
    match (seed_bytes, catalog_bytes) {
        (Some(seed_bytes), Some(catalog_bytes)) => {
            let loaded = (|| -> Result<(), String> {
                let seed = api::NvdSeed::from_json(&seed_bytes)
                    .map_err(|e| format!("nvd seed invalid: {e}"))?;
                let catalog = api::PatchCatalog::from_json(&catalog_bytes)
                    .map_err(|e| format!("patch catalog invalid: {e}"))?;
                service.set_vuln_data(seed, catalog);
                Ok(())
            })();
            if let Err(e) = loaded {
                eprintln!("vuln data: {e}");
                return ExitCode::FAILURE;
            }
            eprintln!("loaded vuln data (seed + patch catalog)");
        }
        (None, None) => {}
        _ => {
            eprintln!("NVD seed and patch catalog must both be configured");
            return ExitCode::FAILURE;
        }
    }

    let signer_client = match build_signer_client() {
        Ok(client) => client,
        Err(e) => {
            eprintln!("signer tls config: {e}");
            return ExitCode::FAILURE;
        }
    };
    // Optional ingest upstream for agent inventory snapshots (§12). The URL
    // points at ingest's token-guarded `GET /inventory`; `INGEST_CA_BUNDLE`
    // trusts the lab private CA when the endpoint is HTTPS.
    let ingest_inventory = match arg("INGEST_INVENTORY_URL") {
        Some(url) => {
            let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(5));
            if let Some(ca_path) = arg("INGEST_CA_BUNDLE") {
                match std::fs::read(&ca_path).and_then(|pem| {
                    reqwest::Certificate::from_pem(&pem).map_err(std::io::Error::other)
                }) {
                    Ok(cert) => builder = builder.add_root_certificate(cert),
                    Err(e) => {
                        eprintln!("ingest ca bundle {ca_path}: {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            // Token may come from an env var or a mounted file (lab dispatch
            // token lives in the ingest state volume).
            let token = arg("INGEST_TOKEN").or_else(|| {
                arg("INGEST_TOKEN_FILE").and_then(|p| {
                    std::fs::read_to_string(&p)
                        .map(|s| s.trim().to_string())
                        .map_err(|e| eprintln!("ingest token file {p}: {e}"))
                        .ok()
                })
            });
            match builder.build() {
                Ok(client) => Some(api::http::IngestUpstream { url, token, client }),
                Err(e) => {
                    eprintln!("ingest client: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        None => None,
    };
    let state = ApiState {
        service,
        signer: Arc::new(signer_client),
        signer_url,
        lab_auth,
        api_keys,
        oidc,
        ingest_inventory,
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

/// Load one vuln-data document from a local path or an HTTP(S) URL. Exactly
/// one source may be given; fetched bodies are capped at the seed size limit.
async fn load_vuln_source(
    client: &reqwest::Client,
    path: Option<String>,
    url: Option<String>,
    what: &str,
) -> Result<Option<Vec<u8>>, String> {
    match (path, url) {
        (Some(path), None) => std::fs::read(&path)
            .map(Some)
            .map_err(|e| format!("{path}: {e}")),
        (None, Some(url)) => {
            let response = client
                .get(&url)
                .send()
                .await
                .and_then(|r| r.error_for_status())
                .map_err(|e| format!("{url}: {e}"))?;
            let bytes = response.bytes().await.map_err(|e| format!("{url}: {e}"))?;
            if bytes.len() > api::nvd::MAX_SEED_BYTES + 4096 {
                return Err(format!("{url}: exceeds {} bytes", api::nvd::MAX_SEED_BYTES));
            }
            Ok(Some(bytes.to_vec()))
        }
        (None, None) => Ok(None),
        (Some(_), Some(_)) => Err(format!("{what}: set either a path or a URL, not both")),
    }
}

fn read_json<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, String> {
    let raw = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    serde_json::from_slice(&raw).map_err(|e| format!("{path}: {e}"))
}

fn build_signer_client() -> Result<Client, String> {
    let ca = arg("SIGNER_TLS_CA");
    let cert = arg("SIGNER_TLS_CERT");
    let key = arg("SIGNER_TLS_KEY");
    match (ca, cert, key) {
        (None, None, None) => Client::builder().build().map_err(|e| e.to_string()),
        (Some(ca), Some(cert), Some(key)) => {
            let ca_pem = std::fs::read(ca).map_err(|e| e.to_string())?;
            let cert_pem = std::fs::read(cert).map_err(|e| e.to_string())?;
            let key_pem = std::fs::read(key).map_err(|e| e.to_string())?;
            let mut identity_pem = cert_pem;
            identity_pem.extend_from_slice(b"\n");
            identity_pem.extend_from_slice(&key_pem);
            Client::builder()
                .add_root_certificate(
                    reqwest::Certificate::from_pem(&ca_pem).map_err(|e| e.to_string())?,
                )
                .identity(reqwest::Identity::from_pem(&identity_pem).map_err(|e| e.to_string())?)
                .build()
                .map_err(|e| e.to_string())
        }
        _ => Err("SIGNER_TLS_CA, SIGNER_TLS_CERT, and SIGNER_TLS_KEY must be set together".into()),
    }
}
