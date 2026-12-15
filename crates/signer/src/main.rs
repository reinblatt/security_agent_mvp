use axum::Router;
use crypto::{FileKeyStore, KeyStore};
use signer::http::{router, SignerState};
use signer::JobSigner;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn usage() -> ExitCode {
    eprintln!("usage: signer serve --key <seed.json> --addr <ip:port>");
    ExitCode::from(2)
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("serve") => serve(&args).await,
        Some("pubkey") | Some("sign") => legacy_cli(&args),
        _ => usage(),
    }
}

async fn serve(args: &[String]) -> ExitCode {
    let Some(key_path) = arg_value(args, "--key") else {
        return usage();
    };
    let addr: SocketAddr = arg_value(args, "--addr")
        .unwrap_or_else(|| "0.0.0.0:8081".into())
        .parse()
        .unwrap_or_else(|_| "0.0.0.0:8081".parse().unwrap());
    let key = match FileKeyStore::new(&key_path).load_or_create() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("load key: {e}");
            return ExitCode::FAILURE;
        }
    };
    let state = SignerState {
        signer: Arc::new(JobSigner::single(key)),
    };
    let app: Router = router(state);
    eprintln!("signer listening on {addr}");
    let listener = match tokio::net::TcpListener::bind(addr).await {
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

fn legacy_cli(args: &[String]) -> ExitCode {
    // Preserve existing CLI behavior used by tooling.
    let Some(cmd) = args.get(1) else {
        return usage();
    };
    let Some(key_path) = arg_value(args, "--key") else {
        return usage();
    };
    let key = match FileKeyStore::new(&key_path).load_or_create() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("failed to load key {key_path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    match cmd.as_str() {
        "pubkey" => {
            let pk = key.public_key();
            let out = serde_json::json!({
                "ed25519": proto::b64_encode(&pk.ed25519.to_bytes()),
                "ml_dsa": proto::b64_encode(&pk.ml_dsa.to_bytes()),
                "ed25519_key_id": pk.ed25519.key_id(),
                "ml_dsa_key_id": pk.ml_dsa.key_id(),
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
            ExitCode::SUCCESS
        }
        "sign" => {
            let Some(job_path) = arg_value(args, "--job") else {
                return usage();
            };
            let raw = match std::fs::read(&job_path) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("failed to read {job_path}: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let body: proto::JobBody = match serde_json::from_slice(&raw) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("invalid job body: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let signer = JobSigner::single(key);
            match signer.sign(&body) {
                Ok(env) => {
                    println!("{}", serde_json::to_string_pretty(&env).unwrap());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("sign failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => usage(),
    }
}
