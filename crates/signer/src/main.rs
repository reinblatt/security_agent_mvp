//! Small CLI for the signer service (lab use).
//!
//! Usage:
//!   signer pubkey --key <seed.json>
//!   signer sign   --key <seed.json> --job <jobbody.json>
//!
//! `jobbody.json` is a canonical `JobBody` (the same JSON the API constructs).
//! Output is the signed envelope JSON on stdout.

use proto::JobBody;
use signer::JobSigner;
use crypto::KeyStore;
use std::process::ExitCode;

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn usage() -> ExitCode {
    eprintln!("usage:");
    eprintln!("  signer pubkey --key <seed.json>");
    eprintln!("  signer sign   --key <seed.json> --job <jobbody.json>");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let Some(cmd) = args.get(1) else {
        return usage();
    };
    let Some(key_path) = arg_value(&args, "--key") else {
        return usage();
    };

    let key = match crypto::FileKeyStore::new(&key_path).load_or_create() {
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
            let Some(job_path) = arg_value(&args, "--job") else {
                return usage();
            };
            let raw = match std::fs::read(&job_path) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("failed to read {job_path}: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let body: JobBody = match serde_json::from_slice(&raw) {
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
