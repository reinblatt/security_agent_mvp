//! Agent CLI (lab / offline verification).
//!
//! The networked long-poll loop and mTLS transport (§7, §11) are configured in
//! the compose lab; this binary exposes the security-critical paths so they can
//! be exercised and audited deterministically:
//!
//!   agent id     --key <identity.json>
//!   agent verify --key <identity.json> --trust <root.json> \
//!                --policy <policy.signed.json> --approvers <approvers.signed.json> \
//!                --env <env> --envelope <envelope.json> \
//!                [--seen <seen.json>] [--audit <audit.log>] [--now <unix>]
//!   agent run    --key <identity.json> --trust <root.json> \
//!                --policy <policy.signed.json> --approvers <approvers.signed.json> \
//!                --state-dir <dir> --ingest-addr <host:port> --server-name <dns> \
//!                --ca <ca.pem> --tls-cert <client.pem> --tls-key <client.key> \
//!                [--pin <hex>]... [--pin-file <file>] [--env <env>] [--poll-secs <n>]
//!
//! `verify` runs the full §9.4 acceptance pipeline and writes an audit entry.
//! `run` is the daemon: it polls `GET /agent/jobs` over mTLS, runs the same
//! pipeline per envelope, executes accepted actions, and posts results.

use agent::{AgentConfig, AuditLog, Outcome, Processor, SeenSet};
use crypto::{FileKeyStore, KeyStore};
use proto::Envelope;
use std::process::ExitCode;
use trust::{SignedMetadata, Trust};

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn usage() -> ExitCode {
    eprintln!("usage:");
    eprintln!("  agent id     --key <identity.json>");
    eprintln!("  agent verify --key <identity.json> --trust <root.json> --policy <policy.signed.json> --approvers <approvers.signed.json> --env <env> --envelope <envelope.json> [--seen <file>] [--audit <file>] [--now <unix>]");
    eprintln!("  agent run    --key <identity.json> --trust <root.json> --policy <policy.signed.json> --approvers <approvers.signed.json> --state-dir <dir> --ingest-addr <host:port> --server-name <dns> --ca <ca.pem> --tls-cert <client.pem> --tls-key <client.key> [--pin <hex>]... [--pin-file <file>] [--env <env>] [--poll-secs <n>]");
    ExitCode::from(2)
}

fn read_json<T: serde::de::DeserializeOwned>(path: &str) -> Result<T, String> {
    let raw = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    serde_json::from_slice(&raw).map_err(|e| format!("parse {path}: {e}"))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let Some(cmd) = args.get(1).cloned() else {
        return usage();
    };
    if cmd == "run" {
        return run_daemon(&args);
    }
    let Some(key_path) = arg_value(&args, "--key") else {
        return usage();
    };
    let identity = match FileKeyStore::new(&key_path).load_or_create() {
        Ok(k) => k,
        Err(e) => {
            eprintln!("load identity: {e}");
            return ExitCode::FAILURE;
        }
    };

    match cmd.as_str() {
        "id" => {
            let agent_id = agent::agent_id(&identity.public_key());
            let pk = identity.public_key();
            println!("agent_id: {agent_id}");
            println!("ed25519_key_id: {}", pk.ed25519.key_id());
            println!("ml_dsa_key_id: {}", pk.ml_dsa.key_id());
            ExitCode::SUCCESS
        }
        "verify" => verify(&args, identity),
        _ => usage(),
    }
}

fn all_arg_values(args: &[String], flag: &str) -> Vec<String> {
    args.iter()
        .enumerate()
        .filter(|(_, a)| a.as_str() == flag)
        .filter_map(|(i, _)| args.get(i + 1).cloned())
        .collect()
}

fn run_daemon(args: &[String]) -> ExitCode {
    let need = |flag: &str| -> Result<String, ExitCode> {
        arg_value(args, flag).ok_or_else(|| {
            eprintln!("missing {flag}");
            usage()
        })
    };
    let (
        Ok(key_path),
        Ok(trust),
        Ok(policy),
        Ok(approvers),
        Ok(state_dir),
        Ok(ingest_addr),
        Ok(server_name),
        Ok(ca),
        Ok(tls_cert),
        Ok(tls_key),
    ) = (
        need("--key"),
        need("--trust"),
        need("--policy"),
        need("--approvers"),
        need("--state-dir"),
        need("--ingest-addr"),
        need("--server-name"),
        need("--ca"),
        need("--tls-cert"),
        need("--tls-key"),
    )
    else {
        return ExitCode::from(2);
    };

    let mut pins = all_arg_values(args, "--pin");
    if let Some(pin_file) = arg_value(args, "--pin-file") {
        match std::fs::read_to_string(&pin_file) {
            Ok(contents) => pins.push(contents.trim().to_string()),
            Err(e) => {
                eprintln!("read pin file {pin_file}: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    if pins.is_empty() {
        eprintln!("missing --pin or --pin-file (SPKI pins are mandatory, fail closed)");
        return ExitCode::from(2);
    }

    let cfg = agent::daemon::DaemonConfig {
        key_path: key_path.into(),
        trust_path: trust.into(),
        policy_path: policy.into(),
        approvers_path: approvers.into(),
        env: arg_value(args, "--env"),
        state_dir: state_dir.into(),
        ingest_addr,
        server_name,
        trust_bundle_path: ca.into(),
        client_cert_path: tls_cert.into(),
        client_key_path: tls_key.into(),
        tls_spki_pins: pins,
        poll_interval: std::time::Duration::from_secs(
            arg_value(args, "--poll-secs")
                .and_then(|s| s.parse().ok())
                .unwrap_or(5),
        ),
    };

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    rt.block_on(agent::daemon::run(cfg))
        .map(|_| ExitCode::SUCCESS)
        .unwrap_or_else(|e| {
            eprintln!("daemon: {e}");
            ExitCode::FAILURE
        })
}

fn verify(args: &[String], identity: crypto::HybridSecretKey) -> ExitCode {
    let (Some(trust_path), Some(policy_path), Some(approvers_path), Some(env), Some(envelope_path)) = (
        arg_value(args, "--trust"),
        arg_value(args, "--policy"),
        arg_value(args, "--approvers"),
        arg_value(args, "--env"),
        arg_value(args, "--envelope"),
    ) else {
        return usage();
    };

    let now = arg_value(args, "--now")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        });

    let root_signed: SignedMetadata = match read_json(&trust_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let trust = match Trust::new(&root_signed, now) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("trust bootstrap failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let policy_signed: SignedMetadata = match read_json(&policy_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let policy = match trust.policy_bundle(&policy_signed) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("policy verification failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let approvers_signed: SignedMetadata = match read_json(&approvers_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };
    let approver_set = match trust.approver_set(&approvers_signed) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("approver-set verification failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let envelope: Envelope = match read_json(&envelope_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::FAILURE;
        }
    };

    let agent_id = agent::agent_id(&identity.public_key());
    let config = AgentConfig {
        agent_id,
        tenant_id: policy.tenant_id.clone(),
        env: env.clone(),
    };
    let seen_path =
        arg_value(args, "--seen").unwrap_or_else(|| "/var/lib/safe-endpoint/seen.json".into());
    let audit_path =
        arg_value(args, "--audit").unwrap_or_else(|| "/var/lib/safe-endpoint/audit.log".into());
    let seen = match SeenSet::open(&seen_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("open seen-set: {e}");
            return ExitCode::FAILURE;
        }
    };
    let audit = match AuditLog::open(&audit_path, config.agent_id.clone(), identity) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("open audit log: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut processor = Processor::new(config, trust, policy, approver_set, seen, audit);

    match processor.process(&envelope, now) {
        Ok(Outcome::Accepted(job)) => {
            println!("accepted: {} ({})", job.body.action, job.body.job_id);
            if !job.approvers.is_empty() {
                println!("approvers: {}", job.approvers.join(", "));
            }
            ExitCode::SUCCESS
        }
        Ok(Outcome::Refused(reason)) => {
            println!("refused: {}", reason.as_str());
            ExitCode::from(3)
        }
        Err(e) => {
            eprintln!("processing error: {e}");
            ExitCode::FAILURE
        }
    }
}
