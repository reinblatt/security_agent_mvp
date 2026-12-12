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
//!
//! `verify` runs the full §9.4 acceptance pipeline and writes an audit entry.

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
