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
//!                [--pin <hex>]... [--pin-file <file>] [--env <env>] [--poll-secs <n>] \
//!                [--targets-url <url>] [--update-secs <n>]
//!   agent enroll --key <identity.json> --ingest-addr <host:port> --server-name <dns> \
//!                --ca <ca.pem> --tenant-id <id> --token <tok> | --token-file <file> \
//!                --tls-key-out <key.pem> --tls-cert-out <cert.pem> \
//!                [--pin <hex>]... [--pin-file <file>] [--hostname <h>] [--os <os>] \
//!                [--machine-id-hash <hex>]
//!   agent renew  --ingest-addr <host:port> --server-name <dns> --ca <ca.pem> \
//!                --tls-cert <client.pem> --tls-key <client.key> \
//!                [--tls-cert-out <cert.pem>] [--agent-id <id>] \
//!                [--pin <hex>]... [--pin-file <file>]
//!
//! `verify` runs the full §9.4 acceptance pipeline and writes an audit entry.
//! `run` is the daemon: it polls `GET /agent/jobs` over mTLS, runs the same
//! pipeline per envelope, executes accepted actions, and posts results.
//! `enroll` performs §8 first-boot enrollment over the unauthenticated TLS
//! listener and writes the issued client cert + key. `renew` re-keys the
//! client cert over mTLS (§8.8).

use agent::client::AgentClient;
use agent::transport::{self, TransportFiles};
use agent::{AgentConfig, AuditLog, Outcome, Processor, SeenSet};
use proto::Envelope;
use std::process::ExitCode;
use trust::{SignedMetadata, Trust};

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// Parse `--key-backend auto|file|tpm` (§6.2 key protection). Absent → Auto.
fn key_backend_arg(args: &[String]) -> Result<agent::KeyBackend, ExitCode> {
    match arg_value(args, "--key-backend") {
        None => Ok(agent::KeyBackend::Auto),
        Some(s) => agent::KeyBackend::parse(&s).ok_or_else(|| {
            eprintln!("invalid --key-backend '{s}' (expected auto|file|tpm)");
            usage()
        }),
    }
}

fn usage() -> ExitCode {
    eprintln!("usage:");
    eprintln!("  agent id     --key <identity.json> [--key-backend auto|file|tpm]");
    eprintln!("  agent verify --key <identity.json> --trust <root.json> --policy <policy.signed.json> --approvers <approvers.signed.json> --env <env> --envelope <envelope.json> [--seen <file>] [--audit <file>] [--now <unix>]");
    eprintln!("  agent run    --key <identity.json> --trust <root.json> --policy <policy.signed.json> --approvers <approvers.signed.json> --state-dir <dir> --ingest-addr <host:port> --server-name <dns> --ca <ca.pem> --tls-cert <client.pem> --tls-key <client.key> [--pin <hex>]... [--pin-file <file>] [--env <env>] [--poll-secs <n>] [--targets-url <url>] [--update-secs <n>]");
    eprintln!("  agent enroll --key <identity.json> --ingest-addr <host:port> --server-name <dns> --ca <ca.pem> --tenant-id <id> --token <tok> | --token-file <file> --tls-key-out <key.pem> --tls-cert-out <cert.pem> [--pin <hex>]... [--pin-file <file>] [--hostname <h>] [--os <os>] [--machine-id-hash <hex>]");
    eprintln!("  agent renew  --ingest-addr <host:port> --server-name <dns> --ca <ca.pem> --tls-cert <client.pem> --tls-key <client.key> [--tls-cert-out <cert.pem>] [--agent-id <id>] [--pin <hex>]... [--pin-file <file>]");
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
    if cmd == "enroll" {
        return enroll(&args);
    }
    if cmd == "renew" {
        return renew(&args);
    }
    let Some(key_path) = arg_value(&args, "--key") else {
        return usage();
    };
    let backend = match key_backend_arg(&args) {
        Ok(b) => b,
        Err(c) => return c,
    };
    let identity = match agent::load_identity_key_backend(std::path::Path::new(&key_path), backend)
    {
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
            // §8.3: enroll binds agent_id to these identity pubkeys.
            println!("identity_ed25519: {}", hex::encode(pk.ed25519.to_bytes()));
            println!("identity_ml_dsa: {}", hex::encode(pk.ml_dsa.to_bytes()));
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

    let backend = match key_backend_arg(args) {
        Ok(b) => b,
        Err(c) => return c,
    };
    let cfg = agent::daemon::DaemonConfig {
        key_path: key_path.into(),
        key_backend: backend,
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
        inventory_interval: arg_value(args, "--inventory-secs")
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|s| *s > 0)
            .map(std::time::Duration::from_secs),
        targets_url: arg_value(args, "--targets-url"),
        update_interval: match (
            arg_value(args, "--targets-url"),
            arg_value(args, "--update-secs"),
        ) {
            (Some(_), Some(s)) => match s.parse::<u64>() {
                Ok(n) if n > 0 => Some(std::time::Duration::from_secs(n)),
                _ => {
                    eprintln!("--update-secs must be a positive integer");
                    return ExitCode::from(2);
                }
            },
            (Some(_), None) => Some(std::time::Duration::from_secs(300)),
            (None, Some(_)) => {
                eprintln!("--update-secs requires --targets-url");
                return ExitCode::from(2);
            }
            (None, None) => None,
        },
        trust_url: arg_value(args, "--trust-url"),
        trust_interval: match (
            arg_value(args, "--trust-url"),
            arg_value(args, "--trust-secs"),
        ) {
            (Some(_), Some(s)) => match s.parse::<u64>() {
                Ok(n) if n > 0 => Some(std::time::Duration::from_secs(n)),
                _ => {
                    eprintln!("--trust-secs must be a positive integer");
                    return ExitCode::from(2);
                }
            },
            (Some(_), None) => Some(std::time::Duration::from_secs(300)),
            (None, Some(_)) => {
                eprintln!("--trust-secs requires --trust-url");
                return ExitCode::from(2);
            }
            (None, None) => None,
        },
    };

    // §11 self-update: `agent run` is the supervisor (PID 1 of the agent
    // tree). It re-executes this same binary with SAFE_ENDPOINT_AGENT_WORKER
    // set to run the actual daemon; the worker stages candidates and the
    // supervisor owns swap/health-check/rollback. Set the env var manually
    // only for debugging — without a supervisor, self-update requests are
    // inert but harmless.
    if std::env::var_os(agent::selfupdate::WORKER_ENV).is_none() {
        return agent::selfupdate::supervise(&args[1..], &cfg.state_dir);
    }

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

fn collect_pins(args: &[String]) -> Result<Vec<String>, ExitCode> {
    let mut pins = all_arg_values(args, "--pin");
    if let Some(pin_file) = arg_value(args, "--pin-file") {
        match std::fs::read_to_string(&pin_file) {
            Ok(contents) => pins.push(contents.trim().to_string()),
            Err(e) => {
                eprintln!("read pin file {pin_file}: {e}");
                return Err(ExitCode::FAILURE);
            }
        }
    }
    if pins.is_empty() {
        eprintln!("missing --pin or --pin-file (SPKI pins are mandatory, fail closed)");
        return Err(ExitCode::from(2));
    }
    Ok(pins)
}

fn tokio_rt() -> Result<tokio::runtime::Runtime, ExitCode> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| {
            eprintln!("tokio runtime: {e}");
            ExitCode::FAILURE
        })
}

/// Write a secret file with owner-only permissions (§9.4 file rules).
fn write_secret(path: &str, contents: &str) -> Result<(), String> {
    std::fs::write(path, contents).map_err(|e| format!("write {path}: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("chmod {path}: {e}"))?;
    }
    Ok(())
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// §8 first-boot enrollment: generate a TLS key + CSR, POST `/enroll` on the
/// unauthenticated listener, persist the issued cert chain + key.
fn enroll(args: &[String]) -> ExitCode {
    let need = |flag: &str| -> Result<String, ExitCode> {
        arg_value(args, flag).ok_or_else(|| {
            eprintln!("missing {flag}");
            usage()
        })
    };
    let (
        Ok(key_path),
        Ok(ingest_addr),
        Ok(server_name),
        Ok(ca),
        Ok(tenant_id),
        Ok(tls_key_out),
        Ok(tls_cert_out),
    ) = (
        need("--key"),
        need("--ingest-addr"),
        need("--server-name"),
        need("--ca"),
        need("--tenant-id"),
        need("--tls-key-out"),
        need("--tls-cert-out"),
    )
    else {
        return ExitCode::from(2);
    };
    let (token, token_file) = match (arg_value(args, "--token"), arg_value(args, "--token-file")) {
        (Some(t), None) => (t, None),
        (None, Some(f)) => match std::fs::read_to_string(&f) {
            Ok(contents) => (contents.trim().to_string(), Some(f)),
            Err(e) => {
                eprintln!("read token file {f}: {e}");
                return ExitCode::FAILURE;
            }
        },
        _ => {
            eprintln!("exactly one of --token / --token-file is required");
            return usage();
        }
    };
    let pins = match collect_pins(args) {
        Ok(p) => p,
        Err(c) => return c,
    };

    let backend = match key_backend_arg(args) {
        Ok(b) => b,
        Err(c) => return c,
    };
    let identity = match agent::load_identity_key_backend(std::path::Path::new(&key_path), backend)
    {
        Ok(k) => k,
        Err(e) => {
            eprintln!("load identity: {e}");
            return ExitCode::FAILURE;
        }
    };
    let agent_id = agent::agent_id(&identity.public_key());
    let (csr_pem, tls_key_pem) = match pki::generate_client_csr(&agent_id) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("generate csr: {e}");
            return ExitCode::FAILURE;
        }
    };

    let hostname = arg_value(args, "--hostname")
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "unknown".into());
    let os = arg_value(args, "--os").unwrap_or_else(|| std::env::consts::OS.to_string());
    let machine_id_hash =
        arg_value(args, "--machine-id-hash").unwrap_or_else(|| sha256_hex(hostname.as_bytes()));

    let files = match TransportFiles::load_server_only(&ca, pins, &server_name) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("transport files: {e}");
            return ExitCode::FAILURE;
        }
    };
    let cfg = match transport::build_enroll_client_config(&files) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("tls config: {e}");
            return ExitCode::FAILURE;
        }
    };
    let client = match AgentClient::from_config(cfg, &server_name, &ingest_addr) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("client config: {e}");
            return ExitCode::FAILURE;
        }
    };

    let req = pki::EnrollmentRequest {
        token,
        agent_id: agent_id.clone(),
        tenant_id,
        csr_pem,
        hostname,
        os,
        machine_id_hash,
        identity_ed25519: hex::encode(identity.public_key().ed25519.to_bytes()),
        identity_ml_dsa: hex::encode(identity.public_key().ml_dsa.to_bytes()),
    };
    let rt = match tokio_rt() {
        Ok(rt) => rt,
        Err(c) => return c,
    };
    let resp: proto::EnrollResponse = match rt.block_on(client.post_json("/enroll", &req)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("enroll request: {e}");
            return ExitCode::FAILURE;
        }
    };
    if resp.agent_id != agent_id {
        eprintln!(
            "enroll returned agent_id {} but identity derives {}",
            resp.agent_id, agent_id
        );
        return ExitCode::FAILURE;
    }
    if let Err(e) = write_secret(&tls_key_out, &tls_key_pem)
        .and_then(|_| write_secret(&tls_cert_out, &resp.cert_chain_pem))
    {
        eprintln!("{e}");
        return ExitCode::FAILURE;
    }
    // §8.6: the enrollment token is single-use; remove it from disk.
    if let Some(f) = token_file {
        let _ = std::fs::remove_file(&f);
    }
    println!("enrolled: {}", resp.agent_id);
    println!("wrote enrollment key and certificate files");
    ExitCode::SUCCESS
}

/// §8.8 renewal: new CSR for the existing mTLS key (or a rotated key when
/// `--tls-key` points at the new one), POST `/agent/renew`, persist the new
/// cert chain.
fn renew(args: &[String]) -> ExitCode {
    let need = |flag: &str| -> Result<String, ExitCode> {
        arg_value(args, flag).ok_or_else(|| {
            eprintln!("missing {flag}");
            usage()
        })
    };
    let (Ok(ingest_addr), Ok(server_name), Ok(ca), Ok(tls_cert), Ok(tls_key)) = (
        need("--ingest-addr"),
        need("--server-name"),
        need("--ca"),
        need("--tls-cert"),
        need("--tls-key"),
    ) else {
        return ExitCode::from(2);
    };
    let pins = match collect_pins(args) {
        Ok(p) => p,
        Err(c) => return c,
    };
    let tls_cert_out = arg_value(args, "--tls-cert-out").unwrap_or_else(|| tls_cert.clone());
    // Optional expected agent_id: verified against the response. The CSR CN
    // is cosmetic — identity comes from the mTLS cert SAN server-side.
    let agent_id = arg_value(args, "--agent-id");

    let files = match TransportFiles::load(&ca, &tls_cert, &tls_key, pins, &server_name) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("transport files: {e}");
            return ExitCode::FAILURE;
        }
    };
    let key_pem = match std::fs::read_to_string(&tls_key) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("read {tls_key}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let cn = agent_id.clone().unwrap_or_else(|| "agent".into());
    let csr_pem = match pki::csr_for_key(&key_pem, &cn) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("csr: {e}");
            return ExitCode::FAILURE;
        }
    };

    let client = match AgentClient::new(&files, &ingest_addr) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("client config: {e}");
            return ExitCode::FAILURE;
        }
    };
    let rt = match tokio_rt() {
        Ok(rt) => rt,
        Err(c) => return c,
    };
    let resp: proto::RenewResponse =
        match rt.block_on(client.post_json("/agent/renew", &proto::RenewRequest { csr_pem })) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("renew request: {e}");
                return ExitCode::FAILURE;
            }
        };
    if let Some(expected) = &agent_id {
        if &resp.agent_id != expected {
            eprintln!(
                "renew returned agent_id {} but expected {expected}",
                resp.agent_id
            );
            return ExitCode::FAILURE;
        }
    }
    if let Err(e) = write_secret(&tls_cert_out, &resp.cert_chain_pem) {
        eprintln!("{e}");
        return ExitCode::FAILURE;
    }
    println!("renewed: {}", resp.agent_id);
    println!("wrote {tls_cert_out}");
    ExitCode::SUCCESS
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
