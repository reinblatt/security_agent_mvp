use ingest::server::IngestServer;
use ingest::tls::ServerTlsFiles;
use ingest::IngestService;
use std::path::PathBuf;
use std::process::ExitCode;

fn arg_value(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

fn all_arg_values(args: &[String], flag: &str) -> Vec<String> {
    args.iter()
        .enumerate()
        .filter(|(_, a)| a.as_str() == flag)
        .filter_map(|(i, _)| args.get(i + 1).cloned())
        .collect()
}

fn usage() -> ExitCode {
    eprintln!("usage: ingest --enroll-addr <addr> --mtls-addr <addr> --cert <pem> --key <pem> --client-ca <pem> [--trust-bundle <pem>] (--ca-url <url> --ca-tls-ca <pem> --ca-tls-cert <pem> --ca-tls-key <pem> | --ca-cert <pem> --ca-key <pem> --trust-domain <domain>) [--agent-cert-ttl-secs <n>] [--bootstrap-token <json>] [--bootstrap-agent <json>] [--control-plane-san <spiffe-uri>]... [--state-dir <dir> | --database-url <url>]");
    ExitCode::from(2)
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let (Some(enroll_addr), Some(mtls_addr), Some(cert), Some(key), Some(client_ca)) = (
        arg_value(&args, "--enroll-addr"),
        arg_value(&args, "--mtls-addr"),
        arg_value(&args, "--cert"),
        arg_value(&args, "--key"),
        arg_value(&args, "--client-ca"),
    ) else {
        return usage();
    };
    let trust_bundle = arg_value(&args, "--trust-bundle")
        .map(PathBuf::from)
        .and_then(|p| std::fs::read(p).ok())
        .map(|b| String::from_utf8_lossy(&b).to_string())
        .unwrap_or_default();

    let mut service = IngestService::new(trust_bundle);
    // Durable state must load before bootstrap inserts so the snapshot's
    // enrollment store is not clobbered; later inserts persist on top.
    // --state-dir (JSON snapshot) and --database-url (Postgres) are
    // mutually exclusive backends for the same PersistedState.
    let state_dir = arg_value(&args, "--state-dir");
    let database_url = arg_value(&args, "--database-url");
    if state_dir.is_some() && database_url.is_some() {
        eprintln!("--state-dir and --database-url are mutually exclusive");
        return usage();
    }
    if let Some(dir) = state_dir {
        if let Err(e) = service.set_state_dir(std::path::Path::new(&dir)) {
            eprintln!("state dir {dir}: {e}");
            return ExitCode::FAILURE;
        }
        eprintln!("durable state dir: {dir}");
    }
    if let Some(url) = database_url {
        if let Err(e) = service.set_database_url(&url) {
            eprintln!("database url: {e}");
            return ExitCode::FAILURE;
        }
        eprintln!("durable state: postgres");
    }
    // Repeatable: each file is {"token": "...", "record": {...}}; the record
    // (keyed by token hash) is what the store keeps.
    for token_path in all_arg_values(&args, "--bootstrap-token") {
        let raw = match std::fs::read(&token_path) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("read bootstrap token {token_path}: {e}");
                return std::process::ExitCode::FAILURE;
            }
        };
        let v: serde_json::Value = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("bad bootstrap token json {token_path}: {e}");
                return std::process::ExitCode::FAILURE;
            }
        };
        let rec = match v.get("record") {
            Some(r) => r.clone(),
            None => {
                eprintln!("bootstrap token missing record: {token_path}");
                return std::process::ExitCode::FAILURE;
            }
        };
        let record: pki::EnrollmentTokenRecord = match serde_json::from_value(rec) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("bad bootstrap token record {token_path}: {e}");
                return std::process::ExitCode::FAILURE;
            }
        };
        service.insert_token(record);
        eprintln!("loaded bootstrap token from {token_path}");
    }
    if let Some(agent_path) = arg_value(&args, "--bootstrap-agent") {
        let raw = match std::fs::read(&agent_path) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("read bootstrap agent {agent_path}: {e}");
                return std::process::ExitCode::FAILURE;
            }
        };
        let record: pki::EnrollmentRecord = match serde_json::from_slice(&raw) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("bad bootstrap agent json {agent_path}: {e}");
                return std::process::ExitCode::FAILURE;
            }
        };
        service.insert_agent(record);
        eprintln!("loaded bootstrap agent from {agent_path}");
    }
    // tls-ca for issuing agent client certs (§7.1). Two backends:
    //   --ca-url + --ca-tls-*  -> remote casvc over mTLS (production: the CA
    //                             key never lives in this process)
    //   --ca-cert/--ca-key/--trust-domain -> embedded issuer (tests/lab only)
    // Without either, enroll/renew fail closed.
    let remote_ca = arg_value(&args, "--ca-url");
    if remote_ca.is_some()
        && (arg_value(&args, "--ca-cert").is_some() || arg_value(&args, "--ca-key").is_some())
    {
        eprintln!("--ca-url and --ca-cert/--ca-key are mutually exclusive");
        return usage();
    }
    match remote_ca {
        Some(ca_url) => {
            let (Some(ca_path), Some(cert_path), Some(key_path)) = (
                arg_value(&args, "--ca-tls-ca"),
                arg_value(&args, "--ca-tls-cert"),
                arg_value(&args, "--ca-tls-key"),
            ) else {
                eprintln!("--ca-url requires --ca-tls-ca/--ca-tls-cert/--ca-tls-key");
                return usage();
            };
            let read = |p: &str| match std::fs::read(p) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("read {p}: {e}");
                    std::process::exit(1);
                }
            };
            if let Err(e) = service.set_ca_remote(
                &ca_url,
                &read(&ca_path),
                &read(&cert_path),
                &read(&key_path),
            ) {
                eprintln!("ca upstream {ca_url}: {e}");
                return ExitCode::FAILURE;
            }
            eprintln!("remote tls-ca configured: {ca_url}");
        }
        None => match (
            arg_value(&args, "--ca-cert"),
            arg_value(&args, "--ca-key"),
            arg_value(&args, "--trust-domain"),
        ) {
            (Some(cert_path), Some(key_path), Some(domain)) => {
                let cert_pem = match std::fs::read_to_string(&cert_path) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("read ca cert {cert_path}: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                let key_pem = match std::fs::read_to_string(&key_path) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("read ca key {key_path}: {e}");
                        return ExitCode::FAILURE;
                    }
                };
                if let Err(e) = service.set_ca(&cert_pem, &key_pem, &domain) {
                    eprintln!("load tls-ca: {e}");
                    return ExitCode::FAILURE;
                }
                eprintln!("embedded tls-ca loaded (trust domain {domain})");
            }
            (None, None, None) => {
                eprintln!("warning: no CA backend; enroll/renew disabled");
            }
            _ => {
                eprintln!("--ca-cert, --ca-key and --trust-domain must be given together");
                return usage();
            }
        },
    }
    // Lab-only: shorten issued agent-cert lifetime so renewal (§8.8) is
    // exercised in bounded acceptance runs. Requires the tls-ca flags.
    if let Some(ttl) = arg_value(&args, "--agent-cert-ttl-secs") {
        let secs = ttl.parse::<i64>().unwrap_or(-1);
        if let Err(e) = service.set_cert_ttl_secs(secs) {
            eprintln!("agent cert ttl: {e}");
            return ExitCode::FAILURE;
        }
        eprintln!("agent cert ttl override: {secs}s");
    }
    // Control-plane identities allowed on the mTLS listener for /dispatch,
    // /results, /inventory, /audit, /module-stats and /admin/restart. These
    // are SPIFFE URI SANs on client certs issued to control-plane services
    // (API, rollout controller, ops tooling) — never agent identities.
    let control_plane_sans = all_arg_values(&args, "--control-plane-san");
    if !control_plane_sans.is_empty() {
        eprintln!(
            "control-plane routes enabled for {} SAN(s)",
            control_plane_sans.len()
        );
    }
    // §13 audit checkpoints: ingest computes per-tenant commitments and posts
    // them to ckptsvc over mTLS; ckptsvc signs + appends to the publish store.
    // --checkpoint-url requires the same style of client identity flags as
    // --ca-url; --checkpoint-secs defaults to hourly when the URL is set.
    let checkpoint_url = arg_value(&args, "--checkpoint-url");
    let checkpoint_secs = match (
        checkpoint_url.as_ref(),
        arg_value(&args, "--checkpoint-secs"),
    ) {
        (Some(_), Some(s)) => match s.parse::<u64>() {
            Ok(n) if n > 0 => n,
            _ => {
                eprintln!("--checkpoint-secs must be a positive integer");
                return usage();
            }
        },
        (Some(_), None) => 3600,
        (None, Some(_)) => {
            eprintln!("--checkpoint-secs requires --checkpoint-url");
            return usage();
        }
        (None, None) => 0,
    };
    if let Some(url) = &checkpoint_url {
        let (Some(ca_path), Some(cert_path), Some(key_path)) = (
            arg_value(&args, "--checkpoint-tls-ca"),
            arg_value(&args, "--checkpoint-tls-cert"),
            arg_value(&args, "--checkpoint-tls-key"),
        ) else {
            eprintln!("--checkpoint-url requires --checkpoint-tls-ca/--checkpoint-tls-cert/--checkpoint-tls-key");
            return usage();
        };
        let read = |p: &str| match std::fs::read(p) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("read {p}: {e}");
                std::process::exit(1);
            }
        };
        if let Err(e) =
            service.set_checkpoint_remote(url, &read(&ca_path), &read(&cert_path), &read(&key_path))
        {
            eprintln!("checkpoint upstream: {e}");
            return ExitCode::FAILURE;
        }
        eprintln!("audit checkpoints enabled: {url} every {checkpoint_secs}s");
    }
    let server = IngestServer::new(service);
    let enroll_listener = match tokio::net::TcpListener::bind(&enroll_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind enroll {enroll_addr}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mtls_listener = match tokio::net::TcpListener::bind(&mtls_addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind mtls {mtls_addr}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tls1 = match ServerTlsFiles::load(&cert, &key, &client_ca) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("tls: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tls2 = match ServerTlsFiles::load(&cert, &key, &client_ca) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("tls: {e}");
            return ExitCode::FAILURE;
        }
    };
    let s1 = server.clone();
    let s2 = server.clone();
    let enroll_task = tokio::spawn(async move { s1.serve_enroll(enroll_listener, tls1).await });
    let sans = control_plane_sans;
    let mtls_task = tokio::spawn(async move { s2.serve_mtls(mtls_listener, tls2, sans).await });
    let checkpoint_task = if checkpoint_secs > 0 {
        let svc = server.service.clone();
        Some(tokio::spawn(async move {
            let mut interval =
                tokio::time::interval(std::time::Duration::from_secs(checkpoint_secs));
            loop {
                interval.tick().await;
                // Short lock: snapshot the client + pending checkpoints, then
                // release before any blocking HTTP so request handlers are
                // never stalled behind a slow ckptsvc.
                let (client, pending) = {
                    let service = svc.lock().await;
                    match service.checkpoint_client() {
                        Some(c) => (c, service.pending_checkpoints()),
                        None => continue,
                    }
                };
                let mut outcomes = Vec::with_capacity(pending.len());
                for cp in pending {
                    let c = client.clone();
                    let body = cp.clone();
                    let r = tokio::task::spawn_blocking(move || c.post(&body)).await;
                    outcomes.push((cp, r));
                }
                let mut service = svc.lock().await;
                let mut posted = 0usize;
                for (cp, r) in outcomes {
                    match r {
                        Ok(Ok(_)) => {
                            if let Err(e) = service.checkpoint_posted(&cp.tenant_id) {
                                eprintln!("[ingest] checkpoint persist: {e}");
                            } else {
                                posted += 1;
                            }
                        }
                        Ok(Err(e)) => {
                            eprintln!("[ingest] checkpoint {} v{}: {e}", cp.tenant_id, cp.version)
                        }
                        Err(e) => eprintln!("[ingest] checkpoint task join: {e}"),
                    }
                }
                if posted > 0 {
                    eprintln!("[ingest] published {posted} audit checkpoint(s)");
                }
            }
        }))
    } else {
        None
    };
    tokio::select! {
        r = enroll_task => eprintln!("enroll listener exited: {r:?}"),
        r = mtls_task => eprintln!("mtls listener exited: {r:?}"),
        r = async { checkpoint_task.unwrap().await }, if checkpoint_secs > 0 => {
            eprintln!("checkpoint task exited: {r:?}")
        }
    }
    ExitCode::FAILURE
}
