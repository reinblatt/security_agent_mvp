use casvc::server::{serve, CaFiles};
use casvc::CaService;
use pki::CaIssuer;
use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;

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
    eprintln!(
        "usage: casvc --addr <ip:port> --cert <pem> --key <pem> --client-ca <pem> --ca-cert <pem> --ca-key <pem> --trust-domain <domain> [--client-san <spiffe-uri>]... [--cert-ttl-secs <n>]"
    );
    ExitCode::from(2)
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let (
        Some(addr),
        Some(cert),
        Some(key),
        Some(client_ca),
        Some(ca_cert),
        Some(ca_key),
        Some(trust_domain),
    ) = (
        arg_value(&args, "--addr"),
        arg_value(&args, "--cert"),
        arg_value(&args, "--key"),
        arg_value(&args, "--client-ca"),
        arg_value(&args, "--ca-cert"),
        arg_value(&args, "--ca-key"),
        arg_value(&args, "--trust-domain"),
    )
    else {
        return usage();
    };
    let addr: SocketAddr = match addr.parse() {
        Ok(a) => a,
        Err(_) => return usage(),
    };
    let ca_cert_pem = match std::fs::read_to_string(&ca_cert) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("read ca cert {ca_cert}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let ca_key_pem = match std::fs::read_to_string(&ca_key) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("read ca key {ca_key}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut issuer = match CaIssuer::load(&ca_cert_pem, &ca_key_pem) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("load tls-ca: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Some(ttl) = arg_value(&args, "--cert-ttl-secs") {
        let secs = ttl.parse::<i64>().unwrap_or(-1);
        if let Err(e) = issuer.set_cert_ttl_secs(secs) {
            eprintln!("cert ttl: {e}");
            return ExitCode::FAILURE;
        }
        eprintln!("issued cert ttl override: {secs}s");
    }
    let client_sans = all_arg_values(&args, "--client-san");
    if client_sans.is_empty() {
        eprintln!("warning: no --client-san; /issue will refuse every caller");
    }
    let service = Arc::new(CaService::new(issuer, client_sans, trust_domain));
    let files = match CaFiles::load(&cert, &key, &client_ca) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("tls files: {e}");
            return ExitCode::FAILURE;
        }
    };
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind {addr}: {e}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!("casvc listening with mTLS on {addr}");
    if let Err(e) = serve(listener, files, service).await {
        eprintln!("serve: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
