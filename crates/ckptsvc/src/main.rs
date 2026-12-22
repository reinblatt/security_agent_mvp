use ckptsvc::server::{serve, CkptFiles};
use ckptsvc::CheckpointService;
use std::net::SocketAddr;
use std::path::PathBuf;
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
        "usage: ckptsvc --addr <ip:port> --cert <pem> --key <pem> --client-ca <pem> --key-file <hybrid-key.json> --publish-dir <dir> [--client-san <spiffe-uri>]..."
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
        Some(key_file),
        Some(publish_dir),
    ) = (
        arg_value(&args, "--addr"),
        arg_value(&args, "--cert"),
        arg_value(&args, "--key"),
        arg_value(&args, "--client-ca"),
        arg_value(&args, "--key-file"),
        arg_value(&args, "--publish-dir"),
    )
    else {
        return usage();
    };
    let addr: SocketAddr = match addr.parse() {
        Ok(a) => a,
        Err(_) => return usage(),
    };
    let client_sans = all_arg_values(&args, "--client-san");
    if client_sans.is_empty() {
        eprintln!("warning: no --client-san; /checkpoint will refuse every caller");
    }
    let service = match CheckpointService::new(
        &PathBuf::from(&key_file),
        client_sans,
        PathBuf::from(&publish_dir),
    ) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("checkpoint service: {e}");
            return ExitCode::FAILURE;
        }
    };
    let files = match CkptFiles::load(&cert, &key, &client_ca) {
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
    eprintln!("ckptsvc listening with mTLS on {addr}, publishing to {publish_dir}");
    if let Err(e) = serve(listener, files, service).await {
        eprintln!("serve: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
