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

fn usage() -> ExitCode {
    eprintln!("usage: ingest --enroll-addr <addr> --mtls-addr <addr> --cert <pem> --key <pem> --client-ca <pem> [--trust-bundle <pem>]");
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

    let service = IngestService::new(trust_bundle);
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
    let mtls_task = tokio::spawn(async move { s2.serve_mtls(mtls_listener, tls2).await });
    tokio::select! {
        r = enroll_task => eprintln!("enroll listener exited: {r:?}"),
        r = mtls_task => eprintln!("mtls listener exited: {r:?}"),
    }
    ExitCode::FAILURE
}
