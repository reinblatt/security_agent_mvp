use ingest::server::IngestServer;
use ingest::tls::ServerTlsFiles;
use ingest::IngestService;
use pki::{agent_san_uri, generate_token, EnrollmentTokenRecord};
use rustls::pki_types::ServerName;
use std::fs;
use std::process::Command;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsConnector;

fn skip_without_openssl() -> bool {
    if !test_runner::openssl_available() {
        eprintln!("skipping: openssl/sh not available");
        return true;
    }
    false
}

fn run(cmd: &str, args: &[&str]) {
    let status = Command::new(cmd).args(args).status().unwrap();
    assert!(status.success(), "{cmd} {args:?}");
}
fn openssl(args: &[&str]) {
    run("openssl", args);
}
fn make_ca(dir: &std::path::Path, name: &str, cn: &str) {
    let key = dir.join(format!("{name}.key"));
    let cert = dir.join(format!("{name}.pem"));
    openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-keyout",
        key.to_str().unwrap(),
        "-out",
        cert.to_str().unwrap(),
        "-days",
        "1",
        "-nodes",
        "-subj",
        &format!("/CN={cn}"),
    ]);
}
fn make_server_cert(dir: &std::path::Path, ca: &str, name: &str, dns: &str) {
    let ca_key = dir.join(format!("{ca}.key"));
    let ca_cert = dir.join(format!("{ca}.pem"));
    let key = dir.join(format!("{name}.key"));
    let csr = dir.join(format!("{name}.csr"));
    let cert = dir.join(format!("{name}.pem"));
    let ext = dir.join(format!("{name}.ext"));
    fs::write(&ext, format!("subjectAltName=DNS:{dns}\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature,keyEncipherment\n")).unwrap();
    openssl(&[
        "req",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-keyout",
        key.to_str().unwrap(),
        "-out",
        csr.to_str().unwrap(),
        "-nodes",
        "-subj",
        &format!("/CN={name}"),
    ]);
    openssl(&[
        "x509",
        "-req",
        "-in",
        csr.to_str().unwrap(),
        "-CA",
        ca_cert.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        cert.to_str().unwrap(),
        "-days",
        "1",
        "-sha256",
        "-extfile",
        ext.to_str().unwrap(),
    ]);
}
fn make_client_cert(dir: &std::path::Path, ca: &str, name: &str, uri: &str) {
    let ca_key = dir.join(format!("{ca}.key"));
    let ca_cert = dir.join(format!("{ca}.pem"));
    let key = dir.join(format!("{name}.key"));
    let csr = dir.join(format!("{name}.csr"));
    let cert = dir.join(format!("{name}.pem"));
    let ext = dir.join(format!("{name}.ext"));
    fs::write(
        &ext,
        format!(
            "subjectAltName=URI:{uri}\nextendedKeyUsage=clientAuth\nkeyUsage=digitalSignature\n"
        ),
    )
    .unwrap();
    openssl(&[
        "req",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-keyout",
        key.to_str().unwrap(),
        "-out",
        csr.to_str().unwrap(),
        "-nodes",
        "-subj",
        &format!("/CN={name}"),
    ]);
    openssl(&[
        "x509",
        "-req",
        "-in",
        csr.to_str().unwrap(),
        "-CA",
        ca_cert.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        cert.to_str().unwrap(),
        "-days",
        "1",
        "-sha256",
        "-extfile",
        ext.to_str().unwrap(),
    ]);
}

async fn http_post(
    addr: std::net::SocketAddr,
    cfg: Arc<rustls::ClientConfig>,
    path: &str,
    body: &str,
) -> (String, String) {
    let connector = TlsConnector::from(cfg);
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap().to_owned();
    let mut tls = connector.connect(server_name, stream).await.unwrap();
    let req = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
    tls.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    tls.read_to_string(&mut out).await.unwrap();
    let mut parts = out.split("\r\n\r\n");
    let status = parts
        .next()
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    let body = parts.next().unwrap_or("").to_string();
    (status, body)
}
async fn http_get(
    addr: std::net::SocketAddr,
    cfg: Arc<rustls::ClientConfig>,
    path: &str,
) -> (String, String) {
    let connector = TlsConnector::from(cfg);
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap().to_owned();
    let mut tls = connector.connect(server_name, stream).await.unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    tls.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    tls.read_to_string(&mut out).await.unwrap();
    let mut parts = out.split("\r\n\r\n");
    let status = parts
        .next()
        .unwrap_or("")
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    let body = parts.next().unwrap_or("").to_string();
    (status, body)
}

#[tokio::test]
async fn enroll_then_mtls_renew_and_jobs() {
    if skip_without_openssl() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("ingest-http-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    make_ca(&dir, "ca", "test-ca");
    make_server_cert(&dir, "ca", "server", "localhost");
    let uri = agent_san_uri("example.com", "tenant-a", "AGENT1");
    make_client_cert(&dir, "ca", "client", &uri);

    let mut svc = IngestService::new("trust-bundle-pem");
    let token = generate_token();
    svc.insert_token(EnrollmentTokenRecord::new(
        &token,
        "tenant-a",
        "prod",
        1,
        4_102_444_800,
        "admin",
    ));
    let server = IngestServer::new(svc);

    let enroll_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let enroll_addr = enroll_listener.local_addr().unwrap();
    let mtls_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mtls_addr = mtls_listener.local_addr().unwrap();
    let tls_files = ServerTlsFiles::load(
        dir.join("server.pem"),
        dir.join("server.key"),
        dir.join("ca.pem"),
    )
    .unwrap();
    let tls_files2 = ServerTlsFiles::load(
        dir.join("server.pem"),
        dir.join("server.key"),
        dir.join("ca.pem"),
    )
    .unwrap();
    let s1 = server.clone();
    let t1 = tokio::spawn(async move {
        let _ = s1.serve_enroll(enroll_listener, tls_files).await;
    });
    let s2 = server.clone();
    let t2 = tokio::spawn(async move {
        let _ = s2.serve_mtls(mtls_listener, tls_files2).await;
    });

    // enroll over TLS (no client auth)
    let mut roots = rustls::RootCertStore::empty();
    let ca_pem = fs::read(dir.join("ca.pem")).unwrap();
    for cert in rustls_pemfile::certs(&mut &ca_pem[..]) {
        roots.add(cert.unwrap()).unwrap();
    }
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let noauth = Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(provider.clone()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_no_client_auth(),
    );
    let body = format!("{{\"token\":\"{}\",\"agent_id\":\"AGENT1\",\"tenant_id\":\"tenant-a\",\"csr_pem\":\"csr\",\"hostname\":\"h\",\"os\":\"linux\",\"machine_id_hash\":\"m\"}}", token);
    let (status, resp) = http_post(enroll_addr, noauth.clone(), "/enroll", &body).await;
    assert!(status.contains("200"), "{status} {resp}");
    assert!(resp.contains("\"agent_id\":\"AGENT1\""));
    assert!(resp.contains("\"env\":\"prod\""));

    // mTLS renew/jobs
    let client_files = agent::transport::TransportFiles::load(
        dir.join("ca.pem"),
        dir.join("client.pem"),
        dir.join("client.key"),
        vec![agent::transport::spki_pin_hex_from_cert_pem(
            &fs::read(dir.join("server.pem")).unwrap(),
        )
        .unwrap()],
        "localhost",
    )
    .unwrap();
    let mtls_cfg = agent::transport::build_client_config(&client_files).unwrap();
    let (status, resp) = http_post(
        mtls_addr,
        mtls_cfg.clone(),
        "/agent/renew",
        "{\"csr_pem\":\"new\"}",
    )
    .await;
    assert!(status.contains("200"), "{status} {resp}");
    let (status, resp) = http_get(mtls_addr, mtls_cfg.clone(), "/agent/jobs").await;
    assert!(status.contains("200"), "{status} {resp}");
    assert!(resp.contains("\"jobs\":[]"));

    t1.abort();
    t2.abort();
    let _ = fs::remove_dir_all(&dir);
}
