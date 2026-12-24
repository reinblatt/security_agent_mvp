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
    assert!(status.success(), "command execution failed: {cmd}");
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
    http_post_headers(addr, cfg, path, &[], body).await
}

async fn http_post_headers(
    addr: std::net::SocketAddr,
    cfg: Arc<rustls::ClientConfig>,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> (String, String) {
    let connector = TlsConnector::from(cfg);
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap().to_owned();
    let mut tls = connector.connect(server_name, stream).await.unwrap();
    let mut req = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n", body.len());
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str(&format!("\r\n{body}"));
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
    // §8.3: agent_id is derived from the identity keys — generate them first
    // so the SAN, CSR, and enroll body all carry the derived id.
    let identity = crypto::HybridSecretKey::generate();
    let pubkey = identity.public_key();
    let agent_id = crypto::agent_id(&pubkey);
    let uri = agent_san_uri("example.com", "tenant-a", &agent_id);
    make_client_cert(&dir, "ca", "client", &uri);

    let mut svc = IngestService::new("trust-bundle-pem");
    // The openssl CA doubles as tls-ca: ingest now issues the enroll cert.
    svc.set_ca(
        &fs::read_to_string(dir.join("ca.pem")).unwrap(),
        &fs::read_to_string(dir.join("ca.key")).unwrap(),
        "example.com",
    )
    .unwrap();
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
        let _ = s2.serve_mtls(mtls_listener, tls_files2, Vec::new()).await;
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
    let (csr_pem, _tls_key) = pki::generate_client_csr(&agent_id).unwrap();
    let body = serde_json::json!({
        "token": token,
        "agent_id": agent_id,
        "tenant_id": "tenant-a",
        "csr_pem": csr_pem,
        "hostname": "h",
        "os": "linux",
        "machine_id_hash": "m",
        "identity_ed25519": hex::encode(pubkey.ed25519.to_bytes()),
        "identity_ml_dsa": hex::encode(pubkey.ml_dsa.to_bytes()),
    })
    .to_string();
    let (status, resp) = http_post(enroll_addr, noauth.clone(), "/enroll", &body).await;
    assert!(status.contains("200"), "{status} {resp}");
    assert!(resp.contains(&format!("\"agent_id\":\"{agent_id}\"")));
    assert!(resp.contains("\"env\":\"prod\""));
    assert!(resp.contains("cert_chain_pem"));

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
    let renew_csr = pki::generate_client_csr("AGENT1").unwrap().0;
    let renew_body = serde_json::json!({ "csr_pem": renew_csr }).to_string();
    let (status, resp) = http_post(mtls_addr, mtls_cfg.clone(), "/agent/renew", &renew_body).await;
    assert!(status.contains("200"), "{status} {resp}");
    assert!(resp.contains("cert_chain_pem"), "{resp}");
    let (status, resp) = http_get(mtls_addr, mtls_cfg.clone(), "/agent/jobs").await;
    assert!(status.contains("200"), "{status} {resp}");
    assert!(resp.contains("\"jobs\":[]"));

    // --- control-plane routes are not on the enroll listener ---
    // /dispatch moved to the mTLS listener behind a configured control-plane
    // SAN; on the enroll listener it does not exist at all.
    let (status, _) = http_post(
        enroll_addr,
        noauth.clone(),
        "/dispatch",
        "{\"agent_id\":\"AGENT1\",\"envelope\":{\"envelope_version\":1,\"payload\":\"e30=\",\"signatures\":[],\"approvals\":[]}}",
    )
    .await;
    assert!(
        status.contains("404"),
        "dispatch on enroll listener must not exist: {status}"
    );

    t1.abort();
    t2.abort();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn dispatch_flow_enabled() {
    if skip_without_openssl() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("ingest-dispatch-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    make_ca(&dir, "ca", "test-ca");
    make_server_cert(&dir, "ca", "server", "localhost");
    let uri = agent_san_uri("example.com", "tenant-a", "AGENT1");
    make_client_cert(&dir, "ca", "client", &uri);
    // Control-plane identity: a service cert whose SPIFFE SAN is configured
    // on the mTLS listener — distinct from any agent SAN.
    let cp_uri = "spiffe://example.com/service/control-plane";
    make_client_cert(&dir, "ca", "cp-client", cp_uri);

    let mut svc = IngestService::new("trust-bundle-pem");
    // Pre-enroll AGENT1 directly (cert already issued out-of-band, as in lab).
    svc.insert_agent(pki::EnrollmentRecord {
        agent_id: "AGENT1".into(),
        tenant_id: "tenant-a".into(),
        env: "prod".into(),
        hostname: "h".into(),
        os: "linux".into(),
        machine_id_hash: "m".into(),
        cert_serial: "s1".into(),
        revoked: false,
        identity_ed25519: String::new(),
        identity_ml_dsa: String::new(),
    });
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
        let _ = s2
            .serve_mtls(
                mtls_listener,
                tls_files2,
                vec!["spiffe://example.com/service/control-plane".to_string()],
            )
            .await;
    });

    // Client configs: no-auth for enroll, mTLS for agent + control-plane.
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
    let server_pin =
        agent::transport::spki_pin_hex_from_cert_pem(&fs::read(dir.join("server.pem")).unwrap())
            .unwrap();
    let client_files = agent::transport::TransportFiles::load(
        dir.join("ca.pem"),
        dir.join("client.pem"),
        dir.join("client.key"),
        vec![server_pin.clone()],
        "localhost",
    )
    .unwrap();
    let mtls_cfg = agent::transport::build_client_config(&client_files).unwrap();
    let cp_files = agent::transport::TransportFiles::load(
        dir.join("ca.pem"),
        dir.join("cp-client.pem"),
        dir.join("cp-client.key"),
        vec![server_pin],
        "localhost",
    )
    .unwrap();
    let cp_cfg = agent::transport::build_client_config(&cp_files).unwrap();

    // Dispatch requires the control-plane client identity on the mTLS
    // listener; the enroll listener does not route it at all.
    // Dispatch requires a parseable JobBody payload (jobs are acked by
    // job_id, so unparseable envelopes could never be acknowledged).
    let job_body = serde_json::json!({
        "job_id": "job-x",
        "nonce": "n",
        "tenant_id": "t1",
        "agent_id": "AGENT1",
        "action": "inventory",
        "params": {},
        "issued_at": 1,
        "expires_at": 100,
        "requested_by": {"kind": "system", "id": "s"},
        "on_behalf_of": null,
        "policy_version": 1,
        "trust_version": 1
    });
    let envelope = serde_json::json!({
        "envelope_version": 1,
        "payload": proto::b64_encode(&serde_json::to_vec(&job_body).unwrap()),
        "signatures": [],
        "approvals": []
    });
    let dispatch_body = serde_json::json!({
        "agent_id": "AGENT1",
        "envelope": envelope,
    })
    .to_string();
    let (status, _) = http_post(enroll_addr, noauth.clone(), "/dispatch", &dispatch_body).await;
    assert!(status.contains("404"), "enroll listener: {status}");

    // An enrolled agent cert is a valid mTLS client but not a control-plane
    // identity — the route is not exposed to it.
    let (status, _) = http_post(mtls_addr, mtls_cfg.clone(), "/dispatch", &dispatch_body).await;
    assert!(status.contains("404"), "agent cert on /dispatch: {status}");

    let (status, resp) = http_post(mtls_addr, cp_cfg.clone(), "/dispatch", &dispatch_body).await;
    assert!(status.contains("200"), "{status} {resp}");

    // Agent polls and receives the envelope.
    let (status, resp) = http_get(mtls_addr, mtls_cfg.clone(), "/agent/jobs").await;
    assert!(status.contains("200"), "{status} {resp}");
    assert!(resp.contains("\"jobs\":["), "{resp}");
    assert!(resp.contains("AGENT1"), "{resp}");

    // At-least-once: the job stays queued until the agent's result acks it.
    let (status, resp) = http_get(mtls_addr, mtls_cfg.clone(), "/agent/jobs").await;
    assert!(status.contains("200"), "{status} {resp}");
    assert!(resp.contains("\"jobs\":["), "{resp}");

    // Agent posts a result; accepted for the owning agent.
    let result_body = serde_json::json!({
        "job_id": "job-x",
        "action": "inventory",
        "decision": "refused",
        "reason": "bad_signature"
    })
    .to_string();
    let (status, resp) =
        http_post(mtls_addr, mtls_cfg.clone(), "/agent/result", &result_body).await;
    assert!(status.contains("200"), "{status} {resp}");

    // The result acked the job: the queue is empty on the next poll.
    let (status, resp) = http_get(mtls_addr, mtls_cfg.clone(), "/agent/jobs").await;
    assert!(status.contains("200"), "{status} {resp}");
    assert!(resp.contains("\"jobs\":[]"), "{resp}");

    // Control-plane reads work with the control-plane identity.
    let (status, resp) = http_get(mtls_addr, cp_cfg.clone(), "/results").await;
    assert!(status.contains("200"), "{status} {resp}");

    t1.abort();
    t2.abort();
    let _ = fs::remove_dir_all(&dir);
}
