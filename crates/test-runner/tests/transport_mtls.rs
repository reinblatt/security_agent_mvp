use agent::transport::{build_client_config, TransportFiles};
use ingest::tls::{build_enroll_server_config, build_mtls_server_config, ServerTlsFiles};
use pki::agent_san_uri;
use rustls::pki_types::ServerName;
use std::fs;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn skip_without_openssl() -> bool {
    if !test_runner::openssl_available() {
        eprintln!("skipping: openssl/sh not available");
        return true;
    }
    false
}

fn run(cmd: &str, args: &[&str]) {
    let status = Command::new(cmd).args(args).status().unwrap();
    assert!(status.success(), "external command failed");
}

fn openssl(args: &[&str]) {
    run("openssl", args);
}

/// `openssl s_client` can hang on some platforms after the handshake fails;
/// bound every invocation so a stuck client cannot hang the suite.
fn openssl_output(args: &[&str]) -> Output {
    let mut child = Command::new("openssl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if start.elapsed() > Duration::from_secs(30) {
            let _ = child.kill();
            return child.wait_with_output().unwrap();
        }
        std::thread::sleep(Duration::from_millis(50));
    }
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

fn spki_pin(cert_pem_path: &std::path::Path) -> String {
    // `sh` mangles Windows backslash paths; forward slashes work for the
    // openssl binaries on both native Windows and POSIX.
    let cert_arg = cert_pem_path.to_string_lossy().replace('\\', "/");
    let out = Command::new("sh")
        .arg("-c")
        .arg(format!(
            "openssl x509 -in '{cert_arg}' -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | xxd -p -c 256",
        ))
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[tokio::test]
async fn mtls_happy_path_uses_tls13_and_hybrid_kx() {
    if skip_without_openssl() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("mtls-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    make_ca(&dir, "ca", "test-ca");
    make_server_cert(&dir, "ca", "server", "localhost");
    let uri = agent_san_uri("example.com", "tenant-a", "AGENT1");
    make_client_cert(&dir, "ca", "client", &uri);

    let server_files = ServerTlsFiles::load(
        dir.join("server.pem"),
        dir.join("server.key"),
        dir.join("ca.pem"),
    )
    .unwrap();
    let server_cfg = build_mtls_server_config(&server_files).unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(stream).await.unwrap();
        let (_, conn) = tls.get_ref();
        assert_eq!(
            conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        let kx = conn.negotiated_key_exchange_group().unwrap();
        assert_eq!(kx.name(), rustls::NamedGroup::X25519MLKEM768);
        let peer = conn.peer_certificates().unwrap();
        assert!(!peer.is_empty());
        tls.write_all(b"ok").await.unwrap();
        tls.shutdown().await.unwrap();
    });

    let pin = spki_pin(&dir.join("server.pem"));
    let client_files = TransportFiles::load(
        dir.join("ca.pem"),
        dir.join("client.pem"),
        dir.join("client.key"),
        vec![pin],
        "localhost",
    )
    .unwrap();
    let client_cfg = build_client_config(&client_files).unwrap();
    let connector = TlsConnector::from(client_cfg);
    let stream = TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap().to_owned();
    let mut tls = connector.connect(server_name, stream).await.unwrap();
    let mut buf = [0u8; 2];
    tls.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ok");
    server.await.unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn agent_rejects_server_from_different_ca() {
    if skip_without_openssl() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("mtls-badca-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    make_ca(&dir, "ca", "good-ca");
    make_ca(&dir, "evil", "evil-ca");
    make_server_cert(&dir, "evil", "server", "localhost");
    let uri = agent_san_uri("example.com", "tenant-a", "AGENT1");
    make_client_cert(&dir, "ca", "client", &uri);

    // server presents evil cert but is configured with evil as its own identity; client trusts good ca only.
    let server_files = ServerTlsFiles::load(
        dir.join("server.pem"),
        dir.join("server.key"),
        dir.join("evil.pem"),
    )
    .unwrap();
    let server_cfg = build_enroll_server_config(&server_files).unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let _ = acceptor.accept(stream).await; // expected to fail
    });

    let pin = spki_pin(&dir.join("ca.pem"));
    let client_files = TransportFiles::load(
        dir.join("ca.pem"),
        dir.join("client.pem"),
        dir.join("client.key"),
        vec![pin],
        "localhost",
    )
    .unwrap();
    let client_cfg = build_client_config(&client_files).unwrap();
    let connector = TlsConnector::from(client_cfg);
    let stream = TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap().to_owned();
    let res = connector.connect(server_name, stream).await;
    assert!(res.is_err());
    server.await.unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mtls_server_rejects_client_without_cert() {
    if skip_without_openssl() {
        return;
    }
    let dir = std::env::temp_dir().join(format!("mtls-nocert-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    make_ca(&dir, "ca", "test-ca");
    make_server_cert(&dir, "ca", "server", "localhost");

    let server_files = ServerTlsFiles::load(
        dir.join("server.pem"),
        dir.join("server.key"),
        dir.join("ca.pem"),
    )
    .unwrap();
    let server_cfg = build_mtls_server_config(&server_files).unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let res = acceptor.accept(stream).await;
        assert!(res.is_err());
    });

    // client trusts server but presents no client cert.
    let mut roots = rustls::RootCertStore::empty();
    let ca_pem = fs::read(dir.join("ca.pem")).unwrap();
    for cert in rustls_pemfile::certs(&mut &ca_pem[..]) {
        roots.add(cert.unwrap()).unwrap();
    }
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider.clone()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(cfg));
    let stream = TcpStream::connect(addr).await.unwrap();
    let server_name = ServerName::try_from("localhost").unwrap().to_owned();
    let res = connector.connect(server_name, stream).await;
    // either client sees alert or server rejects; accept either
    if let Ok(mut tls) = res {
        let mut buf = [0u8; 1];
        let _ = tls.read(&mut buf).await; // may fail after alert
    }
    server.await.unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mtls_server_rejects_tls12_only_client() {
    if skip_without_openssl() {
        return;
    }
    let dir = env_temp_dir("mtls-tls12");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    make_ca(&dir, "ca", "test-ca");
    make_server_cert(&dir, "ca", "server", "localhost");

    let server_files = ServerTlsFiles::load(
        dir.join("server.pem"),
        dir.join("server.key"),
        dir.join("ca.pem"),
    )
    .unwrap();
    let server_cfg = build_mtls_server_config(&server_files).unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        assert!(acceptor.accept(stream).await.is_err());
    });

    let target = addr.to_string();
    let ca_file = dir.join("ca.pem");
    let ca_file = ca_file.to_string_lossy();
    let output = openssl_output(&[
        "s_client",
        "-connect",
        target.as_str(),
        "-CAfile",
        ca_file.as_ref(),
        "-tls1_2",
        "-servername",
        "localhost",
        "-brief",
    ]);
    assert!(
        !output.status.success(),
        "TLS 1.2-only OpenSSL client unexpectedly succeeded:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    server.await.unwrap();
    let _ = fs::remove_dir_all(&dir);
}

fn env_temp_dir(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("{name}-{}", std::process::id()))
}
