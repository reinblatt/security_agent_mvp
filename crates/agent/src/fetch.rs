//! Signed-artifact fetching (§11, Phase 7).
//!
//! Downloads the bytes pinned by a signed [`TargetRelease`] from the
//! repository base carried inside the signed [`TargetsMetadata`]. This is the
//! transport half of the update path: `trust` decides *what* may run, this
//! module decides *how the bytes arrive*. Integrity does not depend on TLS —
//! every response is checked against the release's sha256/length pin before
//! the bytes are returned, and the pin is re-verified by the executor at load
//! time.
//!
//! Scope notes:
//! * HTTP/1.1 only, `Connection: close`, no redirects (a 3xx is an error —
//!   mirrors must serve the canonical path directly).
//! * `Content-Length` and `chunked` bodies are supported; anything else
//!   requires EOF termination.
//! * HTTPS uses the caller-supplied rustls `ClientConfig` (in production the
//!   same private-root + SPKI-pin config as the ingest transport). Plain
//!   `http://` is permitted because the signed hash pin makes tampering
//!   detectable; deployments that need confidentiality must publish an
//!   `https://` repository base.

use rustls::pki_types::ServerName;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use trust::{TargetRelease, TargetsMetadata};

/// Default cap on a single artifact download. Agent binaries and WASM
/// modules are far smaller; the cap exists so a malicious or broken mirror
/// cannot exhaust agent memory.
pub const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 256 * 1024 * 1024;

const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_HEAD_BYTES: usize = 64 * 1024;

#[derive(Debug, Error)]
pub enum FetchError {
    #[error("targets metadata has no repository_base")]
    NoRepository,
    #[error("invalid artifact URL: {0}")]
    BadUrl(String),
    #[error("https fetch requires a TLS client config")]
    TlsRequired,
    #[error("connect failed: {0}")]
    Connect(String),
    #[error("request timed out")]
    Timeout,
    #[error("malformed HTTP response: {0}")]
    Malformed(String),
    #[error("server returned status {0}")]
    Status(u16),
    #[error("redirects are not followed (status {0})")]
    Redirect(u16),
    #[error("artifact exceeds {limit} byte cap")]
    TooLarge { limit: u64 },
    #[error("sha256 mismatch for fetched artifact")]
    HashMismatch,
    #[error("length mismatch: release pins {expected} bytes, got {got}")]
    LengthMismatch { expected: u64, got: u64 },
}

#[derive(Clone)]
pub struct ArtifactFetcher {
    max_bytes: u64,
    timeout: Duration,
}

impl Default for ArtifactFetcher {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ARTIFACT_BYTES)
    }
}

impl ArtifactFetcher {
    pub fn new(max_bytes: u64) -> Self {
        Self {
            max_bytes,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Download the bytes for `release` and verify them against the signed
    /// pin. `tls` is required for `https://` repository bases and ignored for
    /// `http://`.
    pub async fn fetch(
        &self,
        tls: Option<Arc<rustls::ClientConfig>>,
        meta: &TargetsMetadata,
        release: &TargetRelease,
    ) -> Result<Vec<u8>, FetchError> {
        let url = meta.artifact_url(release).ok_or(FetchError::NoRepository)?;
        self.get_url(tls, &url, Some(release)).await
    }

    /// GET arbitrary bytes from `url` with **no** integrity pin. Only for
    /// fetching signed metadata documents (e.g. `targets.json`) — the
    /// signature on the document is the integrity check. Artifact bytes must
    /// always go through [`Self::fetch`].
    pub async fn get_bytes(
        &self,
        tls: Option<Arc<rustls::ClientConfig>>,
        url: &str,
    ) -> Result<Vec<u8>, FetchError> {
        self.get_url(tls, url, None).await
    }

    async fn get_url(
        &self,
        tls: Option<Arc<rustls::ClientConfig>>,
        url: &str,
        release: Option<&TargetRelease>,
    ) -> Result<Vec<u8>, FetchError> {
        tokio::time::timeout(self.timeout, self.get_url_inner(tls, url, release))
            .await
            .map_err(|_| FetchError::Timeout)?
    }

    async fn get_url_inner(
        &self,
        tls: Option<Arc<rustls::ClientConfig>>,
        url: &str,
        release: Option<&TargetRelease>,
    ) -> Result<Vec<u8>, FetchError> {
        let target = HttpTarget::parse(url)?;
        let tcp = TcpStream::connect((target.host.as_str(), target.port))
            .await
            .map_err(|e| FetchError::Connect(e.to_string()))?;

        match target.scheme {
            Scheme::Http => {
                let mut stream = tcp;
                self.exchange(&mut stream, &target, release).await
            }
            Scheme::Https => {
                let config = tls.ok_or(FetchError::TlsRequired)?;
                let name = ServerName::try_from(target.host.clone())
                    .map_err(|e| FetchError::BadUrl(format!("server name: {e}")))?;
                let connector = tokio_rustls::TlsConnector::from(config);
                let mut stream = connector
                    .connect(name, tcp)
                    .await
                    .map_err(|e| FetchError::Connect(format!("tls: {e}")))?;
                self.exchange(&mut stream, &target, release).await
            }
        }
    }

    async fn exchange<S>(
        &self,
        stream: &mut S,
        target: &HttpTarget,
        release: Option<&TargetRelease>,
    ) -> Result<Vec<u8>, FetchError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: safe-endpoint-agent\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            target.path, target.authority
        );
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| FetchError::Connect(e.to_string()))?;

        let (status, headers, rest) = read_head(stream).await?;
        if (300..400).contains(&status) {
            return Err(FetchError::Redirect(status));
        }
        if status != 200 {
            return Err(FetchError::Status(status));
        }

        let body = read_body(stream, &headers, rest, self.max_bytes).await?;
        if let Some(release) = release {
            verify_pin(release, &body)?;
        }
        Ok(body)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scheme {
    Http,
    Https,
}

struct HttpTarget {
    scheme: Scheme,
    host: String,
    port: u16,
    /// `host` or `host:port` as sent in the Host header.
    authority: String,
    /// Path + query, always starting with `/`.
    path: String,
}

impl HttpTarget {
    fn parse(url: &str) -> Result<Self, FetchError> {
        let bad = |m: &str| FetchError::BadUrl(m.to_string());
        let (scheme, rest) = url.split_once("://").ok_or_else(|| bad("missing scheme"))?;
        let scheme = match scheme {
            "http" => Scheme::Http,
            "https" => Scheme::Https,
            _ => return Err(bad("scheme must be http or https")),
        };
        if rest.contains('@') || rest.contains('#') {
            return Err(bad("userinfo/fragment not allowed"));
        }
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        if authority.is_empty() {
            return Err(bad("empty authority"));
        }
        let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
            // Bracketed IPv6 literal: [::1]:8080
            let end = rest.find(']').ok_or_else(|| bad("unterminated ["))?;
            let host = &rest[..end];
            let after = &rest[end + 1..];
            let port = if after.is_empty() {
                default_port(scheme)
            } else {
                after
                    .strip_prefix(':')
                    .and_then(|p| p.parse::<u16>().ok())
                    .ok_or_else(|| bad("bad port"))?
            };
            (host.to_string(), port)
        } else if let Some((h, p)) = authority.rsplit_once(':') {
            if h.contains(':') {
                return Err(bad("IPv6 literal must be bracketed"));
            }
            let port = p.parse::<u16>().map_err(|_| bad("bad port"))?;
            (h.to_string(), port)
        } else {
            (authority.to_string(), default_port(scheme))
        };
        if host.is_empty() {
            return Err(bad("empty host"));
        }
        Ok(Self {
            scheme,
            host,
            port,
            authority: authority.to_string(),
            path: path.to_string(),
        })
    }
}

fn default_port(scheme: Scheme) -> u16 {
    match scheme {
        Scheme::Http => 80,
        Scheme::Https => 443,
    }
}

struct Head {
    status: u16,
    content_length: Option<u64>,
    chunked: bool,
}

/// Read until the end of the HTTP response head. Returns the parsed status
/// line/headers plus any body bytes already read past the header terminator.
async fn read_head<S>(stream: &mut S) -> Result<(u16, Head, Vec<u8>), FetchError>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            let head_end = pos + 4;
            let head_bytes = &buf[..head_end];
            let rest = buf[head_end..].to_vec();
            let head = parse_head(head_bytes)?;
            return Ok((head.status, head, rest));
        }
        if buf.len() >= MAX_HEAD_BYTES {
            return Err(FetchError::Malformed("headers exceed 64KiB".into()));
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| FetchError::Malformed(format!("read: {e}")))?;
        if n == 0 {
            return Err(FetchError::Malformed("eof before headers".into()));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_head(bytes: &[u8]) -> Result<Head, FetchError> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| FetchError::Malformed("non-utf8 headers".into()))?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| FetchError::Malformed(format!("bad status line: {status_line}")))?;

    let mut content_length = None;
    let mut chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| FetchError::Malformed(format!("bad header: {line}")))?;
        match name.trim().to_ascii_lowercase().as_str() {
            "content-length" => {
                let n: u64 = value
                    .trim()
                    .parse()
                    .map_err(|_| FetchError::Malformed("bad content-length".into()))?;
                content_length = Some(n);
            }
            "transfer-encoding" if value.to_ascii_lowercase().contains("chunked") => {
                chunked = true;
            }
            _ => {}
        }
    }
    Ok(Head {
        status,
        content_length,
        chunked,
    })
}

async fn read_body<S>(
    stream: &mut S,
    head: &Head,
    mut rest: Vec<u8>,
    max_bytes: u64,
) -> Result<Vec<u8>, FetchError>
where
    S: AsyncRead + Unpin,
{
    if head.chunked {
        return read_chunked(stream, rest, max_bytes).await;
    }
    match head.content_length {
        Some(len) => {
            if len > max_bytes {
                return Err(FetchError::TooLarge { limit: max_bytes });
            }
            // `rest` may already hold the start of the body.
            let mut body = std::mem::take(&mut rest);
            if body.len() as u64 > len {
                body.truncate(len as usize);
                return Ok(body);
            }
            let remaining = (len - body.len() as u64) as usize;
            body.reserve(remaining.min(1 << 24));
            read_exact_or_eof(stream, &mut body, remaining).await?;
            Ok(body)
        }
        None => {
            // EOF-delimited body (allowed because we send Connection: close).
            let mut body = std::mem::take(&mut rest);
            let mut chunk = [0u8; 8192];
            loop {
                if body.len() as u64 > max_bytes {
                    return Err(FetchError::TooLarge { limit: max_bytes });
                }
                let n = stream
                    .read(&mut chunk)
                    .await
                    .map_err(|e| FetchError::Malformed(format!("read: {e}")))?;
                if n == 0 {
                    return Ok(body);
                }
                if body.len() as u64 + n as u64 > max_bytes {
                    return Err(FetchError::TooLarge { limit: max_bytes });
                }
                body.extend_from_slice(&chunk[..n]);
            }
        }
    }
}

/// Append exactly `len` bytes to `buf`, failing on EOF.
async fn read_exact_or_eof<S>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    len: usize,
) -> Result<(), FetchError>
where
    S: AsyncRead + Unpin,
{
    let target = buf.len() + len;
    buf.resize(target, 0);
    let mut filled = buf.len() - len;
    while filled < target {
        let n = stream
            .read(&mut buf[filled..target])
            .await
            .map_err(|e| FetchError::Malformed(format!("read: {e}")))?;
        if n == 0 {
            buf.truncate(filled);
            return Err(FetchError::Malformed("eof mid-body".into()));
        }
        filled += n;
    }
    Ok(())
}

async fn read_chunked<S>(
    stream: &mut S,
    mut rest: Vec<u8>,
    max_bytes: u64,
) -> Result<Vec<u8>, FetchError>
where
    S: AsyncRead + Unpin,
{
    let mut body = Vec::new();
    let mut line_buf: Vec<u8> = Vec::new();
    loop {
        // Read one CRLF-terminated line (chunk size), pulling from `rest`
        // first, then the stream.
        let size_line = read_line(stream, &mut rest, &mut line_buf).await?;
        let size_str = std::str::from_utf8(&size_line)
            .map_err(|_| FetchError::Malformed("bad chunk size".into()))?
            .trim();
        // Strip optional chunk extensions (`;foo=bar`).
        let size_hex = size_str.split(';').next().unwrap_or("").trim();
        let size = u64::from_str_radix(size_hex, 16)
            .map_err(|_| FetchError::Malformed(format!("bad chunk size: {size_str}")))?;
        if size == 0 {
            // Consume trailers until the blank line.
            loop {
                let line = read_line(stream, &mut rest, &mut line_buf).await?;
                if line.iter().all(|b| *b == b'\r' || *b == b'\n') {
                    break;
                }
            }
            return Ok(body);
        }
        if body.len() as u64 + size > max_bytes {
            return Err(FetchError::TooLarge { limit: max_bytes });
        }
        let mut chunk = Vec::with_capacity(size.min(1 << 24) as usize);
        while chunk.len() < size as usize {
            if !rest.is_empty() {
                let take = (size as usize - chunk.len()).min(rest.len());
                chunk.extend_from_slice(&rest[..take]);
                rest.drain(..take);
            } else {
                let mut tmp = [0u8; 8192];
                let want = ((size as usize - chunk.len()).min(tmp.len())).max(1);
                let n = stream
                    .read(&mut tmp[..want])
                    .await
                    .map_err(|e| FetchError::Malformed(format!("read: {e}")))?;
                if n == 0 {
                    return Err(FetchError::Malformed("eof mid-chunk".into()));
                }
                chunk.extend_from_slice(&tmp[..n]);
            }
        }
        // Trailing CRLF after chunk data.
        let mut crlf = [0u8; 2];
        let mut got = 0;
        while got < 2 {
            if !rest.is_empty() {
                crlf[got] = rest.remove(0);
                got += 1;
            } else {
                let n = stream
                    .read(&mut crlf[got..])
                    .await
                    .map_err(|e| FetchError::Malformed(format!("read: {e}")))?;
                if n == 0 {
                    return Err(FetchError::Malformed("eof after chunk".into()));
                }
                got += n;
            }
        }
        if &crlf != b"\r\n" {
            return Err(FetchError::Malformed("missing CRLF after chunk".into()));
        }
        body.extend_from_slice(&chunk);
    }
}

/// Read one CRLF-terminated line, consuming bytes from `rest` first.
async fn read_line<S>(
    stream: &mut S,
    rest: &mut Vec<u8>,
    out: &mut Vec<u8>,
) -> Result<Vec<u8>, FetchError>
where
    S: AsyncRead + Unpin,
{
    out.clear();
    loop {
        if let Some(pos) = rest.iter().position(|b| *b == b'\n') {
            out.extend_from_slice(&rest[..pos]);
            rest.drain(..=pos);
            // Strip a single trailing \r if present.
            if out.last() == Some(&b'\r') {
                out.pop();
            }
            return Ok(std::mem::take(out));
        }
        if !rest.is_empty() {
            out.extend_from_slice(rest);
            rest.clear();
            // `rest` is drained into `out` each pass, so capping `rest`
            // alone would not bound the line — cap the accumulator itself.
            if out.len() > MAX_HEAD_BYTES {
                return Err(FetchError::Malformed("chunk header line too large".into()));
            }
        }
        let mut tmp = [0u8; 1024];
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| FetchError::Malformed(format!("read: {e}")))?;
        if n == 0 {
            return Err(FetchError::Malformed("eof mid-headers".into()));
        }
        rest.extend_from_slice(&tmp[..n]);
        if rest.len() > MAX_HEAD_BYTES {
            return Err(FetchError::Malformed("chunk header too large".into()));
        }
    }
}

fn verify_pin(release: &TargetRelease, body: &[u8]) -> Result<(), FetchError> {
    if body.len() as u64 != release.length {
        return Err(FetchError::LengthMismatch {
            expected: release.length,
            got: body.len() as u64,
        });
    }
    let digest = hex::encode(crypto::sha256(body));
    if digest != release.sha256 {
        return Err(FetchError::HashMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use trust::{Ring, TargetKind};

    /// Serve `responses` — one raw HTTP response per accepted connection —
    /// on a loopback listener. Returns the base URL.
    fn serve(responses: Vec<Vec<u8>>) -> (String, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = std::thread::spawn(move || {
            for response in responses {
                let (mut sock, _) = listener.accept().unwrap();
                // Read the request head so the client doesn't see a reset.
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf);
                let _ = sock.write_all(&response);
                let _ = sock.flush();
            }
        });
        (format!("http://127.0.0.1:{port}"), handle)
    }

    fn release_for(bytes: &[u8]) -> TargetRelease {
        TargetRelease {
            name: "mod".into(),
            version: "1.0.0".into(),
            sha256: hex::encode(crypto::sha256(bytes)),
            length: bytes.len() as u64,
            kind: TargetKind::Module,
            ring: Ring::Stable,
            revoked: false,
        }
    }

    fn meta_with_base(base: Option<String>) -> TargetsMetadata {
        TargetsMetadata {
            version: 1,
            expires_at: 4_102_444_800,
            plan: trust::RolloutPlan::default(),
            repository_base: base,
            releases: vec![],
        }
    }

    fn http_response(status: u16, reason: &str, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\n");
        for (k, v) in headers {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        out.push_str("\r\n");
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }

    #[tokio::test]
    async fn fetches_and_verifies_artifact() {
        let body = b"fake wasm module bytes";
        let release = release_for(body);
        let (base, server) = serve(vec![http_response(
            200,
            "OK",
            &[("Content-Length", &body.len().to_string())],
            body,
        )]);
        let meta = meta_with_base(Some(base));
        let got = ArtifactFetcher::default()
            .fetch(None, &meta, &release)
            .await
            .unwrap();
        assert_eq!(got, body);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn chunked_body_is_decoded() {
        let body = b"chunked payload";
        let release = release_for(body);
        let chunked = format!("{:X}\r\n", body.len())
            .into_bytes()
            .into_iter()
            .chain(body.iter().copied())
            .chain(b"\r\n0\r\n\r\n".iter().copied())
            .collect::<Vec<u8>>();
        let (base, server) = serve(vec![http_response(
            200,
            "OK",
            &[("Transfer-Encoding", "chunked")],
            &chunked,
        )]);
        let meta = meta_with_base(Some(base));
        let got = ArtifactFetcher::default()
            .fetch(None, &meta, &release)
            .await
            .unwrap();
        assert_eq!(got, body);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn oversized_chunk_header_line_fails() {
        // Regression: the chunk-size line buffer must be bounded — a peer
        // that never terminates the line must not grow memory without limit.
        let release = release_for(b"x");
        let mut raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        raw.extend(std::iter::repeat_n(b'A', MAX_HEAD_BYTES + 4096));
        let (base, server) = serve(vec![raw]);
        let meta = meta_with_base(Some(base));
        let err = ArtifactFetcher::default()
            .fetch(None, &meta, &release)
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::Malformed(_)), "{err:?}");
        server.join().unwrap();
    }

    #[tokio::test]
    async fn eof_delimited_body_works() {
        let body = b"no content-length";
        let release = release_for(body);
        let (base, server) = serve(vec![http_response(200, "OK", &[], body)]);
        let meta = meta_with_base(Some(base));
        let got = ArtifactFetcher::default()
            .fetch(None, &meta, &release)
            .await
            .unwrap();
        assert_eq!(got, body);
        server.join().unwrap();
    }

    #[tokio::test]
    async fn non_200_and_redirects_fail() {
        let release = release_for(b"x");
        let (base, s1) = serve(vec![http_response(404, "Not Found", &[], b"")]);
        let meta = meta_with_base(Some(base));
        let err = ArtifactFetcher::default()
            .fetch(None, &meta, &release)
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::Status(404)));
        s1.join().unwrap();

        let (base, s2) = serve(vec![http_response(
            302,
            "Found",
            &[("Location", "http://evil/")],
            b"",
        )]);
        let meta = meta_with_base(Some(base));
        let err = ArtifactFetcher::default()
            .fetch(None, &meta, &release)
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::Redirect(302)));
        s2.join().unwrap();
    }

    #[tokio::test]
    async fn oversized_declared_length_fails_before_body() {
        let body = b"tiny";
        let release = release_for(body);
        let (base, server) = serve(vec![http_response(
            200,
            "OK",
            &[("Content-Length", "999999")],
            body,
        )]);
        let meta = meta_with_base(Some(base));
        let fetcher = ArtifactFetcher::new(100);
        let err = fetcher.fetch(None, &meta, &release).await.unwrap_err();
        assert!(matches!(err, FetchError::TooLarge { limit: 100 }));
        server.join().unwrap();
    }

    #[tokio::test]
    async fn hash_and_length_mismatch_fail() {
        let body = b"real bytes";
        let mut release = release_for(body);
        release.sha256 = "00".repeat(32);
        let (base, s1) = serve(vec![http_response(
            200,
            "OK",
            &[("Content-Length", &body.len().to_string())],
            body,
        )]);
        let meta = meta_with_base(Some(base));
        let err = ArtifactFetcher::default()
            .fetch(None, &meta, &release)
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::HashMismatch));
        s1.join().unwrap();

        let mut release = release_for(body);
        release.length = body.len() as u64 + 1;
        let (base, s2) = serve(vec![http_response(
            200,
            "OK",
            &[("Content-Length", &body.len().to_string())],
            body,
        )]);
        let meta = meta_with_base(Some(base));
        let err = ArtifactFetcher::default()
            .fetch(None, &meta, &release)
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::LengthMismatch { .. }));
        s2.join().unwrap();
    }

    #[tokio::test]
    async fn missing_repository_base_fails() {
        let release = release_for(b"x");
        let meta = meta_with_base(None);
        let err = ArtifactFetcher::default()
            .fetch(None, &meta, &release)
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::NoRepository));
    }

    #[tokio::test]
    async fn truncated_body_fails() {
        let body = b"promised-but-short";
        let release = release_for(body);
        // Declare a longer length than we send, then close.
        let (base, server) = serve(vec![http_response(
            200,
            "OK",
            &[("Content-Length", "100")],
            body,
        )]);
        let meta = meta_with_base(Some(base));
        let err = ArtifactFetcher::default()
            .fetch(None, &meta, &release)
            .await
            .unwrap_err();
        assert!(matches!(err, FetchError::Malformed(_)));
        server.join().unwrap();
    }

    #[test]
    fn url_parsing_rules() {
        let t = HttpTarget::parse("http://mirror.local:8080/a/b?x=1").unwrap();
        assert_eq!(t.host, "mirror.local");
        assert_eq!(t.port, 8080);
        assert_eq!(t.path, "/a/b?x=1");
        assert_eq!(t.authority, "mirror.local:8080");

        let t = HttpTarget::parse("https://mirror.local").unwrap();
        assert_eq!(t.port, 443);
        assert_eq!(t.path, "/");

        assert!(HttpTarget::parse("ftp://x").is_err());
        assert!(HttpTarget::parse("http://user@host/").is_err());
        assert!(HttpTarget::parse("http://[::1]:9/x").is_ok());
    }
}
