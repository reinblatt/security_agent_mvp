use crate::transport::{build_client_config, TransportFiles};
use rustls::pki_types::ServerName;
use serde::de::DeserializeOwned;
use serde::Serialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Cap on a single HTTP response body. Job lists and API replies are small
/// JSON documents; anything larger is a broken or hostile peer.
const MAX_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;
/// Overall per-request deadline covering connect + handshake + exchange.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub body: String,
}

pub struct AgentClient {
    connector: TlsConnector,
    server_name: ServerName<'static>,
    addr: String,
}

impl AgentClient {
    pub fn new(
        files: &TransportFiles,
        addr: impl Into<String>,
    ) -> Result<Self, crate::transport::TransportConfigError> {
        let cfg = build_client_config(files)?;
        let server_name = ServerName::try_from(files.server_name.clone())
            .map_err(|_| crate::transport::TransportConfigError::Tls("bad server name".into()))?
            .to_owned();
        Ok(Self {
            connector: TlsConnector::from(cfg),
            server_name,
            addr: addr.into(),
        })
    }

    pub fn from_config(
        cfg: Arc<rustls::ClientConfig>,
        server_name: &str,
        addr: impl Into<String>,
    ) -> Result<Self, crate::transport::TransportConfigError> {
        let server_name = ServerName::try_from(server_name.to_string())
            .map_err(|_| crate::transport::TransportConfigError::Tls("bad server name".into()))?
            .to_owned();
        Ok(Self {
            connector: TlsConnector::from(cfg),
            server_name,
            addr: addr.into(),
        })
    }

    pub async fn post_json<T: Serialize, R: DeserializeOwned>(
        &self,
        path: &str,
        body: &T,
    ) -> std::io::Result<R> {
        let body = serde_json::to_string(body).map_err(std::io::Error::other)?;
        let resp = self.request("POST", path, Some(&body)).await?;
        if resp.status < 200 || resp.status >= 300 {
            return Err(std::io::Error::other(format!(
                "http {}: {}",
                resp.status, resp.body
            )));
        }
        serde_json::from_str(&resp.body).map_err(std::io::Error::other)
    }

    pub async fn get_json<R: DeserializeOwned>(&self, path: &str) -> std::io::Result<R> {
        let resp = self.request("GET", path, None).await?;
        if resp.status < 200 || resp.status >= 300 {
            return Err(std::io::Error::other(format!(
                "http {}: {}",
                resp.status, resp.body
            )));
        }
        serde_json::from_str(&resp.body).map_err(std::io::Error::other)
    }

    async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> std::io::Result<HttpResponse> {
        tokio::time::timeout(REQUEST_TIMEOUT, self.request_inner(method, path, body))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "request timed out"))?
    }

    async fn request_inner(
        &self,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> std::io::Result<HttpResponse> {
        let stream = TcpStream::connect(&self.addr).await?;
        let mut tls = self
            .connector
            .connect(self.server_name.clone(), stream)
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.server_name.to_str()
        );
        if let Some(body) = body {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
            req.push_str("\r\n");
            req.push_str(body);
        } else {
            req.push_str("\r\n");
        }
        tls.write_all(req.as_bytes()).await?;
        // Bounded read: one byte past the cap proves the body was oversized.
        let mut out = Vec::new();
        let n = (&mut tls)
            .take(MAX_RESPONSE_BYTES + 1)
            .read_to_end(&mut out)
            .await?;
        if n as u64 > MAX_RESPONSE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "response body exceeds cap",
            ));
        }
        let text = String::from_utf8_lossy(&out).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .nth(1)
            .unwrap_or("0")
            .parse::<u16>()
            .unwrap_or(0);
        Ok(HttpResponse {
            status,
            body: body.to_string(),
        })
    }
}
