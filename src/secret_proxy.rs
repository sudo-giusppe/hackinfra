use anyhow::{bail, Context, Result};
use reqwest::{Client, Method, Url};
use serde::Deserialize;
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinHandle,
};

pub const PROXY_PORT: u16 = 8088;

pub struct SecretProxyConfig {
    pub bind_ip: String,
    pub control_url: String,
    pub runner_token: String,
    pub runner_id: String,
    pub lease_id: uuid::Uuid,
    pub epoch: i32,
    pub secret_refs: Vec<String>,
}

#[derive(Clone, Deserialize)]
struct ResolvedSecret {
    value: String,
    kind: String,
    header: Option<String>,
}

pub struct SecretProxyHandle {
    task: JoinHandle<()>,
}

impl SecretProxyHandle {
    pub fn abort(self) {
        self.task.abort();
    }
}

impl Drop for SecretProxyHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub fn spawn(cfg: SecretProxyConfig) -> Result<SecretProxyHandle> {
    let listener = std::net::TcpListener::bind((cfg.bind_ip.as_str(), PROXY_PORT))
        .with_context(|| format!("bind secret proxy on {}:{PROXY_PORT}", cfg.bind_ip))?;
    listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(listener)?;
    let cfg = Arc::new(cfg);
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(30))
        .build()?;
    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let cfg = cfg.clone();
                    let client = client.clone();
                    tokio::spawn(async move {
                        if let Err(err) = handle(stream, &cfg, &client).await {
                            eprintln!("secret proxy: {err:#}");
                        }
                    });
                }
                Err(err) => {
                    eprintln!("secret proxy accept failed: {err}");
                    break;
                }
            }
        }
    });
    Ok(SecretProxyHandle { task })
}

async fn handle(stream: TcpStream, cfg: &SecretProxyConfig, client: &Client) -> Result<()> {
    let mut stream = stream;
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..n]);
        if buffer.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
        if buffer.len() > 64 * 1024 {
            bail!("proxy request headers are too large");
        }
    }
    let header_end = buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .context("proxy request without header terminator")?;
    let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
    let mut lines = head.lines();
    let request_line = lines.next().context("empty proxy request")?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().context("missing method")?;
    let url = parts.next().context("missing proxy URL")?;
    if !url.starts_with("http://") {
        return respond(&mut stream, 501, "only plain HTTP is supported\n").await;
    }
    let url = Url::parse(url).context("parse proxy URL")?;
    let host = url
        .host_str()
        .context("proxy URL without host")?
        .to_string();
    if url.username() != "" || url.password().is_some() {
        return respond(&mut stream, 400, "userinfo is not allowed\n").await;
    }
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| {
            let (name, value) = line.split_once(':')?;
            Some((name.trim().to_string(), value.trim().to_string()))
        })
        .collect();
    let content_length = headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buffer[(header_end + 4).min(buffer.len())..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
        if body.len() > 16 * 1024 * 1024 {
            return respond(&mut stream, 413, "body too large\n").await;
        }
    }

    let secret = match resolve(cfg, &host, client).await {
        Ok(secret) => secret,
        Err(err) => {
            return respond(&mut stream, 403, &format!("secret denied: {err:#}\n")).await;
        }
    };

    let method = Method::from_bytes(method.as_bytes()).context("invalid method")?;
    let mut request = client.request(method, url).body(body);
    for (name, value) in &headers {
        if name.eq_ignore_ascii_case("host")
            || name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("proxy-connection")
            || name.eq_ignore_ascii_case("proxy-authorization")
            || name.eq_ignore_ascii_case("authorization")
            || name.eq_ignore_ascii_case("cookie")
            || name.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        request = request.header(name, value);
    }
    match secret.kind.as_str() {
        "basic" => {
            request = request.header("authorization", format!("Basic {}", secret.value));
        }
        "bearer" => {
            request = request.header("authorization", format!("Bearer {}", secret.value));
        }
        "header" => {
            let header = secret.header.clone().unwrap_or_else(|| "x-api-key".into());
            request = request.header(header, secret.value.clone());
        }
        other => {
            return respond(
                &mut stream,
                500,
                &format!("unsupported secret kind {other}\n"),
            )
            .await
        }
    }

    let response = request.send().await;
    let response = match response {
        Ok(response) => response,
        Err(err) => {
            return respond(&mut stream, 502, &format!("upstream error: {err:#}\n")).await;
        }
    };
    let status = response.status();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_string();
    let bytes = response.bytes().await?;
    let mut out = format!(
        "HTTP/1.1 {} {}\r\ncontent-type: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or(""),
        content_type,
        bytes.len()
    )
    .into_bytes();
    out.extend_from_slice(&bytes);
    stream.write_all(&out).await?;
    stream.flush().await?;
    Ok(())
}

async fn resolve(cfg: &SecretProxyConfig, host: &str, client: &Client) -> Result<ResolvedSecret> {
    let mut last = anyhow::anyhow!("no secret refs configured");
    for reference in &cfg.secret_refs {
        let response = client
            .post(format!(
                "{}/internal/v1/leases/{}/secrets/resolve",
                cfg.control_url, cfg.lease_id
            ))
            .header("x-runner-token", &cfg.runner_token)
            .json(&serde_json::json!({
                "runner_id": cfg.runner_id,
                "epoch": cfg.epoch,
                "ref": reference,
                "target_host": host,
            }))
            .send()
            .await
            .context("resolve secret")?;
        if response.status().is_success() {
            return Ok(response.json().await?);
        }
        last = anyhow::anyhow!("{} returned {}", reference, response.status());
    }
    Err(last)
}

async fn respond(stream: &mut TcpStream, status: u16, body: &str) -> Result<()> {
    let response = format!(
        "HTTP/1.1 {status} Error\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}
