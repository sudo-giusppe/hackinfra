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
    pub target_host: String,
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
    let cookies = Arc::new(std::sync::Mutex::new(String::new()));
    let bearer = Arc::new(std::sync::Mutex::new(String::new()));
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
                    let cookies = cookies.clone();
                    let bearer = bearer.clone();
                    tokio::spawn(async move {
                        if let Err(err) = handle(stream, &cfg, &client, &cookies, &bearer).await {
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

async fn handle(
    stream: TcpStream,
    cfg: &SecretProxyConfig,
    client: &Client,
    cookies: &std::sync::Mutex<String>,
    bearer: &std::sync::Mutex<String>,
) -> Result<()> {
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
    let method = parts.next().context("missing method")?.to_string();
    let url = parts.next().context("missing proxy URL")?.to_string();
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    let content_length = headers
        .iter()
        .find(|(name, _)| name == "content-length")
        .and_then(|(_, value)| value.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buffer[header_end + 4..].to_vec();
    while body.len() < content_length {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }

    if method == "POST" && url == "/__hackinfra/login" {
        return login(&mut stream, cfg, client, cookies, bearer, &body).await;
    }

    let target = headers
        .iter()
        .find(|(name, _)| name == "x-hackinfra-target")
        .map(|(_, value)| value.clone())
        .unwrap_or(url);
    let parsed = Url::parse(&target).context("parse proxy target")?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return respond(&mut stream, 400, "only http/https is supported\n").await;
    }
    let host = parsed.host_str().context("target without host")?;
    if host != cfg.target_host && !host.ends_with(&format!(".{}", cfg.target_host)) {
        return respond(&mut stream, 403, "target host is not authorized\n").await;
    }
    if parsed.username() != "" || parsed.password().is_some() {
        return respond(&mut stream, 400, "userinfo is not allowed\n").await;
    }

    let method = Method::from_bytes(method.as_bytes()).context("invalid method")?;
    let mut request = client.request(method, parsed.clone());
    for (name, value) in &headers {
        if matches!(
            name.as_str(),
            "host" | "content-length" | "connection" | "proxy-connection" | "x-hackinfra-target"
        ) || name.starts_with("x-hackinfra-")
        {
            continue;
        }
        request = request.header(name, value);
    }
    if !body.is_empty() {
        request = request.body(body);
    }
    if let Some((_, reference)) = headers
        .iter()
        .find(|(name, _)| name == "x-hackinfra-secret")
    {
        let secret = resolve(cfg, host, client, reference).await?;
        match secret.kind.as_str() {
            "basic" => request = request.header("authorization", format!("Basic {}", secret.value)),
            "bearer" => {
                request = request.header("authorization", format!("Bearer {}", secret.value))
            }
            "header" => {
                request = request.header(
                    secret.header.clone().unwrap_or_else(|| "x-api-key".into()),
                    secret.value,
                )
            }
            _ => return respond(&mut stream, 400, "raw secrets require the login broker\n").await,
        }
    }
    let session = cookies
        .lock()
        .map(|value| value.clone())
        .unwrap_or_default();
    if !session.is_empty() {
        request = request.header("cookie", session);
    }
    let token = bearer.lock().map(|value| value.clone()).unwrap_or_default();
    if !token.is_empty() {
        request = request.header("authorization", format!("Bearer {token}"));
    }

    let response = match request.send().await {
        Ok(response) => response,
        Err(err) => {
            return respond(&mut stream, 502, &format!("upstream error: {err:#}\n")).await;
        }
    };
    if let Some(cookie) = response
        .headers()
        .get("set-cookie")
        .and_then(|value| value.to_str().ok())
    {
        if let Ok(mut current) = cookies.lock() {
            *current = merge_cookie(&current, cookie);
        }
    }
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

async fn login(
    stream: &mut TcpStream,
    cfg: &SecretProxyConfig,
    client: &Client,
    cookies: &std::sync::Mutex<String>,
    bearer: &std::sync::Mutex<String>,
    body: &[u8],
) -> Result<()> {
    let request: serde_json::Value = serde_json::from_slice(body).context("login JSON")?;
    let target = request
        .get("target")
        .and_then(|v| v.as_str())
        .context("login target")?;
    let parsed = Url::parse(target).context("login target URL")?;
    let host = parsed.host_str().context("login target host")?;
    if host != cfg.target_host && !host.ends_with(&format!(".{}", cfg.target_host)) {
        return respond(stream, 403, "target host is not authorized\n").await;
    }
    let login_path = request
        .get("login_path")
        .and_then(|v| v.as_str())
        .unwrap_or("/login");
    let user_value = request
        .get("user_value")
        .and_then(|v| v.as_str())
        .filter(|value| !value.is_empty());
    let user_ref = request.get("user_ref").and_then(|v| v.as_str());
    let pass_ref = request
        .get("pass_ref")
        .and_then(|v| v.as_str())
        .context("login pass_ref")?;
    let user_field = request
        .get("user_field")
        .and_then(|v| v.as_str())
        .unwrap_or("username");
    let pass_field = request
        .get("pass_field")
        .and_then(|v| v.as_str())
        .unwrap_or("password");
    let user = match user_value {
        Some(value) => value.to_string(),
        None => {
            resolve(cfg, host, client, user_ref.context("login user_ref")?)
                .await?
                .value
        }
    };
    let pass = resolve(cfg, host, client, pass_ref).await?;
    let url = format!(
        "{}{}",
        target.trim_end_matches('/'),
        if login_path.starts_with('/') {
            login_path.to_string()
        } else {
            format!("/{login_path}")
        }
    );
    if request.get("mode").and_then(|v| v.as_str()) == Some("json") {
        let url = request
            .get("login_url")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| {
                format!(
                    "{}{}",
                    target.trim_end_matches('/'),
                    if login_path.starts_with('/') {
                        login_path.to_string()
                    } else {
                        format!("/{login_path}")
                    }
                )
            });
        for key in ["email", "username"] {
            let response = client
                .post(&url)
                .json(&serde_json::json!({ key: user, "password": pass.value }))
                .send()
                .await
                .context("json login request")?;
            let status = response.status();
            if status.as_u16() < 400 {
                if let Some(cookie) = response
                    .headers()
                    .get("set-cookie")
                    .and_then(|value| value.to_str().ok())
                {
                    if let Ok(mut current) = cookies.lock() {
                        *current = merge_cookie(&current, cookie);
                    }
                }
                if let Ok(value) = response.json::<serde_json::Value>().await {
                    if let Some(token) = value
                        .get("token")
                        .or_else(|| value.get("access_token"))
                        .and_then(|v| v.as_str())
                    {
                        if let Ok(mut current) = bearer.lock() {
                            *current = token.to_string();
                        }
                    }
                }
                return respond(stream, 200, "{\"ok\":true}").await;
            }
        }
        return respond(stream, 401, "{\"ok\":false}").await;
    }

    let form = [(user_field, user), (pass_field, pass.value)];
    let response = client
        .post(&url)
        .form(&form)
        .send()
        .await
        .context("login request")?;
    let status = response.status();
    if let Some(cookie) = response
        .headers()
        .get("set-cookie")
        .and_then(|value| value.to_str().ok())
    {
        if let Ok(mut current) = cookies.lock() {
            *current = merge_cookie(&current, cookie);
        }
    }
    let cookie_count = cookies
        .lock()
        .map(|value| {
            value
                .split(';')
                .filter(|part| !part.trim().is_empty())
                .count()
        })
        .unwrap_or(0);
    let ok = status.as_u16() < 400;
    respond(
        stream,
        if ok { 200 } else { 401 },
        &serde_json::json!({ "ok": ok, "status": status.as_u16(), "cookies": cookie_count })
            .to_string(),
    )
    .await
}

fn merge_cookie(existing: &str, set_cookie: &str) -> String {
    let pair = set_cookie.split(';').next().unwrap_or("").trim();
    if pair.is_empty() {
        return existing.to_string();
    }
    let name = pair.split('=').next().unwrap_or("");
    let mut parts: Vec<String> = existing
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty() && !part.starts_with(&format!("{name}=")))
        .map(str::to_string)
        .collect();
    parts.push(pair.to_string());
    parts.join("; ")
}

async fn resolve(
    cfg: &SecretProxyConfig,
    host: &str,
    client: &Client,
    reference: &str,
) -> Result<ResolvedSecret> {
    let mut last = anyhow::anyhow!("no secret refs configured");
    for reference in cfg
        .secret_refs
        .iter()
        .map(String::as_str)
        .chain(std::iter::once(reference))
    {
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
