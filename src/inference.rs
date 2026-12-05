// Host-side inference proxy.
//
// Guest-initiated vsock connections to host port 5000 are forwarded by
// Firecracker to the Unix socket `<vsock_uds>_5000`. The proxy keeps provider
// credentials on the host, handles provider failover and enforces a hard token
// budget per investigation.
use anyhow::{bail, Context, Result};
use reqwest::Client;
use serde_json::{json, Value};
use std::{
    path::Path,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    task::JoinHandle,
};

pub const HOST_VSOCK_PORT: u32 = 5000;

#[derive(Clone, Debug)]
pub struct Provider {
    pub name: String,
    pub url: String,
    pub api_key: Option<String>,
    pub model: String,
}

#[derive(Clone)]
pub struct ProxyConfig {
    pub providers: Vec<Provider>,
    pub budget: u64,
}

pub struct TokenMeter {
    used: AtomicU64,
    limit: u64,
}

impl TokenMeter {
    fn new(limit: u64) -> Self {
        Self {
            used: AtomicU64::new(0),
            limit,
        }
    }

    pub fn used(&self) -> u64 {
        self.used.load(Ordering::SeqCst)
    }

    pub fn remaining(&self) -> u64 {
        self.limit.saturating_sub(self.used())
    }

    fn record(&self, tokens: u64) -> u64 {
        self.used.fetch_add(tokens, Ordering::SeqCst) + tokens
    }
}

pub struct ProxyHandle {
    meter: Arc<TokenMeter>,
    task: JoinHandle<()>,
}

impl ProxyHandle {
    pub fn meter(&self) -> Arc<TokenMeter> {
        self.meter.clone()
    }

    pub fn abort(self) {
        self.task.abort();
    }
}

pub fn spawn(vsock_uds: &Path, cfg: ProxyConfig) -> Result<ProxyHandle> {
    let path = socket_path(vsock_uds);
    let _ = std::fs::remove_file(&path);
    let listener = std::os::unix::net::UnixListener::bind(&path)
        .with_context(|| format!("bind inference proxy at {}", path.display()))?;
    listener.set_nonblocking(true)?;
    let listener = UnixListener::from_std(listener)?;
    let meter = Arc::new(TokenMeter::new(cfg.budget));
    let task_meter = meter.clone();
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .context("build inference HTTP client")?;

    let task = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let cfg = cfg.clone();
                    let meter = task_meter.clone();
                    let client = client.clone();
                    tokio::spawn(async move {
                        if let Err(err) = handle(stream, &cfg, &meter, &client).await {
                            eprintln!("inference proxy: {err:#}");
                        }
                    });
                }
                Err(err) => {
                    eprintln!("inference proxy accept failed: {err}");
                    break;
                }
            }
        }
    });

    Ok(ProxyHandle { meter, task })
}

fn socket_path(vsock_uds: &Path) -> std::path::PathBuf {
    std::path::PathBuf::from(format!("{}_{HOST_VSOCK_PORT}", vsock_uds.display()))
}

async fn handle(
    stream: UnixStream,
    cfg: &ProxyConfig,
    meter: &Arc<TokenMeter>,
    client: &Client,
) -> Result<()> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let read = tokio::time::timeout(Duration::from_secs(30), reader.read_line(&mut line))
        .await
        .context("inference request timeout")??;
    if read == 0 {
        return Ok(());
    }

    let prompt = line.trim_end().to_string();
    if prompt.is_empty() {
        return write_json(
            reader.get_mut(),
            &json!({"ok": false, "error": "empty_prompt"}),
        )
        .await;
    }

    let remaining = meter.remaining();
    if remaining == 0 {
        return write_json(
            reader.get_mut(),
            &json!({
                "ok": false,
                "error": "budget_exhausted",
                "tokens_used": meter.used(),
            }),
        )
        .await;
    }

    let max_tokens = remaining.min(512);
    let mut errors = Vec::new();

    for provider in &cfg.providers {
        match call_provider(client, provider, &prompt, max_tokens).await {
            Ok((content, tokens)) => {
                let used = meter.record(tokens);
                return write_json(
                    reader.get_mut(),
                    &json!({
                        "ok": true,
                        "content": content,
                        "provider": provider.name,
                        "tokens": tokens,
                        "tokens_used": used,
                    }),
                )
                .await;
            }
            Err(err) => errors.push(format!("{}: {err:#}", provider.name)),
        }
    }

    write_json(
        reader.get_mut(),
        &json!({
            "ok": false,
            "error": "all_providers_failed",
            "detail": errors.join("; "),
            "tokens_used": meter.used(),
        }),
    )
    .await
}

async fn call_provider(
    client: &Client,
    provider: &Provider,
    prompt: &str,
    max_tokens: u64,
) -> Result<(String, u64)> {
    let body = json!({
        "model": provider.model,
        "messages": [{"role": "user", "content": prompt}],
        "max_tokens": max_tokens,
    });

    let mut request = client.post(&provider.url).json(&body);
    if let Some(key) = &provider.api_key {
        request = request.bearer_auth(key);
    }

    let response = request
        .send()
        .await
        .with_context(|| format!("POST {}", provider.url))?;
    let status = response.status();
    if !status.is_success() {
        bail!("provider returned {status}");
    }

    let value: Value = response.json().await.context("provider JSON body")?;
    let content = value["choices"][0]["message"]["content"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let tokens = value["usage"]["total_tokens"]
        .as_u64()
        .or_else(|| {
            let prompt = value["usage"]["prompt_tokens"].as_u64()?;
            let completion = value["usage"]["completion_tokens"].as_u64()?;
            Some(prompt + completion)
        })
        // A provider that omits usage must not grant an unlimited budget:
        // fall back to a conservative character-based estimate.
        .unwrap_or_else(|| ((prompt.len() + content.len()) as u64 / 4).max(1));

    Ok((content, tokens))
}

async fn write_json(stream: &mut UnixStream, value: &Value) -> Result<()> {
    stream
        .write_all(serde_json::to_string(value)?.as_bytes())
        .await?;
    stream.write_all(b"\n").await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meter_saturates_at_zero() {
        let meter = TokenMeter::new(10);
        assert_eq!(meter.record(4), 4);
        assert_eq!(meter.remaining(), 6);
        assert_eq!(meter.record(9), 13);
        assert_eq!(meter.remaining(), 0);
        assert_eq!(meter.used(), 13);
    }

    #[test]
    fn proxy_socket_matches_vsock_port() {
        let path = socket_path(Path::new("/run/vm/vsock.sock"));
        assert_eq!(path, Path::new("/run/vm/vsock.sock_5000"));
    }
}
