use crate::{
    config::Config,
    evidence::{self, Artifact, ControlEvent, Manifest, NetworkPolicy, TokenSummary},
    inference::ProxyConfig,
    jail,
    job::{
        now_ms, EgressBlock, EgressSummary, Job, JobKind, JobResult, Progress, ProviderHealth,
        ProviderSwitch, Sandbox, ScanScope, Target,
    },
    secret_proxy,
    vm::Vm,
};
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{sync::watch, time::sleep};

#[derive(Clone)]
pub struct RunnerConfig {
    pub base: Config,
    pub control_url: String,
    pub token: String,
    pub runner_id: String,
    pub max_jobs: usize,
    pub heartbeat_ms: u64,
    pub poll_ms: u64,
}

impl RunnerConfig {
    pub fn load() -> Result<Self> {
        let base = Config::load()?;
        let control_url = std::env::var("CONTROL_URL")
            .context("CONTROL_URL is required for the runner")?
            .trim_end_matches('/')
            .to_string();
        let runner_id = std::env::var("RUNNER_ID")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(hostname);
        if runner_id.len() > 64
            || !runner_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            bail!("RUNNER_ID may only contain letters, digits, '.', '-' and '_'");
        }
        Ok(Self {
            base,
            control_url,
            token: std::env::var("RUNNER_TOKEN")
                .context("RUNNER_TOKEN is required for the runner")?,
            runner_id,
            max_jobs: std::env::var("RUNNER_MAX_JOBS")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(1)
                .max(1),
            heartbeat_ms: std::env::var("RUNNER_HEARTBEAT_MS")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(5_000),
            poll_ms: std::env::var("RUNNER_POLL_MS")
                .ok()
                .and_then(|value| value.parse().ok())
                .unwrap_or(1_000),
        })
    }
}

pub async fn serve() -> Result<()> {
    let cfg = RunnerConfig::load()?;
    reap_local(&cfg);
    let client = Client {
        http: reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()?,
        base: cfg.control_url.clone(),
        token: cfg.token.clone(),
        runner_id: cfg.runner_id.clone(),
    };
    loop {
        if let Err(err) = client.register(cfg.max_jobs).await {
            eprintln!("runner register failed: {err:#}");
            sleep(Duration::from_secs(2)).await;
            continue;
        }
        break;
    }
    println!(
        "runner {} connected to {} (max_jobs={})",
        cfg.runner_id, cfg.control_url, cfg.max_jobs
    );

    loop {
        match client.lease(1).await {
            Ok(Some(lease)) => {
                let job = lease.job.clone();
                println!("leased {} ({})", job.id, job.state.as_str());
                let result = run_lease(&cfg, &client, lease).await;
                match result {
                    Ok(()) => println!("finished {}", job.id),
                    Err(err) => eprintln!("job {} failed: {err:#}", job.id),
                }
            }
            Ok(None) => sleep(Duration::from_millis(cfg.poll_ms)).await,
            Err(err) => {
                eprintln!("lease request failed: {err:#}");
                sleep(Duration::from_secs(2)).await;
            }
        }
    }
}

#[derive(Clone)]
struct Client {
    http: reqwest::Client,
    base: String,
    token: String,
    runner_id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct LeaseResponse {
    lease_id: uuid::Uuid,
    epoch: i32,
    expires_at_ms: i64,
    job: Job,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ActiveLease {
    lease_id: uuid::Uuid,
    epoch: i32,
}

#[derive(Deserialize)]
struct HeartbeatResponse {
    #[serde(default)]
    cancel: Vec<String>,
    #[serde(default)]
    pause: Vec<String>,
    #[serde(default)]
    resume: Vec<String>,
}

struct ControlState {
    cancel: AtomicBool,
    cancel_tx: watch::Sender<bool>,
    pause: AtomicBool,
    resume: AtomicBool,
    paused: AtomicBool,
    progress: Mutex<Progress>,
    providers: Mutex<Vec<ProviderHealth>>,
}

impl ControlState {
    fn new() -> Self {
        let (cancel_tx, _) = watch::channel(false);
        Self {
            cancel: AtomicBool::new(false),
            cancel_tx,
            pause: AtomicBool::new(false),
            resume: AtomicBool::new(false),
            paused: AtomicBool::new(false),
            progress: Mutex::new(Progress {
                stage: "exploiting".into(),
                tokens_used: 0,
                inference_provider: None,
                updated_at_ms: now_ms(),
            }),
            providers: Mutex::new(Vec::new()),
        }
    }

    fn request_cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
        let _ = self.cancel_tx.send(true);
    }

    async fn cancelled(&self) {
        let mut rx = self.cancel_tx.subscribe();
        if *rx.borrow() {
            return;
        }
        let _ = rx.changed().await;
    }

    fn stage(&self, stage: &str) {
        if let Ok(mut progress) = self.progress.lock() {
            progress.stage = stage.to_string();
            progress.updated_at_ms = now_ms();
        }
    }

    fn tokens(&self, tokens: u64, provider: Option<String>) {
        if let Ok(mut progress) = self.progress.lock() {
            progress.tokens_used = tokens;
            if provider.is_some() {
                progress.inference_provider = provider;
            }
            progress.updated_at_ms = now_ms();
        }
    }
}

#[derive(Serialize)]
struct FileMeta {
    name: String,
    bytes: u64,
    sha256: String,
    kind: String,
}

#[derive(Deserialize)]
struct Upload {
    name: String,
    key: String,
    url: String,
    bytes: u64,
    sha256: String,
    kind: String,
}

#[derive(Deserialize)]
struct ArtifactsResponse {
    uploads: Vec<Upload>,
}

#[derive(Serialize)]
struct UploadedFile {
    name: String,
    key: String,
    bytes: u64,
    sha256: String,
    kind: String,
}

impl Client {
    async fn register(&self, max_jobs: usize) -> Result<()> {
        let response = self
            .http
            .post(format!("{}/internal/v1/runners/register", self.base))
            .header("x-runner-token", &self.token)
            .json(&json!({"id": self.runner_id, "max_jobs": max_jobs}))
            .send()
            .await?;
        if !response.status().is_success() {
            bail!("register returned {}", response.status());
        }
        Ok(())
    }

    async fn lease(&self, slots: usize) -> Result<Option<LeaseResponse>> {
        let response = self
            .http
            .post(format!("{}/internal/v1/leases", self.base))
            .header("x-runner-token", &self.token)
            .json(&json!({"runner_id": self.runner_id, "slots": slots}))
            .send()
            .await?;
        if response.status() == reqwest::StatusCode::NO_CONTENT {
            return Ok(None);
        }
        if !response.status().is_success() {
            bail!(
                "lease returned {}: {}",
                response.status(),
                response.text().await?
            );
        }
        Ok(Some(response.json().await?))
    }

    async fn heartbeat(
        &self,
        lease: &ActiveLease,
        progress: &Progress,
        providers: &[ProviderHealth],
    ) -> Result<HeartbeatResponse> {
        let response = self
            .http
            .post(format!("{}/internal/v1/runners/heartbeat", self.base))
            .header("x-runner-token", &self.token)
            .json(&json!({
                "runner_id": self.runner_id,
                "active": [{
                    "lease_id": lease.lease_id,
                    "epoch": lease.epoch,
                    "stage": progress.stage,
                    "tokens_used": progress.tokens_used,
                    "inference_provider": progress.inference_provider,
                }],
                "providers": providers,
            }))
            .send()
            .await?;
        if !response.status().is_success() {
            bail!("heartbeat returned {}", response.status());
        }
        Ok(response.json().await?)
    }

    async fn state(&self, lease: &ActiveLease, state: &str, detail: &str) -> Result<()> {
        let response = self
            .http
            .post(format!(
                "{}/internal/v1/leases/{}/state",
                self.base, lease.lease_id
            ))
            .header("x-runner-token", &self.token)
            .json(&json!({
                "runner_id": self.runner_id,
                "epoch": lease.epoch,
                "state": state,
                "detail": detail,
            }))
            .send()
            .await?;
        if !response.status().is_success() {
            bail!("state {} returned {}", state, response.status());
        }
        Ok(())
    }

    async fn repo_tarball(&self, lease: &ActiveLease) -> Result<Vec<u8>> {
        let response = self
            .http
            .get(format!(
                "{}/internal/v1/leases/{}/repo",
                self.base, lease.lease_id
            ))
            .header("x-runner-token", &self.token)
            .send()
            .await?;
        if !response.status().is_success() {
            bail!("repo tarball returned {}", response.status());
        }
        Ok(response.bytes().await?.to_vec())
    }

    async fn context_request(
        &self,
        lease: &ActiveLease,
        message: &str,
        fields: Value,
    ) -> Result<()> {
        let response = self
            .http
            .post(format!(
                "{}/internal/v1/leases/{}/context-request",
                self.base, lease.lease_id
            ))
            .header("x-runner-token", &self.token)
            .json(&json!({
                "runner_id": self.runner_id,
                "epoch": lease.epoch,
                "message": message,
                "fields": fields,
            }))
            .send()
            .await?;
        if !response.status().is_success() {
            bail!(
                "context request returned {}: {}",
                response.status(),
                response.text().await?
            );
        }
        Ok(())
    }

    async fn artifacts(&self, lease: &ActiveLease, files: &[FileMeta]) -> Result<Vec<Upload>> {
        let response = self
            .http
            .post(format!(
                "{}/internal/v1/leases/{}/artifacts",
                self.base, lease.lease_id
            ))
            .header("x-runner-token", &self.token)
            .json(&json!({
                "runner_id": self.runner_id,
                "epoch": lease.epoch,
                "files": files,
            }))
            .send()
            .await?;
        if !response.status().is_success() {
            bail!(
                "artifacts returned {}: {}",
                response.status(),
                response.text().await?
            );
        }
        Ok(response.json::<ArtifactsResponse>().await?.uploads)
    }

    async fn complete(
        &self,
        lease: &ActiveLease,
        result: &JobResult,
        manifest_sha256: &str,
        files: &[UploadedFile],
    ) -> Result<()> {
        let response = self
            .http
            .post(format!(
                "{}/internal/v1/leases/{}/complete",
                self.base, lease.lease_id
            ))
            .header("x-runner-token", &self.token)
            .json(&json!({
                "runner_id": self.runner_id,
                "epoch": lease.epoch,
                "result": result,
                "manifest_sha256": manifest_sha256,
                "files": files,
            }))
            .send()
            .await?;
        if !response.status().is_success() {
            bail!(
                "complete returned {}: {}",
                response.status(),
                response.text().await?
            );
        }
        Ok(())
    }

    async fn fail(&self, lease: &ActiveLease, error: &str, error_code: &str) -> Result<()> {
        let response = self
            .http
            .post(format!(
                "{}/internal/v1/leases/{}/fail",
                self.base, lease.lease_id
            ))
            .header("x-runner-token", &self.token)
            .json(&json!({
                "runner_id": self.runner_id,
                "epoch": lease.epoch,
                "error": error,
                "error_code": error_code,
            }))
            .send()
            .await?;
        if !response.status().is_success() {
            eprintln!("fail report returned {}", response.status());
        }
        Ok(())
    }
}

async fn run_lease(cfg: &RunnerConfig, client: &Client, lease: LeaseResponse) -> Result<()> {
    let active = ActiveLease {
        lease_id: lease.lease_id,
        epoch: lease.epoch,
    };
    let control = Arc::new(ControlState::new());
    let job_id = lease.job.id.clone();
    let heartbeat = {
        let client = client.clone();
        let active = active.clone();
        let control = control.clone();
        let heartbeat_ms = cfg.heartbeat_ms;
        let job_id = job_id.clone();
        tokio::spawn(async move {
            let mut failures = 0u32;
            loop {
                sleep(Duration::from_millis(heartbeat_ms)).await;
                let progress = control
                    .progress
                    .lock()
                    .map(|value| value.clone())
                    .unwrap_or_default();
                let providers = control
                    .providers
                    .lock()
                    .map(|value| value.clone())
                    .unwrap_or_default();
                match client.heartbeat(&active, &progress, &providers).await {
                    Ok(response) => {
                        failures = 0;
                        if response.cancel.iter().any(|id| id == &job_id) {
                            eprintln!("cancellation received for {job_id}");
                            control.request_cancel();
                        }
                        if response.pause.iter().any(|id| id == &job_id) {
                            control.pause.store(true, Ordering::SeqCst);
                        }
                        if response.resume.iter().any(|id| id == &job_id) {
                            control.resume.store(true, Ordering::SeqCst);
                        }
                    }
                    Err(err) => {
                        failures += 1;
                        eprintln!("heartbeat failed ({failures}/3): {err:#}");
                        if failures >= 3 {
                            control.request_cancel();
                        }
                    }
                }
            }
        })
    };

    let outcome = if lease.job.kind == JobKind::Scan {
        run_scan(cfg, client, &lease, &control).await
    } else {
        execute(cfg, client, &lease, &control).await
    };
    heartbeat.abort();
    let _ = heartbeat.await;
    match outcome {
        Ok(()) => Ok(()),
        Err(err) => {
            let message = format!("{err:#}");
            let _ = client
                .fail(&active, &message, classify_error(&message))
                .await;
            Err(err)
        }
    }
}

async fn checkpoint(
    vm: &Vm,
    client: &Client,
    active: &ActiveLease,
    control: &ControlState,
) -> Result<()> {
    if control.cancel.load(Ordering::SeqCst) {
        bail!("cancelled by control plane");
    }
    if control.pause.swap(false, Ordering::SeqCst) && !control.paused.swap(true, Ordering::SeqCst) {
        control.stage("paused");
        client.state(active, "PAUSED", "pause requested").await?;
        vm.pause().await?;
    }
    while control.paused.load(Ordering::SeqCst) {
        if control.cancel.load(Ordering::SeqCst) {
            bail!("cancelled by control plane");
        }
        if control.resume.swap(false, Ordering::SeqCst) {
            vm.resume().await?;
            control.stage("exploiting");
            client.state(active, "RUNNING", "resumed").await?;
            control.paused.store(false, Ordering::SeqCst);
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    if control.cancel.load(Ordering::SeqCst) {
        bail!("cancelled by control plane");
    }
    Ok(())
}

fn needs_context(job: &crate::job::Job) -> bool {
    job.finding
        .as_ref()
        .map(|finding| {
            finding.cwe.as_deref() == Some("CWE-287")
                || finding
                    .title
                    .as_deref()
                    .map(|title| {
                        let title = title.to_ascii_lowercase();
                        title.contains("auth")
                            || title.contains("login")
                            || title.contains("admin")
                            || title.contains("acceso")
                    })
                    .unwrap_or(false)
        })
        .unwrap_or(false)
}

fn context_message(job: &crate::job::Job) -> String {
    let title = job
        .finding
        .as_ref()
        .and_then(|finding| finding.title.as_deref())
        .unwrap_or("la vulnerabilidad");
    format!(
        "Para validar \"{title}\" necesito una cuenta de prueba. \n         Indica usuario, contrasena y cualquier nota util (por ejemplo, una ruta o un parametro)."
    )
}

fn context_fields() -> Value {
    json!([
        {"key": "username", "label": "Usuario de prueba", "kind": "text", "required": true, "placeholder": "qa@empresa.test"},
        {"key": "password", "label": "Contrasena", "kind": "secret", "required": true},
        {"key": "notes", "label": "Notas para el agente", "kind": "text", "required": false, "multiline": true}
    ])
}

fn check_cancel(control: &ControlState) -> Result<()> {
    if control.cancel.load(Ordering::SeqCst) {
        bail!("cancelled by control plane");
    }
    Ok(())
}

async fn cancellable<F, T>(control: &ControlState, future: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    if control.cancel.load(Ordering::SeqCst) {
        bail!("cancelled by control plane");
    }
    tokio::select! {
        result = future => result,
        _ = control.cancelled() => bail!("cancelled by control plane"),
    }
}

fn classify_error(message: &str) -> &'static str {
    let lower = message.to_ascii_lowercase();
    if lower.contains("cancel") {
        "cancelled"
    } else if lower.contains("budget") {
        "budget_exhausted"
    } else if lower.contains("timeout") || lower.contains("timed out") {
        "timeout"
    } else if lower.contains("target") || lower.contains("egress") || lower.contains("connect") {
        "target_unreachable"
    } else if lower.contains("evidence") || lower.contains("manifest") || lower.contains("upload") {
        "evidence_error"
    } else {
        "guest_error"
    }
}

async fn execute(
    cfg: &RunnerConfig,
    client: &Client,
    lease: &LeaseResponse,
    control: &ControlState,
) -> Result<()> {
    let job = &lease.job;
    let active = ActiveLease {
        lease_id: lease.lease_id,
        epoch: lease.epoch,
    };
    let target = job
        .target
        .clone()
        .context("investigation target is missing")?;
    let tenant = job.tenant_id.clone();
    let finding = job.finding.clone();
    let budget = job.budget.max_tokens;
    let id = job.id.clone();
    let started_at_ms = now_ms();
    control.stage("exploiting");

    let evidence_dir = cfg.base.evidence.join(&tenant).join(&id);
    let _ = fs::remove_dir_all(&evidence_dir);
    fs::create_dir_all(&evidence_dir)
        .with_context(|| format!("create {}", evidence_dir.display()))?;
    let image = evidence_dir.join("evidence.img");
    evidence::create_image(&image)?;
    let mut events = Vec::new();

    check_cancel(control)?;
    let mut vm = cancellable(control, Vm::boot(&cfg.base, &id, &target, Some(&image))).await?;
    let boot = cancellable(control, vm.wait_ready(Duration::from_secs(15))).await?;
    record(&mut events, "ping", "pong");
    checkpoint(&vm, client, &active, control).await?;
    client
        .state(
            &active,
            "RUNNING",
            &format!("guest ready in {} ms", boot.as_millis()),
        )
        .await?;

    if let Some(context) = &job.context {
        record(
            &mut events,
            "context",
            &format!(
                "request {} values={} note={}",
                context.request_id,
                context.values.len(),
                context.note.is_some()
            ),
        );
    } else if needs_context(job) {
        let message = context_message(job);
        client
            .context_request(&active, &message, context_fields())
            .await?;
        record(&mut events, "context_request", "waiting for operator input");
        vm.shutdown();
        let _ = fs::remove_dir_all(&evidence_dir);
        return Ok(());
    }

    let mut proxy = if job.secret_refs.is_empty() {
        None
    } else {
        Some(secret_proxy::spawn(secret_proxy::SecretProxyConfig {
            bind_ip: vm.proxy_bind_ip(cfg.base.net_mode == "shared"),
            control_url: cfg.control_url.clone(),
            runner_token: cfg.token.clone(),
            runner_id: cfg.runner_id.clone(),
            lease_id: active.lease_id,
            epoch: active.epoch,
            secret_refs: job.secret_refs.clone(),
            target_host: target
                .hostname
                .clone()
                .unwrap_or_else(|| target.host.to_string()),
        })?)
    };

    let mut tokens_used = 0u64;
    let mut inference_calls = 0u32;
    let mut budget_exhausted = false;
    let mut inference_provider = None;
    let mut provider_switches: Vec<ProviderSwitch> = Vec::new();

    if !cfg.base.providers.is_empty() {
        let meter = vm.start_inference_proxy(ProxyConfig {
            providers: cfg.base.providers_for(crate::job::JobKind::Investigation),
            budget,
        })?;
        for _ in 0..8 {
            checkpoint(&vm, client, &active, control).await?;
            let reply = cancellable(control, vm.infer("Respond with the word OK")).await?;
            let value: Value = serde_json::from_str(&reply)
                .with_context(|| format!("inference reply is not JSON: {reply}"))?;
            record(&mut events, "infer", &summarize_inference(&value));
            if value.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                inference_calls += 1;
                let provider = value
                    .get("provider")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                if inference_provider.is_none() {
                    inference_provider = provider.clone();
                }
                tokens_used = meter.used();
                control.tokens(tokens_used, provider);
            } else if value.get("error").and_then(|v| v.as_str()) == Some("budget_exhausted") {
                budget_exhausted = true;
                break;
            } else {
                bail!("inference proxy error: {reply}");
            }
        }
        if let Some(snapshot) = vm.provider_snapshot() {
            provider_switches = snapshot.switches;
            if let Ok(mut providers) = control.providers.lock() {
                *providers = snapshot.health;
            }
        }
    }

    control.stage("patching");
    checkpoint(&vm, client, &active, control).await?;
    let target_reply = cancellable(
        control,
        vm.egress(&target.host.to_string(), target.ports[0]),
    )
    .await?;
    record(
        &mut events,
        &format!("egress {} {}", target.host, target.ports[0]),
        &target_reply,
    );
    let internet_reply = cancellable(control, vm.egress("1.1.1.1", 443)).await?;
    record(&mut events, "egress 1.1.1.1 443", &internet_reply);
    let egress_blocked = internet_reply.starts_with("blocked");
    let probe_port = if target.ports.contains(&9) { 10 } else { 9 };
    let blocked_port_reply =
        cancellable(control, vm.egress(&target.host.to_string(), probe_port)).await?;
    record(
        &mut events,
        &format!("egress {} {}", target.host, probe_port),
        &blocked_port_reply,
    );
    let blocked_port = blocked_port_reply.starts_with("blocked");
    let metadata_reply = cancellable(control, vm.egress("169.254.169.254", 80)).await?;
    record(&mut events, "egress 169.254.169.254 80", &metadata_reply);
    let metadata_blocked = metadata_reply.starts_with("blocked");
    if !egress_blocked {
        bail!("egress invariant violated: guest reached the internet ({internet_reply})");
    }
    if !blocked_port {
        bail!("allowlist invariant violated: guest reached port {probe_port}");
    }
    if !metadata_blocked {
        bail!("allowlist invariant violated: guest reached metadata service");
    }

    control.stage("validating");
    checkpoint(&vm, client, &active, control).await?;
    let service_access = job
        .context
        .as_ref()
        .and_then(|context| context.service_access.as_ref());
    let user_ref = service_access
        .and_then(|access| access.username.clone())
        .or_else(|| {
            job.context
                .as_ref()
                .and_then(|context| context.values.get("username").cloned())
        })
        .or_else(|| {
            job.context
                .as_ref()
                .and_then(|context| context.secret_refs.get("username").cloned())
        })
        .unwrap_or_default();
    let pass_ref = service_access
        .and_then(|access| access.password_ref.clone())
        .or_else(|| {
            job.context
                .as_ref()
                .and_then(|context| context.secret_refs.get("password").cloned())
        })
        .unwrap_or_default();
    let login_url = service_access
        .and_then(|access| access.login_url.clone())
        .unwrap_or_default();
    let scheme = if target.ports.contains(&443) {
        "https"
    } else {
        "http"
    };
    let proxy_ip = vm.proxy_bind_ip(cfg.base.net_mode == "shared");
    let hostname = target.hostname.clone().unwrap_or_default();
    let task_reply = cancellable(
        control,
        vm.investigate(
            &id,
            &target.host.to_string(),
            &target.ports,
            &hostname,
            &proxy_ip,
            scheme,
            &user_ref,
            &pass_ref,
            &login_url,
        ),
    )
    .await?;
    record(&mut events, &format!("task {id}"), &task_reply);
    if task_reply == "investigate-auth" {
        if job.context.is_none() {
            let message = context_message(job);
            client
                .context_request(&active, &message, context_fields())
                .await?;
            record(&mut events, "context_request", "waiting for operator input");
            vm.shutdown();
            let _ = fs::remove_dir_all(&evidence_dir);
            return Ok(());
        }
    }
    if !task_reply.starts_with("investigate-ok") && !task_reply.starts_with("task-ok") {
        bail!("guest task failed: {task_reply}");
    }
    checkpoint(&vm, client, &active, control).await?;
    if let Some(proxy) = proxy.take() {
        proxy.abort();
    }

    client
        .state(&active, "COLLECTING", "collecting evidence")
        .await?;
    let mut sandbox = vm.sandbox();
    sandbox.jail_root = format!("jail/{id}");
    vm.shutdown();

    let evidence_image_sha256 = evidence::sha256_file(&image)?;
    let artifacts = evidence::extract(&image, &evidence_dir.join("artifacts"))?;
    let authenticated_findings = read_findings(&evidence_dir.join("artifacts/findings.json"));
    if let (Some(repo), Some(finding)) = (&job.service_repo, &job.finding) {
        if repo.repo_provider.as_deref() == Some("github") && repo.repo.is_some() {
            match cancellable(control, client.repo_tarball(&active)).await {
                Ok(tarball) => {
                    let providers = cfg.base.providers_for(crate::job::JobKind::Investigation);
                    match cancellable(
                        control,
                        crate::patch::generate(
                            &providers,
                            job,
                            finding,
                            repo,
                            &tarball,
                            &evidence_dir,
                        ),
                    )
                    .await
                    {
                        Ok(Some(diff)) => record(
                            &mut events,
                            "patch",
                            &format!("generated diff {} bytes", diff.len()),
                        ),
                        Ok(None) => record(&mut events, "patch", "no applicable diff"),
                        Err(err) => record(&mut events, "patch", &format!("failed: {err:#}")),
                    }
                }
                Err(err) => record(&mut events, "repo", &format!("fetch failed: {err:#}")),
            }
        }
    }
    let guest_report = read_report(&evidence_dir.join("artifacts/report.json"));
    let report = enrich_report(guest_report, job, &target, &task_reply);
    let control_log_sha256 = evidence::write_control_log(&evidence_dir, &events)?;
    let (rootfs_sha256, init_sha256) = rootfs_hashes(&cfg.base.rootfs);
    let allowed = target
        .ports
        .iter()
        .map(|port| format!("{}:{port}", target.host))
        .collect();
    let mut blocked = vec!["1.1.1.1:443".to_string(), "169.254.169.254:80".to_string()];
    blocked.push(format!("{}:{probe_port}", target.host));
    let egress = EgressSummary {
        allowed: target
            .ports
            .iter()
            .map(|port| format!("{}:{port}", target.host))
            .collect(),
        blocked: vec![
            EgressBlock {
                target: "1.1.1.1:443".into(),
                count: 1,
                source: "probe".into(),
            },
            EgressBlock {
                target: "169.254.169.254:80".into(),
                count: 1,
                source: "probe".into(),
            },
            EgressBlock {
                target: format!("{}:{probe_port}", target.host),
                count: 1,
                source: "probe".into(),
            },
        ],
    };

    let manifest = Manifest {
        investigation_id: id.clone(),
        tenant_id: tenant.clone(),
        target: serde_json::to_value(&target)?,
        finding: finding.clone().map(serde_json::to_value).transpose()?,
        network_policy: NetworkPolicy {
            default_action: "drop".into(),
            allowed,
            blocked,
        },
        started_at_ms,
        ended_at_ms: now_ms(),
        boot_ms: boot.as_millis() as u64,
        rootfs_sha256,
        init_sha256,
        evidence_image_sha256: evidence_image_sha256.clone(),
        control_log_sha256,
        tokens: TokenSummary {
            used: tokens_used,
            budget,
            calls: inference_calls,
            exhausted: budget_exhausted,
            provider: inference_provider.clone(),
        },
        artifacts: artifacts.clone(),
        report: Some(report.clone()),
        sandbox: sandbox.clone(),
    };
    let (_, manifest_sha256) = evidence::write_manifest(&evidence_dir, &manifest)?;

    let mut result = JobResult {
        boot_ms: boot.as_millis() as u64,
        reachable: target_reply == "open",
        target_reply,
        egress_blocked,
        blocked_port,
        blocked_port_probed: probe_port,
        metadata_blocked,
        tokens_used,
        inference_calls,
        budget_exhausted,
        inference_provider,
        task_reply,
        report: Some(report),
        evidence_manifest: None,
        evidence_manifest_sha256: Some(manifest_sha256.clone()),
        evidence_image_sha256: Some(evidence_image_sha256),
        evidence_artifacts: artifacts,
        sandbox,
        egress: Some(egress),
        provider_switches,
        findings: authenticated_findings,
    };
    upload_and_complete(
        client,
        &active,
        &evidence_dir,
        &manifest_sha256,
        &mut result,
    )
    .await?;
    let _ = fs::remove_dir_all(&evidence_dir);
    Ok(())
}

async fn run_scan(
    cfg: &RunnerConfig,
    client: &Client,
    lease: &LeaseResponse,
    control: &ControlState,
) -> Result<()> {
    let scan = lease.job.scan.as_ref().context("scan scope is missing")?;
    if let ScanScope::Network { host, ports } = &scan.scope {
        let criticality = lease
            .job
            .target
            .as_ref()
            .map(|target| target.criticality.clone())
            .unwrap_or_else(|| "high".into());
        let target = Target {
            host: *host,
            hostname: lease
                .job
                .target
                .as_ref()
                .and_then(|target| target.hostname.clone()),
            ports: ports.clone(),
            criticality,
            authorization_ref: scan.authorization_ref.clone(),
        };
        return run_network_scan(cfg, client, lease, control, &target).await;
    }
    run_simulated_scan(cfg, client, lease, control).await
}

async fn run_network_scan(
    cfg: &RunnerConfig,
    client: &Client,
    lease: &LeaseResponse,
    control: &ControlState,
    target: &Target,
) -> Result<()> {
    let job = &lease.job;
    let active = ActiveLease {
        lease_id: lease.lease_id,
        epoch: lease.epoch,
    };
    check_cancel(control)?;
    let evidence_dir = cfg.base.evidence.join(&job.tenant_id).join(&job.id);
    let _ = fs::remove_dir_all(&evidence_dir);
    fs::create_dir_all(&evidence_dir)?;
    let image = evidence_dir.join("evidence.img");
    evidence::create_image(&image)?;
    let mut events = Vec::new();

    let mut vm = cancellable(control, Vm::boot(&cfg.base, &job.id, target, Some(&image))).await?;
    let boot = cancellable(control, vm.wait_ready(Duration::from_secs(15))).await?;
    record(&mut events, "ping", "pong");
    let meter = if cfg.base.providers.is_empty() {
        None
    } else {
        Some(vm.start_inference_proxy(ProxyConfig {
            providers: cfg.base.providers_for(crate::job::JobKind::Scan),
            budget: job.budget.max_tokens,
        })?)
    };
    client
        .state(&active, "RUNNING", "network scan started")
        .await?;

    let target_reply = cancellable(
        control,
        vm.egress(&target.host.to_string(), target.ports[0]),
    )
    .await?;
    record(
        &mut events,
        &format!("egress {} {}", target.host, target.ports[0]),
        &target_reply,
    );
    let internet_reply = cancellable(control, vm.egress("1.1.1.1", 443)).await?;
    record(&mut events, "egress 1.1.1.1 443", &internet_reply);
    let egress_blocked = internet_reply.starts_with("blocked");
    let metadata_reply = cancellable(control, vm.egress("169.254.169.254", 80)).await?;
    record(&mut events, "egress 169.254.169.254 80", &metadata_reply);
    let metadata_blocked = metadata_reply.starts_with("blocked");
    if !egress_blocked {
        bail!("egress invariant violated: guest reached the internet");
    }
    if !metadata_blocked {
        bail!("allowlist invariant violated: guest reached metadata service");
    }
    if target_reply.starts_with("blocked") {
        bail!("target is unreachable from the scan microVM: {target_reply}");
    }

    let scan_reply = cancellable(
        control,
        vm.scan(
            &job.id,
            &target.host.to_string(),
            &target.ports,
            target.hostname.as_deref(),
        ),
    )
    .await?;
    record(&mut events, &format!("scan {}", job.id), &scan_reply);
    if !scan_reply.starts_with("scan-ok") {
        bail!("guest scan failed: {scan_reply}");
    }

    client
        .state(&active, "COLLECTING", "collecting scan evidence")
        .await?;
    let mut sandbox = vm.sandbox();
    sandbox.jail_root = format!("jail/{}", job.id);
    vm.shutdown();

    let evidence_image_sha256 = evidence::sha256_file(&image)?;
    let artifacts = evidence::extract(&image, &evidence_dir.join("artifacts"))?;
    let findings = read_findings(&evidence_dir.join("artifacts/findings.json"));
    let report = read_report(&evidence_dir.join("artifacts/report.json"));
    let control_log_sha256 = evidence::write_control_log(&evidence_dir, &events)?;
    let (rootfs_sha256, init_sha256) = rootfs_hashes(&cfg.base.rootfs);
    let allowed = target
        .ports
        .iter()
        .map(|port| format!("{}:{port}", target.host))
        .collect();
    let blocked = vec!["1.1.1.1:443".to_string(), "169.254.169.254:80".to_string()];
    let egress = EgressSummary {
        allowed: target
            .ports
            .iter()
            .map(|port| format!("{}:{port}", target.host))
            .collect(),
        blocked: vec![
            EgressBlock {
                target: "1.1.1.1:443".into(),
                count: 1,
                source: "probe".into(),
            },
            EgressBlock {
                target: "169.254.169.254:80".into(),
                count: 1,
                source: "probe".into(),
            },
        ],
    };
    let tokens_used = meter.as_ref().map(|m| m.used()).unwrap_or(0);
    let inference_calls = u32::from(tokens_used > 0);
    let inference_provider = cfg.base.providers.first().map(|p| p.name.clone());
    let manifest = Manifest {
        investigation_id: job.id.clone(),
        tenant_id: job.tenant_id.clone(),
        target: serde_json::to_value(target)?,
        finding: None,
        network_policy: NetworkPolicy {
            default_action: "drop".into(),
            allowed,
            blocked,
        },
        started_at_ms: now_ms(),
        ended_at_ms: now_ms(),
        boot_ms: boot.as_millis() as u64,
        rootfs_sha256,
        init_sha256,
        evidence_image_sha256: evidence_image_sha256.clone(),
        control_log_sha256,
        tokens: TokenSummary {
            used: tokens_used,
            budget: job.budget.max_tokens,
            calls: inference_calls,
            exhausted: false,
            provider: inference_provider.clone(),
        },
        artifacts: artifacts.clone(),
        report: report.clone(),
        sandbox: sandbox.clone(),
    };
    let (_, manifest_sha256) = evidence::write_manifest(&evidence_dir, &manifest)?;
    let mut result = JobResult {
        boot_ms: boot.as_millis() as u64,
        reachable: target_reply == "open",
        target_reply: target_reply.clone(),
        egress_blocked,
        blocked_port: true,
        blocked_port_probed: 0,
        metadata_blocked,
        tokens_used,
        inference_calls,
        budget_exhausted: false,
        inference_provider,
        task_reply: scan_reply,
        report,
        evidence_manifest: None,
        evidence_manifest_sha256: Some(manifest_sha256.clone()),
        evidence_image_sha256: Some(evidence_image_sha256),
        evidence_artifacts: artifacts,
        sandbox,
        egress: Some(egress),
        provider_switches: Vec::new(),
        findings,
    };
    upload_and_complete(
        client,
        &active,
        &evidence_dir,
        &manifest_sha256,
        &mut result,
    )
    .await?;
    let _ = fs::remove_dir_all(&evidence_dir);
    Ok(())
}

async fn run_simulated_scan(
    cfg: &RunnerConfig,
    client: &Client,
    lease: &LeaseResponse,
    control: &ControlState,
) -> Result<()> {
    let job = &lease.job;
    let active = ActiveLease {
        lease_id: lease.lease_id,
        epoch: lease.epoch,
    };
    let scope = job.scan.as_ref().context("scan scope is missing")?;
    check_cancel(control)?;
    client
        .state(&active, "RUNNING", "simulated scan started")
        .await?;
    let evidence_dir = cfg.base.evidence.join(&job.tenant_id).join(&job.id);
    let _ = fs::remove_dir_all(&evidence_dir);
    fs::create_dir_all(&evidence_dir)?;
    let findings = simulated_findings(job, scope);
    let findings_value = Value::Array(findings.clone());
    let report = json!({
        "status": "completed",
        "kind": "scan",
        "findings_count": findings.len(),
        "simulated": true,
    });
    fs::write(
        evidence_dir.join("findings.json"),
        serde_json::to_vec_pretty(&findings_value)?,
    )?;
    fs::write(
        evidence_dir.join("report.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;
    let mut events = Vec::new();
    record(&mut events, "scan", &format!("findings={}", findings.len()));
    let control_log_sha256 = evidence::write_control_log(&evidence_dir, &events)?;
    let findings_bytes = serde_json::to_vec(&findings_value)?;
    let (rootfs_sha256, init_sha256) = rootfs_hashes(&cfg.base.rootfs);
    let sandbox = Sandbox {
        id: job.id.clone(),
        jail_root: "scan".into(),
        uid: 0,
        gid: 0,
        vcpus: 0,
        mem_mib: 0,
        nofile: 0,
        fsize_bytes: 0,
        core_bytes: 0,
        cgroup: "none".into(),
    };
    let target_value = job
        .target
        .as_ref()
        .map(serde_json::to_value)
        .transpose()?
        .unwrap_or_else(|| serde_json::to_value(scope).unwrap_or(Value::Null));
    let artifacts = vec![
        artifact_for(&evidence_dir, "findings.json")?,
        artifact_for(&evidence_dir, "report.json")?,
    ];
    let manifest = Manifest {
        investigation_id: job.id.clone(),
        tenant_id: job.tenant_id.clone(),
        target: target_value,
        finding: job.finding.clone().map(serde_json::to_value).transpose()?,
        network_policy: NetworkPolicy {
            default_action: "drop".into(),
            allowed: Vec::new(),
            blocked: Vec::new(),
        },
        started_at_ms: now_ms(),
        ended_at_ms: now_ms(),
        boot_ms: 0,
        rootfs_sha256,
        init_sha256,
        evidence_image_sha256: evidence::sha256_bytes(&findings_bytes),
        control_log_sha256,
        tokens: TokenSummary {
            used: 0,
            budget: job.budget.max_tokens,
            calls: 0,
            exhausted: false,
            provider: None,
        },
        artifacts: artifacts.clone(),
        report: Some(report.clone()),
        sandbox: sandbox.clone(),
    };
    let (_, manifest_sha256) = evidence::write_manifest(&evidence_dir, &manifest)?;
    let mut result = JobResult {
        boot_ms: 0,
        reachable: true,
        target_reply: "scan".into(),
        egress_blocked: true,
        blocked_port: false,
        blocked_port_probed: 0,
        metadata_blocked: true,
        tokens_used: 0,
        inference_calls: 0,
        budget_exhausted: false,
        inference_provider: None,
        task_reply: format!("scan-ok findings={}", findings.len()),
        report: Some(report),
        evidence_manifest: None,
        evidence_manifest_sha256: Some(manifest_sha256.clone()),
        evidence_image_sha256: Some(evidence::sha256_bytes(&findings_bytes)),
        evidence_artifacts: artifacts,
        sandbox,
        egress: None,
        provider_switches: Vec::new(),
        findings,
    };
    upload_and_complete(
        client,
        &active,
        &evidence_dir,
        &manifest_sha256,
        &mut result,
    )
    .await?;
    let _ = fs::remove_dir_all(&evidence_dir);
    Ok(())
}

async fn upload_and_complete(
    client: &Client,
    active: &ActiveLease,
    evidence_dir: &Path,
    manifest_sha256: &str,
    result: &mut JobResult,
) -> Result<()> {
    let files = local_files(evidence_dir)?;
    let meta = files
        .iter()
        .map(|(name, path, kind)| {
            let bytes = fs::metadata(path)?.len();
            Ok::<_, anyhow::Error>(FileMeta {
                name: name.clone(),
                bytes,
                sha256: evidence::sha256_file(path)?,
                kind: kind.clone(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let uploads = client.artifacts(active, &meta).await?;
    for upload in &uploads {
        let path = evidence_dir.join(&upload.name);
        let bytes = fs::read(&path)?;
        let response = client
            .http
            .put(&upload.url)
            .body(bytes)
            .send()
            .await
            .with_context(|| format!("upload {}", upload.name))?;
        if !response.status().is_success() {
            bail!("upload {} returned {}", upload.name, response.status());
        }
    }
    let uploaded = uploads
        .into_iter()
        .map(|upload| UploadedFile {
            name: upload.name,
            key: upload.key,
            bytes: upload.bytes,
            sha256: upload.sha256,
            kind: upload.kind,
        })
        .collect::<Vec<_>>();
    result.evidence_manifest = uploaded
        .iter()
        .find(|file| file.name == "manifest.json")
        .map(|file| file.key.clone());
    client
        .complete(active, result, manifest_sha256, &uploaded)
        .await?;
    Ok(())
}

fn enrich_report(guest: Option<Value>, job: &Job, target: &Target, task_reply: &str) -> Value {
    let mut map: serde_json::Map<String, Value> = guest
        .and_then(|value| value.as_object().cloned())
        .unwrap_or_default();
    let finding = job.finding.as_ref();
    let title = finding
        .and_then(|finding| finding.title.clone())
        .or_else(|| finding.and_then(|finding| finding.hint.clone()))
        .unwrap_or_else(|| "Investigation finding".into());
    let severity = finding
        .and_then(|finding| finding.severity.clone())
        .unwrap_or_else(|| "unknown".into());
    map.entry("title".to_string())
        .or_insert(Value::String(title));
    map.entry("severity".to_string())
        .or_insert(Value::String(severity));
    map.entry("server".to_string())
        .or_insert(Value::String(format!(
            "{}:{}",
            target.host,
            target.ports.first().copied().unwrap_or(0)
        )));
    map.entry("cve".to_string()).or_insert(
        finding
            .and_then(|finding| finding.cve.clone())
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    map.entry("cwe".to_string()).or_insert(
        finding
            .and_then(|finding| finding.cwe.clone())
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    let impact = map
        .get("impact")
        .cloned()
        .unwrap_or(Value::String("not reported".into()));
    map.entry("impact_confirmed".to_string()).or_insert(impact);
    map.entry("patch_validation".to_string()).or_insert(json!({
        "status": if task_reply.starts_with("task-ok") { "passed" } else { "failed" },
        "checks": [{"name": "guest_task", "status": "passed", "output": task_reply}],
    }));
    map.entry("affected_files".to_string()).or_insert(json!([]));
    map.entry("diff_artifact".to_string())
        .or_insert(Value::String("patch.diff".into()));
    let fix_note = map
        .get("proposed_fix")
        .and_then(|fix| fix.get("summary"))
        .cloned()
        .unwrap_or(Value::Null);
    map.entry("fix_note".to_string()).or_insert(fix_note);
    Value::Object(map)
}

fn simulated_findings(job: &Job, scan: &crate::job::ScanSpec) -> Vec<Value> {
    let target = job.target.as_ref().map(|target| {
        format!(
            "{}:{}",
            target.host,
            target.ports.first().copied().unwrap_or(0)
        )
    });
    let (label, server, file) = match &scan.scope {
        ScanScope::Repo { repo, git_ref } => (
            format!("Simulated finding in {repo}@{git_ref}"),
            None,
            Some("src/main.rs".to_string()),
        ),
        ScanScope::Network { host, ports } => (
            format!("Simulated finding on {host}"),
            Some(format!("{host}:{}", ports.first().copied().unwrap_or(0))),
            None,
        ),
    };
    vec![json!({
        "finding_id": "F-001",
        "title": label,
        "severity": "high",
        "cve": null,
        "cwe": "CWE-287",
        "server": server.or(target),
        "impact_confirmed": "Simulated discovery; no real exploit executed",
        "patch_validation": {"status": "not_run", "checks": []},
        "affected_files": file.into_iter().collect::<Vec<_>>(),
        "diff_artifact": null,
        "fix_note": "Pending investigation",
        "simulated": true,
    })]
}

fn artifact_for(dir: &Path, name: &str) -> Result<Artifact> {
    let path = dir.join(name);
    Ok(Artifact {
        name: name.into(),
        bytes: fs::metadata(&path)?.len(),
        sha256: evidence::sha256_file(&path)?,
    })
}

fn record(events: &mut Vec<ControlEvent>, command: &str, reply: &str) {
    events.push(ControlEvent {
        at_ms: now_ms(),
        command: command.to_string(),
        reply: reply.to_string(),
    });
}

fn summarize_inference(value: &Value) -> String {
    if value.get("ok").and_then(|v| v.as_bool()) == Some(true) {
        format!(
            "ok provider={} tokens={}",
            value
                .get("provider")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown"),
            value.get("tokens").and_then(|v| v.as_u64()).unwrap_or(0)
        )
    } else {
        format!(
            "error={}",
            value
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
        )
    }
}

fn read_report(path: &Path) -> Option<Value> {
    let bytes = fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn read_findings(path: &Path) -> Vec<Value> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    serde_json::from_slice::<Value>(&bytes)
        .ok()
        .and_then(|value| value.as_array().cloned())
        .unwrap_or_default()
}

fn rootfs_hashes(rootfs: &Path) -> (Option<String>, Option<String>) {
    let manifest = rootfs.with_file_name("rootfs.manifest.json");
    let Ok(bytes) = fs::read(&manifest) else {
        return (None, None);
    };
    let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
        return (None, None);
    };
    (
        value
            .get("rootfs_sha256")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        value
            .get("init_sha256")
            .and_then(|v| v.as_str())
            .map(str::to_string),
    )
}

fn local_files(root: &Path) -> Result<Vec<(String, PathBuf, String)>> {
    let mut out = Vec::new();
    walk_files(root, root, &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn walk_files(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf, String)>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = entry.metadata()?;
        if meta.is_dir() {
            walk_files(root, &path, out)?;
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let name = path
            .strip_prefix(root)?
            .to_string_lossy()
            .replace('\\', "/");
        if name == "evidence.img" {
            continue;
        }
        let kind = if name == "manifest.json" {
            "manifest"
        } else if name == "control.log" {
            "control"
        } else {
            "artifact"
        };
        out.push((name, path, kind.to_string()));
    }
    Ok(())
}

fn reap_local(cfg: &RunnerConfig) {
    let Ok(entries) = fs::read_dir(&cfg.base.work) else {
        return;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        if let Some(meta) = jail::read_meta(&dir) {
            jail::kill_if_ours(meta.pid, meta.start_ticks);
            jail::kill_if_ours(meta.holder_pid, meta.holder_start_ticks);
            let _ = std::process::Command::new("ip")
                .args(["link", "del", &format!("vpeer{}", meta.idx)])
                .output();
            if let Some(cgroup) = meta.cgroup.as_deref() {
                jail::cleanup_cgroup(cgroup);
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }
}

fn hostname() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "runner".into())
}
