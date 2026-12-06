use crate::{
    evidence,
    job::{now_ms, CreateRequest, Decision, DecisionRequest, Job, JobResult, JobState},
    secrets::SecretCipher,
    storage::EvidenceStore,
    store::{
        ActiveLease, CompleteRequest, FailRequest, RegisterProvider, ReportStateRequest,
        SecretRecord, SecretRow, Store, UploadedFile,
    },
};
use anyhow::{Context, Result};
use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::net::TcpListener;
use uuid::Uuid;

#[derive(Clone)]
pub struct ControlConfig {
    pub bind: SocketAddr,
    pub database_url: String,
    pub api_token: String,
    pub runner_token: String,
    pub evidence_root: PathBuf,
    pub lease_ttl_ms: i64,
    pub reaper_ms: u64,
}

impl ControlConfig {
    pub fn load() -> Result<Self> {
        let database_url = std::env::var("DATABASE_URL")
            .context("DATABASE_URL is required for the control plane")?;
        let bind: SocketAddr = std::env::var("BIND")
            .unwrap_or_else(|_| {
                let port = std::env::var("PORT").unwrap_or_else(|_| "8080".into());
                format!("0.0.0.0:{port}")
            })
            .parse()
            .context("BIND must be host:port")?;
        Ok(Self {
            bind,
            database_url,
            api_token: std::env::var("API_TOKEN").unwrap_or_else(|_| "dev-api-token".into()),
            runner_token: std::env::var("RUNNER_TOKEN")
                .unwrap_or_else(|_| "dev-runner-token".into()),
            evidence_root: std::env::var("HACKINFRA_EVIDENCE")
                .map(PathBuf::from)
                .unwrap_or_else(|_| PathBuf::from(".artifacts/evidence")),
            lease_ttl_ms: env_i64("RUNNER_LEASE_MS", 60_000),
            reaper_ms: env_u64("CONTROL_REAPER_MS", 5_000),
        })
    }
}

#[derive(Clone)]
pub struct ControlState {
    pub cfg: Arc<ControlConfig>,
    pub store: Store,
    pub evidence: EvidenceStore,
    pub cipher: SecretCipher,
}

pub async fn serve() -> Result<()> {
    let cfg = ControlConfig::load()?;
    let store = Store::connect(&cfg.database_url).await?;
    let evidence = EvidenceStore::from_env(&cfg.evidence_root)?;
    let bind = cfg.bind;
    let cipher = SecretCipher::from_env(&cfg.api_token)?;
    let state = ControlState {
        cfg: Arc::new(cfg),
        store,
        evidence,
        cipher,
    };
    spawn_reaper(state.clone());
    let app = router(state);
    let listener = TcpListener::bind(bind)
        .await
        .with_context(|| format!("bind control API at {bind}"))?;
    println!("control listening on http://{bind}");
    axum::serve(listener, app).await?;
    Ok(())
}

fn spawn_reaper(state: ControlState) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(state.cfg.reaper_ms));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            match state.store.reap().await {
                Ok((failed, deadlines)) if failed > 0 || deadlines > 0 => {
                    eprintln!(
                        "reaper: {failed} expired leases, {deadlines} deadlines marked for cancellation"
                    );
                }
                Ok(_) => {}
                Err(err) => eprintln!("reaper error: {err:#}"),
            }
        }
    });
}

pub fn router(state: ControlState) -> Router {
    Router::new()
        .route("/v1/healthz", get(health))
        .route("/v1/investigations", post(create).get(list))
        .route("/v1/investigations/{id}", get(get_job).delete(cancel))
        .route("/v1/investigations/{id}/cancel", post(cancel))
        .route("/v1/investigations/{id}/pause", post(pause))
        .route("/v1/investigations/{id}/resume", post(resume))
        .route("/v1/investigations/{id}/apply", post(apply))
        .route("/v1/providers", get(providers))
        .route("/v1/capabilities", get(capabilities))
        .route("/v1/secrets", post(register_secret))
        .route("/v1/investigations/{id}/report", get(report))
        .route("/v1/investigations/{id}/decision", post(decision))
        .route("/v1/investigations/{id}/evidence", get(evidence_manifest))
        .route(
            "/v1/investigations/{id}/evidence/{*artifact}",
            get(evidence_artifact),
        )
        .route("/internal/v1/runners/register", post(register))
        .route("/internal/v1/runners/heartbeat", post(heartbeat))
        .route("/internal/v1/leases", post(lease))
        .route("/internal/v1/leases/{lease_id}/state", post(state_report))
        .route("/internal/v1/leases/{lease_id}/artifacts", post(artifacts))
        .route("/internal/v1/leases/{lease_id}/complete", post(complete))
        .route("/internal/v1/leases/{lease_id}/fail", post(fail))
        .route(
            "/internal/v1/leases/{lease_id}/secrets/resolve",
            post(resolve_secret),
        )
        .route("/internal/v1/uploads/{token}", put(upload))
        .layer(DefaultBodyLimit::max(96 * 1024 * 1024))
        .with_state(state)
}

struct ControlError {
    status: StatusCode,
    message: String,
}

impl ControlError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn internal(err: impl std::fmt::Display) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, err.to_string())
    }

    fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "invalid or missing token")
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }

    fn bad(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }
}

impl IntoResponse for ControlError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

fn api_auth(state: &ControlState, headers: &HeaderMap) -> Result<(), ControlError> {
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(ControlError::unauthorized)?;
    if value != state.cfg.api_token {
        return Err(ControlError::unauthorized());
    }
    Ok(())
}

fn runner_auth(state: &ControlState, headers: &HeaderMap) -> Result<(), ControlError> {
    let value = headers
        .get("x-runner-token")
        .and_then(|value| value.to_str().ok())
        .ok_or_else(ControlError::unauthorized)?;
    if value != state.cfg.runner_token {
        return Err(ControlError::unauthorized());
    }
    Ok(())
}

async fn health(State(state): State<ControlState>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "mode": "control",
        "database": state.store.ping().await,
        "runners_online": state.store.online_runners().await,
    }))
}

async fn create(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(request): Json<CreateRequest>,
) -> Result<(StatusCode, Json<Job>), ControlError> {
    api_auth(&state, &headers)?;
    let id = request.investigation_id.clone().unwrap_or_else(generate_id);
    if let Some(existing) = state.store.get(&id).await.map_err(ControlError::internal)? {
        if existing.tenant_id == request.tenant_id {
            return Ok((StatusCode::OK, Json(existing)));
        }
        return Err(ControlError::conflict(
            "investigation_id is owned by another tenant",
        ));
    }

    let mut job = Job::new(id.clone(), &request);
    job.validate(&id)
        .map_err(|err| ControlError::bad(err.to_string()))?;
    job.transition(JobState::Validated, "request validated".into())
        .map_err(ControlError::internal)?;
    job.transition(JobState::Scheduled, "queued for runner".into())
        .map_err(ControlError::internal)?;
    let job = state
        .store
        .create(&job)
        .await
        .map_err(ControlError::internal)?;
    Ok((StatusCode::CREATED, Json(job)))
}

async fn get_job(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Job>, ControlError> {
    api_auth(&state, &headers)?;
    state
        .store
        .get(&id)
        .await
        .map_err(ControlError::internal)?
        .map(Json)
        .ok_or_else(|| {
            ControlError::new(
                StatusCode::NOT_FOUND,
                format!("investigation {id} not found"),
            )
        })
}

async fn list(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<Vec<Job>>, ControlError> {
    api_auth(&state, &headers)?;
    Ok(Json(
        state.store.list().await.map_err(ControlError::internal)?,
    ))
}

async fn cancel(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<Job>), ControlError> {
    api_auth(&state, &headers)?;
    let job = state
        .store
        .cancel(&id)
        .await
        .map_err(ControlError::internal)?
        .ok_or_else(|| {
            ControlError::new(
                StatusCode::NOT_FOUND,
                format!("investigation {id} not found"),
            )
        })?;
    let status = if job.state.is_terminal() {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    Ok((status, Json(job)))
}

async fn pause(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<Job>), ControlError> {
    api_auth(&state, &headers)?;
    let job = state
        .store
        .request_pause(&id)
        .await
        .map_err(|err| ControlError::conflict(err.to_string()))?
        .ok_or_else(|| {
            ControlError::new(
                StatusCode::NOT_FOUND,
                format!("investigation {id} not found"),
            )
        })?;
    let status = if job.state == JobState::Paused {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    Ok((status, Json(job)))
}

async fn resume(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<Job>), ControlError> {
    api_auth(&state, &headers)?;
    let job = state
        .store
        .request_resume(&id)
        .await
        .map_err(|err| ControlError::conflict(err.to_string()))?
        .ok_or_else(|| {
            ControlError::new(
                StatusCode::NOT_FOUND,
                format!("investigation {id} not found"),
            )
        })?;
    let status = if job.state == JobState::Running {
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    Ok((status, Json(job)))
}

async fn apply(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ControlError> {
    api_auth(&state, &headers)?;
    let job = state
        .store
        .get(&id)
        .await
        .map_err(ControlError::internal)?
        .ok_or_else(|| {
            ControlError::new(
                StatusCode::NOT_FOUND,
                format!("investigation {id} not found"),
            )
        })?;
    if job.state != JobState::Destroyed {
        return Err(ControlError::conflict("investigation is not completed"));
    }
    if job.decision.as_ref().map(|d| d.decision.as_str()) != Some("approved") {
        return Err(ControlError::conflict("investigation is not approved"));
    }
    let result = job
        .result
        .as_ref()
        .ok_or_else(|| ControlError::conflict("evidence is not ready"))?;
    let Some(webhook) = std::env::var("APPLY_WEBHOOK")
        .ok()
        .filter(|value| !value.trim().is_empty())
    else {
        return Err(ControlError::conflict(
            "apply integration is not configured (set APPLY_WEBHOOK)",
        ));
    };
    let base = std::env::var("PUBLIC_BASE_URL").unwrap_or_default();
    let payload = json!({
        "investigation_id": job.id,
        "tenant_id": job.tenant_id,
        "target": job.target,
        "manifest_sha256": result.evidence_manifest_sha256,
        "patch_url": format!("{}/v1/investigations/{}/evidence/artifacts/patch.diff", base.trim_end_matches('/'), id),
        "decision": job.decision,
    });
    let response = reqwest::Client::new()
        .post(&webhook)
        .json(&payload)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(ControlError::internal)?;
    Ok(Json(json!({
        "status": if response.status().is_success() { "submitted" } else { "rejected" },
        "upstream_status": response.status().as_u16(),
    })))
}

async fn providers(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ControlError> {
    api_auth(&state, &headers)?;
    Ok(Json(json!({
        "providers": state.store.providers().await.map_err(ControlError::internal)?,
    })))
}

async fn capabilities(
    State(state): State<ControlState>,
    headers: HeaderMap,
) -> Result<Json<Value>, ControlError> {
    api_auth(&state, &headers)?;
    Ok(Json(json!({
        "pause": true,
        "scan": true,
        "scan_real": false,
        "secrets_http": true,
        "secrets_ssh": false,
        "provider_health": true,
        "apply_patch": std::env::var("APPLY_WEBHOOK").is_ok(),
        "hub": false,
    })))
}

#[derive(Deserialize)]
struct RegisterSecretRequest {
    tenant_id: String,
    #[serde(rename = "ref")]
    ref_name: String,
    value: String,
    kind: String,
    #[serde(default)]
    header: Option<String>,
    #[serde(default)]
    allowed_hosts: Vec<String>,
    #[serde(default)]
    expires_at_ms: Option<i64>,
}

async fn register_secret(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(request): Json<RegisterSecretRequest>,
) -> Result<Json<Value>, ControlError> {
    api_auth(&state, &headers)?;
    if request.tenant_id.trim().is_empty() {
        return Err(ControlError::bad("tenant_id is required"));
    }
    if request.ref_name.is_empty()
        || request.ref_name.len() > 64
        || !request
            .ref_name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(ControlError::bad("invalid secret ref"));
    }
    if request.value.is_empty() || request.value.len() > 8192 {
        return Err(ControlError::bad("secret value must be 1..=8192 bytes"));
    }
    if !matches!(request.kind.as_str(), "basic" | "bearer" | "header") {
        return Err(ControlError::bad(
            "secret kind must be basic, bearer or header",
        ));
    }
    if request.allowed_hosts.is_empty() {
        return Err(ControlError::bad("allowed_hosts is required"));
    }
    let (ciphertext, nonce) = state
        .cipher
        .encrypt(&request.value)
        .map_err(ControlError::internal)?;
    state
        .store
        .put_secret(&SecretRow {
            tenant_id: request.tenant_id,
            ref_name: request.ref_name.clone(),
            ciphertext,
            nonce,
            kind: request.kind.clone(),
            header: request.header,
            allowed_hosts: request.allowed_hosts.clone(),
            expires_at_ms: request.expires_at_ms,
        })
        .await
        .map_err(ControlError::internal)?;
    Ok(Json(json!({
        "ref": request.ref_name,
        "kind": request.kind,
        "allowed_hosts": request.allowed_hosts,
        "expires_at_ms": request.expires_at_ms,
    })))
}

#[derive(Deserialize)]
struct ResolveSecretRequest {
    runner_id: String,
    epoch: i32,
    #[serde(rename = "ref")]
    ref_name: String,
    target_host: String,
}

async fn resolve_secret(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Path(lease_id): Path<Uuid>,
    Json(request): Json<ResolveSecretRequest>,
) -> Result<Json<SecretRecord>, ControlError> {
    runner_auth(&state, &headers)?;
    let (investigation, tenant) = state
        .store
        .lease_owner(lease_id, &request.runner_id, request.epoch)
        .await
        .map_err(ControlError::internal)?
        .ok_or_else(|| ControlError::conflict("lease is no longer valid"))?;
    let job = state
        .store
        .get(&investigation)
        .await
        .map_err(ControlError::internal)?
        .ok_or_else(|| ControlError::conflict("investigation is gone"))?;
    if !job
        .secret_refs
        .iter()
        .any(|value| value == &request.ref_name)
    {
        return Err(ControlError::new(
            StatusCode::FORBIDDEN,
            "secret ref is not attached to this investigation",
        ));
    }
    let secret = state
        .store
        .get_secret(&tenant, &request.ref_name)
        .await
        .map_err(ControlError::internal)?
        .ok_or_else(|| ControlError::new(StatusCode::NOT_FOUND, "secret not found"))?;
    if let Some(expires) = secret.expires_at_ms {
        if expires < now_ms() as i64 {
            return Err(ControlError::new(StatusCode::FORBIDDEN, "secret expired"));
        }
    }
    if !secret
        .allowed_hosts
        .iter()
        .any(|host| host == &request.target_host)
    {
        return Err(ControlError::new(
            StatusCode::FORBIDDEN,
            "target host is not allowed for this secret",
        ));
    }
    let value = state
        .cipher
        .decrypt(&secret.ciphertext, &secret.nonce)
        .map_err(ControlError::internal)?;
    state
        .store
        .log_secret_use(&investigation, &request.ref_name, &request.target_host)
        .await
        .map_err(ControlError::internal)?;
    Ok(Json(SecretRecord {
        ref_name: request.ref_name,
        kind: secret.kind,
        header: secret.header,
        value,
    }))
}

async fn report(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, ControlError> {
    api_auth(&state, &headers)?;
    let job = state
        .store
        .get(&id)
        .await
        .map_err(ControlError::internal)?
        .ok_or_else(|| {
            ControlError::new(
                StatusCode::NOT_FOUND,
                format!("investigation {id} not found"),
            )
        })?;
    let result = job
        .result
        .as_ref()
        .filter(|_| job.state == JobState::Destroyed)
        .ok_or_else(|| ControlError::conflict("report is not ready"))?;
    let secret_uses = state
        .store
        .secret_uses(&id)
        .await
        .map_err(ControlError::internal)?;
    let report_value = result.report.clone().unwrap_or(Value::Null);
    let artifacts: Vec<Value> = result
        .evidence_artifacts
        .iter()
        .map(|artifact| {
            json!({
                "name": artifact.name,
                "bytes": artifact.bytes,
                "sha256": artifact.sha256,
                "url": format!("/v1/investigations/{id}/evidence/{}", artifact.name),
            })
        })
        .collect();
    Ok(Json(json!({
        "investigation_id": job.id,
        "tenant_id": job.tenant_id,
        "status": "completed",
        "confirmed": report_value.get("confirmed").cloned().unwrap_or(Value::Bool(false)),
        "impact": report_value.get("impact").cloned().unwrap_or(Value::Null),
        "proposed_fix": {
            "summary": report_value
                .get("proposed_fix")
                .and_then(|fix| fix.get("summary"))
                .cloned()
                .unwrap_or(Value::Null),
            "artifacts": artifacts,
        },
        "evidence_manifest": format!("/v1/investigations/{id}/evidence"),
        "evidence_manifest_sha256": result.evidence_manifest_sha256,
        "tokens_used": result.tokens_used,
        "started_at_ms": job.created_at_ms,
        "ended_at_ms": job.updated_at_ms,
        "target": job.target,
        "finding": job.finding,
        "sandbox": result.sandbox,
        "egress": result.egress,
        "provider_switches": result.provider_switches,
        "findings": result.findings,
        "error_code": job.error_code,
        "secret_uses": secret_uses,
        "approval": job.decision,
    })))
}

async fn decision(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(request): Json<DecisionRequest>,
) -> Result<Json<Decision>, ControlError> {
    api_auth(&state, &headers)?;
    if !matches!(request.decision.as_str(), "approved" | "rejected") {
        return Err(ControlError::bad(
            "decision must be 'approved' or 'rejected'",
        ));
    }
    if request.reviewer.trim().is_empty() || request.reviewer.len() > 128 {
        return Err(ControlError::bad("reviewer is required (max 128)"));
    }
    if request.comment.as_deref().unwrap_or("").len() > 2000 {
        return Err(ControlError::bad("comment is too long (max 2000)"));
    }
    let job = state
        .store
        .get(&id)
        .await
        .map_err(ControlError::internal)?
        .ok_or_else(|| {
            ControlError::new(
                StatusCode::NOT_FOUND,
                format!("investigation {id} not found"),
            )
        })?;
    if job.decision.is_some() {
        return Err(ControlError::conflict("decision was already recorded"));
    }
    let result = job
        .result
        .as_ref()
        .filter(|_| job.state == JobState::Destroyed)
        .ok_or_else(|| ControlError::conflict("evidence is not ready"))?;
    let manifest_sha = result
        .evidence_manifest_sha256
        .clone()
        .ok_or_else(|| ControlError::conflict("manifest hash is missing"))?;
    let at_ms = now_ms();
    let record = json!({
        "investigation_id": id,
        "decision": request.decision,
        "reviewer": request.reviewer,
        "comment": request.comment,
        "at_ms": at_ms,
        "evidence_manifest_sha256": manifest_sha,
    });
    let bytes = serde_json::to_vec_pretty(&record).map_err(ControlError::internal)?;
    let decision = Decision {
        decision: request.decision,
        reviewer: request.reviewer,
        comment: request.comment,
        at_ms,
        evidence_manifest_sha256: manifest_sha,
        sha256: evidence::sha256_bytes(&bytes),
    };
    let inserted = state
        .store
        .add_decision(&id, &decision)
        .await
        .map_err(ControlError::internal)?;
    if !inserted {
        return Err(ControlError::conflict("decision was already recorded"));
    }
    let key = EvidenceStore::key(&job.tenant_id, &job.id, "decision.json");
    state
        .evidence
        .put(&key, bytes)
        .await
        .map_err(ControlError::internal)?;
    Ok(Json(decision))
}

async fn evidence_manifest(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Response, ControlError> {
    api_auth(&state, &headers)?;
    let (key, _) = state
        .store
        .manifest_object(&id)
        .await
        .map_err(ControlError::internal)?
        .ok_or_else(|| ControlError::conflict("evidence is not ready"))?;
    let bytes = state
        .evidence
        .get(&key)
        .await
        .map_err(ControlError::internal)?;
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok((StatusCode::OK, response_headers, bytes).into_response())
}

async fn evidence_artifact(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Path((id, name)): Path<(String, String)>,
) -> Result<Response, ControlError> {
    api_auth(&state, &headers)?;
    let (key, sha) = state
        .store
        .evidence_object(&id, &name)
        .await
        .map_err(ControlError::internal)?
        .ok_or_else(|| {
            ControlError::new(StatusCode::NOT_FOUND, format!("artifact {name} not found"))
        })?;
    if let Some(url) = state
        .evidence
        .presign_get(&key)
        .await
        .map_err(ControlError::internal)?
    {
        return Ok(Redirect::temporary(&url).into_response());
    }
    let bytes = state
        .evidence
        .get(&key)
        .await
        .map_err(ControlError::internal)?;
    let mut response_headers = HeaderMap::new();
    response_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    response_headers.insert(
        "x-evidence-sha256",
        HeaderValue::from_str(&sha).map_err(ControlError::internal)?,
    );
    Ok((StatusCode::OK, response_headers, bytes).into_response())
}

#[derive(Deserialize)]
struct RegisterRequest {
    id: String,
    max_jobs: usize,
}

async fn register(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(request): Json<RegisterRequest>,
) -> Result<StatusCode, ControlError> {
    runner_auth(&state, &headers)?;
    if request.id.is_empty() || request.id.len() > 64 {
        return Err(ControlError::bad("runner id must be 1..=64 characters"));
    }
    state
        .store
        .register_runner(&request.id, request.max_jobs.max(1))
        .await
        .map_err(ControlError::internal)?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct HeartbeatRequest {
    runner_id: String,
    #[serde(default)]
    active: Vec<ActiveLease>,
    #[serde(default)]
    providers: Vec<RegisterProvider>,
}

#[derive(Serialize)]
struct HeartbeatResponse {
    cancel: Vec<String>,
    pause: Vec<String>,
    resume: Vec<String>,
}

async fn heartbeat(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(request): Json<HeartbeatRequest>,
) -> Result<Json<HeartbeatResponse>, ControlError> {
    runner_auth(&state, &headers)?;
    let outcome = state
        .store
        .heartbeat(
            &request.runner_id,
            &request.active,
            state.cfg.lease_ttl_ms,
            &request.providers,
        )
        .await
        .map_err(ControlError::internal)?;
    Ok(Json(HeartbeatResponse {
        cancel: outcome.cancel,
        pause: outcome.pause,
        resume: outcome.resume,
    }))
}

#[derive(Deserialize)]
struct LeaseRequest {
    runner_id: String,
    #[serde(default = "one")]
    slots: usize,
}

fn one() -> usize {
    1
}

async fn lease(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Json(request): Json<LeaseRequest>,
) -> Result<Response, ControlError> {
    runner_auth(&state, &headers)?;
    let lease = state
        .store
        .lease(&request.runner_id, request.slots, state.cfg.lease_ttl_ms)
        .await
        .map_err(ControlError::internal)?;
    Ok(match lease {
        Some(lease) => Json(lease).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    })
}

#[derive(Deserialize)]
struct StateReport {
    runner_id: String,
    epoch: i32,
    state: String,
    #[serde(default)]
    detail: String,
}

async fn state_report(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Path(lease_id): Path<Uuid>,
    Json(body): Json<StateReport>,
) -> Result<StatusCode, ControlError> {
    runner_auth(&state, &headers)?;
    state
        .store
        .report_state(&ReportStateRequest {
            runner_id: body.runner_id,
            lease_id,
            epoch: body.epoch,
            state: body.state,
            detail: body.detail,
        })
        .await
        .map_err(|err| ControlError::conflict(err.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct FileMeta {
    name: String,
    bytes: u64,
    sha256: String,
    #[serde(default = "artifact_kind")]
    kind: String,
}

fn artifact_kind() -> String {
    "artifact".into()
}

#[derive(Deserialize)]
struct ArtifactsRequest {
    runner_id: String,
    epoch: i32,
    files: Vec<FileMeta>,
}

#[derive(Serialize)]
struct Upload {
    name: String,
    key: String,
    url: String,
    bytes: u64,
    sha256: String,
    kind: String,
}

#[derive(Serialize)]
struct ArtifactsResponse {
    uploads: Vec<Upload>,
}

async fn artifacts(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Path(lease_id): Path<Uuid>,
    Json(body): Json<ArtifactsRequest>,
) -> Result<Json<ArtifactsResponse>, ControlError> {
    runner_auth(&state, &headers)?;
    let (investigation, tenant) = state
        .store
        .lease_owner(lease_id, &body.runner_id, body.epoch)
        .await
        .map_err(ControlError::internal)?
        .ok_or_else(|| ControlError::conflict("lease is no longer valid"))?;
    let mut uploads = Vec::with_capacity(body.files.len());
    for file in body.files {
        if !safe_relative(&file.name) {
            return Err(ControlError::bad(format!(
                "unsafe evidence name {}",
                file.name
            )));
        }
        let key = EvidenceStore::key(&tenant, &investigation, &file.name);
        let url = state
            .evidence
            .presign_put(&key)
            .await
            .map_err(ControlError::internal)?;
        uploads.push(Upload {
            name: file.name,
            key,
            url,
            bytes: file.bytes,
            sha256: file.sha256,
            kind: file.kind,
        });
    }
    Ok(Json(ArtifactsResponse { uploads }))
}

#[derive(Deserialize)]
struct CompleteBody {
    runner_id: String,
    epoch: i32,
    result: JobResult,
    manifest_sha256: String,
    files: Vec<UploadedFile>,
}

async fn complete(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Path(lease_id): Path<Uuid>,
    Json(body): Json<CompleteBody>,
) -> Result<Json<Job>, ControlError> {
    runner_auth(&state, &headers)?;
    let (investigation, tenant) = state
        .store
        .lease_owner(lease_id, &body.runner_id, body.epoch)
        .await
        .map_err(ControlError::internal)?
        .ok_or_else(|| ControlError::conflict("lease is no longer valid"))?;
    let prefix = format!("evidence/{tenant}/{investigation}/");
    let mut manifest_ok = false;
    for file in &body.files {
        if !file.key.starts_with(&prefix) || !safe_relative(&file.name) {
            return Err(ControlError::bad(
                "evidence key is outside the investigation prefix",
            ));
        }
        let bytes = state
            .evidence
            .get(&file.key)
            .await
            .map_err(ControlError::internal)?;
        if bytes.len() as u64 != file.bytes || evidence::sha256_bytes(&bytes) != file.sha256 {
            return Err(ControlError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                format!("evidence hash mismatch for {}", file.name),
            ));
        }
        if file.name == "manifest.json" {
            if file.sha256 != body.manifest_sha256 {
                return Err(ControlError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "manifest hash does not match the uploaded file",
                ));
            }
            manifest_ok = true;
        }
    }
    if !manifest_ok {
        return Err(ControlError::bad("manifest.json is missing"));
    }
    let job = state
        .store
        .complete(&CompleteRequest {
            runner_id: body.runner_id,
            lease_id,
            epoch: body.epoch,
            result: body.result,
            manifest_sha256: body.manifest_sha256,
            files: body.files,
        })
        .await
        .map_err(|err| ControlError::conflict(err.to_string()))?;
    Ok(Json(job))
}

#[derive(Deserialize)]
struct FailBody {
    runner_id: String,
    epoch: i32,
    error: String,
    #[serde(default)]
    error_code: Option<String>,
}

async fn fail(
    State(state): State<ControlState>,
    headers: HeaderMap,
    Path(lease_id): Path<Uuid>,
    Json(body): Json<FailBody>,
) -> Result<Json<Job>, ControlError> {
    runner_auth(&state, &headers)?;
    let job = state
        .store
        .fail(&FailRequest {
            runner_id: body.runner_id,
            lease_id,
            epoch: body.epoch,
            error: body.error,
            error_code: body.error_code,
        })
        .await
        .map_err(|err| ControlError::conflict(err.to_string()))?;
    Ok(Json(job))
}

async fn upload(
    State(state): State<ControlState>,
    Path(token): Path<String>,
    body: Bytes,
) -> Result<StatusCode, ControlError> {
    let key = state
        .evidence
        .upload_token(&token)
        .map_err(|err| ControlError::bad(err.to_string()))?;
    state
        .evidence
        .write_upload(&key, body.to_vec())
        .await
        .map_err(ControlError::internal)?;
    Ok(StatusCode::NO_CONTENT)
}

fn safe_relative(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && !name.starts_with('/')
        && name.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part.len() <= 128
                && part
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        })
}

fn generate_id() -> String {
    use std::fmt::Write as _;
    let mut bytes = [0u8; 16];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if file.read_exact(&mut bytes).is_ok() {
            let mut id = String::from("inv-");
            for byte in bytes {
                let _ = write!(id, "{byte:02x}");
            }
            return id;
        }
    }
    format!("inv-{}", now_ms())
}

fn env_i64(name: &str, default: i64) -> i64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}
