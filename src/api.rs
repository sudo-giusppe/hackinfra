use crate::{
    config::Config,
    events::{self, Delivery},
    job::{now_ms, CreateRequest, Decision, DecisionRequest, Job, JobState},
    quota::{self, Usage},
    worker,
};
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    io::Read,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};
use tokio::sync::{Mutex, RwLock, Semaphore};

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub jobs: Arc<RwLock<HashMap<String, Arc<Mutex<Job>>>>>,
    pub permits: Arc<Semaphore>,
    pub admission: Arc<Mutex<()>>,
    pub events: tokio::sync::mpsc::UnboundedSender<Delivery>,
}

impl AppState {
    pub fn new(cfg: Config) -> Self {
        let permits = Arc::new(Semaphore::new(cfg.max_concurrent.max(1)));
        let (events, receiver) = tokio::sync::mpsc::unbounded_channel();
        events::spawn(receiver);
        Self {
            cfg: Arc::new(cfg),
            jobs: Arc::new(RwLock::new(HashMap::new())),
            permits,
            admission: Arc::new(Mutex::new(())),
            events,
        }
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/healthz", get(healthz))
        .route("/v1/investigations", post(create).get(list))
        .route("/v1/investigations/{id}", get(get_job).delete(cancel))
        .route("/v1/investigations/{id}/cancel", post(cancel))
        .route("/v1/investigations/{id}/report", get(get_report))
        .route("/v1/investigations/{id}/decision", post(record_decision))
        .route("/v1/investigations/{id}/evidence", get(get_evidence))
        .route(
            "/v1/investigations/{id}/evidence/{artifact}",
            get(get_artifact),
        )
        .with_state(state)
}

pub struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: message.into(),
        }
    }

    fn not_found(id: &str) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: format!("investigation {id} not found"),
        }
    }

    fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: message.into(),
        }
    }

    fn quota(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: message.into(),
        }
    }

    fn internal(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: message.into(),
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

async fn healthz() -> Json<serde_json::Value> {
    Json(json!({"status": "ok"}))
}

async fn create(
    State(state): State<AppState>,
    Json(request): Json<CreateRequest>,
) -> Result<(StatusCode, Json<Job>), ApiError> {
    let id = request.investigation_id.clone().unwrap_or_else(generate_id);
    let _admission = state.admission.lock().await;

    if let Some(existing) = state.jobs.read().await.get(&id) {
        let job = existing.lock().await.clone();
        return Ok((StatusCode::OK, Json(job)));
    }

    let mut job = Job::new(id.clone(), &request);
    job.validate(&id)
        .map_err(|err| ApiError::bad_request(err.to_string()))?;

    let quota = state.cfg.quota(&job.tenant_id).clone();
    let usage = tenant_usage(&state, &job.tenant_id, quota.window_seconds).await;
    quota::check(&job.tenant_id, &quota, &usage, job.budget.max_tokens).map_err(ApiError::quota)?;

    job.transition(JobState::Validated, "request validated".into())
        .map_err(|err| ApiError::internal(err.to_string()))?;
    job.transition(JobState::Scheduled, "queued for capacity".into())
        .map_err(|err| ApiError::internal(err.to_string()))?;

    let job = Arc::new(Mutex::new(job));
    state.jobs.write().await.insert(id, job.clone());
    drop(_admission);

    let snapshot = job.lock().await.clone();
    events::publish(&state, "investigation.queued", &snapshot);
    worker::spawn(state, job.clone());
    Ok((StatusCode::CREATED, Json(snapshot)))
}

async fn tenant_usage(state: &AppState, tenant: &str, window_seconds: u64) -> Usage {
    let now = now_ms();
    let window_ms = window_seconds.saturating_mul(1000);
    let jobs = state.jobs.read().await;
    let mut usage = Usage::default();

    for job in jobs.values() {
        let guard = job.lock().await;
        if guard.tenant_id != tenant {
            continue;
        }
        if guard.state.is_terminal() {
            if now > guard.updated_at_ms.saturating_add(window_ms) {
                continue;
            }
            usage.tokens = usage.tokens.saturating_add(match guard.state {
                JobState::Destroyed => guard
                    .result
                    .as_ref()
                    .map(|result| result.tokens_used)
                    .unwrap_or(guard.budget.max_tokens),
                _ => guard.budget.max_tokens,
            });
        } else {
            usage.active += 1;
            usage.tokens = usage.tokens.saturating_add(guard.budget.max_tokens);
        }
    }
    usage.evidence_bytes = quota::dir_bytes(&quota::tenant_dir(&state.cfg.evidence, tenant));
    usage
}

async fn get_job(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Job>, ApiError> {
    let job = state
        .jobs
        .read()
        .await
        .get(&id)
        .cloned()
        .ok_or_else(|| ApiError::not_found(&id))?;
    let snapshot = job.lock().await.clone();
    Ok(Json(snapshot))
}

async fn list(State(state): State<AppState>) -> Json<Vec<Job>> {
    let jobs: Vec<_> = state.jobs.read().await.values().cloned().collect();
    let mut out = Vec::with_capacity(jobs.len());
    for job in jobs {
        out.push(job.lock().await.clone());
    }
    out.sort_by_key(|job| job.created_at_ms);
    Json(out)
}

async fn cancel(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<Job>), ApiError> {
    let job = state
        .jobs
        .read()
        .await
        .get(&id)
        .cloned()
        .ok_or_else(|| ApiError::not_found(&id))?;

    let mut guard = job.lock().await;
    if guard.state.is_terminal() {
        return Ok((StatusCode::OK, Json(guard.clone())));
    }

    guard.cancel.store(true, Ordering::SeqCst);
    let status = if matches!(
        guard.state,
        JobState::Requested | JobState::Validated | JobState::Scheduled
    ) {
        let _ = guard.transition(JobState::Cancelled, "cancelled before provisioning".into());
        StatusCode::OK
    } else {
        StatusCode::ACCEPTED
    };
    let snapshot = guard.clone();
    drop(guard);
    events::publish(&state, "investigation.cancelled", &snapshot);

    Ok((status, Json(snapshot)))
}

async fn get_report(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let job = state
        .jobs
        .read()
        .await
        .get(&id)
        .cloned()
        .ok_or_else(|| ApiError::not_found(&id))?;
    let guard = job.lock().await;
    let result = guard
        .result
        .as_ref()
        .filter(|_| guard.state == JobState::Destroyed)
        .ok_or_else(|| ApiError::conflict("report is not ready"))?;

    let report = result.report.clone().unwrap_or(Value::Null);
    let summary = report
        .get("proposed_fix")
        .and_then(|fix| fix.get("summary"))
        .cloned()
        .unwrap_or(Value::Null);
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
        "investigation_id": guard.id,
        "tenant_id": guard.tenant_id,
        "status": "completed",
        "confirmed": report.get("confirmed").cloned().unwrap_or(Value::Bool(false)),
        "impact": report.get("impact").cloned().unwrap_or(Value::Null),
        "proposed_fix": {
            "summary": summary,
            "artifacts": artifacts,
        },
        "evidence_manifest": format!("/v1/investigations/{id}/evidence"),
        "evidence_manifest_sha256": result.evidence_manifest_sha256,
        "tokens_used": result.tokens_used,
        "started_at_ms": guard.created_at_ms,
        "ended_at_ms": guard.updated_at_ms,
        "target": guard.target,
        "finding": guard.finding,
        "sandbox": result.sandbox,
        "approval": guard.decision,
    })))
}

async fn record_decision(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(request): Json<DecisionRequest>,
) -> Result<Json<Decision>, ApiError> {
    if !matches!(request.decision.as_str(), "approved" | "rejected") {
        return Err(ApiError::bad_request(
            "decision must be 'approved' or 'rejected'",
        ));
    }
    if request.reviewer.trim().is_empty() || request.reviewer.len() > 128 {
        return Err(ApiError::bad_request("reviewer is required (max 128)"));
    }
    if request.comment.as_deref().unwrap_or("").len() > 2000 {
        return Err(ApiError::bad_request("comment is too long (max 2000)"));
    }

    let job = state
        .jobs
        .read()
        .await
        .get(&id)
        .cloned()
        .ok_or_else(|| ApiError::not_found(&id))?;

    let mut guard = job.lock().await;
    if guard.decision.is_some() {
        return Err(ApiError::conflict("decision was already recorded"));
    }
    let manifest = guard
        .result
        .as_ref()
        .filter(|_| guard.state == JobState::Destroyed)
        .and_then(|result| {
            Some((
                result.evidence_manifest.clone()?,
                result.evidence_manifest_sha256.clone().unwrap_or_default(),
            ))
        })
        .ok_or_else(|| ApiError::conflict("evidence is not ready"))?;

    let at_ms = now_ms();
    let record = json!({
        "investigation_id": id,
        "decision": request.decision,
        "reviewer": request.reviewer,
        "comment": request.comment,
        "at_ms": at_ms,
        "evidence_manifest_sha256": manifest.1,
    });
    let bytes =
        serde_json::to_vec_pretty(&record).map_err(|err| ApiError::internal(err.to_string()))?;
    let dir = std::path::Path::new(&manifest.0)
        .parent()
        .ok_or_else(|| ApiError::internal("invalid manifest path"))?;
    std::fs::write(dir.join("decision.json"), &bytes)
        .map_err(|err| ApiError::internal(format!("write decision: {err}")))?;

    let decision = Decision {
        decision: request.decision,
        reviewer: request.reviewer,
        comment: request.comment,
        at_ms,
        evidence_manifest_sha256: manifest.1,
        sha256: crate::evidence::sha256_bytes(&bytes),
    };
    guard.decision = Some(decision.clone());
    let snapshot = guard.clone();
    drop(guard);
    events::publish(&state, "investigation.decision", &snapshot);

    Ok(Json(decision))
}

async fn get_evidence(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<(StatusCode, HeaderMap, Vec<u8>), ApiError> {
    let job = state
        .jobs
        .read()
        .await
        .get(&id)
        .cloned()
        .ok_or_else(|| ApiError::not_found(&id))?;

    let manifest_path = {
        let guard = job.lock().await;
        guard
            .result
            .as_ref()
            .and_then(|result| result.evidence_manifest.clone())
    }
    .ok_or_else(|| ApiError::conflict("evidence is not ready"))?;

    let bytes = tokio::fs::read(&manifest_path)
        .await
        .map_err(|err| ApiError::internal(format!("read {manifest_path}: {err}")))?;
    serde_json::from_slice::<Value>(&bytes)
        .map_err(|err| ApiError::internal(format!("parse {manifest_path}: {err}")))?;

    // Return the exact bytes so the caller can verify the manifest hash.
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    Ok((StatusCode::OK, headers, bytes))
}

async fn get_artifact(
    State(state): State<AppState>,
    Path((id, name)): Path<(String, String)>,
) -> Result<(StatusCode, HeaderMap, Vec<u8>), ApiError> {
    let job = state
        .jobs
        .read()
        .await
        .get(&id)
        .cloned()
        .ok_or_else(|| ApiError::not_found(&id))?;

    let (manifest_path, artifact) = {
        let guard = job.lock().await;
        let result = guard
            .result
            .as_ref()
            .ok_or_else(|| ApiError::conflict("evidence is not ready"))?;
        let manifest = result
            .evidence_manifest
            .clone()
            .ok_or_else(|| ApiError::conflict("evidence is not ready"))?;
        let artifact = result
            .evidence_artifacts
            .iter()
            .find(|artifact| artifact.name == name)
            .cloned()
            .ok_or_else(|| ApiError::not_found(&format!("artifact {name}")))?;
        (manifest, artifact)
    };

    let path = std::path::Path::new(&manifest_path)
        .parent()
        .ok_or_else(|| ApiError::internal("invalid manifest path"))?
        .join("artifacts")
        .join(&artifact.name);
    let bytes = tokio::fs::read(&path)
        .await
        .map_err(|err| ApiError::internal(format!("read {}: {err}", path.display())))?;

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(
        HeaderName::from_static("x-evidence-sha256"),
        HeaderValue::from_str(&artifact.sha256)
            .map_err(|err| ApiError::internal(err.to_string()))?,
    );
    Ok((StatusCode::OK, headers, bytes))
}

static ID_SEQ: AtomicU64 = AtomicU64::new(0);

fn generate_id() -> String {
    use std::fmt::Write as _;

    let mut bytes = [0u8; 16];
    if let Ok(mut file) = std::fs::File::open("/dev/urandom") {
        if file.read_exact(&mut bytes).is_ok() {
            let mut id = String::from("inv-");
            for byte in bytes {
                let _ = write!(id, "{byte:02x}");
            }
            return id;
        }
    }
    format!(
        "inv-{}-{}",
        now_ms(),
        ID_SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_ids_are_unpredictable_and_distinct() {
        let first = generate_id();
        let second = generate_id();
        assert_ne!(first, second);
        assert_eq!(first.len(), 36);
        assert!(first.starts_with("inv-"));
        assert!(first[4..].chars().all(|c| c.is_ascii_hexdigit()));
    }
}
