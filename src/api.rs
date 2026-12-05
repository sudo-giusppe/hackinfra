use crate::{
    config::Config,
    job::{now_ms, CreateRequest, Job, JobState},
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
}

impl AppState {
    pub fn new(cfg: Config) -> Self {
        let permits = Arc::new(Semaphore::new(cfg.max_concurrent.max(1)));
        Self {
            cfg: Arc::new(cfg),
            jobs: Arc::new(RwLock::new(HashMap::new())),
            permits,
        }
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/v1/healthz", get(healthz))
        .route("/v1/investigations", post(create).get(list))
        .route("/v1/investigations/{id}", get(get_job).delete(cancel))
        .route("/v1/investigations/{id}/cancel", post(cancel))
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

    if let Some(existing) = state.jobs.read().await.get(&id) {
        let job = existing.lock().await.clone();
        return Ok((StatusCode::OK, Json(job)));
    }

    let mut job = Job::new(id.clone(), &request);
    job.validate(&id)
        .map_err(|err| ApiError::bad_request(err.to_string()))?;
    job.transition(JobState::Validated, "request validated".into())
        .map_err(|err| ApiError::internal(err.to_string()))?;
    job.transition(JobState::Scheduled, "queued for capacity".into())
        .map_err(|err| ApiError::internal(err.to_string()))?;

    let job = Arc::new(Mutex::new(job));
    let mut jobs = state.jobs.write().await;
    if let Some(existing) = jobs.get(&id) {
        let existing = existing.lock().await.clone();
        return Ok((StatusCode::OK, Json(existing)));
    }
    jobs.insert(id, job.clone());
    drop(jobs);

    worker::spawn(state, job.clone());
    let snapshot = job.lock().await.clone();
    Ok((StatusCode::CREATED, Json(snapshot)))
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

    Ok((status, Json(guard.clone())))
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
    format!(
        "inv-{}-{}",
        now_ms(),
        ID_SEQ.fetch_add(1, Ordering::Relaxed)
    )
}
