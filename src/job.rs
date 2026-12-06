use crate::evidence::Artifact;
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum JobState {
    Requested,
    Validated,
    Scheduled,
    Provisioning,
    Running,
    Paused,
    WaitingContext,
    Collecting,
    Destroyed,
    Failed,
    Cancelled,
}

impl JobState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "REQUESTED",
            Self::Validated => "VALIDATED",
            Self::Scheduled => "SCHEDULED",
            Self::Provisioning => "PROVISIONING",
            Self::Running => "RUNNING",
            Self::Paused => "PAUSED",
            Self::WaitingContext => "WAITING_CONTEXT",
            Self::Collecting => "COLLECTING",
            Self::Destroyed => "DESTROYED",
            Self::Failed => "FAILED",
            Self::Cancelled => "CANCELLED",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Target {
    pub host: IpAddr,
    #[serde(default)]
    pub hostname: Option<String>,
    pub ports: Vec<u16>,
    pub criticality: String,
    pub authorization_ref: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Budget {
    pub max_tokens: u64,
    pub deadline_seconds: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobKind {
    #[default]
    Investigation,
    Scan,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ScanScope {
    Repo {
        repo: String,
        #[serde(rename = "ref")]
        git_ref: String,
    },
    Network {
        host: IpAddr,
        ports: Vec<u16>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanSpec {
    pub trigger: String,
    pub scope: ScanScope,
    #[serde(default)]
    pub authorization_ref: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Progress {
    pub stage: String,
    pub tokens_used: u64,
    pub inference_provider: Option<String>,
    pub updated_at_ms: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PauseState {
    pub requested: bool,
    pub paused_at_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EgressBlock {
    pub target: String,
    pub count: u64,
    pub source: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EgressSummary {
    pub allowed: Vec<String>,
    pub blocked: Vec<EgressBlock>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProviderSwitch {
    pub from: Option<String>,
    pub to: String,
    pub at_ms: u64,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProviderHealth {
    pub name: String,
    pub status: String,
    pub last_error: Option<String>,
    pub last_ok_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub mode: String,
    #[serde(default)]
    pub corpus_id: Option<String>,
    #[serde(default)]
    pub hint: Option<String>,
    #[serde(default)]
    pub impact: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub cve: Option<String>,
    #[serde(default)]
    pub cwe: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceRepo {
    #[serde(default)]
    pub repo: Option<String>,
    #[serde(default)]
    pub repo_provider: Option<String>,
    #[serde(default)]
    pub branches: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobContext {
    #[serde(default)]
    pub request_id: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub values: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub secret_refs: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub service_access: Option<ServiceAccess>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceAccess {
    #[serde(default)]
    pub login_url: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub password_ref: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Event {
    pub at_ms: u64,
    pub state: JobState,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Sandbox {
    pub id: String,
    pub jail_root: String,
    pub uid: u32,
    pub gid: u32,
    pub vcpus: u32,
    pub mem_mib: u64,
    pub nofile: u64,
    pub fsize_bytes: u64,
    pub core_bytes: u64,
    pub cgroup: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobResult {
    pub boot_ms: u64,
    pub reachable: bool,
    pub target_reply: String,
    pub egress_blocked: bool,
    pub blocked_port: bool,
    pub blocked_port_probed: u16,
    pub metadata_blocked: bool,
    pub tokens_used: u64,
    pub inference_calls: u32,
    pub budget_exhausted: bool,
    pub inference_provider: Option<String>,
    pub task_reply: String,
    pub report: Option<serde_json::Value>,
    pub evidence_manifest: Option<String>,
    pub evidence_manifest_sha256: Option<String>,
    pub evidence_image_sha256: Option<String>,
    pub evidence_artifacts: Vec<Artifact>,
    pub sandbox: Sandbox,
    #[serde(default)]
    pub egress: Option<EgressSummary>,
    #[serde(default)]
    pub provider_switches: Vec<ProviderSwitch>,
    #[serde(default)]
    pub findings: Vec<serde_json::Value>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Job {
    pub id: String,
    pub tenant_id: String,
    pub target: Option<Target>,
    pub budget: Budget,
    pub finding: Option<Finding>,
    #[serde(default)]
    pub context: Option<JobContext>,
    #[serde(default)]
    pub service_repo: Option<ServiceRepo>,
    pub callback_url: Option<String>,
    pub kind: JobKind,
    pub scan: Option<ScanSpec>,
    pub parent_scan_id: Option<String>,
    pub secret_refs: Vec<String>,
    pub progress: Option<Progress>,
    pub pause: PauseState,
    pub state: JobState,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub events: Vec<Event>,
    pub result: Option<JobResult>,
    pub error: Option<String>,
    pub error_code: Option<String>,
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
