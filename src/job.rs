use crate::evidence::Artifact;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    sync::{atomic::AtomicBool, Arc},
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
            Self::Collecting => "COLLECTING",
            Self::Destroyed => "DESTROYED",
            Self::Failed => "FAILED",
            Self::Cancelled => "CANCELLED",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "REQUESTED" => Self::Requested,
            "VALIDATED" => Self::Validated,
            "SCHEDULED" => Self::Scheduled,
            "PROVISIONING" => Self::Provisioning,
            "RUNNING" => Self::Running,
            "PAUSED" => Self::Paused,
            "COLLECTING" => Self::Collecting,
            "DESTROYED" => Self::Destroyed,
            "FAILED" => Self::Failed,
            "CANCELLED" => Self::Cancelled,
            _ => return None,
        })
    }

    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Destroyed | Self::Failed | Self::Cancelled)
    }

    fn can_transition(self, to: Self) -> bool {
        match (self, to) {
            (Self::Requested, Self::Validated)
            | (Self::Validated, Self::Scheduled)
            | (Self::Scheduled, Self::Provisioning)
            | (Self::Provisioning, Self::Running)
            | (Self::Running, Self::Paused)
            | (Self::Paused, Self::Running)
            | (Self::Running, Self::Collecting)
            | (Self::Collecting, Self::Destroyed) => true,
            (from, Self::Cancelled) if !from.is_terminal() => true,
            (
                Self::Requested
                | Self::Validated
                | Self::Scheduled
                | Self::Provisioning
                | Self::Running
                | Self::Paused
                | Self::Collecting,
                Self::Failed,
            ) => true,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Target {
    pub host: IpAddr,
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

impl JobKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Investigation => "investigation",
            Self::Scan => "scan",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "investigation" => Some(Self::Investigation),
            "scan" => Some(Self::Scan),
            _ => None,
        }
    }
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
    pub title: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub cve: Option<String>,
    #[serde(default)]
    pub cwe: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateRequest {
    pub investigation_id: Option<String>,
    pub tenant_id: String,
    #[serde(default)]
    pub target: Option<Target>,
    pub budget: Budget,
    #[serde(default)]
    pub finding: Option<Finding>,
    #[serde(default)]
    pub callback_url: Option<String>,
    #[serde(default)]
    pub kind: Option<JobKind>,
    #[serde(default)]
    pub scan: Option<ScanSpec>,
    #[serde(default)]
    pub parent_scan_id: Option<String>,
    #[serde(default)]
    pub secret_refs: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct DecisionRequest {
    pub decision: String,
    pub reviewer: String,
    #[serde(default)]
    pub comment: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Decision {
    pub decision: String,
    pub reviewer: String,
    pub comment: Option<String>,
    pub at_ms: u64,
    pub evidence_manifest_sha256: String,
    pub sha256: String,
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

/// Minimal record persisted to disk so a restart can report interrupted jobs.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobJournal {
    pub id: String,
    pub tenant_id: String,
    #[serde(default)]
    pub target: Option<Target>,
    pub budget: Budget,
    pub created_at_ms: u64,
    #[serde(default)]
    pub finding: Option<Finding>,
    #[serde(default)]
    pub callback_url: Option<String>,
    #[serde(default)]
    pub kind: JobKind,
    #[serde(default)]
    pub scan: Option<ScanSpec>,
    #[serde(default)]
    pub parent_scan_id: Option<String>,
    #[serde(default)]
    pub secret_refs: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Job {
    pub id: String,
    pub tenant_id: String,
    pub target: Option<Target>,
    pub budget: Budget,
    pub finding: Option<Finding>,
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
    pub decision: Option<Decision>,
    pub error: Option<String>,
    pub error_code: Option<String>,
    #[serde(skip)]
    pub cancel: Arc<AtomicBool>,
}

impl Job {
    pub fn new(id: String, request: &CreateRequest) -> Self {
        let now = now_ms();
        Self {
            id,
            tenant_id: request.tenant_id.clone(),
            target: request.target.clone(),
            budget: request.budget.clone(),
            finding: request.finding.clone(),
            callback_url: request.callback_url.clone(),
            kind: request.kind.unwrap_or_default(),
            scan: request.scan.clone(),
            parent_scan_id: request.parent_scan_id.clone(),
            secret_refs: request.secret_refs.clone(),
            progress: None,
            pause: PauseState::default(),
            state: JobState::Requested,
            created_at_ms: now,
            updated_at_ms: now,
            events: vec![Event {
                at_ms: now,
                state: JobState::Requested,
                detail: "request accepted".into(),
            }],
            result: None,
            decision: None,
            error: None,
            error_code: None,
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn journal(&self) -> JobJournal {
        JobJournal {
            id: self.id.clone(),
            tenant_id: self.tenant_id.clone(),
            target: self.target.clone(),
            budget: self.budget.clone(),
            created_at_ms: self.created_at_ms,
            finding: self.finding.clone(),
            callback_url: self.callback_url.clone(),
            kind: self.kind,
            scan: self.scan.clone(),
            parent_scan_id: self.parent_scan_id.clone(),
            secret_refs: self.secret_refs.clone(),
        }
    }

    /// Rebuild a job left behind by an orchestrator crash. Resources are
    /// reaped separately; the job itself is terminal and auditable.
    pub fn interrupted(journal: JobJournal, detail: String) -> Self {
        let now = now_ms();
        Self {
            id: journal.id,
            tenant_id: journal.tenant_id,
            target: journal.target,
            budget: journal.budget,
            finding: journal.finding,
            callback_url: journal.callback_url,
            kind: journal.kind,
            scan: journal.scan,
            parent_scan_id: journal.parent_scan_id,
            secret_refs: journal.secret_refs,
            progress: None,
            pause: PauseState::default(),
            state: JobState::Failed,
            created_at_ms: journal.created_at_ms,
            updated_at_ms: now,
            events: vec![
                Event {
                    at_ms: journal.created_at_ms,
                    state: JobState::Requested,
                    detail: "request accepted".into(),
                },
                Event {
                    at_ms: now,
                    state: JobState::Failed,
                    detail: detail.clone(),
                },
            ],
            result: None,
            decision: None,
            error: Some(detail),
            error_code: Some("internal".into()),
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn validate(&self, id: &str) -> Result<()> {
        if id.is_empty() || id.len() > 64 {
            bail!("investigation_id must be 1..=64 characters");
        }
        if id == "." || id == ".." {
            bail!("investigation_id may not be '.' or '..'");
        }
        if !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            bail!("investigation_id may only contain letters, digits, '.', '-' and '_'");
        }
        if self.tenant_id.trim().is_empty() {
            bail!("tenant_id is required");
        }
        if self.tenant_id.len() > 64
            || !self
                .tenant_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            || self.tenant_id == "."
            || self.tenant_id == ".."
        {
            bail!("tenant_id may only contain letters, digits, '.', '-' and '_' (max 64)");
        }
        if let Some(finding) = &self.finding {
            if finding.mode.trim().is_empty() || finding.mode.len() > 64 {
                bail!("finding.mode must be 1..=64 characters");
            }
            if finding.corpus_id.as_deref().unwrap_or("").len() > 128 {
                bail!("finding.corpus_id is too long");
            }
            if finding.hint.as_deref().unwrap_or("").len() > 2048 {
                bail!("finding.hint is too long");
            }
            if finding.title.as_deref().unwrap_or("").len() > 256 {
                bail!("finding.title is too long");
            }
            if let Some(severity) = &finding.severity {
                if !matches!(
                    severity.as_str(),
                    "critical" | "high" | "medium" | "low" | "info"
                ) {
                    bail!("finding.severity must be critical, high, medium, low or info");
                }
            }
        }
        if let Some(url) = &self.callback_url {
            if url.len() > 2048 {
                bail!("callback_url is too long");
            }
            if !url.starts_with("http://") && !url.starts_with("https://") {
                bail!("callback_url must use http or https");
            }
            if url.contains(char::is_whitespace) || url.contains(char::is_control) {
                bail!("callback_url contains invalid characters");
            }
        }
        match self.kind {
            JobKind::Investigation => {
                let target = self
                    .target
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("target is required for an investigation"))?;
                validate_target(target)?;
            }
            JobKind::Scan => {
                let scan = self
                    .scan
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("scan is required for a scan job"))?;
                if !matches!(scan.trigger.as_str(), "initial" | "change" | "manual") {
                    bail!("scan.trigger must be initial, change or manual");
                }
                if scan.authorization_ref.trim().is_empty() {
                    bail!("scan.authorization_ref is required");
                }
                match &scan.scope {
                    ScanScope::Repo { repo, git_ref } => {
                        if repo.trim().is_empty() || git_ref.trim().is_empty() {
                            bail!("scan.scope.repo and scan.scope.ref are required");
                        }
                    }
                    ScanScope::Network { host, ports } => {
                        if *host == std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
                            || host.is_multicast()
                            || !host.is_ipv4()
                        {
                            bail!("scan.scope.host must be a concrete IPv4 unicast address");
                        }
                        if ports.is_empty() || ports.contains(&0) {
                            bail!("scan.scope.ports must be 1..=65535");
                        }
                    }
                }
            }
        }
        if self.secret_refs.len() > 16
            || self.secret_refs.iter().any(|value| {
                value.is_empty()
                    || value.len() > 64
                    || !value
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            })
        {
            bail!("secret_refs must contain at most 16 safe references");
        }
        if self.budget.max_tokens == 0 {
            bail!("budget.max_tokens must be greater than zero");
        }
        if self.budget.deadline_seconds == 0 {
            bail!("budget.deadline_seconds must be greater than zero");
        }
        Ok(())
    }

    pub fn transition(&mut self, to: JobState, detail: String) -> Result<()> {
        if !self.state.can_transition(to) {
            bail!("invalid transition {:?} -> {:?}", self.state, to);
        }
        self.state = to;
        self.updated_at_ms = now_ms();
        self.events.push(Event {
            at_ms: self.updated_at_ms,
            state: to,
            detail,
        });
        Ok(())
    }
}

fn validate_target(target: &Target) -> Result<()> {
    if target.ports.is_empty() {
        bail!("target.ports must contain at least one port");
    }
    if target.ports.contains(&0) {
        bail!("target.ports must be 1..=65535");
    }
    if target.criticality.trim().is_empty() {
        bail!("target.criticality is required");
    }
    if target.authorization_ref.trim().is_empty() {
        bail!("target.authorization_ref is required");
    }
    if target.host.is_unspecified() || target.host.is_multicast() {
        bail!("target.host must be a concrete unicast address");
    }
    if !target.host.is_ipv4() {
        bail!("target.host must be IPv4 in v1");
    }
    Ok(())
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> CreateRequest {
        CreateRequest {
            investigation_id: None,
            tenant_id: "acme".into(),
            target: Some(Target {
                host: "203.0.113.10".parse().unwrap(),
                ports: vec![443],
                criticality: "high".into(),
                authorization_ref: "authz-1".into(),
            }),
            budget: Budget {
                max_tokens: 1000,
                deadline_seconds: 60,
            },
            finding: None,
            callback_url: None,
            kind: None,
            scan: None,
            parent_scan_id: None,
            secret_refs: Vec::new(),
        }
    }

    #[test]
    fn lifecycle_accepts_happy_path() {
        let mut job = Job::new("inv-1".into(), &request());
        for next in [
            JobState::Validated,
            JobState::Scheduled,
            JobState::Provisioning,
            JobState::Running,
            JobState::Collecting,
            JobState::Destroyed,
        ] {
            job.transition(next, "test".into()).unwrap();
        }
        assert_eq!(job.state, JobState::Destroyed);
        assert!(job.state.is_terminal());
    }

    #[test]
    fn terminal_state_cannot_restart() {
        let mut job = Job::new("inv-1".into(), &request());
        job.transition(JobState::Cancelled, "test".into()).unwrap();
        assert!(job.transition(JobState::Running, "test".into()).is_err());
    }

    #[test]
    fn cancellation_allowed_from_non_terminal() {
        let mut job = Job::new("inv-1".into(), &request());
        job.transition(JobState::Validated, "test".into()).unwrap();
        job.transition(JobState::Cancelled, "test".into()).unwrap();
        assert_eq!(job.state, JobState::Cancelled);
    }

    #[test]
    fn validation_rejects_bad_requests() {
        let job = Job::new("inv-1".into(), &request());
        assert!(job.validate("inv-1").is_ok());

        let mut bad = job.clone();
        bad.target.as_mut().unwrap().ports.clear();
        assert!(bad.validate("inv-1").is_err());

        let mut bad = job.clone();
        bad.budget.max_tokens = 0;
        assert!(bad.validate("inv-1").is_err());

        let mut bad = job.clone();
        bad.target.as_mut().unwrap().host = "0.0.0.0".parse().unwrap();
        assert!(bad.validate("inv-1").is_err());

        assert!(job.validate("has spaces").is_err());
        assert!(job.validate("..").is_err());
        assert!(job.validate(".").is_err());
    }
}
