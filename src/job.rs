use crate::evidence::Artifact;
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    sync::{atomic::AtomicBool, Arc},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum JobState {
    Requested,
    Validated,
    Scheduled,
    Provisioning,
    Running,
    Collecting,
    Destroyed,
    Failed,
    Cancelled,
}

impl JobState {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Destroyed | Self::Failed | Self::Cancelled)
    }

    fn can_transition(self, to: Self) -> bool {
        match (self, to) {
            (Self::Requested, Self::Validated)
            | (Self::Validated, Self::Scheduled)
            | (Self::Scheduled, Self::Provisioning)
            | (Self::Provisioning, Self::Running)
            | (Self::Running, Self::Collecting)
            | (Self::Collecting, Self::Destroyed) => true,
            (from, Self::Cancelled) if !from.is_terminal() => true,
            (
                Self::Requested
                | Self::Validated
                | Self::Scheduled
                | Self::Provisioning
                | Self::Running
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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub mode: String,
    #[serde(default)]
    pub corpus_id: Option<String>,
    #[serde(default)]
    pub hint: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateRequest {
    pub investigation_id: Option<String>,
    pub tenant_id: String,
    pub target: Target,
    pub budget: Budget,
    #[serde(default)]
    pub finding: Option<Finding>,
    #[serde(default)]
    pub callback_url: Option<String>,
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

#[derive(Clone, Debug, Serialize)]
pub struct Event {
    pub at_ms: u64,
    pub state: JobState,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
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

#[derive(Clone, Debug, Serialize)]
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
}

/// Minimal record persisted to disk so a restart can report interrupted jobs.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobJournal {
    pub id: String,
    pub tenant_id: String,
    pub target: Target,
    pub budget: Budget,
    pub created_at_ms: u64,
    #[serde(default)]
    pub finding: Option<Finding>,
    #[serde(default)]
    pub callback_url: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Job {
    pub id: String,
    pub tenant_id: String,
    pub target: Target,
    pub budget: Budget,
    pub finding: Option<Finding>,
    pub callback_url: Option<String>,
    pub state: JobState,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub events: Vec<Event>,
    pub result: Option<JobResult>,
    pub decision: Option<Decision>,
    pub error: Option<String>,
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
        if self.target.ports.is_empty() {
            bail!("target.ports must contain at least one port");
        }
        if self.target.ports.contains(&0) {
            bail!("target.ports must be 1..=65535");
        }
        if self.target.criticality.trim().is_empty() {
            bail!("target.criticality is required");
        }
        if self.target.authorization_ref.trim().is_empty() {
            bail!("target.authorization_ref is required");
        }
        if self.target.host.is_unspecified() || self.target.host.is_multicast() {
            bail!("target.host must be a concrete unicast address");
        }
        if !self.target.host.is_ipv4() {
            bail!("target.host must be IPv4 in v1");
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
            target: Target {
                host: "203.0.113.10".parse().unwrap(),
                ports: vec![443],
                criticality: "high".into(),
                authorization_ref: "authz-1".into(),
            },
            budget: Budget {
                max_tokens: 1000,
                deadline_seconds: 60,
            },
            finding: None,
            callback_url: None,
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
        bad.target.ports.clear();
        assert!(bad.validate("inv-1").is_err());

        let mut bad = job.clone();
        bad.budget.max_tokens = 0;
        assert!(bad.validate("inv-1").is_err());

        let mut bad = job.clone();
        bad.target.host = "0.0.0.0".parse().unwrap();
        assert!(bad.validate("inv-1").is_err());

        assert!(job.validate("has spaces").is_err());
        assert!(job.validate("..").is_err());
        assert!(job.validate(".").is_err());
    }
}
