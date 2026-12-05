use crate::{
    api::AppState,
    events,
    jail::{self, VmMeta},
    job::{now_ms, Job, JobJournal, JobState},
};
use anyhow::Result;
use std::{
    collections::HashSet,
    fs,
    path::Path,
    sync::{atomic::Ordering, Arc},
};
use tokio::sync::Mutex;

const SWEEP_GRACE_MS: u64 = 5_000;

#[derive(Debug, Default)]
pub struct Report {
    pub reaped: usize,
    pub restored: usize,
}

/// Startup reconciliation: every directory under the work root belongs to a
/// previous run because a healthy orchestrator removes it on VM destruction.
pub async fn reconcile(state: &AppState) -> Result<Report> {
    let mut report = Report::default();
    let Ok(entries) = fs::read_dir(&state.cfg.work) else {
        return Ok(report);
    };

    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        if let Some(journal) = read_journal(&dir) {
            let job = Job::interrupted(
                journal,
                "orchestrator restarted; orphan microVM reaped".into(),
            );
            let snapshot = job.clone();
            state
                .jobs
                .write()
                .await
                .insert(job.id.clone(), Arc::new(Mutex::new(job)));
            events::publish(state, "investigation.recovered", &snapshot);
            report.restored += 1;
        }
        reap_dir(&dir);
        report.reaped += 1;
    }
    Ok(report)
}

pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(state.cfg.reaper_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            sweep(&state).await;
        }
    });
}

async fn sweep(state: &AppState) {
    let jobs: Vec<(String, Arc<Mutex<Job>>)> = state
        .jobs
        .read()
        .await
        .iter()
        .map(|(id, job)| (id.clone(), job.clone()))
        .collect();

    let now = now_ms();
    let mut active = HashSet::new();
    for (id, job) in jobs {
        let mut guard = job.lock().await;
        if guard.state.is_terminal() {
            continue;
        }
        let deadline = guard
            .created_at_ms
            .saturating_add(guard.budget.deadline_seconds.saturating_mul(1000));
        if now < deadline {
            active.insert(id);
            continue;
        }
        guard.cancel.store(true, Ordering::SeqCst);
        if guard
            .transition(JobState::Cancelled, "deadline exceeded".into())
            .is_ok()
        {
            let snapshot = guard.clone();
            drop(guard);
            events::publish(state, "investigation.deadline", &snapshot);
        }
    }

    let Ok(entries) = fs::read_dir(&state.cfg.work) else {
        return;
    };
    for entry in entries.flatten() {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let id = entry.file_name().to_string_lossy().to_string();
        if active.contains(&id) {
            continue;
        }
        let age = jail::read_meta(&dir)
            .map(|meta| now.saturating_sub(meta.started_at_ms))
            .unwrap_or(SWEEP_GRACE_MS);
        if age < SWEEP_GRACE_MS {
            continue;
        }
        reap_dir(&dir);
    }
}

fn reap_dir(dir: &Path) {
    let Some(meta) = jail::read_meta(dir) else {
        let _ = fs::remove_dir_all(dir);
        return;
    };
    kill(&meta);
    let _ = std::process::Command::new("ip")
        .args(["link", "del", &format!("vpeer{}", meta.idx)])
        .output();
    if let Some(cgroup) = meta.cgroup.as_deref() {
        jail::cleanup_cgroup(cgroup);
    }
    let _ = fs::remove_dir_all(dir);
}

fn kill(meta: &VmMeta) {
    jail::kill_if_ours(meta.pid, meta.start_ticks);
    jail::kill_if_ours(meta.holder_pid, meta.holder_start_ticks);
}

fn read_journal(dir: &Path) -> Option<JobJournal> {
    let bytes = fs::read(dir.join("job.json")).ok()?;
    serde_json::from_slice(&bytes).ok()
}
