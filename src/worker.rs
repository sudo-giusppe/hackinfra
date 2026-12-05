use crate::{
    api::AppState,
    job::{Job, JobResult, JobState},
    vm::Vm,
};
use anyhow::{bail, Result};
use std::{
    sync::{atomic::Ordering, Arc},
    time::Duration,
};
use tokio::sync::Mutex;

pub fn spawn(state: AppState, job: Arc<Mutex<Job>>) {
    tokio::spawn(async move {
        let Ok(_permit) = state.permits.clone().acquire_owned().await else {
            return;
        };

        if job.lock().await.state.is_terminal() {
            return;
        }

        let outcome = run_investigation(&state, &job).await;
        let mut guard = job.lock().await;
        if guard.state.is_terminal() {
            return;
        }

        match outcome {
            Ok(result) => {
                guard.result = Some(result);
                let _ = guard.transition(JobState::Destroyed, "microVM destroyed".into());
            }
            Err(err) => {
                let message = format!("{err:#}");
                guard.error = Some(message.clone());
                let to = if guard.cancel.load(Ordering::SeqCst) {
                    JobState::Cancelled
                } else {
                    JobState::Failed
                };
                let _ = guard.transition(to, message);
            }
        }
    });
}

async fn run_investigation(state: &AppState, job: &Arc<Mutex<Job>>) -> Result<JobResult> {
    let (id, target, cancel) = {
        let guard = job.lock().await;
        (guard.id.clone(), guard.target.clone(), guard.cancel.clone())
    };

    if cancel.load(Ordering::SeqCst) {
        bail!("cancelled before provisioning");
    }

    transition(job, JobState::Provisioning, "creating microVM").await?;
    let mut vm = Vm::boot(&state.cfg, &id).await?;

    if cancel.load(Ordering::SeqCst) {
        bail!("cancelled during provisioning");
    }

    let boot = vm.wait_ready(Duration::from_secs(15)).await?;
    if cancel.load(Ordering::SeqCst) {
        bail!("cancelled after boot");
    }

    transition(
        job,
        JobState::Running,
        format!("guest ready in {} ms", boot.as_millis()),
    )
    .await?;

    let target_reply = vm.egress(&target.host.to_string(), target.ports[0]).await?;
    let internet_reply = vm.egress("1.1.1.1", 443).await?;
    let egress_blocked = internet_reply.starts_with("blocked");
    if !egress_blocked {
        bail!("egress invariant violated: guest reached the internet ({internet_reply})");
    }

    if cancel.load(Ordering::SeqCst) {
        bail!("cancelled while running");
    }

    transition(job, JobState::Collecting, "collecting result").await?;
    vm.shutdown();

    Ok(JobResult {
        boot_ms: boot.as_millis() as u64,
        reachable: target_reply == "open",
        target_reply,
        egress_blocked,
    })
}

async fn transition(job: &Arc<Mutex<Job>>, to: JobState, detail: impl Into<String>) -> Result<()> {
    job.lock().await.transition(to, detail.into())
}
