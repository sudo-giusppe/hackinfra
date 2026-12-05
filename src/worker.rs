use crate::{
    api::AppState,
    inference::ProxyConfig,
    job::{Job, JobResult, JobState},
    vm::Vm,
};
use anyhow::{bail, Context, Result};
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
    let (id, target, budget, cancel) = {
        let guard = job.lock().await;
        (
            guard.id.clone(),
            guard.target.clone(),
            guard.budget.max_tokens,
            guard.cancel.clone(),
        )
    };

    if cancel.load(Ordering::SeqCst) {
        bail!("cancelled before provisioning");
    }

    transition(job, JobState::Provisioning, "creating microVM").await?;
    let mut vm = Vm::boot(&state.cfg, &id, &target).await?;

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

    let probe_port = if target.ports.contains(&9) { 10 } else { 9 };
    let blocked_port_reply = vm.egress(&target.host.to_string(), probe_port).await?;
    let blocked_port = blocked_port_reply.starts_with("blocked");

    let metadata_reply = vm.egress("169.254.169.254", 80).await?;
    let metadata_blocked = metadata_reply.starts_with("blocked");

    if !egress_blocked {
        bail!("egress invariant violated: guest reached the internet ({internet_reply})");
    }
    if !blocked_port {
        bail!("allowlist invariant violated: guest reached non-authorized port {probe_port} ({blocked_port_reply})");
    }
    if !metadata_blocked {
        bail!(
            "allowlist invariant violated: guest reached the metadata service ({metadata_reply})"
        );
    }

    let mut tokens_used = 0u64;
    let mut inference_calls = 0u32;
    let mut budget_exhausted = false;
    let mut inference_provider = None;

    if !state.cfg.providers.is_empty() {
        let meter = vm.start_inference_proxy(ProxyConfig {
            providers: state.cfg.providers.clone(),
            budget,
        })?;

        for _ in 0..8 {
            let reply = vm.infer("Respond with the word OK").await?;
            let value: serde_json::Value = serde_json::from_str(&reply)
                .with_context(|| format!("inference reply is not JSON: {reply}"))?;

            if value.get("ok").and_then(|v| v.as_bool()) == Some(true) {
                inference_calls += 1;
                if inference_provider.is_none() {
                    inference_provider = value
                        .get("provider")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                }
            } else if value.get("error").and_then(|v| v.as_str()) == Some("budget_exhausted") {
                budget_exhausted = true;
                break;
            } else {
                bail!("inference proxy error: {reply}");
            }
        }

        tokens_used = meter.used();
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
        blocked_port,
        blocked_port_probed: probe_port,
        metadata_blocked,
        tokens_used,
        inference_calls,
        budget_exhausted,
        inference_provider,
    })
}

async fn transition(job: &Arc<Mutex<Job>>, to: JobState, detail: impl Into<String>) -> Result<()> {
    job.lock().await.transition(to, detail.into())
}
