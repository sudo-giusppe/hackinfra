use crate::{
    api::AppState,
    events,
    evidence::{self, ControlEvent, Manifest, NetworkPolicy, TokenSummary},
    inference::ProxyConfig,
    job::{now_ms, Job, JobResult, JobState},
    vm::Vm,
};
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::{
    fs,
    path::Path,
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
        let snapshot = guard.clone();
        drop(guard);
        events::publish(&state, "investigation.updated", &snapshot);
    });
}

async fn run_investigation(state: &AppState, job: &Arc<Mutex<Job>>) -> Result<JobResult> {
    let (id, tenant_id, target, budget, cancel, journal) = {
        let guard = job.lock().await;
        (
            guard.id.clone(),
            guard.tenant_id.clone(),
            guard.target.clone(),
            guard.budget.max_tokens,
            guard.cancel.clone(),
            guard.journal(),
        )
    };

    let target = target.context("target is required for an investigation")?;

    if cancel.load(Ordering::SeqCst) {
        bail!("cancelled before provisioning");
    }

    let started_at_ms = now_ms();
    let work_dir = state.cfg.work.join(&id);
    fs::create_dir_all(&work_dir)
        .with_context(|| format!("create work dir {}", work_dir.display()))?;
    fs::write(
        work_dir.join("job.json"),
        serde_json::to_vec_pretty(&journal)?,
    )
    .with_context(|| format!("write journal in {}", work_dir.display()))?;

    let evidence_dir = state.cfg.evidence.join(&tenant_id).join(&id);
    let _ = fs::remove_dir_all(&evidence_dir);
    fs::create_dir_all(&evidence_dir)
        .with_context(|| format!("create evidence dir {}", evidence_dir.display()))?;
    let image = evidence_dir.join("evidence.img");
    evidence::create_image(&image)?;

    let mut control = Vec::new();

    transition(state, job, JobState::Provisioning, "creating microVM").await?;
    let mut vm = Vm::boot(&state.cfg, &id, &target, Some(&image)).await?;

    if cancel.load(Ordering::SeqCst) {
        bail!("cancelled during provisioning");
    }

    let boot = vm.wait_ready(Duration::from_secs(15)).await?;
    record(&mut control, "ping", "pong");
    if cancel.load(Ordering::SeqCst) {
        bail!("cancelled after boot");
    }

    transition(
        state,
        job,
        JobState::Running,
        format!("guest ready in {} ms", boot.as_millis()),
    )
    .await?;

    let target_reply = vm.egress(&target.host.to_string(), target.ports[0]).await?;
    record(
        &mut control,
        &format!("egress {} {}", target.host, target.ports[0]),
        &target_reply,
    );

    let internet_reply = vm.egress("1.1.1.1", 443).await?;
    record(&mut control, "egress 1.1.1.1 443", &internet_reply);
    let egress_blocked = internet_reply.starts_with("blocked");

    let probe_port = if target.ports.contains(&9) { 10 } else { 9 };
    let blocked_port_reply = vm.egress(&target.host.to_string(), probe_port).await?;
    record(
        &mut control,
        &format!("egress {} {}", target.host, probe_port),
        &blocked_port_reply,
    );
    let blocked_port = blocked_port_reply.starts_with("blocked");

    let metadata_reply = vm.egress("169.254.169.254", 80).await?;
    record(&mut control, "egress 169.254.169.254 80", &metadata_reply);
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
            let value: Value = serde_json::from_str(&reply)
                .with_context(|| format!("inference reply is not JSON: {reply}"))?;
            record(&mut control, "infer", &summarize_inference(&value));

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

    let task_reply = vm.task(&id).await?;
    record(&mut control, &format!("task {id}"), &task_reply);
    if !task_reply.starts_with("task-ok") {
        bail!("guest task failed: {task_reply}");
    }

    if cancel.load(Ordering::SeqCst) {
        bail!("cancelled while running");
    }

    transition(state, job, JobState::Collecting, "collecting evidence").await?;
    let sandbox = vm.sandbox();
    vm.shutdown();

    let evidence_image_sha256 = evidence::sha256_file(&image)?;
    let artifacts = evidence::extract(&image, &evidence_dir.join("artifacts"))?;
    let report = read_report(&evidence_dir.join("artifacts/report.json"));
    let control_log_sha256 = evidence::write_control_log(&evidence_dir, &control)?;
    let (rootfs_sha256, init_sha256) = rootfs_hashes(&state.cfg.rootfs);

    let allowed = target
        .ports
        .iter()
        .map(|port| format!("{}:{port}", target.host))
        .collect();
    let mut blocked = vec!["1.1.1.1:443".to_string(), "169.254.169.254:80".to_string()];
    blocked.push(format!("{}:{probe_port}", target.host));

    let manifest = Manifest {
        investigation_id: id.clone(),
        tenant_id,
        target: serde_json::to_value(&target)?,
        finding: journal
            .finding
            .clone()
            .map(serde_json::to_value)
            .transpose()?,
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
        report: report.clone(),
        sandbox: sandbox.clone(),
    };
    let (manifest_path, manifest_sha256) = evidence::write_manifest(&evidence_dir, &manifest)?;
    let _ = fs::remove_file(&image);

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
        task_reply,
        report,
        evidence_manifest: Some(manifest_path.display().to_string()),
        evidence_manifest_sha256: Some(manifest_sha256),
        evidence_image_sha256: Some(evidence_image_sha256),
        evidence_artifacts: artifacts,
        sandbox,
        egress: None,
        provider_switches: Vec::new(),
        findings: Vec::new(),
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

async fn transition(
    state: &AppState,
    job: &Arc<Mutex<Job>>,
    to: JobState,
    detail: impl Into<String>,
) -> Result<()> {
    let snapshot = {
        let mut guard = job.lock().await;
        guard.transition(to, detail.into())?;
        guard.clone()
    };
    events::publish(state, "investigation.updated", &snapshot);
    Ok(())
}
