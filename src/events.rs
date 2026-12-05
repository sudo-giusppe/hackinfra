use crate::{
    api::AppState,
    job::{now_ms, Job},
};
use serde_json::json;
use std::time::Duration;
use tokio::sync::mpsc;

#[derive(Clone)]
pub struct Delivery {
    pub url: String,
    pub kind: &'static str,
    pub job: Job,
}

/// Queue a job snapshot for the platform callback. No URL means no delivery.
pub fn publish(state: &AppState, kind: &'static str, job: &Job) {
    let Some(url) = job
        .callback_url
        .clone()
        .or_else(|| state.cfg.callback_url.clone())
    else {
        return;
    };
    let _ = state.events.send(Delivery {
        url,
        kind,
        job: job.clone(),
    });
}

pub fn spawn(receiver: mpsc::UnboundedReceiver<Delivery>) {
    tokio::spawn(async move {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap_or_default();
        let mut receiver = receiver;
        while let Some(delivery) = receiver.recv().await {
            let payload = json!({
                "event": delivery.kind,
                "sent_at_ms": now_ms(),
                "job": delivery.job,
            });
            let mut ok = false;
            for attempt in 0..3u32 {
                match client.post(&delivery.url).json(&payload).send().await {
                    Ok(response) if response.status().is_success() => {
                        ok = true;
                        break;
                    }
                    Ok(response) => {
                        eprintln!(
                            "webhook {} answered {} (attempt {})",
                            delivery.url,
                            response.status(),
                            attempt + 1
                        );
                    }
                    Err(err) => {
                        eprintln!(
                            "webhook {} failed: {err} (attempt {})",
                            delivery.url,
                            attempt + 1
                        );
                    }
                }
                tokio::time::sleep(Duration::from_millis(200 * u64::from(attempt + 1))).await;
            }
            if !ok {
                eprintln!(
                    "webhook {} dropped event {} for {}",
                    delivery.url, delivery.kind, delivery.job.id
                );
            }
        }
    });
}
