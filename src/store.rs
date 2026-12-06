use crate::job::*;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use std::sync::{atomic::AtomicBool, Arc};
use uuid::Uuid;

#[derive(Clone)]
pub struct Store {
    pub pool: PgPool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ActiveLease {
    pub lease_id: Uuid,
    pub epoch: i32,
    #[serde(default)]
    pub stage: Option<String>,
    #[serde(default)]
    pub tokens_used: u64,
    #[serde(default)]
    pub inference_provider: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeaseResponse {
    pub lease_id: Uuid,
    pub epoch: i32,
    pub expires_at_ms: i64,
    pub job: Job,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UploadedFile {
    pub name: String,
    pub key: String,
    pub bytes: u64,
    pub sha256: String,
    pub kind: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CompleteRequest {
    pub runner_id: String,
    pub lease_id: Uuid,
    pub epoch: i32,
    pub result: JobResult,
    pub manifest_sha256: String,
    pub files: Vec<UploadedFile>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FailRequest {
    pub runner_id: String,
    pub lease_id: Uuid,
    pub epoch: i32,
    pub error: String,
    #[serde(default)]
    pub error_code: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HeartbeatOutcome {
    pub cancel: Vec<String>,
    pub pause: Vec<String>,
    pub resume: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegisterProvider {
    pub name: String,
    pub status: String,
    pub last_error: Option<String>,
    pub last_ok_ms: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct SecretRow {
    pub tenant_id: String,
    pub ref_name: String,
    pub ciphertext: String,
    pub nonce: String,
    pub kind: String,
    pub header: Option<String>,
    pub allowed_hosts: Vec<String>,
    pub expires_at_ms: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SecretRecord {
    pub ref_name: String,
    pub kind: String,
    pub header: Option<String>,
    pub value: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReportStateRequest {
    pub runner_id: String,
    pub lease_id: Uuid,
    pub epoch: i32,
    pub state: String,
    pub detail: String,
}

impl Store {
    pub async fn connect(url: &str) -> Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .connect(url)
            .await
            .context("connect to Postgres")?;
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .context("run migrations")?;
        Ok(Self { pool })
    }

    pub async fn ping(&self) -> bool {
        sqlx::query("SELECT 1").execute(&self.pool).await.is_ok()
    }

    pub async fn online_runners(&self) -> i64 {
        let cutoff = now_ms() as i64 - 15_000;
        sqlx::query_scalar("SELECT count(*) FROM runners WHERE last_heartbeat_ms > $1")
            .bind(cutoff)
            .fetch_one(&self.pool)
            .await
            .unwrap_or(0)
    }

    pub async fn create(&self, job: &Job) -> Result<Job> {
        let deadline_at_ms = job.created_at_ms as i64 + job.budget.deadline_seconds as i64 * 1000;
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "INSERT INTO investigations
             (id, tenant_id, state, target, finding, budget, deadline_at_ms, callback_url,
              created_at_ms, updated_at_ms, kind, scan, parent_scan_id, secret_refs)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)",
        )
        .bind(&job.id)
        .bind(&job.tenant_id)
        .bind(job.state.as_str())
        .bind(job.target.as_ref().map(serde_json::to_string).transpose()?)
        .bind(
            job.finding
                .as_ref()
                .map(serde_json::to_string)
                .transpose()?,
        )
        .bind(serde_json::to_string(&job.budget)?)
        .bind(deadline_at_ms)
        .bind(&job.callback_url)
        .bind(job.created_at_ms as i64)
        .bind(job.updated_at_ms as i64)
        .bind(job.kind.as_str())
        .bind(job.scan.as_ref().map(serde_json::to_string).transpose()?)
        .bind(&job.parent_scan_id)
        .bind(serde_json::to_string(&job.secret_refs)?)
        .execute(&mut *tx)
        .await?;
        for event in &job.events {
            insert_event_raw(
                &mut tx,
                &job.id,
                event.at_ms as i64,
                event.state,
                &event.detail,
            )
            .await?;
        }
        tx.commit().await?;
        self.get(&job.id)
            .await?
            .context("job disappeared after create")
    }

    pub async fn get(&self, id: &str) -> Result<Option<Job>> {
        let Some(row) = sqlx::query("SELECT * FROM investigations WHERE id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
        else {
            return Ok(None);
        };
        let events = self.events(id).await?;
        let decision = self.decision(id).await?;
        Ok(Some(row_to_job(&row, events, decision)?))
    }

    pub async fn list(&self) -> Result<Vec<Job>> {
        let rows = sqlx::query("SELECT * FROM investigations ORDER BY created_at_ms ASC")
            .fetch_all(&self.pool)
            .await?;
        let mut jobs = Vec::with_capacity(rows.len());
        for row in rows {
            let id: String = row.try_get("id")?;
            let events = self.events(&id).await?;
            let decision = self.decision(&id).await?;
            jobs.push(row_to_job(&row, events, decision)?);
        }
        Ok(jobs)
    }

    async fn events(&self, id: &str) -> Result<Vec<Event>> {
        let rows = sqlx::query(
            "SELECT at_ms, state, detail FROM investigation_events
             WHERE investigation_id = $1 ORDER BY id ASC",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await?;
        let mut events = Vec::with_capacity(rows.len());
        for row in rows {
            let state: String = row.try_get("state")?;
            events.push(Event {
                at_ms: row.try_get::<i64, _>("at_ms")? as u64,
                state: JobState::parse(&state).with_context(|| format!("bad state {state}"))?,
                detail: row.try_get("detail")?,
            });
        }
        Ok(events)
    }

    async fn decision(&self, id: &str) -> Result<Option<Decision>> {
        let Some(row) = sqlx::query("SELECT * FROM decisions WHERE investigation_id = $1")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(Decision {
            decision: row.try_get("decision")?,
            reviewer: row.try_get("reviewer")?,
            comment: row.try_get("comment")?,
            at_ms: row.try_get::<i64, _>("at_ms")? as u64,
            evidence_manifest_sha256: row.try_get("evidence_manifest_sha256")?,
            sha256: row.try_get("sha256")?,
        }))
    }

    pub async fn cancel(&self, id: &str) -> Result<Option<Job>> {
        let Some(job) = self.get(id).await? else {
            return Ok(None);
        };
        if job.state.is_terminal() {
            return Ok(Some(job));
        }
        let now = now_ms() as i64;
        let mut tx = self.pool.begin().await?;
        if matches!(
            job.state,
            JobState::Requested | JobState::Validated | JobState::Scheduled
        ) {
            sqlx::query(
                "UPDATE investigations SET state='CANCELLED', cancel_requested=TRUE,
                 updated_at_ms=$2 WHERE id=$1",
            )
            .bind(id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            insert_event_raw(
                &mut tx,
                id,
                now,
                JobState::Cancelled,
                "cancelled before provisioning",
            )
            .await?;
        } else {
            sqlx::query(
                "UPDATE investigations SET cancel_requested=TRUE, updated_at_ms=$2 WHERE id=$1",
            )
            .bind(id)
            .bind(now)
            .execute(&mut *tx)
            .await?;
            insert_event_raw(
                &mut tx,
                id,
                now,
                job.state,
                "cancellation requested; waiting for runner",
            )
            .await?;
        }
        tx.commit().await?;
        self.get(id).await
    }

    pub async fn register_runner(&self, id: &str, max_jobs: usize) -> Result<()> {
        let now = now_ms() as i64;
        sqlx::query(
            "INSERT INTO runners (id, max_jobs, last_heartbeat_ms, created_at_ms)
             VALUES ($1,$2,$3,$4)
             ON CONFLICT (id) DO UPDATE SET max_jobs=$2, last_heartbeat_ms=$3",
        )
        .bind(id)
        .bind(max_jobs as i64)
        .bind(now)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn heartbeat(
        &self,
        runner_id: &str,
        active: &[ActiveLease],
        ttl_ms: i64,
        providers: &[RegisterProvider],
    ) -> Result<HeartbeatOutcome> {
        let now = now_ms() as i64;
        let providers_json = serde_json::to_string(providers)?;
        sqlx::query("UPDATE runners SET last_heartbeat_ms=$2, providers=$3 WHERE id=$1")
            .bind(runner_id)
            .bind(now)
            .bind(providers_json)
            .execute(&self.pool)
            .await?;

        let mut outcome = HeartbeatOutcome {
            cancel: Vec::new(),
            pause: Vec::new(),
            resume: Vec::new(),
        };
        for lease in active {
            let row = sqlx::query(
                "SELECT i.id, i.state, i.cancel_requested, i.deadline_at_ms,
                        i.pause_requested, i.resume_requested, i.paused_at_ms
                 FROM leases l JOIN investigations i ON i.id=l.investigation_id
                 WHERE l.id=$1 AND l.runner_id=$2 AND l.epoch=$3",
            )
            .bind(lease.lease_id)
            .bind(runner_id)
            .bind(lease.epoch)
            .fetch_optional(&self.pool)
            .await?;
            let Some(row) = row else {
                continue;
            };
            let id: String = row.try_get("id")?;
            let state: String = row.try_get("state")?;
            let requested: bool = row.try_get("cancel_requested")?;
            let deadline: i64 = row.try_get("deadline_at_ms")?;
            let pause_requested: bool = row.try_get("pause_requested")?;
            let resume_requested: bool = row.try_get("resume_requested")?;
            let paused_at: Option<i64> = row.try_get("paused_at_ms")?;

            let paused_too_long = paused_at
                .map(|paused| now.saturating_sub(paused) > 24 * 60 * 60 * 1000)
                .unwrap_or(false);
            let deadline_hit = deadline <= now && state != "PAUSED";
            if requested || deadline_hit || paused_too_long {
                if !requested {
                    sqlx::query(
                        "UPDATE investigations SET cancel_requested=TRUE,
                         error_code=$2 WHERE id=$1",
                    )
                    .bind(&id)
                    .bind(if paused_too_long {
                        "pause_timeout"
                    } else {
                        "timeout"
                    })
                    .execute(&self.pool)
                    .await?;
                }
                outcome.cancel.push(id);
                continue;
            }
            if state == "RUNNING" && pause_requested {
                outcome.pause.push(id.clone());
            }
            if state == "PAUSED" && resume_requested {
                outcome.resume.push(id.clone());
            }
            if lease.stage.is_some() || lease.tokens_used > 0 {
                let progress = Progress {
                    stage: lease.stage.clone().unwrap_or_else(|| "exploiting".into()),
                    tokens_used: lease.tokens_used,
                    inference_provider: lease.inference_provider.clone(),
                    updated_at_ms: now as u64,
                };
                sqlx::query("UPDATE investigations SET progress=$2 WHERE id=$1")
                    .bind(&id)
                    .bind(serde_json::to_string(&progress)?)
                    .execute(&self.pool)
                    .await?;
            }
            sqlx::query("UPDATE leases SET expires_at_ms=$2 WHERE id=$1")
                .bind(lease.lease_id)
                .bind(now + ttl_ms)
                .execute(&self.pool)
                .await?;
        }
        Ok(outcome)
    }

    pub async fn lease(
        &self,
        runner_id: &str,
        slots: usize,
        ttl_ms: i64,
    ) -> Result<Option<LeaseResponse>> {
        if slots == 0 {
            return Ok(None);
        }
        let now = now_ms() as i64;
        let mut tx = self.pool.begin().await?;
        let runner = sqlx::query("SELECT max_jobs FROM runners WHERE id=$1")
            .bind(runner_id)
            .fetch_optional(&mut *tx)
            .await?;
        let Some(runner) = runner else {
            bail!("runner is not registered");
        };
        let max_jobs: i32 = runner.try_get("max_jobs")?;
        let active: i64 = sqlx::query_scalar("SELECT count(*) FROM leases WHERE runner_id=$1")
            .bind(runner_id)
            .fetch_one(&mut *tx)
            .await?;
        if active >= max_jobs as i64 || active as usize >= slots {
            tx.rollback().await?;
            return Ok(None);
        }

        let candidate = sqlx::query(
            "SELECT id FROM investigations
             WHERE state='SCHEDULED' AND cancel_requested=FALSE
             ORDER BY created_at_ms ASC
             FOR UPDATE SKIP LOCKED LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await?;
        let Some(candidate) = candidate else {
            tx.rollback().await?;
            return Ok(None);
        };
        let id: String = candidate.try_get("id")?;
        let epoch: i32 = sqlx::query_scalar(
            "UPDATE investigations SET state='PROVISIONING', lease_epoch=lease_epoch+1,
             updated_at_ms=$2 WHERE id=$1 RETURNING lease_epoch",
        )
        .bind(&id)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        let lease_id = Uuid::new_v4();
        let expires_at_ms = now + ttl_ms;
        sqlx::query(
            "INSERT INTO leases (id, investigation_id, runner_id, epoch, expires_at_ms, created_at_ms)
             VALUES ($1,$2,$3,$4,$5,$6)",
        )
        .bind(lease_id)
        .bind(&id)
        .bind(runner_id)
        .bind(epoch)
        .bind(expires_at_ms)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        insert_event_raw(
            &mut tx,
            &id,
            now,
            JobState::Provisioning,
            &format!("leased to runner {runner_id}"),
        )
        .await?;
        tx.commit().await?;
        let job = self.get(&id).await?.context("leased job disappeared")?;
        Ok(Some(LeaseResponse {
            lease_id,
            epoch,
            expires_at_ms,
            job,
        }))
    }

    pub async fn lease_owner(
        &self,
        lease_id: Uuid,
        runner_id: &str,
        epoch: i32,
    ) -> Result<Option<(String, String)>> {
        let row = sqlx::query(
            "SELECT i.id, i.tenant_id FROM leases l
             JOIN investigations i ON i.id=l.investigation_id
             WHERE l.id=$1 AND l.runner_id=$2 AND l.epoch=$3",
        )
        .bind(lease_id)
        .bind(runner_id)
        .bind(epoch)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|row| {
            (
                row.try_get::<String, _>("id").unwrap_or_default(),
                row.try_get::<String, _>("tenant_id").unwrap_or_default(),
            )
        }))
    }

    pub async fn report_state(&self, report: &ReportStateRequest) -> Result<()> {
        let state = JobState::parse(&report.state)
            .with_context(|| format!("bad state {}", report.state))?;
        if !matches!(
            state,
            JobState::Running | JobState::Paused | JobState::Collecting
        ) {
            bail!("runner may only report RUNNING, PAUSED or COLLECTING");
        }
        let now = now_ms() as i64;
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT i.id, i.state, i.paused_at_ms FROM leases l
             JOIN investigations i ON i.id=l.investigation_id
             WHERE l.id=$1 AND l.runner_id=$2 AND l.epoch=$3 FOR UPDATE",
        )
        .bind(report.lease_id)
        .bind(&report.runner_id)
        .bind(report.epoch)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            bail!("lease is no longer valid");
        };
        let id: String = row.try_get("id")?;
        let current_text: String = row.try_get("state")?;
        let current =
            JobState::parse(&current_text).with_context(|| format!("bad state {current_text}"))?;
        let paused_at: Option<i64> = row.try_get("paused_at_ms")?;

        let allowed = match state {
            JobState::Paused => current == JobState::Running,
            JobState::Running => matches!(current, JobState::Provisioning | JobState::Paused),
            JobState::Collecting => current == JobState::Running,
            _ => false,
        };
        if !allowed {
            bail!("investigation cannot move from {current:?} to {state:?}");
        }

        match state {
            JobState::Paused => {
                sqlx::query(
                    "UPDATE investigations SET state='PAUSED', paused_at_ms=$2,
                     pause_requested=FALSE, resume_requested=FALSE, updated_at_ms=$2 WHERE id=$1",
                )
                .bind(&id)
                .bind(now)
                .execute(&mut *tx)
                .await?;
            }
            JobState::Running => {
                let extension = paused_at
                    .map(|paused| now.saturating_sub(paused))
                    .unwrap_or(0);
                sqlx::query(
                    "UPDATE investigations SET state='RUNNING', paused_at_ms=NULL,
                     pause_requested=FALSE, resume_requested=FALSE,
                     deadline_at_ms=deadline_at_ms+$2, updated_at_ms=$3 WHERE id=$1",
                )
                .bind(&id)
                .bind(extension)
                .bind(now)
                .execute(&mut *tx)
                .await?;
            }
            JobState::Collecting => {
                sqlx::query(
                    "UPDATE investigations SET state='COLLECTING', updated_at_ms=$2 WHERE id=$1",
                )
                .bind(&id)
                .bind(now)
                .execute(&mut *tx)
                .await?;
            }
            _ => unreachable!(),
        }
        insert_event_raw(&mut tx, &id, now, state, &report.detail).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn request_pause(&self, id: &str) -> Result<Option<Job>> {
        let Some(job) = self.get(id).await? else {
            return Ok(None);
        };
        if job.state == JobState::Paused {
            return Ok(Some(job));
        }
        if job.state != JobState::Running {
            bail!("only RUNNING investigations can be paused");
        }
        let now = now_ms() as i64;
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "UPDATE investigations SET pause_requested=TRUE, resume_requested=FALSE,
             updated_at_ms=$2 WHERE id=$1",
        )
        .bind(id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        insert_event_raw(&mut tx, id, now, JobState::Running, "pause requested").await?;
        tx.commit().await?;
        self.get(id).await
    }

    pub async fn request_resume(&self, id: &str) -> Result<Option<Job>> {
        let Some(job) = self.get(id).await? else {
            return Ok(None);
        };
        if job.state == JobState::Running {
            return Ok(Some(job));
        }
        if job.state != JobState::Paused {
            bail!("only PAUSED investigations can be resumed");
        }
        let now = now_ms() as i64;
        let mut tx = self.pool.begin().await?;
        sqlx::query(
            "UPDATE investigations SET resume_requested=TRUE, pause_requested=FALSE,
             updated_at_ms=$2 WHERE id=$1",
        )
        .bind(id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        insert_event_raw(&mut tx, id, now, JobState::Paused, "resume requested").await?;
        tx.commit().await?;
        self.get(id).await
    }

    pub async fn fail(&self, request: &FailRequest) -> Result<Job> {
        let now = now_ms() as i64;
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT i.id, i.cancel_requested FROM leases l
             JOIN investigations i ON i.id=l.investigation_id
             WHERE l.id=$1 AND l.runner_id=$2 AND l.epoch=$3 FOR UPDATE",
        )
        .bind(request.lease_id)
        .bind(&request.runner_id)
        .bind(request.epoch)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            bail!("lease is no longer valid");
        };
        let id: String = row.try_get("id")?;
        let cancelled: bool = row.try_get("cancel_requested")?;
        let existing_code: Option<String> =
            sqlx::query_scalar("SELECT error_code FROM investigations WHERE id=$1")
                .bind(&id)
                .fetch_one(&mut *tx)
                .await?;
        let state = if cancelled {
            JobState::Cancelled
        } else {
            JobState::Failed
        };
        sqlx::query(
            "UPDATE investigations SET state=$2, error=$3, error_code=$4,
             pause_requested=FALSE, resume_requested=FALSE, paused_at_ms=NULL,
             updated_at_ms=$5 WHERE id=$1",
        )
        .bind(&id)
        .bind(state.as_str())
        .bind(&request.error)
        .bind(
            existing_code
                .or(request.error_code.clone())
                .unwrap_or_else(|| "internal".into()),
        )
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM leases WHERE id=$1")
            .bind(request.lease_id)
            .execute(&mut *tx)
            .await?;
        insert_event_raw(&mut tx, &id, now, state, &request.error).await?;
        tx.commit().await?;
        self.get(&id).await?.context("failed job disappeared")
    }

    pub async fn complete(&self, request: &CompleteRequest) -> Result<Job> {
        if request.result.evidence_manifest_sha256.as_deref() != Some(&request.manifest_sha256) {
            bail!("manifest hash does not match the result");
        }
        let now = now_ms() as i64;
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "SELECT l.investigation_id FROM leases l
             WHERE l.id=$1 AND l.runner_id=$2 AND l.epoch=$3",
        )
        .bind(request.lease_id)
        .bind(&request.runner_id)
        .bind(request.epoch)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            bail!("lease is no longer valid");
        };
        let id: String = row.try_get("investigation_id")?;

        for file in &request.files {
            sqlx::query(
                "INSERT INTO evidence_objects (investigation_id,key,name,bytes,sha256,kind)
                 VALUES ($1,$2,$3,$4,$5,$6)
                 ON CONFLICT (investigation_id,key) DO UPDATE
                 SET name=$3, bytes=$4, sha256=$5, kind=$6",
            )
            .bind(&id)
            .bind(&file.key)
            .bind(&file.name)
            .bind(file.bytes as i64)
            .bind(&file.sha256)
            .bind(&file.kind)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(
            "UPDATE investigations SET state='DESTROYED', result=$2, error=NULL, error_code=NULL,
             pause_requested=FALSE, resume_requested=FALSE, paused_at_ms=NULL,
             updated_at_ms=$3 WHERE id=$1",
        )
        .bind(&id)
        .bind(serde_json::to_string(&request.result)?)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM leases WHERE id=$1")
            .bind(request.lease_id)
            .execute(&mut *tx)
            .await?;
        insert_event_raw(&mut tx, &id, now, JobState::Destroyed, "microVM destroyed").await?;
        tx.commit().await?;
        self.get(&id).await?.context("completed job disappeared")
    }

    pub async fn providers(&self) -> Result<Vec<ProviderHealth>> {
        let rows = sqlx::query("SELECT providers FROM runners WHERE providers IS NOT NULL")
            .fetch_all(&self.pool)
            .await?;
        let mut by_name: std::collections::HashMap<String, ProviderHealth> =
            std::collections::HashMap::new();
        for row in rows {
            let raw: String = row.try_get("providers")?;
            let list: Vec<ProviderHealth> = serde_json::from_str(&raw).unwrap_or_default();
            for provider in list {
                let entry =
                    by_name
                        .entry(provider.name.clone())
                        .or_insert_with(|| ProviderHealth {
                            name: provider.name.clone(),
                            status: "ok".into(),
                            last_error: None,
                            last_ok_ms: provider.last_ok_ms,
                        });
                if status_rank(&provider.status) > status_rank(&entry.status) {
                    entry.status = provider.status;
                }
                if entry.last_error.is_none() {
                    entry.last_error = provider.last_error;
                }
                entry.last_ok_ms = entry.last_ok_ms.max(provider.last_ok_ms);
            }
        }
        let mut out: Vec<_> = by_name.into_values().collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    pub async fn put_secret(&self, secret: &SecretRow) -> Result<()> {
        let now = now_ms() as i64;
        sqlx::query(
            "INSERT INTO secrets
             (id, tenant_id, ref, ciphertext, nonce, kind, header, allowed_hosts,
              expires_at_ms, created_at_ms)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
             ON CONFLICT (tenant_id, ref) DO UPDATE SET
               ciphertext=$4, nonce=$5, kind=$6, header=$7, allowed_hosts=$8,
               expires_at_ms=$9",
        )
        .bind(Uuid::new_v4().to_string())
        .bind(&secret.tenant_id)
        .bind(&secret.ref_name)
        .bind(&secret.ciphertext)
        .bind(&secret.nonce)
        .bind(&secret.kind)
        .bind(&secret.header)
        .bind(serde_json::to_string(&secret.allowed_hosts)?)
        .bind(secret.expires_at_ms)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn get_secret(&self, tenant: &str, ref_name: &str) -> Result<Option<SecretRow>> {
        let row = sqlx::query("SELECT * FROM secrets WHERE tenant_id=$1 AND ref=$2")
            .bind(tenant)
            .bind(ref_name)
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let allowed: Vec<String> =
            serde_json::from_str(&row.try_get::<String, _>("allowed_hosts")?).unwrap_or_default();
        Ok(Some(SecretRow {
            tenant_id: row.try_get("tenant_id")?,
            ref_name: row.try_get("ref")?,
            ciphertext: row.try_get("ciphertext")?,
            nonce: row.try_get("nonce")?,
            kind: row.try_get("kind")?,
            header: row.try_get("header")?,
            allowed_hosts: allowed,
            expires_at_ms: row.try_get("expires_at_ms")?,
        }))
    }

    pub async fn log_secret_use(
        &self,
        investigation_id: &str,
        secret_ref: &str,
        target_host: &str,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO secret_uses (investigation_id, secret_ref, target_host, at_ms)
             VALUES ($1,$2,$3,$4)",
        )
        .bind(investigation_id)
        .bind(secret_ref)
        .bind(target_host)
        .bind(now_ms() as i64)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn secret_uses(&self, investigation_id: &str) -> Result<Vec<(String, String, i64)>> {
        let rows = sqlx::query(
            "SELECT secret_ref, target_host, at_ms FROM secret_uses
             WHERE investigation_id=$1 ORDER BY id ASC",
        )
        .bind(investigation_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| {
                (
                    row.try_get::<String, _>("secret_ref").unwrap_or_default(),
                    row.try_get::<String, _>("target_host").unwrap_or_default(),
                    row.try_get::<i64, _>("at_ms").unwrap_or_default(),
                )
            })
            .collect())
    }

    pub async fn add_decision(&self, id: &str, decision: &Decision) -> Result<bool> {
        let result = sqlx::query(
            "INSERT INTO decisions
             (investigation_id, decision, reviewer, comment, at_ms,
              evidence_manifest_sha256, sha256)
             VALUES ($1,$2,$3,$4,$5,$6,$7)
             ON CONFLICT (investigation_id) DO NOTHING",
        )
        .bind(id)
        .bind(&decision.decision)
        .bind(&decision.reviewer)
        .bind(&decision.comment)
        .bind(decision.at_ms as i64)
        .bind(&decision.evidence_manifest_sha256)
        .bind(&decision.sha256)
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn evidence_object(&self, id: &str, name: &str) -> Result<Option<(String, String)>> {
        let row = sqlx::query(
            "SELECT key, sha256 FROM evidence_objects
             WHERE investigation_id=$1 AND name=$2 LIMIT 1",
        )
        .bind(id)
        .bind(name)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|row| {
            (
                row.try_get::<String, _>("key").unwrap_or_default(),
                row.try_get::<String, _>("sha256").unwrap_or_default(),
            )
        }))
    }

    pub async fn manifest_object(&self, id: &str) -> Result<Option<(String, String)>> {
        let row = sqlx::query(
            "SELECT key, sha256 FROM evidence_objects
             WHERE investigation_id=$1 AND kind='manifest' LIMIT 1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|row| {
            (
                row.try_get::<String, _>("key").unwrap_or_default(),
                row.try_get::<String, _>("sha256").unwrap_or_default(),
            )
        }))
    }

    pub async fn reap(&self) -> Result<(u64, u64)> {
        let now = now_ms() as i64;
        let expired = sqlx::query(
            "SELECT l.id, l.investigation_id FROM leases l
             WHERE l.expires_at_ms < $1",
        )
        .bind(now)
        .fetch_all(&self.pool)
        .await?;
        let mut failed = 0u64;
        for row in expired {
            let lease_id: Uuid = row.try_get("id")?;
            let id: String = row.try_get("investigation_id")?;
            let mut tx = self.pool.begin().await?;
            let changed = sqlx::query(
                "UPDATE investigations SET state='FAILED', error=$2, error_code='runner_lost',
                 updated_at_ms=$3
                 WHERE id=$1 AND state IN ('PROVISIONING','RUNNING','PAUSED','COLLECTING')",
            )
            .bind(&id)
            .bind("runner lease expired")
            .bind(now)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            sqlx::query("DELETE FROM leases WHERE id=$1")
                .bind(lease_id)
                .execute(&mut *tx)
                .await?;
            if changed > 0 {
                insert_event_raw(&mut tx, &id, now, JobState::Failed, "runner lease expired")
                    .await?;
                failed += 1;
            }
            tx.commit().await?;
        }

        let deadlines = sqlx::query(
            "UPDATE investigations SET cancel_requested=TRUE, error_code='timeout'
             WHERE deadline_at_ms < $1 AND cancel_requested=FALSE
               AND state IN ('SCHEDULED','PROVISIONING','RUNNING','COLLECTING')
             RETURNING id",
        )
        .bind(now)
        .fetch_all(&self.pool)
        .await?;
        let paused_timeouts = sqlx::query(
            "UPDATE investigations SET cancel_requested=TRUE, error_code='pause_timeout'
             WHERE state='PAUSED' AND paused_at_ms IS NOT NULL
               AND paused_at_ms < $1 AND cancel_requested=FALSE
             RETURNING id",
        )
        .bind(now - 24 * 60 * 60 * 1000)
        .fetch_all(&self.pool)
        .await?;
        Ok((failed, (deadlines.len() + paused_timeouts.len()) as u64))
    }
}

async fn insert_event_raw(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: &str,
    at_ms: i64,
    state: JobState,
    detail: &str,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO investigation_events (investigation_id, at_ms, state, detail)
         VALUES ($1,$2,$3,$4)",
    )
    .bind(id)
    .bind(at_ms)
    .bind(state.as_str())
    .bind(detail)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn status_rank(status: &str) -> u8 {
    match status {
        "down" => 2,
        "degraded" => 1,
        _ => 0,
    }
}

fn row_to_job(
    row: &sqlx::postgres::PgRow,
    events: Vec<Event>,
    decision: Option<Decision>,
) -> Result<Job> {
    let state_text: String = row.try_get("state")?;
    let state = JobState::parse(&state_text).with_context(|| format!("bad state {state_text}"))?;
    let target: Option<Target> = row
        .try_get::<Option<String>, _>("target")?
        .map(|value| serde_json::from_str(&value))
        .transpose()?;
    let budget: Budget = serde_json::from_str(&row.try_get::<String, _>("budget")?)?;
    let finding: Option<Finding> = row
        .try_get::<Option<String>, _>("finding")?
        .map(|value| serde_json::from_str(&value))
        .transpose()?;
    let scan: Option<ScanSpec> = row
        .try_get::<Option<String>, _>("scan")?
        .map(|value| serde_json::from_str(&value))
        .transpose()?;
    let progress: Option<Progress> = row
        .try_get::<Option<String>, _>("progress")?
        .map(|value| serde_json::from_str(&value))
        .transpose()?;
    let result: Option<JobResult> = row
        .try_get::<Option<String>, _>("result")?
        .map(|value| serde_json::from_str(&value))
        .transpose()?;
    let kind_text: String = row.try_get("kind")?;
    let kind = JobKind::parse(&kind_text).with_context(|| format!("bad kind {kind_text}"))?;
    let secret_refs: Vec<String> = serde_json::from_str(&row.try_get::<String, _>("secret_refs")?)?;
    Ok(Job {
        id: row.try_get("id")?,
        tenant_id: row.try_get("tenant_id")?,
        target,
        budget,
        finding,
        callback_url: row.try_get("callback_url")?,
        kind,
        scan,
        parent_scan_id: row.try_get("parent_scan_id")?,
        secret_refs,
        progress,
        pause: PauseState {
            requested: row.try_get::<bool, _>("pause_requested")?,
            paused_at_ms: row
                .try_get::<Option<i64>, _>("paused_at_ms")?
                .map(|v| v as u64),
        },
        state,
        created_at_ms: row.try_get::<i64, _>("created_at_ms")? as u64,
        updated_at_ms: row.try_get::<i64, _>("updated_at_ms")? as u64,
        events,
        result,
        decision,
        error: row.try_get("error")?,
        error_code: row.try_get("error_code")?,
        cancel: Arc::new(AtomicBool::new(false)),
    })
}
