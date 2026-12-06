# Production plan

## Target architecture

```
Frontend / platform
        |
Railway control plane (API + worker)
        |             |              |
     Postgres      Object store    Outbox
        |
   signed HTTPS (mTLS or HMAC)
        |
KVM runner pool (>= 2 hosts)
   Firecracker + jail + netns + nftables + evidence
        |
   direct upload to object storage
```

The control plane never accepts inbound connections from runners. Runners poll for leases and
upload evidence directly.

## Persistence

Required tables:

- `tenants`, `tenant_quotas`, `tenant_windows`.
- `investigations`: state, version, kind, target, scan, finding, budget, deadline, runner,
  lease epoch, progress, result, error, error_code, timestamps.
- `investigation_events`: append-only per job.
- `runners`: capacity, labels, heartbeat, provider health.
- `leases`: job, runner, epoch, expiry.
- `evidence_objects`: object key, bytes, SHA-256, kind.
- `decisions`: approval, reviewer, manifest hash, audit position.
- `webhook_outbox`: event, payload, attempts, next attempt, delivered, last error.
- `audit_chain`: sequence, `prev_hash`, payload hash, chain hash.
- `secrets`, `secret_uses`: encrypted credentials and usage audit.

Rules:

- State transition uses `UPDATE ... WHERE state = expected AND version = version`.
- Event + outbox insert in the same transaction.
- Lease selection uses `FOR UPDATE SKIP LOCKED`.
- Lease epoch fences old runners.
- A dead runner's lease expires; the job fails and the quota is released.
- On control restart, expired leases are reaped and interrupted jobs become `FAILED`.
- On runner restart, local work directories and Firecracker processes are reaped.

## Scheduler

- Capacity comes from healthy runners and their `max_jobs`.
- Queue order: criticality, then age. Aging avoids starvation.
- The scheduler only leases work when a runner has a free slot.
- Global token capacity is enforced in addition to per-tenant quotas.
- A provider outage reduces effective capacity; high criticality keeps its reservation.

## Quotas

Per tenant:

- concurrent VMs,
- tokens per window,
- evidence bytes.

Implementation:

- Create a short transaction with an advisory lock per tenant.
- Count active investigations and reserved `max_tokens`.
- Add actual usage from terminal jobs in the current window.
- Add evidence bytes from `evidence_objects` plus a reservation for the next job.
- Reject with `429` and a machine-readable quota code, or queue according to policy.
- The heartbeat updates real token usage while the job runs.
- On completion, unused reservation is released; over-budget provider output is recorded.

A month-long job must not be able to exceed the monthly quota silently. The reservation plus
heartbeat accounting closes that gap.

## Webhooks

- Transactional outbox.
- Dispatcher with exponential backoff, jitter and dead-letter.
- HMAC signature over `timestamp.body`; receiver rejects old timestamps.
- Idempotency key per event.
- No host paths, secrets or raw evidence in payloads.
- Delivery survives control restarts.

## Evidence

- Object storage, private, encrypted at rest.
- Keys: `evidence/<tenant>/<investigation>/...`.
- Manifest, control log, artifacts, decision.
- Control verifies size and SHA-256; for strong trust, re-download and rehash.
- Presigned GET to the frontend; presigned PUT to the runner.
- Retention by criticality, deletion job and tombstone in Postgres.
- Production/legal evidence needs Object Lock/WORM and external backups. Railway Buckets do not
  provide object lock, versioning, lifecycle rules or automatic backups.
- Optionally client-side encryption with a key per tenant.

## Audit

- Global or per-tenant hash chain.
- Each job completion, evidence manifest and decision appends an entry.
- `prev_hash` + payload hash + chain hash.
- External notarization or WORM copy for strong non-repudiation.
- Never rewrite history; corrections are new entries.

## Secrets

- Encrypted at rest with a KMS-managed key, not a static env key.
- Tenant scoped, target-host allowlist, expiry, revocation, use count.
- Resolved only while a lease is alive.
- Audit every resolve.
- Never in logs, manifests, evidence or job payloads.
- “Agent cannot see the value” requires a protocol-aware broker:
  - HTTP/HTTPS via an injecting proxy (HTTPS needs a local CA/MITM).
  - SSH via short-lived certificates or an SSH proxy.
  - Arbitrary protocols need their own adapter.
- Do not claim invisibility for protocols where the credential is injected into the guest.

## Runner jail hardening

Production should add:

- PID namespace for Firecracker.
- Drop capabilities after mounts.
- Run Firecracker as a separate UID using subordinate UIDs, not namespace root.
- cgroup v2 with `memory.max`, `cpu.max`, `pids.max`, `io.max`.
- Seccomp verified for the runner and Firecracker.
- Read-only rootfs and verified artifact hashes at startup.
- Host firewall: no inbound; outbound only to control plane, object storage and authorized targets.
- Disk encryption and secure deletion.
- Kernel/BIOS updates and host monitoring.

## Runner protocol hardening

- One credential per runner, rotatable.
- HMAC signed requests with timestamp and nonce, or mTLS.
- No shared static runner token.
- Lease epoch fencing on every mutation.
- Control validates runner identity and job ownership.
- Runner reports signed provider health and progress.
- Replay protection.

## Platform auth

- OIDC/JWT from the platform.
- `tenant_id` from the token, never from the request body.
- Authorization on every job, evidence object and decision.
- IDs random and tenant scoped.
- Duplicate ID from another tenant returns `409`.
- Rate limits and audit logs for API callers.
- Separate internal API for runners.

## CI and tests

- Control tests against Postgres (migrations, quotas, outbox, leases).
- Runner tests on a KVM host; Railway CI cannot run Firecracker.
- Chaos:
  - kill control mid-job,
  - kill runner mid-job,
  - kill Postgres connection,
  - expire lease during pause,
  - upload failure,
  - duplicate webhook delivery,
  - quota concurrency.
- Acceptance:
  - no duplicate execution,
  - no orphan VMs,
  - no lost evidence,
  - quota never overshoots,
  - audit chain verifies,
  - failed job has a code and cause.

## Observability

- Metrics: active VMs, lease age, queue depth, boot latency, tokens per provider, evidence bytes,
  webhook failures, quota rejections.
- Alerts: runner offline, stuck lease, outbox backlog, disk/bucket errors, provider outage.
- Structured logs with `investigation_id`, `tenant_id`, `runner_id`; no secrets.
- Traces across control → runner → evidence upload.

## Railway Sandboxes alternative

Railway Sandboxes are managed microVMs with `exec`, files, checkpoints and network isolation.
They remove the KVM operations burden.

They are not equivalent:

- No host-side per-target allowlist. `ISOLATED` gives outbound internet; `PRIVATE` adds the
  environment private network.
- No custom kernel/rootfs.
- No vsock control agent or virtio evidence disk.
- A root agent can undo guest-side firewall rules.
- Sandbox caps per environment and per-VM size limits.
- Billing continues while the sandbox is alive; a reaper is mandatory.

Use them only for low-risk tasks with no network access requirement, or wait for host-side egress
policies. The current white-hat authorization model needs the KVM runner.

## Cost notes

- Railway: API/worker, Postgres, bucket storage.
- KVM runners: bare metal or nested virtualization; two hosts minimum.
- Runners idle still cost money.
- Prefer destroying VMs immediately and keeping no idle sandboxes.
- Object storage egress: presigned downloads avoid service egress.

## Roadmap

1. Postgres persistence and quota transactions.
2. Runner pool, leases, fencing, HA.
3. Object storage, retention, audit chain.
4. OIDC/mTLS, signed webhooks.
5. cgroup/capability/PID namespace hardening.
6. Real scanner and real analysis agent.
7. PR integration for applying approved fixes.
8. Load, cost and chaos validation.
