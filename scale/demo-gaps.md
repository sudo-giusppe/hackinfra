# Demo gaps

The demo intentionally leaves these gaps. Do not hide them from customers.

| Gap | Risk | Mitigation |
|---|---|---|
| Static `API_TOKEN` | Anyone with the token can create jobs, read evidence or approve | Keep API behind Vercel server-side proxy; rotate; use OIDC in production |
| Static `RUNNER_TOKEN` | A leaked token can lease and complete jobs | HMAC/mTLS per runner in production |
| One runner on a laptop | Sleep/network loss stops execution; no HA | Keep awake and wired; use a runner pool |
| One control instance | Restart drops webhook in-flight and some background work | Postgres outbox and leader lock |
| No monthly quota ledger | A long job is bounded by `max_tokens`, but monthly aggregates are not enforced | Reservation + heartbeat + ledger |
| Evidence in Bucket or local FS | No object lock/versioning/WORM | External S3 with Object Lock for legal evidence |
| No audit `prev_hash` | Individual hashes detect corruption, not ordered tampering | Append-only audit chain |
| No cgroup enforcement on the demo host | VMM overhead is not hard-capped | Delegated cgroup v2 |
| Jail runs as namespace root | Capabilities are not dropped | Drop capabilities, PID namespace, separate UID |
| Simulated scan | No real discovery | Real scanner engine |
| Simulated guest task | No real vulnerability analysis or patch validation | Real agent |
| HTTP-only secret proxy | HTTPS needs MITM; SSH not supported | Protocol-aware broker |
| Apply webhook, not a PR | Depends on external automation | GitHub/GitLab PR integration |
| Probe-based egress report | Only runner probes are reported, not every agent attempt | nftables counters |
| No retention job | Evidence accumulates | Retention by criticality and deletion audit |
| No cross-tenant auth | Body `tenant_id` is trusted in demo | Tenant from token, authorize every object |
| No provider health history | Only last heartbeat | Time series and thresholds |

## Minimum before a private pilot

- Put the control plane behind OIDC or a server-side token proxy.
- Rotate `API_TOKEN` and `RUNNER_TOKEN`.
- Set `SECRETS_KEY` and keep it out of logs.
- Use a Railway Bucket, not the container filesystem.
- Keep the laptop awake and on a reliable network.
- Verify Postgres backups.
- Run `make test-demo` and a manual kill-runner test.

## Minimum before customers

Everything in `production.md`: runner pool, quota ledger, outbox, audit chain, object lock,
cgroup/capability hardening, real scanner/agent, observability and backups.
