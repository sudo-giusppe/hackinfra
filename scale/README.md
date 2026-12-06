# Scale and production

This directory holds the production plan for the parts that are intentionally simplified in the
demo. The demo is:

- one control API on Railway,
- one Postgres,
- one bucket,
- one runner on a laptop,
- static tokens,
- simulated scan and guest task,
- filesystem or Bucket evidence,
- no HA, no quotas ledger, no outbox, no audit chain.

The demo code is real, but it is not a production security boundary. Read this before exposing it
to customers.

## Documents

- [production.md](production.md): target architecture, persistence, queues, quotas, evidence,
  security and operations.
- [demo-gaps.md](demo-gaps.md): explicit list of what is missing and the risk of each gap.

## Short version

Production needs:

1. Runner pool on KVM-capable hosts, at least two for HA.
2. Postgres as source of truth, not in-memory state.
3. Transactional quota reservations and token ledger.
4. Webhook outbox with HMAC signatures and retries.
5. Evidence in object storage with retention, encryption, versioning and, for legal use, Object
   Lock.
6. Audit hash chain for jobs, manifests and decisions.
7. OIDC for the platform, mTLS or signed requests for runners.
8. Real cgroup enforcement, dropped capabilities and a PID namespace in the jail.
9. A real scanner/agent, not the simulated guest task.
10. Observability, cost controls, backups and chaos tests.

Railway can host the control plane, Postgres and object storage. It cannot host the Firecracker
runner, because a Railway service does not expose `/dev/kvm` and does not run privileged
containers.

Railway Sandboxes are a separate product: they provide managed microVMs. They are a valid
alternative only if the product accepts losing the per-target host-side network allowlist. The
current security model does not accept that.
