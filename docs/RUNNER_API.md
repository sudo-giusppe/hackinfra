# Runner API (laptop → Railway)

The laptop does not expose inbound endpoints. It only calls the control plane over HTTPS.
Every internal request uses `x-runner-token`.

## Flow

```
register
  -> lease (long poll)
  -> boot Firecracker
  -> state RUNNING
  -> heartbeat (progress, pause, resume, cancel, providers)
  -> egress + inference + guest task
  -> state COLLECTING
  -> extract evidence + manifest
  -> artifacts (presigned URLs)
  -> PUT evidence
  -> complete
```

## Endpoints

### Register

```http
POST /internal/v1/runners/register
```

```json
{"id": "laptop-1", "max_jobs": 1}
```

`204 No Content`.

### Heartbeat

```http
POST /internal/v1/runners/heartbeat
```

```json
{
  "runner_id": "laptop-1",
  "active": [{
    "lease_id": "uuid",
    "epoch": 3,
    "stage": "exploiting",
    "tokens_used": 12000,
    "inference_provider": "provider-1"
  }],
  "providers": [{
    "name": "provider-1",
    "status": "ok",
    "last_error": null,
    "last_ok_ms": 1796510000000
  }]
}
```

Response:

```json
{
  "cancel": ["inv-1"],
  "pause": ["inv-2"],
  "resume": ["inv-3"]
}
```

Send it every few seconds while a lease is active. Three consecutive failures make the runner
kill its active VM.

### Lease

```http
POST /internal/v1/leases
```

```json
{"runner_id": "laptop-1", "slots": 1}
```

`200`:

```json
{
  "lease_id": "uuid",
  "epoch": 3,
  "expires_at_ms": 1796510060000,
  "job": {
    "id": "inv-2026-000123",
    "tenant_id": "demo",
    "kind": "investigation",
    "state": "PROVISIONING",
    "target": {
      "host": "203.0.113.10",
      "ports": [443, 8443],
      "criticality": "high",
      "authorization_ref": "authz-demo"
    },
    "finding": {"mode": "known_vulnerability", "hint": "auth bypass"},
    "secret_refs": ["api-test-user"],
    "budget": {"max_tokens": 5000000, "deadline_seconds": 86400}
  }
}
```

`204 No Content` when the queue is empty.

### State

```http
POST /internal/v1/leases/{lease_id}/state
```

```json
{"runner_id": "laptop-1", "epoch": 3, "state": "RUNNING", "detail": "guest ready in 880 ms"}
```

Allowed: `RUNNING`, `PAUSED`, `COLLECTING`.

### Artifact upload URLs

```http
POST /internal/v1/leases/{lease_id}/artifacts
```

```json
{
  "runner_id": "laptop-1",
  "epoch": 3,
  "files": [
    {"name": "manifest.json", "bytes": 2048, "sha256": "abc...", "kind": "manifest"},
    {"name": "control.log", "bytes": 900, "sha256": "def...", "kind": "control"},
    {"name": "artifacts/patch.diff", "bytes": 300, "sha256": "123...", "kind": "artifact"}
  ]
}
```

Response:

```json
{
  "uploads": [{
    "name": "manifest.json",
    "key": "evidence/demo/inv-2026-000123/manifest.json",
    "url": "https://bucket.example/...",
    "bytes": 2048,
    "sha256": "abc...",
    "kind": "manifest"
  }]
}
```

`PUT` the raw bytes to each `url`. The runner does not need bucket credentials: URLs are
presigned.

### Complete

```http
POST /internal/v1/leases/{lease_id}/complete
```

```json
{
  "runner_id": "laptop-1",
  "epoch": 3,
  "manifest_sha256": "abc...",
  "files": [{
    "name": "manifest.json",
    "key": "evidence/demo/inv-2026-000123/manifest.json",
    "bytes": 2048,
    "sha256": "abc...",
    "kind": "manifest"
  }],
  "result": {
    "boot_ms": 880,
    "reachable": true,
    "target_reply": "open",
    "egress_blocked": true,
    "blocked_port": true,
    "blocked_port_probed": 9,
    "metadata_blocked": true,
    "tokens_used": 24,
    "inference_calls": 3,
    "budget_exhausted": false,
    "inference_provider": "provider-2",
    "task_reply": "task-ok files=4 bytes=606",
    "report": {},
    "evidence_manifest": "evidence/demo/inv-2026-000123/manifest.json",
    "evidence_manifest_sha256": "abc...",
    "evidence_image_sha256": "456...",
    "evidence_artifacts": [{"name": "report.json", "bytes": 200, "sha256": "789..."}],
    "sandbox": {
      "id": "inv-2026-000123",
      "jail_root": "jail/inv-2026-000123",
      "uid": 0, "gid": 0,
      "vcpus": 1, "mem_mib": 128,
      "nofile": 1024, "fsize_bytes": 67108864, "core_bytes": 0,
      "cgroup": "unavailable"
    },
    "egress": {
      "allowed": ["203.0.113.10:443"],
      "blocked": [{"target": "1.1.1.1:443", "count": 1, "source": "probe"}]
    },
    "provider_switches": [{
      "from": "provider-1", "to": "provider-2",
      "at_ms": 1796510000000, "reason": "provider returned 500"
    }],
    "findings": []
  }
}
```

For a scan, `kind=scan`, `target` is optional, and `findings` contains the discovered items.
`report` for an investigation follows:

```json
{
  "title": "Auth bypass",
  "severity": "high",
  "server": "203.0.113.10:443",
  "cve": null,
  "cwe": "CWE-287",
  "impact_confirmed": "...",
  "patch_validation": {"status": "passed", "checks": []},
  "affected_files": ["src/admin.rs"],
  "diff_artifact": "patch.diff",
  "fix_note": "..."
}
```

### Fail

```http
POST /internal/v1/leases/{lease_id}/fail
```

```json
{
  "runner_id": "laptop-1",
  "epoch": 3,
  "error": "target no responde",
  "error_code": "target_unreachable"
}
```

Codes: `timeout`, `budget_exhausted`, `target_unreachable`, `guest_error`, `evidence_error`,
`validation_failed`, `runner_lost`, `cancelled`, `internal`.

### Secret resolution

```http
POST /internal/v1/leases/{lease_id}/secrets/resolve
```

```json
{
  "runner_id": "laptop-1",
  "epoch": 3,
  "ref": "api-test-user",
  "target_host": "203.0.113.10"
}
```

Returns the secret only while the lease is alive, the ref belongs to the job, the host is
allowed and the secret has not expired. The runner injects it through the HTTP proxy; it is never
written to evidence or logs.

Only plain HTTP is supported in the demo. HTTPS would need TLS interception with a local CA, and
SSH needs certificates or an SSH proxy; both are out of scope.

## What the runner handles

Local only:

- provider API keys,
- Firecracker, jail, TAP, netns and `nftables`,
- evidence image, manifest, control log and artifact bytes,
- VM PIDs and work directories.

Sent to the control plane:

- lifecycle states,
- heartbeat and progress,
- artifact metadata and hashes,
- result summary, report and findings,
- error and error code.

Never sent:

- `DATABASE_URL`,
- bucket credentials,
- `API_TOKEN`,
- provider keys,
- raw evidence through the API (uploads go to presigned URLs),
- absolute host paths (`jail_root` is replaced with `jail/<id>`).
