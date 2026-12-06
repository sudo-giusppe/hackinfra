# Railway + laptop runner

Demo topology:

```
Vercel frontend
      |
Railway: control API + Postgres + Bucket
      |
   HTTPS outbound
      |
Laptop: runner + Firecracker
```

Railway does not run Firecracker. It runs the control plane only.

## Railway services

1. Create a project.
2. Add **Postgres**.
3. Add **Bucket** (private, same region as the API if possible).
4. Add a service from this repository using `Dockerfile` / `railway.json`.
5. Set the variables below.
6. Deploy. The API runs migrations on startup.

## Variables

| Variable | Value |
|---|---|
| `DATABASE_URL` | Railway Postgres connection string |
| `API_TOKEN` | random token for Vercel/backend |
| `RUNNER_TOKEN` | random token for the laptop runner |
| `SECRETS_KEY` | 64 hex characters (32 bytes); encrypts test secrets |
| `PUBLIC_BASE_URL` | public URL of the API, e.g. `https://api.example.com` |
| `S3_ENDPOINT` | Bucket endpoint (`ENDPOINT` from Railway) |
| `S3_REGION` | Bucket region (`REGION`, usually `auto`) |
| `S3_BUCKET` | Bucket name (`BUCKET`) |
| `S3_ACCESS_KEY_ID` | Bucket access key |
| `S3_SECRET_ACCESS_KEY` | Bucket secret |
| `APPLY_WEBHOOK` | optional HTTP endpoint that opens the PR |
| `CONTROL_REAPER_MS` | `5000` |
| `RUNNER_LEASE_MS` | `60000` |

`BIND` is optional; Railway injects `PORT`, and the API binds `0.0.0.0:$PORT`.

Do not expose Postgres publicly. The laptop runner does not need database access.

## Bucket

Use Railway's S3-compatible Bucket. The control plane signs upload and download URLs; the laptop
never receives bucket credentials.

Railway Buckets are encrypted at rest, but do not provide object lock, versioning, lifecycle
rules or automatic backups. For production evidence with retention guarantees, use an external
S3 bucket with Object Lock. See `scale/`.

## Laptop runner

Requirements:

- Linux x86_64 with `/dev/kvm`.
- Unprivileged user namespaces (`unshare -Urn`).
- `iproute2`, `nftables`, `e2fsprogs`, `curl`, `jq`, Python 3 for the test mocks.
- Artifacts:

```bash
make artifacts
make rootfs
```

Build:

```bash
cargo build --release
```

Run:

```bash
CONTROL_URL=https://api.example.com \
RUNNER_TOKEN=<runner-token> \
RUNNER_ID=laptop-1 \
RUNNER_MAX_JOBS=1 \
INFERENCE_PROVIDERS=https://provider-a/v1/chat/completions,https://provider-b/v1/chat/completions \
INFERENCE_MODEL=<model> \
INFERENCE_API_KEY=<key> \
HACKINFRA_WORK=/tmp/hackinfra-work \
HACKINFRA_EVIDENCE=/tmp/hackinfra-evidence \
./target/release/hackinfra runner
```

The runner only makes outbound connections. It does not need a public IP or port forwarding.

For the demo:

- Disable sleep/suspend on the laptop.
- Prefer wired network or disable Wi-Fi power saving.
- Keep the runner in a `systemd --user` service with restart on failure.
- Do not run other tests that create TAP interfaces in the same namespace.

## Vercel frontend

The browser must not hold `API_TOKEN`. Use a Vercel server-side function:

```
browser -> Vercel function (Bearer API_TOKEN) -> Railway API
```

Allowed CORS origin should be the Vercel domain if the browser calls Railway directly. Prefer the
server-side proxy.

## Demo test

```bash
make test-demo
```

This starts a local Postgres, then inside `unshare -Urn`:

- control plane on `127.0.0.1:18087`,
- laptop runner with local Firecracker,
- target and inference mocks,
- secret proxy check,
- pause/resume,
- scan contract,
- timeout error code,
- evidence and approval.

It does not use Railway or the Bucket. It uses the filesystem evidence backend.

## Production

This is intentionally a single-runner demo. See `scale/` for:

- runner pool and HA,
- persistent quotas and token ledger,
- webhook outbox and signatures,
- audit hash chain,
- mTLS/OIDC,
- object storage with retention,
- cgroup enforcement,
- scan engine and PR integration.
