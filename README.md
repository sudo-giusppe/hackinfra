# hackinfra runner

Runner de microVMs Firecracker para la plataforma hackinfra.

Este repositorio contiene **solo el motor de ejecución**: Firecracker, jail sin privilegios,
red por VM, agente del invitado, proxy de inferencia, evidencia y el cliente que pide leases a la
API.

La API, Postgres, migraciones, autenticación y despliegue Railway viven en:

- https://github.com/scbr-24/hackinfra-API

El frontend vive aparte, en Vercel.

## Componentes

```
src/vm.rs           ciclo de vida Firecracker, TAP, veth, netns, nftables y vsock
src/jail.rs         pivot_root, límites de proceso, dispositivos y cgroups
src/evidence.rs     disco ext4 de evidencia, extracción con debugfs y hashes
src/inference.rs    proxy de inferencia, failover y contabilidad de tokens
src/secret_proxy.rs proxy HTTP que inyecta secretos resueltos por la API
src/runner.rs       registro, heartbeat, leases, ejecución y upload
guest/init.c        init estático del invitado y comandos vsock
scripts/            artefactos, rootfs reproducible y spike
```

## Requisitos

- Linux x86_64 con `/dev/kvm`.
- Namespaces de usuario sin privilegios (`unshare -Urn`).
- `iproute2`, `nftables`, `e2fsprogs`, `curl`, `jq`, `gcc` estático.
- Rust.

## Artefactos y rootfs

```bash
make artifacts
make rootfs
```

`make artifacts` descarga Firecracker 1.18 y el kernel 6.1.188 en `.artifacts/`.
`make rootfs` compila el init estático y genera un rootfs ext4 reproducible.

El manifiesto `.artifacts/rootfs.manifest.json` registra los hashes del rootfs, init, kernel y
Firecracker.

## Spike local

```bash
make run
```

Levanta una microVM, verifica vsock, comprueba que el objetivo autorizado responde y que internet
está bloqueado.

## Runner

El runner solo hace conexiones salientes a la API. No abre puertos.

```bash
cargo build --release

CONTROL_URL=https://api.example.com \
RUNNER_TOKEN=<token> \
RUNNER_ID=laptop-1 \
RUNNER_MAX_JOBS=1 \
INFERENCE_PROVIDERS=https://provider-a/v1/chat/completions,https://provider-b/v1/chat/completions \
INFERENCE_MODEL=<model> \
INFERENCE_API_KEY=<key> \
HACKINFRA_WORK=/tmp/hackinfra-work \
HACKINFRA_EVIDENCE=/tmp/hackinfra-evidence \
./target/release/hackinfra runner
```

Variables:

| Variable | Descripción |
|---|---|
| `CONTROL_URL` | URL de la API |
| `RUNNER_TOKEN` | Token del runner |
| `RUNNER_ID` | Identificador del runner |
| `RUNNER_MAX_JOBS` | Capacidad local |
| `RUNNER_HEARTBEAT_MS` | Intervalo de heartbeat |
| `RUNNER_POLL_MS` | Intervalo de polling de leases |
| `INFERENCE_PROVIDERS` | URLs de proveedores |
| `INFERENCE_MODEL` | Modelo |
| `INFERENCE_API_KEY` | Clave de proveedor |
| `HACKINFRA_WORK` | Directorio de trabajo de las VMs |
| `HACKINFRA_EVIDENCE` | Directorio local de evidencia |
| `HACKINFRA_CGROUP` | Raíz de cgroups v2 |
| `FC_BIN`, `FC_KERNEL`, `FC_ROOTFS` | Artefactos alternativos |

## Comandos del invitado

El init expone por vsock:

- `ping`
- `egress <ip> <port>`
- `infer <prompt>`
- `task <job_id>`
- `scan <job_id> <host> <ports>`
- `poweroff`

`scan` prueba TCP/HTTP contra los puertos autorizados, busca el marcador `HACKINFRA_VULN` y
escribe `findings.json`, `report.json` y `scan.log` en `/evidence`.

`task` genera el parche y la validación del slice.

## Seguridad

- Firecracker corre con `pivot_root` en un mount namespace propio.
- Solo ve el binario, kernel/rootfs read-only, disco de evidencia y dispositivos mínimos.
- Cada VM tiene su network namespace y una allowlist `nftables`.
- Internet y metadata service quedan bloqueados.
- `no_new_privs` y rlimits.
- Cgroups v2 best-effort.
- El runner no accede a Postgres ni al bucket.

## Tests

```bash
cargo test --release
make run
```

Las pruebas de API, Postgres, servicios, findings y decisión están en el repositorio de la API.
