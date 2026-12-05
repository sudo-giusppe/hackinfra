# hackinfra

Plataforma white hat de análisis y remediación de vulnerabilidades. Este repositorio arranca con
el subsistema de microVMs aisladas.

## Estado

- [x] **M0**: spike Firecracker + vsock + TAP. Arranque < 2 s, control por vsock y egreso
      bloqueado salvo el objetivo autorizado.
- [x] **M1**: API REST, máquina de estados del ciclo de vida, create/cancel/destroy idempotentes y
      cola de capacidad.
- [ ] M2: allowlist de red por VM y proxy de inferencia.
- [ ] M3: imagen reproducible, agente de control y evidencia.
- [ ] M4: `jailer`, límites, reaper y reconciliación.
- [ ] M5: integración con la plataforma y cuotas multi-tenant.

## Requisitos

- Linux x86_64 con `/dev/kvm` accesible.
- Namespaces de usuario sin privilegios habilitados (`unshare -Urn`).
- Rust, Docker, `iproute2`, `e2fsprogs`, `curl`, `jq` y Python 3.

## Uso

```bash
make run        # spike M0 aislado
make test-m1    # servidor + ciclo de vida completo
```

`make run` descarga Firecracker 1.18 y el kernel 6.1.188 en `.artifacts/`, compila un `init`
estático en Alpine, arma el rootfs ext4 y ejecuta el spike dentro de `unshare -Urn` para obtener
`CAP_NET_ADMIN` sin root.

Salida esperada de M0:

```
PASS microvm spike
  boot: 0.848s
  vsock ping: pong
  target 172.16.0.1:8080: open
  internet 1.1.1.1:443: blocked:Network unreachable
```

Salida esperada de M1:

```
PASS M1 lifecycle
  states: REQUESTED -> VALIDATED -> SCHEDULED -> PROVISIONING -> RUNNING -> COLLECTING -> DESTROYED
  boot_ms: 829
  target_reply: open
  egress_blocked: true
```

## API

Servidor:

```bash
unshare -Urn --map-root-user env BIND=127.0.0.1:8080 \
  target/release/hackinfra serve
```

| Método | Ruta | Descripción |
|---|---|---|
| `GET` | `/v1/healthz` | Estado del servicio |
| `POST` | `/v1/investigations` | Crea una investigación |
| `GET` | `/v1/investigations` | Lista investigaciones |
| `GET` | `/v1/investigations/{id}` | Estado y eventos de una investigación |
| `POST` | `/v1/investigations/{id}/cancel` | Solicita cancelación |
| `DELETE` | `/v1/investigations/{id}` | Destruye la investigación |

Crear:

```bash
curl -s -X POST http://127.0.0.1:8080/v1/investigations \
  -H 'content-type: application/json' \
  -d '{
    "investigation_id": "inv-demo-1",
    "tenant_id": "acme",
    "target": {
      "host": "203.0.113.10",
      "ports": [443, 8443],
      "criticality": "high",
      "authorization_ref": "authz-1"
    },
    "budget": {"max_tokens": 5000000, "deadline_seconds": 86400}
  }'
```

Estados: `REQUESTED -> VALIDATED -> SCHEDULED -> PROVISIONING -> RUNNING -> COLLECTING ->
DESTROYED`, con salidas a `FAILED` o `CANCELLED`.

Idempotencia:

- Repetir un `POST` con el mismo `investigation_id` devuelve `200` y el trabajo existente, sin
  crear otra VM.
- `cancel` y `DELETE` sobre un trabajo ya terminal devuelven `200` sin efectos.

## Límites de M1

- Estado en memoria: no sobrevive reinicios.
- Una VM concurrente por defecto (`MAX_CONCURRENT`).
- Solo se prueba el primer puerto del objetivo.
- Sin artefactos ni proxy de inferencia: eso llega en M2 y M3.
- Aislamiento estructural: network namespace sin uplink. Sin `jailer` todavía.

## Estructura

```
src/main.rs        CLI: serve | spike
src/api.rs         rutas HTTP y estado compartido
src/job.rs         máquina de estados y contrato de trabajos
src/worker.rs      ejecución de una investigación
src/vm.rs          ciclo de vida Firecracker, TAP y vsock
guest/init.c       init estático del invitado y servidor vsock
scripts/           artefactos, rootfs y pruebas
```

El plan completo está en `/home/giuseppe/.opencode/plan/microvm-system.adoc`.
