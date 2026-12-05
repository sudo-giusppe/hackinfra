# hackinfra

Plataforma white hat de análisis y remediación de vulnerabilidades. Este repositorio arranca con
el subsistema de microVMs aisladas.

- Frontend Vecrcel
- Backend railway

## Estado

- [x] **M0**: spike Firecracker + vsock + TAP. Arranque < 2 s, control por vsock y egreso
      bloqueado salvo el objetivo autorizado.
- [x] **M1**: API REST, máquina de estados del ciclo de vida, create/cancel/destroy idempotentes y
      cola de capacidad.
- [x] **M2**: aislamiento de red por VM con allowlist explícita (nftables) y proxy de inferencia
      con contabilidad y presupuesto de tokens.
- [x] **M3**: rootfs reproducible, agente de control y colector de evidencia con manifiesto de
      hashes.
- [ ] M4: `jailer`, límites, reaper y reconciliación.
- [ ] M5: integración con la plataforma y cuotas multi-tenant.

## Requisitos

- Linux x86_64 con `/dev/kvm` accesible.
- Namespaces de usuario sin privilegios habilitados (`unshare -Urn`).
- Rust, `iproute2`, `e2fsprogs`, `curl`, `jq` y Python 3.
- Para la imagen de invitado: `gcc` estático en el host, o Docker con `USE_DOCKER=1`.

## Uso

```bash
make run        # spike M0 aislado
make test-m1    # servidor + ciclo de vida completo
make test-m2    # allowlist de red + proxy de inferencia
make test-m3    # rootfs reproducible + agente + evidencia
```

`make run` descarga Firecracker 1.18 y el kernel 6.1.188 en `.artifacts/`, compila un `init`
estático, arma el rootfs ext4 y ejecuta el spike dentro de `unshare -Urn` para obtener
`CAP_NET_ADMIN` sin root.

Salida esperada de M0:

```
PASS microvm spike
  boot: 0.804s
  vsock ping: pong
  target 10.200.255.1:8080: open
  internet 1.1.1.1:443: blocked:timeout
```

Salida esperada de M1:

```
PASS M1 lifecycle
  states: REQUESTED -> VALIDATED -> SCHEDULED -> PROVISIONING -> RUNNING -> COLLECTING -> DESTROYED
  boot_ms: 832
  target_reply: open
  egress_blocked: true
```

Salida esperada de M2:

```
PASS M2 allowlist + inference
  states: REQUESTED -> VALIDATED -> SCHEDULED -> PROVISIONING -> RUNNING -> COLLECTING -> DESTROYED
  target_ports: 9000,9001 (9 blocked)
  egress_blocked: true
  metadata_blocked: true
  inference_provider: provider-1
  inference_calls: 3
  tokens_used: 24
  budget_exhausted: true
```

Salida esperada de M3:

```
PASS M3 reproducible image + control agent + evidence
  rootfs_sha256: a69e15c49b48449b23e0f57b9afb4d5478827a3c16356774cf22ee3efbaec455
  task_reply: task-ok files=4 bytes=606
  artifacts: 4
  manifest: /tmp/opencode/hackinfra-m3-evidence/m3-evidence-1/manifest.json
  manifest_sha256: 015cd7cd60ef0094a4cafd18015c9daad6a6a8e88c3d9d76b67f546fc38ce3c0
  control_log_sha256: a2f508210fb501bfe06144684e2f273b495d2d7d6f193ecef8797dff8e6e1464
  tokens_used: 24
```

## Imagen reproducible

`scripts/build-rootfs.sh` genera el rootfs de forma determinista:

- compilador fijado (host o Alpine por digest con `USE_DOCKER=1`),
- `SOURCE_DATE_EPOCH` fijo y `E2FSPROGS_FAKE_TIME`,
- UUID y `hash_seed` de ext4 fijos,
- poblado con un script `debugfs` en orden explícito, no con el orden del filesystem anfitrión.

El manifiesto `.artifacts/rootfs.manifest.json` registra hashes SHA-256 del rootfs, `init`, kernel
y binario de Firecracker, además del compilador y los parámetros de ext4. `make test-m3` compila
dos veces y falla si el rootfs cambia.

## Agente y evidencia

El `init` del invitado expone comandos por vsock: `ping`, `egress`, `infer`, `task` y
`poweroff`. `task <id>` ejecuta una tarea simulada, monta el disco de evidencia y escribe
`report.json`, `patch.diff`, `verify.sh` y `transcript.log`; luego sincroniza y desmonta.

El host adjunta un disco virtio ext4 efímero por investigación. Al terminar, extrae los archivos
con `debugfs` (sin montar el disco en el host), calcula SHA-256 y escribe:

```
<HACKINFRA_EVIDENCE>/<investigation_id>/
  manifest.json       # target, política de red, tokens, hashes, reporte
  manifest.sha256     # hash del manifiesto
  control.log         # comandos vsock y respuestas, generado en el host
  artifacts/          # archivos extraídos del disco de evidencia
```

El manifiesto incluye el hash del rootfs usado, el hash del disco de evidencia, el hash del
`control.log` y el tamaño/hash de cada artefacto. La extracción ignora enlaces, dispositivos y
nombres que puedan escapar del directorio; está limitada a 256 archivos y 64 MiB.

## Red por VM

Cada VM recibe su propio network namespace y un par `veth`/`vpeer` hacia el namespace del
servidor. El namespace de la VM solo tiene `lo`, el TAP y la ruta por defecto; no hay uplink. Una
tabla `nftables` con política `drop` permite únicamente:

- tráfico de retorno (`ct state established,related`),
- conexiones desde el TAP hacia el host autorizado en los puertos declarados,
- loopback dentro del namespace.

Egreso a internet, al metadata service (`169.254.169.254`) y a cualquier puerto no declarado queda
bloqueado. El agente del invitado verifica esos invariantes en cada trabajo y el trabajo falla si
alguno se rompe.

## Proxy de inferencia

El invitado no tiene credenciales ni salida a internet. Pide inferencia por vsock al puerto 5000;
Firecracker la entrega al proxy del host en `<vsock.sock>_5000`. El proxy:

- mantiene las claves de los proveedores solo en el host,
- prueba proveedores en orden hasta que uno responda,
- descuenta tokens reales (`usage.total_tokens`) de un presupuesto por investigación,
- rechaza nuevas llamadas con `budget_exhausted` cuando el presupuesto llega a cero.

Configuración por variables de entorno:

| Variable | Descripción |
|---|---|
| `INFERENCE_PROVIDERS` | URLs separadas por coma, compatibles con `/chat/completions` |
| `INFERENCE_MODEL` | Modelo enviado al proveedor |
| `INFERENCE_API_KEY` | Clave Bearer opcional |
| `MAX_CONCURRENT` | VMs concurrentes (por defecto `1`) |
| `BIND` | Dirección de la API (por defecto `127.0.0.1:8080`) |
| `HACKINFRA_WORK` | Directorio de trabajo de las VMs |
| `HACKINFRA_EVIDENCE` | Directorio de evidencia (por defecto `.artifacts/evidence`) |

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
| `GET` | `/v1/investigations/{id}/evidence` | Manifiesto de evidencia (bytes exactos) |
| `GET` | `/v1/investigations/{id}/evidence/{artifact}` | Artefacto con cabecera `x-evidence-sha256` |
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

## Límites actuales

- Estado en memoria: no sobrevive reinicios.
- Una VM concurrente por defecto (`MAX_CONCURRENT`).
- El presupuesto de tokens es duro para iniciar llamadas, pero un proveedor puede devolver más
  tokens de los pedidos; el exceso queda registrado.
- El artefacto de evidencia se guarda en filesystem local; el object store llega en M5.
- La tarea del agente es simulada; el motor real de análisis no forma parte de este repositorio.
- Aislamiento estructural con network namespace y `nftables`; sin `jailer` todavía.

## Estructura

```
src/main.rs        CLI: serve | spike
src/api.rs         rutas HTTP y estado compartido
src/job.rs         máquina de estados y contrato de trabajos
src/worker.rs      ejecución de una investigación
src/evidence.rs    disco de evidencia, extracción y manifiesto de hashes
src/inference.rs   proxy de inferencia, failover y presupuesto
src/vm.rs          ciclo de vida Firecracker, TAP, veth, nftables y vsock
guest/init.c       init estático del invitado y servidor vsock
scripts/           artefactos, rootfs reproducible y pruebas
```

El plan completo está en `/home/giuseppe/.opencode/plan/microvm-system.adoc`.
