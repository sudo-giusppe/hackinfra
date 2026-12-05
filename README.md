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
make test-m2    # allowlist de red + proxy de inferencia
```

`make run` descarga Firecracker 1.18 y el kernel 6.1.188 en `.artifacts/`, compila un `init`
estático en Alpine, arma el rootfs ext4 y ejecuta el spike dentro de `unshare -Urn` para obtener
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

## Límites actuales

- Estado en memoria: no sobrevive reinicios.
- Una VM concurrente por defecto (`MAX_CONCURRENT`).
- El presupuesto de tokens es duro para iniciar llamadas, pero un proveedor puede devolver más
  tokens de los pedidos; el exceso queda registrado.
- Sin artefactos ni evidencia persistente: eso llega en M3.
- Aislamiento estructural con network namespace y `nftables`; sin `jailer` todavía.

## Estructura

```
src/main.rs        CLI: serve | spike
src/api.rs         rutas HTTP y estado compartido
src/job.rs         máquina de estados y contrato de trabajos
src/worker.rs      ejecución de una investigación
src/inference.rs   proxy de inferencia, failover y presupuesto
src/vm.rs          ciclo de vida Firecracker, TAP, veth, nftables y vsock
guest/init.c       init estático del invitado y servidor vsock
scripts/           artefactos, rootfs y pruebas
```

El plan completo está en `/home/giuseppe/.opencode/plan/microvm-system.adoc`.
