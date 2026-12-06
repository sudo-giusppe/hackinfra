# Esquema de base de datos (Postgres en Railway)

Migración: [`migrations/20261205000000_init.sql`](../migrations/20261205000000_init.sql)
(formato `sqlx migrate`, 35 tablas). Imágenes: [`schema.png`](schema.png) (vista general) y
`schema-1-org.png`, `schema-2-servicios.png`, `schema-3-motor.png`, `schema-4-hallazgos.png`
(detalle por dominio).

Basado en `message2.txt` (endpoints v2). Supone implementados todos los puntos marcados
[FALTA] o [PARCIAL]: pausa/reanudación (2.1), progreso en el heartbeat (2.2/2.3), jobs de
escaneo (2.4), reporte completo (2.5), red detallada (2.6), cambios de proveedor (2.7),
secretos (2.8), PR al aprobar (2.9, opción a), estado de proveedores (2.10) y códigos de
fallo (2.12). El hub entre agentes (2.11) queda fuera.

## Arquitectura que refleja

```
Frontend --/api/v1--> Backend (Railway, Postgres) <--/internal/v1 (saliente)-- Runner (laptop)
                              |                                                   |
                              +--> Bucket (evidencia, URLs firmadas) <------------+
```

El runner pide trabajo: `register` crea un `runners`, `heartbeat` actualiza
`runners.last_heartbeat_at`, reporta progreso en `microvms` y recoge `lease_commands`;
`leases` entrega un `jobs`; `state`, `complete` y `fail` cierran el lease y escriben el
resultado, `usage_records` y `artifacts`.

## Vista general

```mermaid
erDiagram
    companies ||--o{ users : ""
    companies ||--|| company_settings : ""
    companies ||--o{ criticality_budgets : ""
    companies ||--o{ subscriptions : ""
    plans ||--o{ subscriptions : ""
    companies ||--o{ token_purchases : ""
    token_packs ||--o{ token_purchases : ""
    users ||--o{ sessions : ""
    companies ||--o{ integrations : ""
    integrations ||--o{ repositories : ""
    companies ||--o{ services : ""
    repositories |o--o{ services : ""
    companies ||--o{ secrets : ""
    secrets ||--o{ secret_services : ""
    services ||--o{ secret_services : ""
    services ||--o{ jobs : ""
    jobs ||--o{ job_events : ""
    jobs ||--o{ job_secret_refs : ""
    secrets ||--o{ job_secret_refs : ""
    jobs ||--o{ leases : ""
    runners ||--o{ leases : ""
    leases ||--o{ lease_commands : ""
    leases ||--|| microvms : ""
    microvms ||--o{ egress_blocked_attempts : ""
    microvms ||--o{ provider_switches : ""
    inference_providers ||--o{ provider_switches : ""
    secrets ||--o{ secret_uses : ""
    leases |o--o{ secret_uses : ""
    jobs |o--o{ findings : "scan descubre"
    findings ||--o{ jobs : "se investiga"
    services ||--o{ findings : ""
    vulnerability_corpus |o--o{ findings : ""
    jobs ||--o{ artifacts : ""
    findings ||--o| decisions : ""
    users ||--o{ decisions : ""
    findings ||--o| pull_requests : ""
    repositories ||--o{ pull_requests : ""
    jobs ||--o{ usage_records : ""
    companies ||--o{ usage_alerts : ""
    companies ||--o{ audit_log : ""
    companies |o--o{ sales_contacts : ""
    companies |o--o{ webhook_deliveries : ""
```

## 1. Organización, plan y facturación

Endpoints: `/auth/*`, `/me`, `/org`, `/org/members`, `/settings`, `/plans`, `/subscription`,
`/token-packs`, `/token-purchases`, `/sales/contact`, `/webhooks/billing`.

```mermaid
erDiagram
    companies ||--o{ users : "tiene"
    users ||--o{ sessions : "inicia"
    companies ||--|| company_settings : "configura"
    companies ||--o{ criticality_budgets : "topes por criticidad"
    companies ||--o{ subscriptions : "contrata"
    plans ||--o{ subscriptions : "define"
    companies ||--o{ token_purchases : "compra"
    token_packs ||--o{ token_purchases : "se vende en"
    users |o--o{ token_purchases : "paga"
    companies |o--o{ sales_contacts : "pide contacto"

    companies {
        uuid id PK
        text slug UK "tenant_id"
        text name
        text environment
    }
    users {
        uuid id PK
        uuid company_id FK
        text email
        text role "owner|admin|approver|viewer"
        text status "invited|active|disabled"
        text password_hash
    }
    sessions {
        uuid id PK
        uuid user_id FK
        text token_hash UK
        timestamptz expires_at
        timestamptz revoked_at
    }
    company_settings {
        uuid company_id PK,FK
        int_array alert_thresholds "50,80,100"
        text quota_exhausted_policy
        int max_concurrent_vms
    }
    criticality_budgets {
        uuid company_id PK,FK
        text criticality PK
        bigint initial_scan_max_tokens
        bigint change_scan_max_tokens
        bigint investigation_max_tokens
        int deadline_seconds
        int approval_sla_hours
    }
    plans {
        text id PK
        bigint monthly_tokens
        int max_services
        int max_concurrent_vms
        int price_cents
    }
    subscriptions {
        uuid id PK
        uuid company_id FK
        text plan_id FK
        text status
        timestamptz current_period_start
        timestamptz current_period_end
    }
    token_packs {
        text id PK
        bigint tokens
        int price_cents
    }
    token_purchases {
        uuid id PK
        uuid company_id FK
        text pack_id FK
        uuid user_id FK
        text idempotency_key UK
        text status
    }
    sales_contacts {
        uuid id PK
        uuid company_id FK
        text email
        text message
    }
```

## 2. Servicios, integraciones y secretos

Endpoints: `/services/*`, `/integrations*`, `/webhooks/github|gitlab`, `/secrets/*`,
`POST /internal/v1/leases/{lease_id}/secrets/resolve`.

```mermaid
erDiagram
    companies ||--o{ integrations : "conecta"
    integrations ||--o{ repositories : "autoriza"
    companies ||--o{ services : "registra"
    repositories |o--o{ services : "código de"
    companies ||--o{ secrets : "guarda"
    secrets ||--o{ secret_services : "permitido en"
    services ||--o{ secret_services : "acepta"
    secrets ||--o{ secret_uses : "se usa"
    leases |o--o{ secret_uses : "pide"
    companies |o--o{ webhook_deliveries : "recibe"

    integrations {
        uuid id PK
        uuid company_id FK
        text provider "github|gitlab"
        text installation_id
        text status
    }
    repositories {
        uuid id PK
        uuid integration_id FK
        text external_id
        text full_name
        text default_branch
    }
    services {
        uuid id PK
        uuid company_id FK
        uuid repository_id FK
        text host
        int_array ports
        text criticality
        text_array branches
        boolean auto_scan
        text verification_method "dns_txt|well_known"
        timestamptz verified_at
        text status
        timestamptz deleted_at
    }
    secrets {
        uuid id PK
        uuid company_id FK
        text name "ref"
        text kind
        bytea value_ciphertext
        text hint
        timestamptz expires_at
    }
    secret_services {
        uuid secret_id PK,FK
        uuid service_id PK,FK
    }
    secret_uses {
        bigint id PK
        uuid secret_id FK
        uuid lease_id FK
        text target_host
        text outcome "granted|denied"
    }
    leases {
        uuid id PK
    }
    webhook_deliveries {
        bigint id PK
        text source "github|gitlab|billing"
        text delivery_id UK
        text event
        text job_id FK
        text status
    }
```

## 3. Motor: runners, jobs, leases y microVMs

Endpoints: `/internal/v1/*`, `/engine/status`, `/queue`, `/microvms/*`, `/providers`.

```mermaid
erDiagram
    services ||--o{ jobs : "genera"
    jobs ||--o{ job_events : "historial"
    jobs ||--o{ job_secret_refs : "usa"
    secrets ||--o{ job_secret_refs : "referido"
    jobs ||--o{ leases : "se entrega en"
    runners ||--o{ leases : "toma"
    leases ||--o{ lease_commands : "cancel/pause/resume"
    leases ||--|| microvms : "ejecuta"
    microvms ||--o{ egress_blocked_attempts : "bloquea"
    microvms ||--o{ provider_switches : "cambia"
    inference_providers ||--o{ provider_switches : "a/desde"
    inference_providers |o--o{ microvms : "proveedor actual"

    jobs {
        text id PK "inv-32hex"
        uuid company_id FK
        uuid service_id FK
        text kind "scan|investigation"
        text scan_trigger "initial|change|manual"
        text scan_ref
        uuid finding_id FK
        text criticality
        bigint max_tokens
        int deadline_seconds
        text state "QUEUED..COMPLETED"
        text stage "exploiting|patching|validating"
        text queue_reason
        bigint tokens_used
        text failure_code
        jsonb result
    }
    job_events {
        bigint id PK
        text job_id FK
        text state
        text stage
        text detail
    }
    job_secret_refs {
        text job_id PK,FK
        uuid secret_id PK,FK
    }
    secrets {
        uuid id PK
    }
    services {
        uuid id PK
    }
    runners {
        uuid id PK "runner_id"
        text name
        text token_hash UK
        int max_jobs
        timestamptz last_heartbeat_at
    }
    leases {
        uuid id PK "lease_id"
        text job_id FK
        uuid runner_id FK
        int epoch
        text status
        timestamptz expires_at
    }
    lease_commands {
        bigint id PK
        uuid lease_id FK
        text command
        uuid requested_by FK
        timestamptz delivered_at
    }
    microvms {
        uuid id PK
        uuid lease_id FK,UK
        text job_id FK
        uuid runner_id FK
        text state "..PAUSED.."
        text stage
        bigint tokens_used
        text inference_provider_id FK
        int vcpus
        int mem_mib
        text_array egress_allowed
        boolean egress_blocked
    }
    egress_blocked_attempts {
        uuid microvm_id PK,FK
        text target PK
        int count
    }
    provider_switches {
        bigint id PK
        uuid microvm_id FK
        text from_provider_id FK
        text to_provider_id FK
        text reason
    }
    inference_providers {
        text id PK
        text status "operational|degraded|down"
        text status_reason
    }
```

## 4. Hallazgos, evidencia, aprobación, consumo y auditoría

Endpoints: `/findings/*`, `/dashboard/*`, `/usage/*`, `/scans`, `/search`.

```mermaid
erDiagram
    services ||--o{ findings : "tiene"
    jobs |o--o{ findings : "scan descubre"
    findings ||--o{ jobs : "investigación"
    vulnerability_corpus |o--o{ findings : "clasifica"
    jobs ||--o{ artifacts : "evidencia"
    findings ||--o| decisions : "approve/reject"
    users ||--o{ decisions : "decide"
    findings ||--o| pull_requests : "PR con patch.diff"
    repositories ||--o{ pull_requests : "recibe"
    jobs ||--o{ usage_records : "consume"
    companies ||--o{ usage_alerts : "50/80/100%"
    companies ||--o{ audit_log : "registra"

    findings {
        uuid id PK
        uuid service_id FK
        text scan_job_id FK
        text corpus_id FK
        text mode "known_vulnerability|discovery"
        text title
        text severity
        text cve
        text cwe
        int port
        text file_path
        text impact
        text fix_note
        jsonb validation
        text status
        timestamptz due_at
        text fingerprint UK
    }
    vulnerability_corpus {
        text id PK
        text title
        text severity
    }
    artifacts {
        uuid id PK
        text job_id FK
        text name
        text kind "manifest|control_log|patch.."
        text sha256
        text storage_key
    }
    decisions {
        uuid id PK
        uuid finding_id FK,UK
        text job_id FK
        uuid user_id FK
        text decision
        text reason "obligatorio si rejected"
        text evidence_manifest_sha256
    }
    pull_requests {
        uuid id PK
        uuid finding_id FK,UK
        uuid repository_id FK
        int number
        text url
        text state
    }
    usage_records {
        bigint id PK
        uuid company_id FK
        text job_id FK
        uuid lease_id FK
        uuid service_id FK
        text scan_trigger
        text source "heartbeat|complete"
        bigint tokens
    }
    usage_alerts {
        uuid company_id PK,FK
        date period_start PK
        int threshold PK
    }
    audit_log {
        bigint id PK
        uuid company_id FK
        uuid user_id FK
        text action
        text entity_type
        text entity_id
    }
```

## De endpoint a tabla

| Endpoint | Tablas |
|---|---|
| `POST /auth/login`, `/auth/logout`, `GET /me` | `users`, `sessions` |
| `/org`, `/org/members*` | `companies`, `users` (+ `audit_log`) |
| `GET /search?q=` | `services`, `findings`, `microvms` |
| `GET /engine/status` | `runners` (conectado si heartbeat < 15 s, `max_jobs`) |
| `/dashboard/*` | `findings`, `jobs`, `services.criticality` |
| `/services*`, `/services/:id/verify` | `services`, `repositories` |
| `POST /services/:id/scans`, `GET /services/:id/scans`, `GET /scans` | `jobs` con `kind = 'scan'` |
| `POST /services/estimate` | `criticality_budgets.initial_scan_max_tokens` |
| `/integrations*`, callbacks | `integrations`, `repositories` |
| `GET /findings`, `/findings/:id` | `findings` (+ `jobs` de investigación) |
| `/findings/:id/audit-log`, `/artifacts*` | `artifacts` (`control_log`, `manifest`; URL firmada desde `storage_key`) |
| `/findings/:id/approve`, `/reject` | `decisions`, `pull_requests`, `audit_log` |
| `GET /microvms`, `/microvms/:id`, `/log` | `microvms`, `leases`, `egress_blocked_attempts`, `provider_switches` |
| `POST /microvms/:id/pause`, `/resume`, `/stop` | `lease_commands` (sale en el siguiente heartbeat) |
| `GET /queue` | `jobs` con `state = 'QUEUED'` y `queue_reason` |
| `/usage/current`, `/usage/daily` | `usage_records`, `subscriptions`, `plans`, `token_purchases` |
| `GET /providers` | `inference_providers` |
| `/token-packs`, `/token-purchases` | `token_packs`, `token_purchases` |
| `/secrets*`, `/secrets/:name/uses` | `secrets`, `secret_services`, `secret_uses` |
| `/plans`, `/subscription*`, `/sales/contact` | `plans`, `subscriptions`, `sales_contacts` |
| `GET/PUT /settings` | `company_settings`, `criticality_budgets` |
| `/webhooks/*` | `webhook_deliveries` (crea `jobs` de scan en un push) |
| `/internal/v1/register`, `heartbeat` | `runners`, `microvms`, `lease_commands`, `usage_records` |
| `/internal/v1/leases`, `state`, `complete`, `fail` | `leases`, `jobs`, `job_events`, `microvms`, `artifacts`, `usage_records` |

Los eventos de socket.io (sección 4 del documento) no necesitan tablas propias: se emiten al
escribir en `runners`, `microvms`, `jobs`, `findings`, `usage_records` e
`inference_providers`. `usage_alerts` evita repetir `usage.threshold_reached` en el mismo
período.

## Decisiones de diseño

- **Servicio en vez de asset.** El frontend trata servidor + repo como una sola cosa:
  `services` guarda host, puertos, criticidad, ramas, `auto_scan` y la verificación de
  propiedad. Ningún job se crea si `verified_at` es `NULL` (regla del backend).
- **Un solo `jobs` para escaneos e investigaciones** (`kind`). Así `/queue`, leases,
  consumo y cuotas funcionan igual para ambos. Un scan descubre `findings`; cada finding
  crea un job de investigación.
- **Job, lease y microVM separados.** El job es el trabajo; el lease es una entrega a un
  runner (con `epoch`; un reintento con epoch viejo se rechaza); la microVM es lo que el
  frontend muestra y pausa. Si la laptop se apaga, el lease vence y el job vuelve a la cola
  con un lease nuevo.
- **Comandos en cola.** Pausar, reanudar y detener escriben en `lease_commands`; el
  heartbeat los entrega y marca `delivered_at`.
- **Consumo como asientos.** `usage_records` suma deltas del heartbeat y un ajuste final de
  `/complete`, único por lease, para no contar dos veces. De ahí salen la cuota mensual, el
  gráfico diario y los desgloses por servicio y tipo de escaneo.
- **Topes por criticidad** en `criticality_budgets`, con CHECK para
  investigación <= cambio <= inicial. La regla entre niveles (más crítico, igual o más
  presupuesto) se valida en el backend.
- **Secretos cifrados** (`value_ciphertext`) con una pista enmascarada para la API; cada
  intento de resolución queda en `secret_uses`, incluidos los denegados.
- **Decisión única por hallazgo**, ligada al hash del manifiesto; rechazar exige `reason`.
  Al aprobar, el backend abre el PR (2.9 opción a) y lo guarda en `pull_requests`.
- **Idempotencia** con `UNIQUE`: `token_purchases (company_id, idempotency_key)`,
  `webhook_deliveries (source, delivery_id)`, `decisions.finding_id`, `leases (job_id, epoch)`.

## Aplicar (cuando el equipo lo decida)

```bash
cargo install sqlx-cli --no-default-features --features postgres
DATABASE_URL="<url de Railway>" sqlx migrate run
```

O sin sqlx: `psql "$DATABASE_URL" -f migrations/20261205000000_init.sql`.
