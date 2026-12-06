-- hackinfra: esquema de la plataforma (Postgres 13+, Railway)
-- Formato compatible con `sqlx migrate` (carpeta migrations/ en la raíz del crate).
-- Cubre la API pública (/api/v1), la API de runners (/internal/v1), los webhooks y el
-- tiempo real descritos en message2.txt, asumiendo implementados los puntos [FALTA]/[PARCIAL].
-- Convenciones:
--   * PK uuid con gen_random_uuid(); jobs.id es texto ("inv-<32 hex>", lo genera hackinfra).
--   * Enums como text + CHECK (agregar un valor es un ALTER simple).
--   * Tiempos en timestamptz. Borrado lógico (deleted_at) solo donde la API borra algo
--     que tiene historial asociado (servicios, secretos).

BEGIN;

-- ===========================================================================
-- 1. Organización, usuarios y sesión
--    /auth/*, /me, /org, /org/members, /settings
-- ===========================================================================

CREATE TABLE companies (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    slug         text NOT NULL UNIQUE,                 -- = tenant_id del job y sala "org:{tenant_id}"
    name         text NOT NULL,
    environment  text NOT NULL DEFAULT 'production'
                 CHECK (environment IN ('production', 'staging', 'demo')),
    created_at   timestamptz NOT NULL DEFAULT now(),
    updated_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE users (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id     uuid NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    email          text NOT NULL,
    name           text,
    role           text NOT NULL DEFAULT 'viewer'
                   CHECK (role IN ('owner', 'admin', 'approver', 'viewer')),  -- approver+ puede aprobar
    status         text NOT NULL DEFAULT 'invited' CHECK (status IN ('invited', 'active', 'disabled')),
    password_hash  text,                                -- NULL mientras la invitación no se acepta
    invited_by     uuid REFERENCES users(id) ON DELETE SET NULL,
    last_login_at  timestamptz,
    created_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (company_id, email)
);

CREATE TABLE sessions (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash   text NOT NULL UNIQUE,                  -- SHA-256 del token de sesión
    user_agent   text,
    ip           inet,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    revoked_at   timestamptz                            -- POST /auth/logout
);

-- Topes y alertas (GET/PUT /settings). Uno por empresa.
CREATE TABLE company_settings (
    company_id               uuid PRIMARY KEY REFERENCES companies(id) ON DELETE CASCADE,
    alert_thresholds         integer[] NOT NULL DEFAULT '{50,80,100}',   -- usage.threshold_reached
    quota_exhausted_policy   text NOT NULL DEFAULT 'critical_only'
                             CHECK (quota_exhausted_policy IN ('critical_only', 'pause_all', 'allow_overage')),
    max_concurrent_vms       integer CHECK (max_concurrent_vms > 0),
    updated_by               uuid REFERENCES users(id) ON DELETE SET NULL,
    updated_at               timestamptz NOT NULL DEFAULT now()
);

-- Presupuesto por criticidad. Regla de fila: investigación <= cambio <= inicial.
-- Regla entre filas (más crítico => igual o más presupuesto) se valida en el backend.
CREATE TABLE criticality_budgets (
    company_id                uuid NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    criticality               text NOT NULL CHECK (criticality IN ('critical', 'high', 'medium', 'low')),
    initial_scan_max_tokens   bigint  NOT NULL CHECK (initial_scan_max_tokens > 0),
    change_scan_max_tokens    bigint  NOT NULL CHECK (change_scan_max_tokens > 0),
    investigation_max_tokens  bigint  NOT NULL CHECK (investigation_max_tokens > 0),
    deadline_seconds          integer NOT NULL CHECK (deadline_seconds > 0),
    approval_sla_hours        integer NOT NULL CHECK (approval_sla_hours > 0),  -- plazo para notificar/urgencia
    PRIMARY KEY (company_id, criticality),
    CHECK (change_scan_max_tokens <= initial_scan_max_tokens),
    CHECK (investigation_max_tokens <= change_scan_max_tokens)
);

-- ===========================================================================
-- 2. Plan, suscripción y compras de tokens
--    /plans, /subscription, /token-packs, /token-purchases, /sales/contact, /webhooks/billing
-- ===========================================================================

CREATE TABLE plans (
    id                  text PRIMARY KEY,                 -- 'starter', 'pro', 'enterprise'
    name                text NOT NULL,
    monthly_tokens      bigint NOT NULL CHECK (monthly_tokens >= 0),
    max_services        integer,
    max_concurrent_vms  integer,
    price_cents         integer,                          -- NULL = a cotizar (Enterprise)
    currency            text NOT NULL DEFAULT 'USD',
    features            jsonb NOT NULL DEFAULT '{}',
    active              boolean NOT NULL DEFAULT true
);

CREATE TABLE subscriptions (
    id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id            uuid NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    plan_id               text NOT NULL REFERENCES plans(id),
    status                text NOT NULL DEFAULT 'active'
                          CHECK (status IN ('trialing', 'active', 'past_due', 'cancelled')),
    current_period_start  timestamptz NOT NULL,
    current_period_end    timestamptz NOT NULL,
    external_id           text UNIQUE,                    -- id en el proveedor de pagos
    created_at            timestamptz NOT NULL DEFAULT now(),
    cancelled_at          timestamptz
);
CREATE UNIQUE INDEX subscriptions_one_live ON subscriptions (company_id)
    WHERE status IN ('trialing', 'active', 'past_due');

CREATE TABLE token_packs (
    id           text PRIMARY KEY,
    name         text NOT NULL,
    tokens       bigint NOT NULL CHECK (tokens > 0),
    price_cents  integer NOT NULL CHECK (price_cents >= 0),
    currency     text NOT NULL DEFAULT 'USD',
    active       boolean NOT NULL DEFAULT true
);

CREATE TABLE token_purchases (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id           uuid NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    pack_id              text NOT NULL REFERENCES token_packs(id),
    user_id              uuid REFERENCES users(id) ON DELETE SET NULL,
    idempotency_key      text NOT NULL,
    tokens               bigint NOT NULL,                 -- copia del pack al comprar
    price_cents          integer NOT NULL,
    currency             text NOT NULL,
    status               text NOT NULL DEFAULT 'pending'
                         CHECK (status IN ('pending', 'paid', 'failed', 'refunded')),
    external_payment_id  text UNIQUE,
    created_at           timestamptz NOT NULL DEFAULT now(),
    paid_at              timestamptz,
    UNIQUE (company_id, idempotency_key)
);

CREATE TABLE sales_contacts (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id  uuid REFERENCES companies(id) ON DELETE SET NULL,
    user_id     uuid REFERENCES users(id) ON DELETE SET NULL,
    name        text NOT NULL,
    email       text NOT NULL,
    message     text,
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- ===========================================================================
-- 3. Integraciones, repositorios y servicios
--    /integrations, /integrations/repos, /integrations/*/callback, /services/*
-- ===========================================================================

CREATE TABLE integrations (
    id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id       uuid NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    provider         text NOT NULL CHECK (provider IN ('github', 'gitlab')),
    installation_id  text NOT NULL,                      -- GitHub App installation / GitLab group
    account_login    text NOT NULL,
    status           text NOT NULL DEFAULT 'connected'
                     CHECK (status IN ('connected', 'error', 'revoked')),
    connected_by     uuid REFERENCES users(id) ON DELETE SET NULL,
    connected_at     timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider, installation_id)
);

CREATE TABLE repositories (
    id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id      uuid NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    integration_id  uuid NOT NULL REFERENCES integrations(id) ON DELETE CASCADE,
    external_id     text NOT NULL,                       -- id del repo en GitHub/GitLab
    full_name       text NOT NULL,                       -- owner/name
    default_branch  text NOT NULL DEFAULT 'main',
    private         boolean NOT NULL DEFAULT true,
    url             text,
    UNIQUE (integration_id, external_id)
);

-- Servicio = servidor expuesto + repositorio.
CREATE TABLE services (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id           uuid NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    repository_id        uuid REFERENCES repositories(id) ON DELETE SET NULL,
    name                 text NOT NULL,
    host                 text NOT NULL,                  -- dominio o IP
    ports                integer[] NOT NULL DEFAULT '{}',
    criticality          text NOT NULL DEFAULT 'medium'
                         CHECK (criticality IN ('critical', 'high', 'medium', 'low')),
    branches             text[] NOT NULL DEFAULT '{main}', -- ramas que disparan escaneo de cambio
    auto_scan            boolean NOT NULL DEFAULT true,
    verification_method  text NOT NULL DEFAULT 'dns_txt'
                         CHECK (verification_method IN ('dns_txt', 'well_known')),
    verification_token   text NOT NULL,                  -- valor esperado en TXT o .well-known/hackinfra.txt
    verified_at          timestamptz,                    -- sin esto no se crean jobs
    last_verification_error text,
    status               text NOT NULL DEFAULT 'pending_verification'
                         CHECK (status IN ('pending_verification', 'active', 'scanning', 'paused', 'error')),
    last_scan_at         timestamptz,
    created_by           uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at           timestamptz NOT NULL DEFAULT now(),
    updated_at           timestamptz NOT NULL DEFAULT now(),
    deleted_at           timestamptz
);
CREATE UNIQUE INDEX services_host_live ON services (company_id, host) WHERE deleted_at IS NULL;

-- ===========================================================================
-- 4. Secretos para pruebas autenticadas (2.8)
--    /secrets/*, POST /internal/v1/leases/{lease_id}/secrets/resolve
-- ===========================================================================

CREATE TABLE secrets (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id        uuid NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    name              text NOT NULL,                     -- ref usada en job.secret_refs
    kind              text NOT NULL CHECK (kind IN ('password', 'ssh_key', 'token', 'other')),
    value_ciphertext  bytea NOT NULL,                    -- cifrado en la app (KMS / clave maestra)
    hint              text NOT NULL,                     -- pista enmascarada, p. ej. "••••7f2a"
    expires_at        timestamptz,
    rotated_at        timestamptz,
    created_by        uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at        timestamptz NOT NULL DEFAULT now(),
    deleted_at        timestamptz
);
CREATE UNIQUE INDEX secrets_name_live ON secrets (company_id, name) WHERE deleted_at IS NULL;

-- Servidores permitidos para cada secreto (PATCH /secrets/:name).
CREATE TABLE secret_services (
    secret_id   uuid NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    service_id  uuid NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    PRIMARY KEY (secret_id, service_id)
);

-- ===========================================================================
-- 5. Motor: runners, proveedores de inferencia, jobs, leases y microVMs
--    /internal/v1 (register, heartbeat, leases, state, complete, fail),
--    /engine/status, /queue, /microvms/*, /providers
-- ===========================================================================

CREATE TABLE runners (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),   -- runner_id
    name               text NOT NULL,
    token_hash         text NOT NULL UNIQUE,             -- credencial del runner (hash)
    max_jobs           integer NOT NULL CHECK (max_jobs > 0),
    version            text,
    host_info          jsonb NOT NULL DEFAULT '{}',
    registered_at      timestamptz NOT NULL DEFAULT now(),
    last_heartbeat_at  timestamptz                        -- conectado si < ~15 s
);

CREATE TABLE inference_providers (
    id               text PRIMARY KEY,                    -- 'provider-1'
    name             text NOT NULL,
    status           text NOT NULL DEFAULT 'operational'
                     CHECK (status IN ('operational', 'degraded', 'down')),
    status_reason    text,
    last_checked_at  timestamptz,
    last_changed_at  timestamptz
);

CREATE TABLE vulnerability_corpus (
    id           text PRIMARY KEY,                        -- finding.corpus_id
    title        text NOT NULL,
    category     text,
    cwe          text,
    cve          text,
    severity     text NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    description  text,
    created_at   timestamptz NOT NULL DEFAULT now()
);

-- Un job es un escaneo de servicio (kind = scan, descubre hallazgos) o la investigación
-- de un hallazgo (kind = investigation: exploit -> parche -> validación).
CREATE TABLE jobs (
    id                     text PRIMARY KEY,              -- "inv-<32 hex>"
    company_id             uuid NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    service_id             uuid NOT NULL REFERENCES services(id),
    kind                   text NOT NULL CHECK (kind IN ('scan', 'investigation')),
    -- scan (2.4)
    scan_trigger           text CHECK (scan_trigger IN ('initial', 'change', 'manual')),
    scan_repo              text,
    scan_ref               text,                          -- commit sha
    scan_branch            text,
    requested_by           uuid REFERENCES users(id) ON DELETE SET NULL,  -- "Escanear ahora"
    -- investigation
    finding_id             uuid,                          -- FK agregada tras crear findings
    -- snapshot del target al crear el job
    target_host            text NOT NULL,
    target_ports           integer[] NOT NULL,
    criticality            text NOT NULL CHECK (criticality IN ('critical', 'high', 'medium', 'low')),
    authorization_ref      text NOT NULL,
    -- presupuesto
    max_tokens             bigint  NOT NULL CHECK (max_tokens > 0),
    deadline_seconds       integer NOT NULL CHECK (deadline_seconds > 0),
    -- ciclo de vida
    state                  text NOT NULL DEFAULT 'QUEUED'
                           CHECK (state IN ('QUEUED', 'LEASED', 'PROVISIONING', 'RUNNING', 'PAUSED',
                                            'COLLECTING', 'COMPLETED', 'FAILED', 'CANCELLED')),
    stage                  text CHECK (stage IN ('exploiting', 'patching', 'validating')),  -- 2.2 / 2.3
    queue_reason           text CHECK (queue_reason IN ('no_capacity', 'quota_exhausted', 'no_runner')),
    attempts               integer NOT NULL DEFAULT 0,
    -- resultado (/complete o /fail)
    tokens_used            bigint  NOT NULL DEFAULT 0,
    inference_calls        integer NOT NULL DEFAULT 0,
    budget_exhausted       boolean NOT NULL DEFAULT false,
    inference_provider_id  text REFERENCES inference_providers(id),
    result                 jsonb,                         -- result completo tal como llega
    evidence_manifest_sha256 text,
    failure_code           text CHECK (failure_code IN ('timeout', 'budget_exhausted',
                                                        'target_unreachable', 'guest_error',
                                                        'lease_expired', 'other')),  -- 2.12
    error                  text,
    created_at             timestamptz NOT NULL DEFAULT now(),
    started_at             timestamptz,
    finished_at            timestamptz,
    updated_at             timestamptz NOT NULL DEFAULT now(),
    CHECK (kind <> 'scan' OR scan_trigger IS NOT NULL)
);

CREATE TABLE job_secret_refs (
    job_id     text NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    secret_id  uuid NOT NULL REFERENCES secrets(id),
    PRIMARY KEY (job_id, secret_id)
);

CREATE TABLE job_events (
    id       bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    job_id   text NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    state    text NOT NULL,
    stage    text,
    detail   text,
    at       timestamptz NOT NULL DEFAULT now()
);

-- Un lease entrega un job a un runner. epoch crece en cada reasignación:
-- llamadas con epoch viejo se rechazan (idempotencia de /complete).
CREATE TABLE leases (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),   -- lease_id
    job_id             text NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    runner_id          uuid NOT NULL REFERENCES runners(id),
    epoch              integer NOT NULL,
    status             text NOT NULL DEFAULT 'active'
                       CHECK (status IN ('active', 'completed', 'failed', 'expired', 'cancelled')),
    granted_at         timestamptz NOT NULL DEFAULT now(),
    expires_at         timestamptz NOT NULL,
    last_heartbeat_at  timestamptz,
    ended_at           timestamptz,
    UNIQUE (job_id, epoch)
);
CREATE UNIQUE INDEX leases_one_active ON leases (job_id) WHERE status = 'active';

-- Comandos pendientes que viajan en la respuesta del heartbeat (2.1).
CREATE TABLE lease_commands (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    lease_id      uuid NOT NULL REFERENCES leases(id) ON DELETE CASCADE,
    command       text NOT NULL CHECK (command IN ('cancel', 'pause', 'resume')),
    requested_by  uuid REFERENCES users(id) ON DELETE SET NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    delivered_at  timestamptz,
    acked_at      timestamptz
);

-- La microVM que ejecuta un lease: lo que muestran /microvms y /microvms/:id.
CREATE TABLE microvms (
    id                     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    lease_id               uuid NOT NULL UNIQUE REFERENCES leases(id) ON DELETE CASCADE,
    job_id                 text NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    runner_id              uuid NOT NULL REFERENCES runners(id),
    sandbox_id             text,                          -- result.sandbox.id
    state                  text NOT NULL DEFAULT 'PROVISIONING'
                           CHECK (state IN ('PROVISIONING', 'RUNNING', 'PAUSED', 'COLLECTING',
                                            'DESTROYED', 'FAILED')),
    stage                  text CHECK (stage IN ('exploiting', 'patching', 'validating')),
    -- progreso en vivo (heartbeat "active")
    tokens_used            bigint NOT NULL DEFAULT 0,
    inference_provider_id  text REFERENCES inference_providers(id),
    -- sandbox
    vcpus                  integer,
    mem_mib                integer,
    limits                 jsonb NOT NULL DEFAULT '{}',   -- nofile, fsize, core, cgroup
    rootfs_sha256          text,
    boot_ms                integer,
    egress_allowed         text[] NOT NULL DEFAULT '{}',  -- 2.6 result.egress.allowed
    egress_blocked         boolean,
    metadata_blocked       boolean,
    started_at             timestamptz,
    ended_at               timestamptz
);

CREATE TABLE egress_blocked_attempts (                  -- 2.6 result.egress.blocked
    microvm_id  uuid NOT NULL REFERENCES microvms(id) ON DELETE CASCADE,
    target      text NOT NULL,                          -- "1.2.3.4:9"
    count       integer NOT NULL CHECK (count > 0),
    PRIMARY KEY (microvm_id, target)
);

CREATE TABLE provider_switches (                        -- 2.7 result.provider_switches
    id                bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    microvm_id        uuid NOT NULL REFERENCES microvms(id) ON DELETE CASCADE,
    from_provider_id  text REFERENCES inference_providers(id),
    to_provider_id    text NOT NULL REFERENCES inference_providers(id),
    reason            text,
    at                timestamptz NOT NULL
);

-- Uso de secretos resuelto por el proxy de la VM (2.8). Incluye los denegados.
CREATE TABLE secret_uses (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    secret_id    uuid NOT NULL REFERENCES secrets(id) ON DELETE CASCADE,
    lease_id     uuid REFERENCES leases(id) ON DELETE SET NULL,
    job_id       text REFERENCES jobs(id) ON DELETE SET NULL,
    target_host  text NOT NULL,
    outcome      text NOT NULL CHECK (outcome IN ('granted', 'denied')),
    deny_reason  text,
    at           timestamptz NOT NULL DEFAULT now()
);

-- ===========================================================================
-- 6. Hallazgos, evidencia, aprobación y PR
--    /findings/*, /dashboard/*, bucket con URLs firmadas
-- ===========================================================================

CREATE TABLE findings (
    id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id         uuid NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    service_id         uuid NOT NULL REFERENCES services(id),
    scan_job_id        text REFERENCES jobs(id) ON DELETE SET NULL,   -- scan que lo descubrió
    corpus_id          text REFERENCES vulnerability_corpus(id) ON DELETE SET NULL,
    mode               text NOT NULL CHECK (mode IN ('known_vulnerability', 'discovery')),
    title              text NOT NULL,
    severity           text NOT NULL CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical')),
    cve                text,
    cwe                text,
    port               integer CHECK (port BETWEEN 1 AND 65535),
    file_path          text,                              -- archivo afectado
    impact             text,                              -- impacto confirmado (2.5)
    fix_note           text,                              -- nota del arreglo
    validation         jsonb,                             -- resultado/checks de validación del parche
    status             text NOT NULL DEFAULT 'open'
                       CHECK (status IN ('open', 'investigating', 'not_confirmed', 'pending_approval',
                                         'approved', 'rejected', 'pr_open', 'fixed')),
    due_at             timestamptz,                       -- plazo según criticidad (sort=urgency)
    fingerprint        text NOT NULL,                     -- deduplicación entre escaneos
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now(),
    UNIQUE (company_id, fingerprint)
);

ALTER TABLE jobs ADD CONSTRAINT jobs_finding_fk
    FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE SET NULL;
ALTER TABLE jobs ADD CONSTRAINT jobs_investigation_has_finding
    CHECK (kind <> 'investigation' OR finding_id IS NOT NULL);

-- Archivos de evidencia en el bucket (manifest.json, control.log, patch.diff, ...).
CREATE TABLE artifacts (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    job_id        text NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    name          text NOT NULL,
    kind          text NOT NULL DEFAULT 'other'
                  CHECK (kind IN ('manifest', 'control_log', 'patch', 'report', 'verify_script',
                                  'transcript', 'other')),
    bytes         bigint NOT NULL CHECK (bytes >= 0),
    sha256        text NOT NULL,
    storage_key   text NOT NULL,                          -- clave en el bucket; la URL firmada se genera al pedir
    content_type  text,
    uploaded_at   timestamptz,                            -- NULL mientras la subida firmada no termina
    UNIQUE (job_id, name)
);

-- POST /findings/:id/approve | /reject. Una decisión por hallazgo.
CREATE TABLE decisions (
    id                        uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id                uuid NOT NULL UNIQUE REFERENCES findings(id) ON DELETE CASCADE,
    job_id                    text NOT NULL REFERENCES jobs(id),   -- investigación cuya evidencia se aprueba
    user_id                   uuid NOT NULL REFERENCES users(id),
    decision                  text NOT NULL CHECK (decision IN ('approved', 'rejected')),
    reason                    text,
    evidence_manifest_sha256  text NOT NULL,
    idempotency_key           text,
    decided_at                timestamptz NOT NULL DEFAULT now(),
    CHECK (decision <> 'rejected' OR (reason IS NOT NULL AND length(btrim(reason)) > 0))
);

-- 2.9 opción a): al aprobar, el backend abre un PR con patch.diff.
CREATE TABLE pull_requests (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id     uuid NOT NULL UNIQUE REFERENCES findings(id) ON DELETE CASCADE,
    repository_id  uuid NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    number         integer NOT NULL,
    url            text NOT NULL,
    head_branch    text NOT NULL,
    base_branch    text NOT NULL,
    state          text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'merged', 'closed')),
    opened_at      timestamptz NOT NULL DEFAULT now(),
    merged_at      timestamptz,
    closed_at      timestamptz,
    UNIQUE (repository_id, number)
);

-- ===========================================================================
-- 7. Consumo de inferencia
--    /usage/current, /usage/daily, usage.updated, usage.threshold_reached
-- ===========================================================================

-- Asiento por cada incremento de tokens. Los del heartbeat son deltas; /complete
-- escribe el ajuste final una sola vez por lease (índice único parcial).
CREATE TABLE usage_records (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id  uuid NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    job_id      text NOT NULL REFERENCES jobs(id) ON DELETE CASCADE,
    lease_id    uuid REFERENCES leases(id) ON DELETE SET NULL,
    service_id  uuid NOT NULL REFERENCES services(id),
    job_kind    text NOT NULL,                           -- scan | investigation
    scan_trigger text,                                   -- desglose por tipo de escaneo
    provider_id text REFERENCES inference_providers(id),
    source      text NOT NULL CHECK (source IN ('heartbeat', 'complete', 'purchase_credit')),
    tokens      bigint NOT NULL,
    at          timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX usage_records_complete_once ON usage_records (lease_id) WHERE source = 'complete';

CREATE TABLE usage_alerts (
    company_id    uuid NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    period_start  date NOT NULL,
    threshold     integer NOT NULL,                      -- 50 / 80 / 100
    triggered_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (company_id, period_start, threshold)
);

-- ===========================================================================
-- 8. Auditoría y webhooks entrantes
-- ===========================================================================

-- Toda acción de usuario (aprobar, rechazar, detener, pausar, comprar, configurar...).
CREATE TABLE audit_log (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id   uuid NOT NULL REFERENCES companies(id) ON DELETE CASCADE,
    user_id      uuid REFERENCES users(id) ON DELETE SET NULL,
    action       text NOT NULL,                          -- 'finding.approve', 'microvm.pause', ...
    entity_type  text NOT NULL,
    entity_id    text NOT NULL,
    metadata     jsonb NOT NULL DEFAULT '{}',
    ip           inet,
    at           timestamptz NOT NULL DEFAULT now()
);

-- /webhooks/github | gitlab | billing. delivery_id evita procesar dos veces.
CREATE TABLE webhook_deliveries (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source        text NOT NULL CHECK (source IN ('github', 'gitlab', 'billing')),
    delivery_id   text NOT NULL,
    event         text NOT NULL,
    company_id    uuid REFERENCES companies(id) ON DELETE SET NULL,
    payload       jsonb NOT NULL,
    status        text NOT NULL DEFAULT 'received'
                  CHECK (status IN ('received', 'processed', 'ignored', 'failed')),
    job_id        text REFERENCES jobs(id) ON DELETE SET NULL,  -- scan creado por un push
    error         text,
    received_at   timestamptz NOT NULL DEFAULT now(),
    processed_at  timestamptz,
    UNIQUE (source, delivery_id)
);

-- ===========================================================================
-- Índices para las consultas de la API
-- ===========================================================================

CREATE INDEX users_company_idx            ON users (company_id);
CREATE INDEX sessions_user_idx            ON sessions (user_id) WHERE revoked_at IS NULL;
CREATE INDEX repositories_company_idx     ON repositories (company_id);
CREATE INDEX services_company_idx         ON services (company_id) WHERE deleted_at IS NULL;
CREATE INDEX services_repo_idx            ON services (repository_id);
CREATE INDEX jobs_queue_idx               ON jobs (criticality, created_at) WHERE state = 'QUEUED';  -- /queue, entrega de leases
CREATE INDEX jobs_company_kind_idx        ON jobs (company_id, kind, created_at DESC);              -- /scans, /services/:id/scans
CREATE INDEX jobs_service_idx             ON jobs (service_id, created_at DESC);
CREATE INDEX jobs_finding_idx             ON jobs (finding_id);
CREATE INDEX job_events_job_idx           ON job_events (job_id, at);
CREATE INDEX leases_runner_active_idx     ON leases (runner_id) WHERE status = 'active';
CREATE INDEX leases_expiry_idx            ON leases (expires_at) WHERE status = 'active';
CREATE INDEX lease_commands_pending_idx   ON lease_commands (lease_id) WHERE delivered_at IS NULL;
CREATE INDEX microvms_active_idx          ON microvms (job_id) WHERE ended_at IS NULL;
CREATE INDEX secret_uses_secret_idx       ON secret_uses (secret_id, at DESC);
CREATE INDEX findings_list_idx            ON findings (company_id, status, severity, due_at);
CREATE INDEX findings_service_idx         ON findings (service_id);
CREATE INDEX findings_created_idx         ON findings (company_id, created_at);                     -- findings-trend
CREATE INDEX artifacts_job_idx            ON artifacts (job_id);
CREATE INDEX usage_records_daily_idx      ON usage_records (company_id, at);
CREATE INDEX audit_log_company_idx        ON audit_log (company_id, at DESC);
CREATE INDEX audit_log_entity_idx         ON audit_log (entity_type, entity_id);
CREATE INDEX token_purchases_company_idx  ON token_purchases (company_id, created_at DESC);

COMMIT;
