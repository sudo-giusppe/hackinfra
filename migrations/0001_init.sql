CREATE TABLE IF NOT EXISTS investigations (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    state TEXT NOT NULL,
    lease_epoch INTEGER NOT NULL DEFAULT 0,
    target TEXT NOT NULL,
    finding TEXT,
    budget TEXT NOT NULL,
    deadline_at_ms BIGINT NOT NULL,
    callback_url TEXT,
    result TEXT,
    error TEXT,
    cancel_requested BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_ms BIGINT NOT NULL,
    updated_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS investigations_queue
    ON investigations (state, created_at_ms);

CREATE TABLE IF NOT EXISTS investigation_events (
    id BIGSERIAL PRIMARY KEY,
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    at_ms BIGINT NOT NULL,
    state TEXT NOT NULL,
    detail TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS investigation_events_job
    ON investigation_events (investigation_id, id);

CREATE TABLE IF NOT EXISTS runners (
    id TEXT PRIMARY KEY,
    max_jobs INTEGER NOT NULL,
    last_heartbeat_ms BIGINT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS leases (
    id UUID PRIMARY KEY,
    investigation_id TEXT NOT NULL UNIQUE REFERENCES investigations(id) ON DELETE CASCADE,
    runner_id TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    expires_at_ms BIGINT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS leases_expiry ON leases (expires_at_ms);

CREATE TABLE IF NOT EXISTS evidence_objects (
    investigation_id TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    key TEXT NOT NULL,
    name TEXT NOT NULL,
    bytes BIGINT NOT NULL,
    sha256 TEXT NOT NULL,
    kind TEXT NOT NULL,
    PRIMARY KEY (investigation_id, key)
);

CREATE TABLE IF NOT EXISTS decisions (
    investigation_id TEXT PRIMARY KEY REFERENCES investigations(id) ON DELETE CASCADE,
    decision TEXT NOT NULL,
    reviewer TEXT NOT NULL,
    comment TEXT,
    at_ms BIGINT NOT NULL,
    evidence_manifest_sha256 TEXT NOT NULL,
    sha256 TEXT NOT NULL
);
