ALTER TABLE investigations ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'investigation';
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS scan TEXT;
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS parent_scan_id TEXT;
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS secret_refs TEXT NOT NULL DEFAULT '[]';
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS progress TEXT;
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS pause_requested BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS resume_requested BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS paused_at_ms BIGINT;
ALTER TABLE investigations ADD COLUMN IF NOT EXISTS error_code TEXT;

ALTER TABLE runners ADD COLUMN IF NOT EXISTS providers TEXT;

CREATE TABLE IF NOT EXISTS secrets (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    ref TEXT NOT NULL,
    ciphertext TEXT NOT NULL,
    nonce TEXT NOT NULL,
    kind TEXT NOT NULL,
    header TEXT,
    allowed_hosts TEXT NOT NULL,
    expires_at_ms BIGINT,
    created_at_ms BIGINT NOT NULL,
    UNIQUE (tenant_id, ref)
);

CREATE TABLE IF NOT EXISTS secret_uses (
    id BIGSERIAL PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    secret_ref TEXT NOT NULL,
    target_host TEXT NOT NULL,
    at_ms BIGINT NOT NULL
);
