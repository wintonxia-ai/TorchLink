-- TorchLink V2.9 Incremental Control-Plane Migration (PostgreSQL 16)
-- Backward-compatible & idempotent on top of 001–006 migrations.
-- Adds:
--   1. bot_gateway_credentials table storing ONLY 64-char SHA-256 hex digest + masked token_hint
--      (ZERO plaintext credentials stored at rest)
--   2. Strict binding to (tenant_id, legal_entity_id, project_id, bot_id, fencing_epoch)
--      for least-privilege Per-Bot MCP / gateway execution and millisecond-level revocation.
-- Note for PostgreSQL deployments using a dedicated non-owner app role (e.g. `torchlink`):
--   Remember to run `GRANT SELECT, INSERT, UPDATE, DELETE ON bot_gateway_credentials TO torchlink;`
--   when applying this migration as superuser/owner.

BEGIN;

CREATE TABLE IF NOT EXISTS bot_gateway_credentials (
    credential_id    TEXT        PRIMARY KEY,
    bot_id           TEXT        NOT NULL REFERENCES bot_identities (bot_id) ON DELETE CASCADE,
    tenant_id        TEXT        NOT NULL,
    legal_entity_id  TEXT        NOT NULL,
    project_id       TEXT        NOT NULL,
    token_sha256     TEXT        NOT NULL UNIQUE CHECK (char_length(token_sha256) = 64),
    token_hint       TEXT        NOT NULL CHECK (position('****' in token_hint) > 0),
    fencing_epoch    BIGINT      NOT NULL CHECK (fencing_epoch > 0),
    label            TEXT        NOT NULL DEFAULT 'default',
    issued_by        TEXT        NOT NULL,
    issued_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at       TIMESTAMPTZ,
    last_used_at     TIMESTAMPTZ,
    revoked_at       TIMESTAMPTZ,
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

CREATE INDEX IF NOT EXISTS idx_bot_gateway_credentials_bot_isolation
    ON bot_gateway_credentials (tenant_id, legal_entity_id, project_id, bot_id, revoked_at);

CREATE INDEX IF NOT EXISTS idx_bot_gateway_credentials_active_lookup
    ON bot_gateway_credentials (token_sha256)
    WHERE revoked_at IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS uq_bot_gateway_credentials_one_active
    ON bot_gateway_credentials (tenant_id, legal_entity_id, project_id, bot_id)
    WHERE revoked_at IS NULL;

COMMIT;
