-- TorchLink V2.2 Incremental Control-Plane Migration (PostgreSQL 16)
-- Backward-compatible & idempotent on top of 001_init.sql and 002_v21_registry_templates.sql.
-- Adds:
--   1. Visual Mail Template JSONB design column on mail_templates
--   2. Business Card Canvas JSONB column on enterprise_profiles (bot_identities.business_card_json already exists)
--   3. Standard X.509 / SSL Bot certificates table (bot_certificates) with encrypted private key storage
--   4. Human-leading-multi-Bot calendar ownership columns on calendar_events + calendar_delegations table
--   5. Internal Bot forward loop-guard metadata JSONB column on mail_threads

BEGIN;

-- 1. Visual Mail Template design JSONB (strict allowlisted block schema; zero raw scripts)
ALTER TABLE mail_templates ADD COLUMN IF NOT EXISTS visual_design_json JSONB;

-- 2. Enterprise Business Card Canvas JSONB
ALTER TABLE enterprise_profiles ADD COLUMN IF NOT EXISTS card_design_json JSONB;

-- 3. Standard X.509 / SSL Bot Certificates & Handshake Ledger
CREATE TABLE IF NOT EXISTS bot_certificates (
    cert_id             TEXT        PRIMARY KEY,
    bot_id              TEXT        NOT NULL REFERENCES bot_identities (bot_id) ON DELETE CASCADE,
    tenant_id           TEXT        NOT NULL,
    legal_entity_id     TEXT        NOT NULL,
    project_id          TEXT        NOT NULL,
    serial_number       TEXT        NOT NULL UNIQUE,
    algorithm           TEXT        NOT NULL,
    subject_dn          TEXT        NOT NULL,
    public_key_pem      TEXT        NOT NULL,
    certificate_pem     TEXT        NOT NULL,
    private_key_enc     TEXT        NOT NULL,
    sha256_fingerprint  TEXT        NOT NULL,
    not_before          TIMESTAMPTZ NOT NULL,
    not_after           TIMESTAMPTZ NOT NULL,
    status              TEXT        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    revoked_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

CREATE INDEX IF NOT EXISTS idx_bot_certificates_bot_isolation
    ON bot_certificates (tenant_id, legal_entity_id, project_id, bot_id, status);

-- 4. Human-Leading-Multi-Bot Calendar Model
ALTER TABLE calendar_events
    ADD COLUMN IF NOT EXISTS owner_type TEXT NOT NULL DEFAULT 'human' CHECK (owner_type IN ('human', 'bot'));
-- P1-4: Idempotent historical backfill so pre-V2.2 Bot layer events map cleanly to owner_type = 'bot'
UPDATE calendar_events SET owner_type = 'bot' WHERE layer = 'bot' AND owner_type = 'human';
ALTER TABLE calendar_events
    ADD COLUMN IF NOT EXISTS owner_bot_id TEXT REFERENCES bot_identities (bot_id) ON DELETE SET NULL;

CREATE TABLE IF NOT EXISTS calendar_delegations (
    tenant_id        TEXT        NOT NULL,
    legal_entity_id  TEXT        NOT NULL,
    project_id       TEXT        NOT NULL,
    principal_id     TEXT        NOT NULL REFERENCES principals (principal_id) ON DELETE CASCADE,
    delegate_bot_id  TEXT        REFERENCES bot_identities (bot_id) ON DELETE SET NULL,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, legal_entity_id, project_id, principal_id),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

-- 5. Internal Bot Forward Loop-Guard Metadata on mail_threads
ALTER TABLE mail_threads ADD COLUMN IF NOT EXISTS internal_forward_meta_json JSONB;

COMMIT;
