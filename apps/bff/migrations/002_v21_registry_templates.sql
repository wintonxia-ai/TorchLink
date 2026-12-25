-- TorchLink V2.1 Incremental Control-Plane Migration (PostgreSQL 16)
-- Backward-compatible & idempotent on top of 001_init.sql.
-- Enforces:
--   1. Enterprise public profile & self-asserted directory metadata per (tenant_id, legal_entity_id)
--   2. Triple-isolated mail templates per (tenant_id, legal_entity_id, project_id)
--   3. One-time Torchling binding tokens storing ONLY 64-char SHA-256 digest + masked token_hint (ZERO plaintext)
--   4. Bot business card, binding metadata, and national AIC 9-level slot JSONB extensions

BEGIN;

-- 1. Enterprise Profiles (PK: (tenant_id, legal_entity_id))
CREATE TABLE IF NOT EXISTS enterprise_profiles (
    tenant_id                  TEXT        NOT NULL,
    legal_entity_id            TEXT        NOT NULL,
    org_name                   TEXT        NOT NULL,
    legal_entity_name          TEXT        NOT NULL,
    bot_subdomain              TEXT        NOT NULL UNIQUE,
    official_website           TEXT        NOT NULL,
    independent_verify_phone   TEXT        NOT NULL,
    verify_phone_source        TEXT        NOT NULL,
    public_statement           TEXT        NOT NULL,
    default_bot_boundary_note  TEXT        NOT NULL,
    public_directory_url       TEXT        NOT NULL,
    self_asserted_disclaimer   TEXT        NOT NULL,
    updated_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, legal_entity_id),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

-- 2. Mail Templates (PK: template_id, triple-isolated)
CREATE TABLE IF NOT EXISTS mail_templates (
    template_id          TEXT        PRIMARY KEY,
    tenant_id            TEXT        NOT NULL,
    legal_entity_id      TEXT        NOT NULL,
    project_id           TEXT        NOT NULL,
    name                 TEXT        NOT NULL,
    category             TEXT        NOT NULL CHECK (category IN (
                                       'rfq',
                                       'clarification',
                                       'reschedule',
                                       'handover',
                                       'compliance_decline',
                                       'general'
                                     )),
    subject_template     TEXT        NOT NULL,
    body_template        TEXT        NOT NULL,
    append_bot_signature BOOLEAN     NOT NULL DEFAULT TRUE,
    updated_by           TEXT        NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

CREATE INDEX IF NOT EXISTS idx_mail_templates_isolation
    ON mail_templates (tenant_id, legal_entity_id, project_id, updated_at DESC);

-- 3. Bot One-Time Torchling Binding Tokens (ONLY SHA-256 hex digest + masked hint; ZERO plaintext)
CREATE TABLE IF NOT EXISTS bot_binding_tokens (
    token_id         TEXT        PRIMARY KEY,
    bot_id           TEXT        NOT NULL REFERENCES bot_identities (bot_id) ON DELETE CASCADE,
    tenant_id        TEXT        NOT NULL,
    legal_entity_id  TEXT        NOT NULL,
    project_id       TEXT        NOT NULL,
    token_sha256     TEXT        NOT NULL UNIQUE CHECK (char_length(token_sha256) = 64),
    token_hint       TEXT        NOT NULL CHECK (position('****' in token_hint) > 0),
    fencing_epoch    BIGINT      NOT NULL CHECK (fencing_epoch > 0),
    issued_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at       TIMESTAMPTZ NOT NULL,
    revoked_at       TIMESTAMPTZ,
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

CREATE INDEX IF NOT EXISTS idx_bot_binding_tokens_bot_isolation
    ON bot_binding_tokens (tenant_id, legal_entity_id, project_id, bot_id, revoked_at);

-- 4. Bot Identity V2.1 JSONB Extensions (idempotent)
ALTER TABLE bot_identities ADD COLUMN IF NOT EXISTS business_card_json JSONB;
ALTER TABLE bot_identities ADD COLUMN IF NOT EXISTS binding_meta_json JSONB;
ALTER TABLE bot_identities ADD COLUMN IF NOT EXISTS national_aic_slots_json JSONB;

-- 5. Case-insensitive unique indexes (P1-3)
CREATE UNIQUE INDEX IF NOT EXISTS uq_enterprise_profiles_subdomain_lower
    ON enterprise_profiles (lower(bot_subdomain));

CREATE UNIQUE INDEX IF NOT EXISTS uq_bot_identities_mailbox_lower
    ON bot_identities (lower(mailbox_address));

-- 6. Idempotent cold-start backfill from tenants_legal_entities (P1-1)
INSERT INTO enterprise_profiles (
    tenant_id,
    legal_entity_id,
    org_name,
    legal_entity_name,
    bot_subdomain,
    official_website,
    independent_verify_phone,
    verify_phone_source,
    public_statement,
    default_bot_boundary_note,
    public_directory_url,
    self_asserted_disclaimer
)
SELECT
    t.tenant_id,
    t.legal_entity_id,
    t.org_name,
    t.org_name,
    lower(t.bot_subdomain),
    'https://' || regexp_replace(lower(t.bot_subdomain), '^bot\.', 'www.'),
    '021-0000-0000',
    '企业官网公开总机',
    t.org_name || ' 业务协同 Bot 官方对外自述目录。',
    '仅限日常商务询价与日程协调，无权单方作出采购承诺或签署合同。',
    'https://verify.' || lower(t.bot_subdomain) || '/enterprise-card',
    '本页信息为企业自述，未经第三方机构核验，不代表第三方权威认证。'
FROM tenants_legal_entities t
ON CONFLICT (tenant_id, legal_entity_id) DO NOTHING;

COMMIT;
