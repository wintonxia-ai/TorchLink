-- TorchLink V2.6 Incremental Control-Plane Migration (PostgreSQL 16)
-- Backward-compatible & idempotent on top of 001–005 migrations.
-- Adds:
--   1. bot_identities.external_bot_id column for host Bot CUID mapping (e.g., Torchling public.bots.id)
--   2. Partial unique index uq_bot_identities_external_bot_id strictly scoped within
--      (tenant_id, legal_entity_id, project_id) where external_bot_id IS NOT NULL

BEGIN;

ALTER TABLE bot_identities
    ADD COLUMN IF NOT EXISTS external_bot_id TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS uq_bot_identities_external_bot_id
    ON bot_identities (tenant_id, legal_entity_id, project_id, external_bot_id)
    WHERE external_bot_id IS NOT NULL;

COMMIT;
