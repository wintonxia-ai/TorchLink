-- TorchLink V2.5 Incremental Control-Plane Migration (PostgreSQL 16)
-- Backward-compatible & idempotent on top of 001–004 migrations.
-- Adds:
--   1. internal_idempotency_keys table for Torchling Outbox lifecycle idempotency
--      (triple-isolated primary key: tenant_id, legal_entity_id, project_id, idempotency_key)

BEGIN;

CREATE TABLE IF NOT EXISTS internal_idempotency_keys (
    tenant_id           TEXT        NOT NULL,
    legal_entity_id     TEXT        NOT NULL,
    project_id          TEXT        NOT NULL,
    idempotency_key     TEXT        NOT NULL,
    route_key           TEXT        NOT NULL,
    request_hash        TEXT        NOT NULL,
    status_code         INTEGER     NOT NULL,
    response_json       JSONB       NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, legal_entity_id, project_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_internal_idempotency_created_at
    ON internal_idempotency_keys (created_at);

COMMIT;
