-- TorchLink V2.3 Incremental Control-Plane Migration (PostgreSQL 16)
-- Backward-compatible & idempotent on top of 001_init.sql, 002_v21_registry_templates.sql,
-- and 003_v22_visual_studio.sql.
-- Adds:
--   1. inbound_webhook_events table for Svix/Resend inbound idempotency & audit ledger
--   2. Partial unique index preventing duplicate ingested provider_email_id without poisoning retries
--   3. Safe IF NOT EXISTS indexes on mail_messages, mail_send_outbox, and principals for fast
--      In-Reply-To / References thread matching and recipient mailbox routing

BEGIN;

-- 1. Inbound Webhook Idempotency & Audit Ledger
CREATE TABLE IF NOT EXISTS inbound_webhook_events (
    svix_id             TEXT        PRIMARY KEY,
    provider            TEXT        NOT NULL DEFAULT 'resend',
    event_type          TEXT        NOT NULL,
    provider_email_id   TEXT,
    rfc_message_id      TEXT,
    recipient_mailbox   TEXT,
    matched_thread_id   TEXT,
    matched_message_id  TEXT,
    status              TEXT        NOT NULL CHECK (status IN ('processing', 'ingested', 'ignored', 'failed')),
    detail              TEXT,
    received_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Only ingested rows lock (provider, provider_email_id) so transient failures remain safely retryable
CREATE UNIQUE INDEX IF NOT EXISTS uq_inbound_webhook_provider_email
    ON inbound_webhook_events (provider, provider_email_id)
    WHERE provider_email_id IS NOT NULL AND status = 'ingested';

CREATE INDEX IF NOT EXISTS idx_inbound_webhook_provider_email_status
    ON inbound_webhook_events (provider, provider_email_id, status);

-- 2. Non-breaking lookup indexes for fast RFC 5322 Message-ID threading & mailbox resolution
CREATE INDEX IF NOT EXISTS idx_mail_messages_rfc_lookup
    ON mail_messages (tenant_id, legal_entity_id, project_id, lower(btrim(rfc822_message_id, '<> ')))
    WHERE rfc822_message_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_mail_send_outbox_rfc_lookup
    ON mail_send_outbox (tenant_id, legal_entity_id, project_id, lower(btrim(rfc822_message_id, '<> ')));

CREATE INDEX IF NOT EXISTS idx_principals_mailbox_lower
    ON principals (lower(mailbox_address));

COMMIT;
