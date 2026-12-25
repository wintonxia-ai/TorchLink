-- TorchLink V2.16 Incremental Control-Plane Migration (PostgreSQL 16)
-- Backward-compatible & strictly idempotent on top of 001–007 migrations.
-- Adds:
--   1. calendar_invitations: batch RFC 5545 / RFC 6047 iMIP calendar invitations
--      with triple isolation (tenant_id, legal_entity_id, project_id), preview_digest
--      binding, partial active-version uniqueness (excluding failed rows), idempotency
--      lookup index for stale-lease self-healing, and organizer-bound cross-space
--      legal-entity lookup index for inbound METHOD:REPLY matching.
--   2. calendar_invitation_attendees: per-attendee delivery receipts and monotonic
--      SEQUENCE + timestamp guarded PARTSTAT RSVP tracking.
--   3. Conditional GRANT to `torchlink` app role when present.

BEGIN;

CREATE TABLE IF NOT EXISTS calendar_invitations (
    invitation_id    TEXT        PRIMARY KEY,
    tenant_id        TEXT        NOT NULL,
    legal_entity_id  TEXT        NOT NULL,
    project_id       TEXT        NOT NULL,
    principal_id     TEXT        NOT NULL REFERENCES principals (principal_id),
    organizer_email  TEXT        NOT NULL,
    organizer_name   TEXT        NOT NULL DEFAULT '',
    ical_uid         TEXT        NOT NULL,
    sequence         INTEGER     NOT NULL DEFAULT 0 CHECK (sequence >= 0),
    method           TEXT        NOT NULL CHECK (method IN ('REQUEST', 'CANCEL')),
    title            TEXT        NOT NULL,
    description      TEXT        NOT NULL DEFAULT '',
    location         TEXT        NOT NULL DEFAULT '',
    start_iso        TEXT        NOT NULL,
    end_iso          TEXT        NOT NULL,
    tzid             TEXT        NOT NULL,
    rrule            TEXT,
    recurrence_id    TEXT,
    preview_digest   TEXT        NOT NULL,
    approval_ref     TEXT,
    idempotency_key  TEXT,
    status           TEXT        NOT NULL CHECK (status IN ('preview', 'sent', 'partial_failed', 'cancelled', 'failed')),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_calendar_invitations_active_version
    ON calendar_invitations (tenant_id, legal_entity_id, project_id, ical_uid, sequence, method)
    WHERE status <> 'failed';

CREATE INDEX IF NOT EXISTS idx_calendar_invitations_scope_uid
    ON calendar_invitations (tenant_id, legal_entity_id, project_id, ical_uid);

CREATE INDEX IF NOT EXISTS idx_calendar_invitations_legal_entity_uid
    ON calendar_invitations (tenant_id, legal_entity_id, organizer_email, ical_uid);

CREATE INDEX IF NOT EXISTS idx_calendar_invitations_scope_idem
    ON calendar_invitations (tenant_id, legal_entity_id, project_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS calendar_invitation_attendees (
    invitation_id    TEXT        NOT NULL REFERENCES calendar_invitations (invitation_id) ON DELETE CASCADE,
    tenant_id        TEXT        NOT NULL,
    legal_entity_id  TEXT        NOT NULL,
    project_id       TEXT        NOT NULL,
    attendee_email   TEXT        NOT NULL,
    attendee_name    TEXT        NOT NULL DEFAULT '',
    role             TEXT        NOT NULL DEFAULT 'REQ-PARTICIPANT',
    is_external      BOOLEAN     NOT NULL DEFAULT FALSE,
    delivery_status  TEXT        NOT NULL DEFAULT 'pending' CHECK (delivery_status IN ('pending', 'sent', 'failed', 'skipped')),
    delivery_error   TEXT,
    rfc_message_id   TEXT,
    partstat         TEXT        NOT NULL DEFAULT 'NEEDS-ACTION' CHECK (partstat IN ('NEEDS-ACTION', 'ACCEPTED', 'DECLINED', 'TENTATIVE')),
    reply_sequence   INTEGER     NOT NULL DEFAULT -1,
    reply_comment    TEXT,
    replied_at       TIMESTAMPTZ,
    reply_message_id TEXT,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (invitation_id, attendee_email)
);

CREATE INDEX IF NOT EXISTS idx_calendar_invitation_attendees_scope_email
    ON calendar_invitation_attendees (tenant_id, legal_entity_id, attendee_email);

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'torchlink') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE calendar_invitations TO torchlink;
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE calendar_invitation_attendees TO torchlink;
    END IF;
END
$$;

COMMIT;
