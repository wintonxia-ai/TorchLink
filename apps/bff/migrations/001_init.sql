-- TorchLink BFF Control Plane Schema (PostgreSQL 16)
-- Architecture Baseline: V1.0 (Self-Hosted Bot Mail & BFF)
-- Enforces:
--   1. Strong triple isolation keys: (tenant_id, legal_entity_id, project_id) + entity FKs
--   2. APPROVAL : LOGICAL_ACTION = 1 : 1 with composite (approval_id, action_id) FK
--   3. Single-use CAS consumption (cas_version + status='issued') & per-Bot fencing_epoch
--   4. Outbox idempotency & zero auto-retry (auto_retry_count = 0)
--   5. Physical zero-leak private free/busy cache (no title/summary/location/attendee columns)
--   6. 6-channel x 5-timestamp revocation ledger & concurrency-safe hash-chained audit trail
--   7. SHA-256 hashed session_id in auth_sessions & zero private decryption keys online

BEGIN;

-- 1. Tenants & Legal Entities (independent Bot subdomain + SmartHost route per entity)
CREATE TABLE IF NOT EXISTS tenants_legal_entities (
    tenant_id           TEXT        NOT NULL,
    legal_entity_id     TEXT        NOT NULL,
    org_name            TEXT        NOT NULL,
    bot_subdomain       TEXT        NOT NULL UNIQUE,
    smarthost_route_id  TEXT        NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, legal_entity_id)
);

-- 2. Principals (Stage 1 standalone auth; corp_email/emp_no/oidc_subject reserved for Stage 2 OIDC)
CREATE TABLE IF NOT EXISTS principals (
    principal_id           TEXT        PRIMARY KEY,
    user_id                TEXT        NOT NULL UNIQUE,
    tenant_id              TEXT        NOT NULL,
    legal_entity_id        TEXT        NOT NULL,
    username               TEXT        NOT NULL UNIQUE,
    password_hash          TEXT        NOT NULL,
    display_name           TEXT        NOT NULL,
    title                  TEXT        NOT NULL,
    avatar_text            TEXT        NOT NULL,
    primary_role           TEXT        NOT NULL CHECK (primary_role IN ('operator', 'manager', 'ops_admin')),
    roles                  TEXT[]      NOT NULL,
    authorized_project_ids TEXT[]      NOT NULL DEFAULT '{}',
    mailbox_id             TEXT        NOT NULL,
    mailbox_address        TEXT        NOT NULL,
    corp_email             TEXT,
    emp_no                 TEXT,
    oidc_subject           TEXT        UNIQUE,
    status                 TEXT        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

CREATE INDEX IF NOT EXISTS idx_principals_isolation
    ON principals (tenant_id, legal_entity_id);

-- 3. Server-side HttpOnly Cookie Sessions (stores SHA-256 hex digest of raw cookie token)
CREATE TABLE IF NOT EXISTS auth_sessions (
    session_id          TEXT        PRIMARY KEY CHECK (char_length(session_id) = 64),
    principal_id        TEXT        NOT NULL REFERENCES principals (principal_id) ON DELETE CASCADE,
    tenant_id           TEXT        NOT NULL,
    legal_entity_id     TEXT        NOT NULL,
    csrf_token          TEXT        NOT NULL,
    auth_mode           TEXT        NOT NULL DEFAULT 'httponly_cookie' CHECK (auth_mode IN ('httponly_cookie')),
    expires_at          TIMESTAMPTZ NOT NULL,
    revoked_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

CREATE INDEX IF NOT EXISTS idx_auth_sessions_principal
    ON auth_sessions (principal_id, expires_at);

-- Human fencing epoch per (tenant_id, legal_entity_id, project_id), decoupled from per-Bot epochs
CREATE TABLE IF NOT EXISTS human_fencing_epochs (
    tenant_id           TEXT        NOT NULL,
    legal_entity_id     TEXT        NOT NULL,
    project_id          TEXT        NOT NULL,
    fencing_epoch       BIGINT      NOT NULL DEFAULT 1 CHECK (fencing_epoch > 0),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, legal_entity_id, project_id),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

-- 4. Bot Identities (strict cross-legal-entity non-reuse & per-Bot fencing_epoch)
CREATE TABLE IF NOT EXISTS bot_identities (
    bot_id                  TEXT        PRIMARY KEY,
    internal_agent_id       TEXT        NOT NULL UNIQUE,
    tenant_id               TEXT        NOT NULL,
    legal_entity_id         TEXT        NOT NULL,
    project_id              TEXT        NOT NULL,
    name                    TEXT        NOT NULL,
    role_label              TEXT        NOT NULL,
    mailbox_address         TEXT        NOT NULL UNIQUE,
    stalwart_account_id     TEXT        UNIQUE,
    lifecycle_state         TEXT        NOT NULL DEFAULT 'pending_approval'
                                        CHECK (lifecycle_state IN ('pending_approval', 'active', 'revoking', 'revoked')),
    fencing_epoch           BIGINT      NOT NULL DEFAULT 1 CHECK (fencing_epoch > 0),
    approver                TEXT        NOT NULL,
    since_label             TEXT        NOT NULL,
    revoked_at              TIMESTAMPTZ,
    national_aic_json       JSONB       NOT NULL,
    acps_sandbox_json       JSONB       NOT NULL,
    e2_public_card_json     JSONB       NOT NULL,
    allowed_json            JSONB       NOT NULL DEFAULT '[]'::jsonb,
    forbidden_json          JSONB       NOT NULL DEFAULT '[]'::jsonb,
    changes_json            JSONB       NOT NULL DEFAULT '[]'::jsonb,
    handover_json           JSONB,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

CREATE INDEX IF NOT EXISTS idx_bot_identities_isolation
    ON bot_identities (tenant_id, legal_entity_id, project_id, lifecycle_state);

-- 5. Mail Threads, Messages & Synced Inbound Deduplication (triple-isolated)
CREATE TABLE IF NOT EXISTS mail_threads (
    thread_id               TEXT        PRIMARY KEY,
    tenant_id               TEXT        NOT NULL,
    legal_entity_id         TEXT        NOT NULL,
    project_id              TEXT        NOT NULL,
    mailbox_id              TEXT        NOT NULL,
    folder                  TEXT        NOT NULL CHECK (folder IN ('inbox', 'sent', 'drafts', 'archived')),
    unread                  BOOLEAN     NOT NULL DEFAULT FALSE,
    pending                 BOOLEAN     NOT NULL DEFAULT FALSE,
    starred                 BOOLEAN     NOT NULL DEFAULT FALSE,
    labels_json             JSONB       NOT NULL DEFAULT '[]'::jsonb,
    from_name               TEXT        NOT NULL,
    from_email              TEXT        NOT NULL,
    participants_json       JSONB       NOT NULL DEFAULT '[]'::jsonb,
    time_label              TEXT        NOT NULL,
    subject                 TEXT        NOT NULL,
    snippet                 TEXT        NOT NULL,
    verification_level      TEXT        NOT NULL CHECK (verification_level IN ('E0', 'E1', 'E2', 'E3', 'E4')),
    verify_label            TEXT        NOT NULL,
    bot_handling            BOOLEAN     NOT NULL DEFAULT FALSE,
    bot_id                  TEXT        REFERENCES bot_identities (bot_id),
    bot_name                TEXT,
    bot_queued_auto_replies INT         NOT NULL DEFAULT 0 CHECK (bot_queued_auto_replies >= 0),
    human_taken_over        BOOLEAN     NOT NULL DEFAULT FALSE,
    taken_over_by           TEXT,
    taken_over_at           TEXT,
    bot_draft_ready_json    JSONB,
    high_risk_pause_json    JSONB,
    pending_send_json       JSONB,
    notice_type             TEXT        NOT NULL DEFAULT 'none' CHECK (notice_type IN ('none', 'blue', 'warn')),
    notice_text             TEXT        NOT NULL DEFAULT '',
    messages_json           JSONB       NOT NULL DEFAULT '[]'::jsonb,
    security_details_json   JSONB       NOT NULL,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

CREATE INDEX IF NOT EXISTS idx_mail_threads_isolation
    ON mail_threads (tenant_id, legal_entity_id, project_id, folder, updated_at DESC);

CREATE TABLE IF NOT EXISTS mail_messages (
    message_id              TEXT        PRIMARY KEY,
    thread_id               TEXT        NOT NULL REFERENCES mail_threads (thread_id) ON DELETE CASCADE,
    tenant_id               TEXT        NOT NULL,
    legal_entity_id         TEXT        NOT NULL,
    project_id              TEXT        NOT NULL,
    rfc822_message_id       TEXT        UNIQUE,
    outgoing                BOOLEAN     NOT NULL,
    sender_display          TEXT        NOT NULL,
    sender_email            TEXT        NOT NULL,
    sender_bot_id           TEXT        REFERENCES bot_identities (bot_id),
    time_label              TEXT        NOT NULL,
    sent_at_iso             TIMESTAMPTZ NOT NULL,
    body_text               TEXT        NOT NULL,
    body_html               TEXT,
    has_remote_images       BOOLEAN     NOT NULL DEFAULT FALSE,
    attachments_json        JSONB       NOT NULL DEFAULT '[]'::jsonb,
    security_snapshot_json  JSONB,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

CREATE INDEX IF NOT EXISTS idx_mail_messages_thread
    ON mail_messages (thread_id, sent_at_iso ASC);

CREATE TABLE IF NOT EXISTS synced_inbound_messages (
    tenant_id           TEXT        NOT NULL,
    legal_entity_id     TEXT        NOT NULL,
    project_id          TEXT        NOT NULL,
    rfc822_message_id   TEXT        NOT NULL,
    synced_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, legal_entity_id, project_id, rfc822_message_id),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

-- 6. Compose Drafts (persists per-vendor overrides including subjectCustomized/bodyCustomized/attachmentsCustomized)
CREATE TABLE IF NOT EXISTS compose_drafts (
    draft_id                  TEXT        PRIMARY KEY,
    tenant_id                 TEXT        NOT NULL,
    legal_entity_id           TEXT        NOT NULL,
    project_id                TEXT        NOT NULL,
    principal_id              TEXT        NOT NULL REFERENCES principals (principal_id),
    mode                      TEXT        NOT NULL CHECK (mode IN ('new', 'reply', 'reply_all', 'forward')),
    thread_id                 TEXT,
    sender_mode               TEXT        NOT NULL CHECK (sender_mode IN ('human', 'bot')),
    bot_id                    TEXT        REFERENCES bot_identities (bot_id),
    to_addr                   TEXT        NOT NULL,
    cc_addr                   TEXT,
    subject                   TEXT        NOT NULL,
    body                      TEXT        NOT NULL,
    quoted_text               TEXT,
    attachments_json          JSONB       NOT NULL DEFAULT '[]'::jsonb,
    bot_originated            BOOLEAN     NOT NULL DEFAULT FALSE,
    approved_by_human         BOOLEAN     NOT NULL DEFAULT FALSE,
    per_vendor_overrides_json JSONB,
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

CREATE INDEX IF NOT EXISTS idx_compose_drafts_isolation
    ON compose_drafts (tenant_id, legal_entity_id, project_id, principal_id);

-- 7. 11-Item Immutable Approval Binding Snapshots + Single-Use CAS
CREATE TABLE IF NOT EXISTS approval_snapshots (
    approval_id           TEXT        PRIMARY KEY,
    action_id             TEXT        NOT NULL UNIQUE,
    tenant_id             TEXT        NOT NULL,
    legal_entity_id       TEXT        NOT NULL,
    project_id            TEXT        NOT NULL,
    principal_id          TEXT        NOT NULL REFERENCES principals (principal_id),
    draft_id              TEXT,
    thread_id             TEXT,
    mailbox_address       TEXT        NOT NULL,
    sender_mode           TEXT        NOT NULL CHECK (sender_mode IN ('human', 'bot')),
    bot_id                TEXT        REFERENCES bot_identities (bot_id),
    fencing_epoch         BIGINT      NOT NULL CHECK (fencing_epoch > 0),
    recipient_email       TEXT        NOT NULL,
    cc_json               JSONB       NOT NULL DEFAULT '[]'::jsonb,
    subject               TEXT        NOT NULL,
    body_digest           TEXT        NOT NULL,
    attachments_digest    TEXT        NOT NULL,
    quoted_digest         TEXT        NOT NULL,
    isolated_thread_scope TEXT        NOT NULL,
    binding_digest        TEXT        NOT NULL,
    frozen_payload_json   JSONB       NOT NULL,
    status                TEXT        NOT NULL DEFAULT 'issued'
                                      CHECK (status IN ('issued', 'consumed', 'expired', 'voided', 'revoked')),
    cas_version           INT         NOT NULL DEFAULT 0,
    expires_at            TIMESTAMPTZ NOT NULL,
    consumed_at           TIMESTAMPTZ,
    voided_at             TIMESTAMPTZ,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (approval_id, action_id),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

CREATE INDEX IF NOT EXISTS idx_approval_snapshots_isolation
    ON approval_snapshots (tenant_id, legal_entity_id, project_id, status);

-- 8. Outbox Idempotency Table (Composite (approval_id, action_id) FK guarantees 1:1 pairing, 0 auto-retries)
CREATE TABLE IF NOT EXISTS mail_send_outbox (
    action_id                 TEXT        PRIMARY KEY,
    approval_id               TEXT        NOT NULL UNIQUE,
    idempotency_key           TEXT        NOT NULL,
    tenant_id                 TEXT        NOT NULL,
    legal_entity_id           TEXT        NOT NULL,
    project_id                TEXT        NOT NULL,
    thread_id                 TEXT,
    recipient_email           TEXT        NOT NULL,
    subject                   TEXT        NOT NULL,
    sender_display            TEXT        NOT NULL,
    sender_mode               TEXT        NOT NULL CHECK (sender_mode IN ('human', 'bot')),
    bot_id                    TEXT        REFERENCES bot_identities (bot_id),
    fencing_epoch             BIGINT      NOT NULL CHECK (fencing_epoch > 0),
    state                     TEXT        NOT NULL CHECK (state IN (
                                          'draft',
                                          'pending_approval',
                                          'submitting',
                                          'accepted_by_provider',
                                          'in_flight_unknown',
                                          'reconciled_not_sent',
                                          'blocked_high_risk'
                                        )),
    rfc822_message_id         TEXT        NOT NULL UNIQUE,
    stalwart_submission_id    TEXT,
    auto_retry_count          INT         NOT NULL DEFAULT 0 CHECK (auto_retry_count = 0),
    lease_owner               TEXT,
    lease_until               TIMESTAMPTZ,
    requires_new_approval     BOOLEAN     NOT NULL DEFAULT FALSE,
    reconcile_finding         TEXT        CHECK (reconcile_finding IN ('confirmed_in_sent', 'confirmed_not_sent')),
    reconciled_by             TEXT,
    reconciled_at             TIMESTAMPTZ,
    status_detail             TEXT        NOT NULL,
    created_at                TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, legal_entity_id, project_id, idempotency_key),
    FOREIGN KEY (approval_id, action_id) REFERENCES approval_snapshots (approval_id, action_id),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

CREATE INDEX IF NOT EXISTS idx_mail_send_outbox_isolation
    ON mail_send_outbox (tenant_id, legal_entity_id, project_id, state);

-- 9. Calendar Events, Read-Only Deadlines & Physically Stripped Private Free/Busy Cache
CREATE TABLE IF NOT EXISTS calendar_events (
    event_id                      TEXT        PRIMARY KEY,
    tenant_id                     TEXT        NOT NULL,
    legal_entity_id               TEXT        NOT NULL,
    project_id                    TEXT        NOT NULL,
    layer                         TEXT        NOT NULL CHECK (layer IN ('work', 'bot')),
    title                         TEXT        NOT NULL,
    event_date                    DATE        NOT NULL,
    start_time                    TEXT        NOT NULL,
    end_time                      TEXT        NOT NULL,
    timezone                      TEXT        NOT NULL DEFAULT 'GMT+8',
    status                        TEXT        NOT NULL CHECK (status IN (
                                              'confirmed',
                                              'reschedule_requested',
                                              'proposed_pending',
                                              'declined',
                                              'cancelled',
                                              'paused_for_review'
                                            )),
    imip_partstat                 TEXT        NOT NULL CHECK (imip_partstat IN (
                                              'NEEDS-ACTION',
                                              'ACCEPTED',
                                              'DECLINED',
                                              'TENTATIVE',
                                              'CANCELLED'
                                            )),
    confirmed_status              TEXT        NOT NULL CHECK (confirmed_status IN (
                                              'confirmed',
                                              'unconfirmed',
                                              'declined',
                                              'cancelled'
                                            )),
    status_label                  TEXT        NOT NULL,
    attendee_email                TEXT,
    attendee_name                 TEXT,
    ical_uid                      TEXT        UNIQUE,
    detail                        TEXT        NOT NULL DEFAULT '',
    can_send_email                BOOLEAN     NOT NULL DEFAULT TRUE,
    original_event_id             TEXT        REFERENCES calendar_events (event_id),
    previous_state_json           JSONB,
    last_email_notification_json  JSONB,
    created_at                    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at                    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

CREATE INDEX IF NOT EXISTS idx_calendar_events_isolation
    ON calendar_events (tenant_id, legal_entity_id, project_id, event_date);

CREATE TABLE IF NOT EXISTS read_only_deadlines (
    deadline_id         TEXT        PRIMARY KEY,
    tenant_id           TEXT        NOT NULL,
    legal_entity_id     TEXT        NOT NULL,
    project_id          TEXT        NOT NULL,
    title               TEXT        NOT NULL,
    deadline_date       DATE        NOT NULL,
    deadline_time       TEXT        NOT NULL,
    timezone            TEXT        NOT NULL DEFAULT 'GMT+8',
    source_label        TEXT        NOT NULL,
    source_system       TEXT        NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

-- Private Free/Busy Cache: PHYSICALLY omits summary/title/location/description/attendees
CREATE TABLE IF NOT EXISTS private_freebusy_cache (
    block_id          TEXT        PRIMARY KEY,
    tenant_id         TEXT        NOT NULL,
    legal_entity_id   TEXT        NOT NULL,
    principal_id      TEXT        NOT NULL REFERENCES principals (principal_id) ON DELETE CASCADE,
    event_date        DATE        NOT NULL,
    start_time        TEXT        NOT NULL,
    end_time          TEXT        NOT NULL,
    timezone          TEXT        NOT NULL DEFAULT 'GMT+8',
    busy_status       TEXT        NOT NULL CHECK (busy_status IN ('BUSY', 'TENTATIVE', 'OOO')),
    ingest_source     TEXT        NOT NULL CHECK (ingest_source IN ('freebusy_only', 'stripped_on_ingest')),
    synced_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

CREATE TABLE IF NOT EXISTS private_calendar_auth (
    principal_id      TEXT        PRIMARY KEY REFERENCES principals (principal_id) ON DELETE CASCADE,
    tenant_id         TEXT        NOT NULL,
    legal_entity_id   TEXT        NOT NULL,
    auth_state        TEXT        NOT NULL CHECK (auth_state IN ('authorized', 'revoked')),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

-- 10. Contacts & Cross-Address Identifiers (same-name never auto-merged)
CREATE TABLE IF NOT EXISTS contacts (
    contact_id                     TEXT        PRIMARY KEY,
    tenant_id                      TEXT        NOT NULL,
    legal_entity_id                TEXT        NOT NULL,
    project_id                     TEXT        NOT NULL,
    group_type                     TEXT        NOT NULL CHECK (group_type IN ('vendor', 'bot')),
    kind                           TEXT        NOT NULL CHECK (kind IN ('person', 'organization', 'external_bot')),
    name                           TEXT        NOT NULL,
    org                            TEXT        NOT NULL,
    role_label                     TEXT,
    independent_verify_phone_json  JSONB,
    regular_phones_json            JSONB       NOT NULL DEFAULT '[]'::jsonb,
    verification_level             TEXT        NOT NULL CHECK (verification_level IN ('E0', 'E1', 'E2', 'E3', 'E4')),
    verify_label                   TEXT        NOT NULL,
    verify_evidence_json           JSONB       NOT NULL DEFAULT '[]'::jsonb,
    tags_json                      JSONB       NOT NULL DEFAULT '[]'::jsonb,
    note                           TEXT        NOT NULL DEFAULT '',
    same_name_peer_ids_json        JSONB       NOT NULL DEFAULT '[]'::jsonb,
    created_at                     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

CREATE INDEX IF NOT EXISTS idx_contacts_isolation
    ON contacts (tenant_id, legal_entity_id, project_id, group_type);

CREATE TABLE IF NOT EXISTS contact_identifiers (
    identifier_id      TEXT        PRIMARY KEY,
    contact_id         TEXT        NOT NULL REFERENCES contacts (contact_id) ON DELETE CASCADE,
    tenant_id          TEXT        NOT NULL,
    legal_entity_id    TEXT        NOT NULL,
    email              TEXT        NOT NULL,
    status             TEXT        NOT NULL CHECK (status IN ('primary', 'historical', 'pending_review')),
    effective_from     TEXT        NOT NULL,
    effective_until    TEXT,
    verified_by_review BOOLEAN     NOT NULL DEFAULT FALSE,
    note               TEXT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

CREATE INDEX IF NOT EXISTS idx_contact_identifiers_contact
    ON contact_identifiers (contact_id, status);

-- 11. 6-Channel x 5-Timestamp Revocation Ledger & Offline Encrypted Handover Packages
CREATE TABLE IF NOT EXISTS handover_packages (
    package_id                  TEXT        PRIMARY KEY,
    handover_id                 TEXT        NOT NULL UNIQUE,
    bot_id                      TEXT        NOT NULL REFERENCES bot_identities (bot_id),
    tenant_id                   TEXT        NOT NULL,
    legal_entity_id             TEXT        NOT NULL,
    project_id                  TEXT        NOT NULL,
    stopped_at                  TIMESTAMPTZ NOT NULL,
    successor_type              TEXT        NOT NULL CHECK (successor_type IN ('none', 'human', 'new_bot')),
    successor_name              TEXT,
    acceptance_status           TEXT        NOT NULL CHECK (acceptance_status IN ('not_assigned', 'pending_acceptance', 'accepted')),
    accepted_at                 TIMESTAMPTZ,
    manifest_sha256             TEXT        NOT NULL,
    signature_fingerprint       TEXT        NOT NULL,
    quorum_policy               TEXT        NOT NULL,
    offline_cli_command         TEXT        NOT NULL,
    metadata_json               JSONB       NOT NULL,
    bundle_json                 JSONB       NOT NULL,
    ops_cipher_blob_ref         TEXT        NOT NULL,
    sensitive_cipher_blob_ref   TEXT        NOT NULL,
    -- NEVER store private keys or Shamir decryption shares in online BFF DB
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

CREATE INDEX IF NOT EXISTS idx_handover_packages_isolation
    ON handover_packages (tenant_id, legal_entity_id, project_id, bot_id);

CREATE TABLE IF NOT EXISTS bot_revocation_channels (
    revocation_row_id       TEXT        PRIMARY KEY,
    handover_id             TEXT        NOT NULL REFERENCES handover_packages (handover_id) ON DELETE CASCADE,
    bot_id                  TEXT        NOT NULL REFERENCES bot_identities (bot_id),
    tenant_id               TEXT        NOT NULL,
    legal_entity_id         TEXT        NOT NULL,
    channel_id              TEXT        NOT NULL,
    channel_type            TEXT        NOT NULL CHECK (channel_type IN (
                                        'app_password',
                                        'oauth_token_consent',
                                        'active_session',
                                        'forwarding_filter_rule',
                                        'caldav_token',
                                        'mailbox_human_usability'
                                      )),
    channel_name            TEXT        NOT NULL,
    state                   TEXT        NOT NULL CHECK (state IN (
                                        'revoked_confirmed',
                                        'pending_verification',
                                        'retry_scheduled',
                                        'failed_manual_required',
                                        'not_applicable'
                                      )),
    authorization_ended_at  TIMESTAMPTZ NOT NULL,
    internal_blocked_at     TIMESTAMPTZ NOT NULL,
    submitted_at            TIMESTAMPTZ,
    provider_accepted_at    TIMESTAMPTZ,
    provider_receipt_at     TIMESTAMPTZ,
    updated_at              TIMESTAMPTZ NOT NULL,
    detail                  TEXT        NOT NULL,
    UNIQUE (handover_id, channel_type),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

-- 12. Hash-Chained Immutable Audit Event Log (concurrency serialized via pg_advisory_xact_lock)
CREATE TABLE IF NOT EXISTS audit_event_chain (
    seq_id              BIGSERIAL   PRIMARY KEY,
    tenant_id           TEXT        NOT NULL,
    legal_entity_id     TEXT        NOT NULL,
    project_id          TEXT        NOT NULL,
    actor_principal_id  TEXT        NOT NULL,
    event_type          TEXT        NOT NULL,
    resource_type       TEXT        NOT NULL,
    resource_id         TEXT        NOT NULL,
    payload_json        JSONB       NOT NULL DEFAULT '{}'::jsonb,
    prev_hash           TEXT        NOT NULL,
    event_hash          TEXT        NOT NULL UNIQUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (tenant_id, legal_entity_id) REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

CREATE INDEX IF NOT EXISTS idx_audit_chain_isolation
    ON audit_event_chain (tenant_id, legal_entity_id, project_id, seq_id DESC);

COMMIT;
