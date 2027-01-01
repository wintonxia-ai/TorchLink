BEGIN;

CREATE TABLE bot_inbound_webhooks (
    bot_id TEXT PRIMARY KEY REFERENCES bot_identities (bot_id) ON DELETE CASCADE,
    tenant_id TEXT NOT NULL,
    legal_entity_id TEXT NOT NULL,
    project_id TEXT NOT NULL,
    credential_id TEXT REFERENCES bot_gateway_credentials (credential_id) ON DELETE CASCADE,
    revision XID8 NOT NULL DEFAULT pg_current_xact_id(),
    enabled_from TIMESTAMPTZ,
    url_box TEXT,
    last_test_at TIMESTAMPTZ,
    last_attempt UUID,
    last_status SMALLINT CHECK (last_status BETWEEN 200 AND 599),
    last_error_category TEXT CHECK (last_error_category IN (
        'key', 'policy', 'dns', 'tls', 'redirect', 'network', 'timeout', 'http'
    )),
    CHECK ((url_box IS NULL) = (credential_id IS NULL)),
    CHECK (enabled_from IS NULL OR url_box IS NOT NULL),
    FOREIGN KEY (tenant_id, legal_entity_id)
        REFERENCES tenants_legal_entities (tenant_id, legal_entity_id)
);

COMMIT;
