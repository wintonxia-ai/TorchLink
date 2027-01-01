CREATE INDEX idx_principals_tenant_legal_corp_email_lower
    ON principals (tenant_id, legal_entity_id, lower(corp_email))
    WHERE corp_email IS NOT NULL;
