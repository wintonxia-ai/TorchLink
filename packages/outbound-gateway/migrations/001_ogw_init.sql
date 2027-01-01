BEGIN;
CREATE ROLE tl_ogw_owner NOLOGIN NOINHERIT;
CREATE ROLE tl_ogw_writer LOGIN NOINHERIT;
CREATE ROLE tl_ogw_reader LOGIN NOINHERIT;
DO $db$
BEGIN
  EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO tl_ogw_writer, tl_ogw_reader',
                 current_database());
END;
$db$;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA tl_ogw AUTHORIZATION tl_ogw_owner;
SET LOCAL ROLE tl_ogw_owner;
SET LOCAL search_path = pg_catalog, tl_ogw;
REVOKE ALL ON SCHEMA tl_ogw FROM PUBLIC;
CREATE TABLE tl_ogw.outbound_actions (
  effect_key text COLLATE "C" PRIMARY KEY CHECK (effect_key ~ '^[0-9a-f]{64}$'),
  action_id uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
  caller_subject text COLLATE "C" NOT NULL CHECK (caller_subject <> ''),
  sender_address text COLLATE "C" NOT NULL CHECK (sender_address <> ''),
  recipient text COLLATE "C" NOT NULL CHECK (recipient <> ''),
  account_id text COLLATE "C" NOT NULL CHECK (account_id <> ''),
  identity_id text COLLATE "C" NOT NULL CHECK (identity_id <> ''),
  intent_sha256 bytea NOT NULL CHECK (octet_length(intent_sha256) = 32),
  rfc_message_id text COLLATE "C" GENERATED ALWAYS AS
    (encode(sha256(decode('544c2d5246432f763100' || effect_key,'hex')),
            'hex') || '@tl.invalid') STORED UNIQUE NOT NULL,
  state text NOT NULL DEFAULT 'pending'
    CHECK (state IN ('pending','claimed','accepted','rejected','reconcile_pending')),
  state_version bigint NOT NULL DEFAULT 1 CHECK (state_version > 0),
  jmap_submission_id text,
  jmap_email_id text,
  error_code text,
  created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT statement_timestamp(),
  claimed_at timestamptz,
  CHECK ((state = 'pending' AND claimed_at IS NULL) OR state = 'rejected'
    OR (state IN ('claimed','accepted','reconcile_pending') AND claimed_at IS NOT NULL)),
  CHECK ((state = 'accepted' AND coalesce(jmap_submission_id,'') <> ''
          AND coalesce(jmap_email_id,'') <> '')
    OR (state <> 'accepted' AND jmap_submission_id IS NULL AND jmap_email_id IS NULL)),
  CHECK (CASE state
    WHEN 'rejected' THEN error_code IS NOT NULL AND error_code IN
      ('REVOKED','PREP_FAILED','GUARD_FAILED')
    WHEN 'reconcile_pending' THEN error_code IS NOT NULL AND error_code IN
      ('UNCONFIRMED','CLAIM_EXPIRED','NO_PROOF','CONFLICT','LOOKUP_FAILED')
    ELSE error_code IS NULL END),
  UNIQUE (account_id, jmap_submission_id)
);
CREATE TABLE tl_ogw.revocations (
  target_kind text NOT NULL CHECK (target_kind IN ('sender_address','caller_subject')),
  target_value text COLLATE "C" NOT NULL CHECK (target_value <> ''),
  revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revocation_epoch bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
  PRIMARY KEY (target_kind, target_value)
);
CREATE TABLE tl_ogw.audit_events (
  event_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  actor_subject text NOT NULL,
  event_type text NOT NULL CHECK (event_type IN
    ('registered','claimed','rejected','accepted_direct','uncertain',
     'accepted_lookup','unresolved','revoked')),
  action_id uuid REFERENCES tl_ogw.outbound_actions(action_id),
  state_version bigint,
  revocation_epoch bigint UNIQUE REFERENCES tl_ogw.revocations(revocation_epoch),
  reason text,
  CHECK ((event_type = 'revoked' AND revocation_epoch IS NOT NULL
          AND action_id IS NULL AND state_version IS NULL)
    OR (event_type <> 'revoked' AND revocation_epoch IS NULL
          AND action_id IS NOT NULL AND state_version IS NOT NULL)),
  UNIQUE (action_id, state_version)
);
REVOKE ALL ON ALL TABLES IN SCHEMA tl_ogw FROM PUBLIC, tl_ogw_reader, tl_ogw_writer;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA tl_ogw FROM PUBLIC, tl_ogw_reader, tl_ogw_writer;
GRANT USAGE ON SCHEMA tl_ogw TO tl_ogw_reader, tl_ogw_writer;
GRANT SELECT ON ALL TABLES IN SCHEMA tl_ogw TO tl_ogw_reader, tl_ogw_writer;
GRANT INSERT ON ALL TABLES IN SCHEMA tl_ogw TO tl_ogw_writer;
GRANT UPDATE (state,state_version,claimed_at,updated_at,jmap_submission_id,
              jmap_email_id,error_code) ON tl_ogw.outbound_actions TO tl_ogw_writer;
RESET ROLE;
ALTER ROLE tl_ogw_reader SET default_transaction_read_only = on;
COMMIT;
