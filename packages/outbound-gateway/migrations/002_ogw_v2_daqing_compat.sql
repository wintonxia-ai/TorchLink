BEGIN;
SET LOCAL ROLE tl_ogw_owner;
SET LOCAL search_path = pg_catalog, tl_ogw;
CREATE TABLE tl_ogw.v2_bindings (
  space_key text COLLATE "C" NOT NULL CHECK (space_key ~ '^[0-9a-f]{64}$'),
  caller_subject text COLLATE "C" NOT NULL
    CHECK (caller_subject ~ '^(bot|principal):[^[:space:]]+$'),
  sender_address text COLLATE "C" NOT NULL CHECK (sender_address <> ''),
  account_id text COLLATE "C" NOT NULL CHECK (account_id <> ''),
  identity_id text COLLATE "C" NOT NULL CHECK (identity_id <> ''),
  credential_ref text COLLATE "C" NOT NULL UNIQUE
    CHECK (credential_ref ~ '^[0-9a-f]{64}$'),
  policy_id text COLLATE "C" NOT NULL CHECK (policy_id ~ '^[A-Za-z0-9_-]{1,64}$'),
  PRIMARY KEY (space_key,caller_subject,sender_address),
  UNIQUE (space_key,caller_subject,sender_address,account_id,identity_id)
);
ALTER TABLE tl_ogw.outbound_actions
  ADD COLUMN space_key text COLLATE "C",
  ADD COLUMN wire_domain text COLLATE "C",
  ADD COLUMN wire_id text COLLATE "C" GENERATED ALWAYS AS
    (encode(sha256(decode('544c2d5246432f763200' || effect_key,'hex')),
            'hex') || '@' || wire_domain) STORED,
  ADD COLUMN to_list text[] COLLATE "C",
  ADD COLUMN cc_list text[] COLLATE "C",
  ADD COLUMN bcc_list text[] COLLATE "C",
  ADD CONSTRAINT ogw_wire_unique UNIQUE (wire_id),
  ADD CONSTRAINT ogw_domain CHECK (wire_domain IS NULL OR (
    length(wire_domain) <= 191 AND wire_domain !~ '[.]invalid$'
    AND wire_domain ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$')),
  ADD CONSTRAINT ogw_v2_binding FOREIGN KEY
    (space_key,caller_subject,sender_address,account_id,identity_id)
    REFERENCES tl_ogw.v2_bindings
    (space_key,caller_subject,sender_address,account_id,identity_id),
  ADD CONSTRAINT ogw_recips CHECK (
    CASE WHEN space_key IS NULL THEN
      to_list IS NULL AND cc_list IS NULL AND bcc_list IS NULL
    ELSE wire_domain IS NOT NULL AND to_list IS NOT NULL
      AND cc_list IS NOT NULL AND bcc_list IS NOT NULL
      AND cardinality(to_list) > 0 AND to_list[1] IS NOT DISTINCT FROM recipient
      AND cardinality(to_list || cc_list || bcc_list) <= 20
      AND array_position(to_list || cc_list || bcc_list,NULL) IS NULL
      AND array_position(to_list || cc_list || bcc_list,'') IS NULL
    END);
REVOKE ALL ON tl_ogw.v2_bindings FROM PUBLIC, tl_ogw_writer, tl_ogw_reader;
GRANT SELECT ON tl_ogw.v2_bindings TO tl_ogw_reader, tl_ogw_writer;
GRANT INSERT ON tl_ogw.v2_bindings TO tl_ogw_writer;
COMMIT;
