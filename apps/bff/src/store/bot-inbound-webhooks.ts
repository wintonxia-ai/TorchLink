import type { Pool, PoolClient } from 'pg';
import { normalizeValidMailboxEmail } from '../auth/host-assertion';
import { hash, seal } from '../crypto/inbound-url';

export type Identity = [string, string, string, string];

export interface Delivery {
  key: Identity;
  epoch: string;
  mailbox: string;
  fresh: boolean;
  threadId: string;
  messageId: string;
  provider: string;
  times: unknown[];
}

export interface Result {
  lastStatus: number | null;
  lastErrorCategory: 'key' | 'policy' | 'dns' | 'tls' | 'network' | 'timeout' | 'http' | 'redirect' | null;
}

export interface Operation {
  key: Identity;
  method?: string;
  session?: string;
  match?: string;
  save?: { url: string; secret: Buffer };
  delivery?: Delivery;
  attempt?: string;
  revision?: string;
  fingerprint?: string;
  result?: Result;
}

const scope = 'tenant_id=$1 AND legal_entity_id=$2 AND project_id=$3';
const owner = `${scope} AND bot_id=$4`;
const columns = '(tenant_id, legal_entity_id, project_id, bot_id)';

const inspect = `
  SELECT b.fencing_epoch::text AS epoch, b.mailbox_address AS mailbox,
         c.credential_id AS current_id, w.credential_id AS saved_id, w.url_box AS box,
         w.enabled_from IS NOT NULL AS active, w.revision::text AS revision,
         pg_current_xact_id()::text AS next, w.last_status, w.last_error_category
    FROM (SELECT * FROM bot_identities WHERE ${owner}) b
    LEFT JOIN bot_gateway_credentials c ON c.bot_id=b.bot_id
     AND (c.tenant_id,c.legal_entity_id,c.project_id)=($1,$2,$3)
     AND c.revoked_at IS NULL AND c.fencing_epoch=b.fencing_epoch
     AND (c.expires_at IS NULL OR c.expires_at>clock_timestamp())
     AND b.lifecycle_state='active' AND b.revoked_at IS NULL
     AND coalesce(b.binding_meta_json->>'status','bound') IN ('token_issued','bound')
    LEFT JOIN bot_inbound_webhooks w ON w.bot_id=b.bot_id
     AND (w.tenant_id,w.legal_entity_id,w.project_id)=($1,$2,$3)
   WHERE $5::text IS NULL OR EXISTS (
     SELECT FROM auth_sessions s JOIN principals p USING (principal_id, tenant_id, legal_entity_id)
      WHERE s.session_id=$5 AND s.tenant_id=$1 AND s.legal_entity_id=$2 AND $3=ANY(p.authorized_project_ids)
        AND s.auth_mode='httponly_cookie' AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
        AND p.status='active' AND p.primary_role='manager' AND NOT ('ops_admin'=ANY(p.roles)))`;

async function visible(client: PoolClient, d: Delivery) {
  const { rows } = await client.query({
    name: 'w25-visible',
    text: `SELECT to_char($7::timestamptz AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS received
       FROM (SELECT * FROM bot_inbound_webhooks WHERE ${owner}) w
       JOIN mail_threads t USING ${columns}
       JOIN mail_messages m USING (tenant_id, legal_entity_id, project_id, thread_id)
       CROSS JOIN (SELECT clock_timestamp() AS stamp) n
      WHERE t.thread_id=$5 AND m.message_id=$6 AND m.outgoing=false
        AND t.internal_forward_meta_json IS NULL AND m.created_at>w.enabled_from
        AND NOT EXISTS (SELECT FROM jsonb_array_elements(t.labels_json) l
          WHERE l->>'id' IN ('tag-internal','tag-internal-bot'))
        AND (SELECT count(*) FROM jsonb_array_elements(t.messages_json) x WHERE x->>'id'=$6)=1
        AND (NOT $8::boolean OR (t.mailbox_id='mbx_'||$4 AND NOT EXISTS (
          SELECT FROM mail_messages prev WHERE prev.thread_id=$5 AND prev.created_at<=m.created_at
            AND prev.message_id<>$6)))
        AND NOT EXISTS (SELECT FROM unnest($9::timestamptz[]) v WHERE v<=w.enabled_from
          OR v<n.stamp-interval '300 seconds' OR v>n.stamp+interval '1 second')
        AND NOT EXISTS (SELECT FROM bot_identities WHERE lower(mailbox_address)=lower(m.sender_email))
        AND NOT EXISTS (SELECT FROM principals WHERE lower(mailbox_address)=lower(m.sender_email))
        AND NOT EXISTS (SELECT FROM principals WHERE tenant_id=$1 AND legal_entity_id=$2
          AND corp_email IS NOT NULL AND lower(corp_email)=lower(m.sender_email))
        AND NOT EXISTS (SELECT FROM enterprise_profiles
          WHERE lower(bot_subdomain)=lower(split_part(m.sender_email,'@',2)))
        AND NOT EXISTS (SELECT FROM mail_send_outbox WHERE ${scope}
          AND lower(btrim(rfc822_message_id,'<> '))=lower(btrim(m.rfc822_message_id,'<> ')))
        AND NOT EXISTS (SELECT FROM mail_messages WHERE ${scope} AND outgoing
          AND rfc822_message_id IS NOT NULL
          AND lower(btrim(rfc822_message_id,'<> '))=lower(btrim(m.rfc822_message_id,'<> ')))
      FOR SHARE OF t,m`,
    values: [...d.key, d.threadId, d.messageId, d.times[0], d.fresh, d.times],
  });
  if (!rows[0]) throw 409;
  return rows[0].received as string;
}

async function apply(client: PoolClient, op: Operation, ready: boolean) {
  const { key, method, delivery, attempt, result, save } = op;
  const claim = delivery && !op.revision ? hash(['resend', delivery.provider, key[3]]) : undefined;
  if (method !== 'GET') {
    for (const table of ['bot_identities', 'bot_gateway_credentials', 'bot_inbound_webhooks']) {
      const filter = table === 'bot_gateway_credentials' ? ' AND revoked_at IS NULL' : '';
      // Serialize all Bot changes without blocking inbound thread foreign key checks.
      const lock = table === 'bot_identities' ? 'NO KEY UPDATE' : 'UPDATE';
      // Lock only the Bot owning this incoming message. This can reject, never authorize:
      // visible() must still read and lock the current message after all three owner locks.
      const message = table === 'bot_identities' && !result ? delivery : undefined;
      const owns = message ? ` AND EXISTS (
        SELECT FROM mail_threads t JOIN mail_messages m USING (tenant_id, legal_entity_id, project_id, thread_id)
         WHERE t.tenant_id=$1 AND t.legal_entity_id=$2 AND t.project_id=$3 AND t.bot_id=$4
           AND t.thread_id=$5 AND m.message_id=$6 AND NOT m.outgoing)` : '';
      const locked = await client.query({
        name: message ? 'w25-lock-delivery' : `w25-lock-${table}`,
        text: `SELECT 1 FROM ${table} WHERE ${owner}${filter}${owns} FOR ${lock}`,
        values: message ? [...key, message.threadId, message.messageId] : key,
      });
      if (message && locked.rowCount !== 1) throw 409;
      // After the Bot lock, a prior commit can only deny work. Admission still requires
      // fresh binding, message and watermark checks plus an atomic insert below.
      if (table === 'bot_identities' && claim) {
        const previous = await client.query(
          `SELECT 1 FROM internal_idempotency_keys
            WHERE ${scope} AND idempotency_key='W25 inbound:'||$4`,
          [...key.slice(0, 3), claim],
        );
        if (previous.rowCount !== 0) throw 409;
      }
    }
  }
  // Reuse only the prepared plan. Bind and read the current authority on every visit.
  const { rows } = await client.query({
    name: 'w25-inspect',
    text: inspect,
    values: [...key, op.session ?? null],
  });
  const row = rows[0];
  if (!row) throw 404;
  const tag = () => `"${hash([op.session ?? '', ...key, row.revision ?? '0'])}"`;
  if (method && method !== 'GET' && op.match !== tag()) throw 412;
  if (op.revision && row.revision !== op.revision) throw 412;
  const mailbox = normalizeValidMailboxEmail(row.mailbox);
  const digest = hash(mailbox ?? '');
  const bound = Boolean(ready && mailbox && row.current_id);
  if (method === 'PUT' && !bound) throw 409;
  const binding = (revision: string) => [...key, row.current_id, row.epoch, revision, digest];
  let enabled = Boolean(bound && row.active && row.saved_id === row.current_id);
  let receivedAtIso: string | undefined;
  if (save || method === 'PATCH' || method === 'DELETE') {
    const keep = method === 'PATCH';
    const box = save ? seal(save.url, save.secret, binding(row.next)) : keep ? row.box : null;
    const id = save ? row.current_id : keep ? row.saved_id : null;
    const change = await client.query(
      `INSERT INTO bot_inbound_webhooks AS w
         (tenant_id,legal_entity_id,project_id,bot_id,url_box,credential_id,enabled_from)
       VALUES ($1,$2,$3,$4,$5,$6,CASE WHEN $7 THEN clock_timestamp() END)
       ON CONFLICT (bot_id) DO UPDATE SET revision=pg_current_xact_id(),
         url_box=$5, credential_id=$6, enabled_from=excluded.enabled_from,
         last_attempt=NULL, last_status=NULL, last_error_category=NULL
       WHERE (w.tenant_id,w.legal_entity_id,w.project_id)=($1,$2,$3)`,
      [...key, box, id, Boolean(save)],
    );
    if (change.rowCount !== 1) throw 404;
    Object.assign(row, { box, revision: row.next, last_status: null, last_error_category: null });
    enabled = Boolean(save);
  } else if (attempt) {
    if (!enabled) throw 409;
    if (op.fingerprint && op.fingerprint !== hash([...binding(row.revision), row.box])) throw 412;
    if (delivery && (row.epoch !== delivery.epoch || delivery.mailbox !== digest)) throw 409;
    if (delivery && !result) {
      receivedAtIso = await visible(client, delivery);
      if (!receivedAtIso || new Date(receivedAtIso).toISOString() !== receivedAtIso) throw 409;
    }
    if (result) {
      await client.query(
        `UPDATE bot_inbound_webhooks SET last_status=$7,last_error_category=$8
          WHERE ${owner} AND revision::text=$5 AND last_attempt=$6`,
        [...key, op.revision, attempt, result.lastStatus, result.lastErrorCategory],
      );
    } else if (!op.revision) {
      if (claim) {
        const won = await client.query(
          `INSERT INTO internal_idempotency_keys
             (tenant_id,legal_entity_id,project_id,idempotency_key,route_key,request_hash,status_code,response_json)
           VALUES ($1,$2,$3,'W25 inbound:'||$4,'mail.inbound',$4,204,'{}')
           ON CONFLICT DO NOTHING RETURNING 1`,
          [...key.slice(0, 3), claim],
        );
        if (won.rowCount !== 1) throw 409;
      }
      const update = await client.query(
        `UPDATE bot_inbound_webhooks SET last_attempt=$5,
           last_test_at=CASE WHEN $6 THEN clock_timestamp() ELSE last_test_at END
         WHERE ${owner} AND (NOT $6 OR last_test_at IS NULL OR
           last_test_at<=clock_timestamp()-interval '60 seconds')`,
        [...key, attempt, !delivery],
      );
      if (update.rowCount !== 1) throw 429;
    }
  }
  return {
    etag: tag(),
    revision: String(row.revision ?? '0'),
    binding: binding(row.revision),
    box: row.box as string,
    receivedAtIso,
    view: {
      enabled,
      masked: row.box ? '********' : null,
      lastStatus: row.last_status,
      lastErrorCategory: row.last_error_category,
      ...result,
    },
  };
}

export class WebhookStore {
  constructor(private pool: Pool) {
    pool.on('error', () => {});
  }

  // Open the bounded pool before serving a burst. Cold starts must not block ingestion.
  async prepare() {
    const clients = await Promise.allSettled([this.pool.connect(), this.pool.connect()]);
    for (const client of clients) {
      if (client.status === 'fulfilled') client.value.release();
    }
  }

  close() {
    return this.pool.end();
  }

  async run(op: Operation, ready: boolean, signal: AbortSignal, end = Infinity) {
    const due = performance.now() + 150;
    if (signal.aborted || due > end || this.pool.waitingCount >= 6) throw 503;
    // pg cannot cancel a queued checkout. Keep ownership until the driver settles.
    const client = await new Promise<PoolClient>((resolve, reject) => {
      const fail = () => reject(503);
      const pending = this.pool.connect();
      signal.addEventListener('abort', fail, { once: true });
      pending.then(value => {
        signal.removeEventListener('abort', fail);
        if (signal.aborted) value.release();
        else resolve(value);
      }, () => {
        signal.removeEventListener('abort', fail);
        fail();
      });
      if (signal.aborted) {
        signal.removeEventListener('abort', fail);
        fail();
      }
    });
    let released = false;
    const cancel = () => {
      if (released) return;
      released = true;
      client.release(true);
    };
    const timer = setTimeout(cancel, Math.min(150, end - performance.now()));
    signal.addEventListener('abort', cancel, { once: true });
    try {
      signal.throwIfAborted();
      if (performance.now() >= due) throw Error('checkout expired');
      await client.query('BEGIN');
      if (released) throw 503;
      const value = await apply(client, op, ready);
      if (released) throw 503;
      const commit = await client.query('COMMIT');
      if (released || commit.command !== 'COMMIT') throw 503;
      released = true;
      client.release();
      return value;
    } catch (error) {
      const locked = (error as { code?: string } | null)?.code === '55P03';
      if (!released && (typeof error === 'number' || locked)) {
        const rolledBack = await client.query('ROLLBACK').catch(() => null);
        if (!released && rolledBack?.command === 'ROLLBACK') {
          released = true;
          client.release();
        }
      }
      cancel();
      throw typeof error === 'number' ? error : 503;
    } finally {
      clearTimeout(timer);
      signal.removeEventListener('abort', cancel);
    }
  }
}
