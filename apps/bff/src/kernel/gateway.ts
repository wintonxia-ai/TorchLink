import { createHash, createPrivateKey, randomBytes, sign } from 'node:crypto';
import { request } from 'node:https';
import { once } from 'node:events';
import { json } from 'node:stream/consumers';
import { z } from 'zod';
import type { FastifyReply } from 'fastify';
import type { BffStore, IsolationScope, BotEntity, PrincipalRecord } from '../store/types';
import type { KernelSubmitEmailRequest, KernelSubmitCalendarInvitationRequest, KernelSubmitEmailResult, SelfHostedMailKernelAdapter } from './types';
import { StalwartKernelAdapter } from './stalwart-kernel-adapter';
import { PgBffStore } from '../store/pg-store';

type Mail = KernelSubmitEmailRequest | KernelSubmitCalendarInvitationRequest;
type Owner = ReturnType<typeof owner>;
type Entry = { effect_key: string; intent_sha256: string };
type RecordData = { source: string; owner: Owner; actor: string; action: string; root: string; entries: Entry[]; nonce: string };
// Each plan is local to an authenticated request. No caller can supply a signing context.
type Context = { store: BffStore; scope: IsolationScope; bot?: BotEntity; user?: PrincipalRecord; credential?: string; session?: string };
export type Publisher = (id: Owner, secret?: string) => Promise<{ account_id: string; identity_id: string; policy_id: string }>;
const hex = z.string().regex(/^[0-9a-f]{64}$/);
const uuid = z.string().regex(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
const actionDto = z.object({
  effect_key: hex, action_id: uuid, state_version: z.string().regex(/^[1-9]\d*$/),
  state: z.enum(['pending', 'claimed', 'accepted', 'rejected', 'reconcile_pending']), error_code: z.string().nullable()
}).strict();
const texts = {
  all_accepted: '全部受理，未保证到箱', all_failed: '全部投递失败', all_unknown: '逐人结果未知',
  mixed: '部分受理、部分失败', failed_unknown: '有失败且仍有未明', some_unknown: '部分受理，其余未明'
};
const count = z.number().int().min(0).max(20);
const summary = z.object({ accepted: count, failed: count, unknown: count, result: z.string() }).strict().transform((v) => {
  const { accepted: a, failed: r, unknown: u } = v;
  const n = a + r + u;
  const all = a === n ? 'all_accepted' : r === n ? 'all_failed' : 'all_unknown';
  const part = u ? r ? 'failed_unknown' : 'some_unknown' : 'mixed';
  const result = [a, r, u].includes(n) ? all : part;
  if (!n || n > 20 || v.result !== result) throw Error('UNCONFIRMED');
  return { n, result, message: texts[result], unknown: u };
});
const selected = z.object({ action: actionDto, recipient_summary: summary.nullable() }).strict();
const receipt = selected.extend({
  first: z.boolean(), rfc_message_id: z.string(), jmap_submission_id: z.string().min(1).nullable(),
  uploaded_blob_ids: z.record(z.string().min(1))
}).strict();
const nonce = () => randomBytes(32).toString('hex');
const hash = (tag: string, data: unknown) => createHash('sha256').update(tag + '\0').update(JSON.stringify(data, (k, v) => {
  if (typeof v === 'number' && !Number.isSafeInteger(v)) throw new Error('INVALID_REQUEST');
  if (k === 'contentBase64' && typeof v === 'string') return createHash('sha256').update(Buffer.from(v, 'base64')).digest('hex');
  if (!v || typeof v !== 'object' || Array.isArray(v)) return v;
  return Object.fromEntries(Object.keys(v).sort().map(key => [key, v[key]]));
})).digest('hex');
function owner(s: IsolationScope, caller_subject: string, from: string) {
  return { space_key: hash('TL-SPACE/v2', [s.tenantId, s.legalEntityId, s.projectId]), caller_subject, sender_address: from.trim().toLowerCase() };
}
const marker = { tenantId: 'ogw:', legalEntityId: 'ogw:', projectId: 'ogw:' };
const mode = new WeakMap<BffStore, boolean>();
export const enforced = (store: BffStore) => mode.get(store) === true;
const fail = (statusCode: number, message: string): never => { throw Object.assign(new Error(message), { statusCode }) };
const keyName = (scope: string) => 'OGW_SIGN_' + scope.replace(':', '_').toUpperCase();
async function api(path: string, scope = '', id?: Owner, body?: object, extra = {}) {
  const env = process.env, nbf = Math.floor(Date.now() / 1000);
  const base = new URL(env.OGW_BASE_URL!);
  if (base.protocol !== 'https:' || base.origin !== env.OGW_BASE_URL || !env.OGW_CA_PEM) throw Error('UNAVAILABLE');
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (id) {
    const sub = ['send', 'lookup'].includes(scope) ? id.caller_subject : env.OGW_CONTROL;
    const claims = { ...id, ...extra, sub, scope, nbf, exp: nbf + 60, iss: env.OGW_ISSUER, aud: 'tl-ogw-v2' };
    const msg = [{ alg: 'EdDSA' }, claims].map(o => Buffer.from(JSON.stringify(o)).toString('base64url')).join('.');
    headers.authorization = 'Bearer ' + msg + '.' + sign(null, Buffer.from(msg), env[keyName(scope)]!).toString('base64url');
  }
  const req = request(new URL(path, base), {
    method: body ? 'POST' : 'GET', headers, ca: env.OGW_CA_PEM, rejectUnauthorized: true,
    agent: false, signal: AbortSignal.timeout(scope === 'send' ? 24000 : 3000)
  });
  const response = once(req, 'response');
  req.end(body ? JSON.stringify(body) : undefined);
  const [res] = await response as [import('node:http').IncomingMessage];
  let bytes = 0;
  res.on('data', chunk => {
    bytes += chunk.length;
    if (bytes > 65536) res.destroy(Error('UNAVAILABLE'));
  });
  const data: unknown = await json(res);
  if (!res.complete || res.headers['cache-control'] !== 'no-store') throw Error('UNAVAILABLE');
  return { status: res.statusCode!, data };
}

export async function GatewayBackedKernelAdapter(store: BffStore, kernel: SelfHostedMailKernelAdapter) {
  const env = process.env, on = env.TORCHLINK_OGW_MODE === 'enforce';
  if (![undefined, 'off', 'enforce'].includes(env.TORCHLINK_OGW_MODE)) throw Error('Invalid gateway mode');
  const prior = store instanceof PgBffStore && await store.getInternalIdempotencyKey(marker, 'ogw:mode');
  if (prior && !env.TORCHLINK_OGW_MODE) throw Error('Missing gateway mode');
  mode.set(store, on);
  if (!on) return kernel;
  if (!(store instanceof PgBffStore && kernel instanceof StalwartKernelAdapter && env.OGW_CONTROL && env.OGW_ISSUER)) throw Error('UNAVAILABLE');
  for (const s of ['send', 'lookup', 'bind', 'revoke:caller', 'reconcile'])
    if (createPrivateKey(env[keyName(s)]!).asymmetricKeyType !== 'ed25519') throw Error('Invalid signing key');
  const { status, data } = await api('/health/ready');
  if (status !== 200 || !env.OGW_MESSAGE_ID_DOMAIN || (data as { domain?: string }).domain !== env.OGW_MESSAGE_ID_DOMAIN) throw Error('UNAVAILABLE');
  await store.saveInternalIdempotencyKey({
    ...marker, idempotencyKey: 'ogw:mode', statusCode: 202,
    routeKey: 'ogw/v2', requestHash: nonce(), responseJson: { source: 'ogw' }
  });
  return new Proxy(kernel as SelfHostedMailKernelAdapter, {
    get(target, k) {
      if (k === 'submitEmail' || k === 'submitCalendarInvitationEmail') return (m: Mail) => m.gateway?.() ?? fail(403, 'FORBIDDEN');
      const v = Reflect.get(target, k);
      return typeof v === 'function' ? v.bind(target) : v;
    }
  });
}

const denial = (s: string) => 'ogw:deny:' + hash('TL-DENY/v2', s);
async function live(c: Context, id: Owner, actor: string, epoch: number) {
  const { store, scope, bot, user, session, credential } = c;
  for (const s of new Set([id.caller_subject, actor])) if (await store.getInternalIdempotencyKey(scope, denial(s))) return false;
  if (user) {
    const p = await store.findPrincipalById(user.principal_id);
    if (p?.status !== 'active' || p.tenant_id !== scope.tenantId || p.legal_entity_id !== scope.legalEntityId ||
      !p.authorized_project_ids.includes(scope.projectId)) return false;
    if (session && (await store.getSession(session))?.principalId !== p.principal_id) return false;
    if (!bot && (![p.mailboxAddress, p.corp_email].map(x => x?.toLowerCase()).includes(id.sender_address) || await store.getHumanFencingEpoch(scope) !== epoch)) return false;
  }
  if (bot) {
    const b = await store.getBot(scope, bot.record.id);
    if (b?.record.status !== 'active' || b.fencingEpoch !== epoch || b.record.mailbox.toLowerCase() !== id.sender_address) return false;
    if (await bindingPending(store, b)) return false;
    if (credential) {
      const t = await store.findBotGatewayCredentialBySha256(credential);
      if (!t || t.tenantId !== scope.tenantId || t.legalEntityId !== scope.legalEntityId || t.projectId !== scope.projectId) return false;
      if (t.revokedAt || t.fencingEpoch !== epoch || t.botId !== b.record.id || (t.expiresAt && Date.parse(t.expiresAt) <= Date.now())) return false;
    }
  }
  return true;
}
async function getAction(id: Owner, path: string, full = true) {
  const { status, data } = await api('/v1/outbound/actions/' + path, 'lookup', id, undefined, full ? { view: 'r2' } : {});
  if (status !== 200) {
    const codes: Record<number, string> = { 400: 'INVALID_REQUEST', 401: 'UNAUTHENTICATED', 404: 'NOT_FOUND', 415: 'UNSUPPORTED_MEDIA_TYPE' };
    if (status === 403) return fail(403, (data as { code?: string })?.code === 'REVOKED' ? 'REVOKED' : 'FORBIDDEN');
    return codes[status] ? fail(status, codes[status]!) : fail(503, 'UNAVAILABLE');
  }
  const { action: a, recipient_summary } = full ? selected.parse(data) : { action: actionDto.parse(data), recipient_summary: null };
  if (path !== a.effect_key && path !== 'by-id/' + a.action_id) throw Error('UNAVAILABLE');
  const pending = a.state !== 'rejected' && (a.state !== 'accepted' || !recipient_summary || recipient_summary.unknown > 0);
  return { action: a, notice: recipient_summary?.message ?? '请按原键核查提交', pending };
}
export async function lookupAction(bot: BotEntity, params: unknown, reply: FastifyReply) {
  const parsed = z.union([z.object({ effect_key: hex }).strict(), z.object({ action_id: uuid }).strict()]).safeParse(params);
  if (!parsed.success) return reply.code(400).send({ code: 'INVALID_REQUEST' });
  const ref = parsed.data;
  try {
    const path = 'effect_key' in ref ? ref.effect_key : 'by-id/' + ref.action_id;
    const { action: result } = await getAction(owner(bot, 'bot:' + bot.record.id, bot.record.mailbox), path, false);
    return reply.send({ result });
  } catch (e) {
    const status = (e as { statusCode?: number }).statusCode ?? 503;
    const allowed = ['INVALID_REQUEST', 'UNAUTHENTICATED', 'FORBIDDEN', 'REVOKED', 'NOT_FOUND', 'UNSUPPORTED_MEDIA_TYPE'];
    return reply.code(status).send({ code: e instanceof Error && allowed.includes(e.message) ? e.message : 'UNAVAILABLE' });
  }
}

function parts(m: KernelSubmitEmailRequest) {
  const files = m.attachments;
  const blobs = files.map(f => {
    const bytes = m.attachmentBlobs?.[f.id];
    if (!bytes || !bytes.length) return fail(400, 'MISSING_BYTES');
    return Buffer.from(bytes).toString('base64');
  });
  const attachments = files.map(f => Object.freeze({
    id: f.id, name: f.name, content_type: f.contentType, size_bytes: f.sizeBytes, sha256: f.sha256
  }));
  return { blobs: Object.freeze(blobs), attachments: Object.freeze(attachments) };
}

function payload(m: Mail, effect_key: string, shared: ReturnType<typeof parts> | undefined) {
  const part = m.calendarPart;
  const { attachments, blobs } = shared ?? { attachments: [], blobs: [] };
  const bare = (s: string) => s.replace(/^<|>$/g, '');
  const mail = m as KernelSubmitEmailRequest;
  const intent = {
    sender: m.mailboxAddress.toLowerCase(), from_display: m.fromDisplay, to_display: 'toDisplay' in m ? m.toDisplay ?? '' : '',
    to: [m.to.trim().toLowerCase()], cc: (mail.cc ?? []).map(x => x.trim().toLowerCase()), bcc: [], subject: m.subject,
    body_text: m.bodyText, body_html: m.bodyHtml ?? null, in_reply_to: mail.inReplyTo ? bare(mail.inReplyTo) : null, references: (mail.references ?? []).map(bare),
    attachments,
    imip: part ? {
      method: part.method, filename: 'invite.ics', ics: part.icsContent, uid: /^UID:(.+)$/m.exec(part.icsContent.replace(/\r\n[ \t]/g, ''))?.[1],
      sequence: Number(/^SEQUENCE:(\d+)/m.exec(part.icsContent)?.[1])
    } : null
  };
  return { effect_key, intent_sha256: hash('TL-INTENT/v2', intent), intent, blobs };
}
export type Batch = Awaited<ReturnType<typeof openBatch>>;
type CalendarKey = { uid: string; sequence: number | undefined; method: string; digest: string };
type Keys = { effect?: string; legacy?: string | null; draft?: string; web?: string; calendar?: true | CalendarKey };
export async function openBatch(c: Context, from: string, action: string, raw: object, keys: Keys, reply: FastifyReply) {
  const { store, scope, bot, user } = c;
  if (!mode.has(store) || store.backend !== 'postgres') return keys.effect ? fail(503, 'UNAVAILABLE') : undefined;
  if (!(store instanceof PgBffStore)) return fail(503, 'UNAVAILABLE');
  const pg = store;
  const human = user ? 'principal:' + user.principal_id : '';
  const id = owner(scope, bot ? 'bot:' + bot.record.id : human, from);
  const actor = human || id.caller_subject;
  const x = [id.space_key, id.caller_subject, id.sender_address];
  const d = (k: string, v: unknown) => hash('TL-BATCH/v2', [...x, k, v]);
  const { effect_key: _, idempotency_key: _k, idempotencyKey: _i, ...params } = raw as Record<string, unknown>;
  const requestHash = hash('TL-REQ/v2', [...x, actor, action, params]);
  const epoch = bot?.fencingEpoch ?? (enforced(store) ? await store.getHumanFencingEpoch(scope) : 0);
  const notice = (keys.draft ? '保留草稿，' : '') + '请按原键人工核查，勿重发';
  if ((enforced(store) || keys.effect) && !await live(c, id, actor, epoch)) return fail(403, 'REVOKED');
  const route = keys.web ? 'web' : keys.calendar ? action : 'bot';
  const aliases = keys.legacy ? [d('alias', [route, keys.legacy])] : [];
  if (keys.draft && !keys.web) aliases.push(d('alias', ['draft', keys.draft]));
  const previous = keys.legacy ? d('bot', keys.legacy) : keys.draft ? d('draft', keys.draft) : nonce();
  let root = keys.calendar ? '' : keys.web ? d('web', keys.web) : keys.effect ?? previous;
  let preview = '';
  function freeze({ uid, sequence, method, digest }: CalendarKey) {
    const next = d('ics', [uid, sequence, method]);
    const alias = d('preview', [uid, sequence, digest.toLowerCase()]);
    if (root && (root !== next || preview !== alias)) return fail(409, 'INTENT_MISMATCH');
    root = next;
    preview = alias;
  }
  let restored = false;
  if (keys.calendar && keys.calendar !== true) {
    const { uid, method, digest, sequence } = keys.calendar;
    if (sequence !== undefined) freeze(keys.calendar);
    else {
      const versions = await pg.previewVersions(scope, id.sender_address, uid, method, digest);
      if (versions.length > 1) return fail(409, 'UNCONFIRMED');
      if (versions.length) {
        freeze({ uid, method, digest, sequence: versions[0] });
        restored = true;
      }
    }
  }
  const child = (i: number) => i ? hash('TL-CHILD/v2', [root, i]) : root;
  const slots = () => [...[...aliases, preview].filter(Boolean).sort(), root].filter(Boolean).map(k => 'ogw:' + k);
  async function existing(own?: RecordData) {
    const names = slots();
    const rows = await pg.outboundSlots(scope, names);
    if (!rows.length) return own || restored ? fail(409, 'UNCONFIRMED') : false;
    if (keys.calendar && !root) return fail(409, 'UNCONFIRMED');
    for (const row of rows) {
      const r = row.responseJson as RecordData;
      if (row.routeKey !== 'ogw/v2' || row.statusCode !== 202 || r?.source !== 'ogw' || !hex.safeParse(r.root).success) return fail(409, 'UNCONFIRMED');
      if (!r.owner || hash('owner', r.owner) !== hash('owner', id) || r.actor !== actor) return fail(404, 'NOT_FOUND');
      if (row.requestHash !== requestHash || r.action !== action || (root && r.root !== root)) return fail(409, 'INTENT_MISMATCH');
      root = r.root;
    }
    const saved = rows.find(r => r.idempotencyKey === 'ogw:' + root)?.responseJson as RecordData | undefined;
    if (!saved || !hex.safeParse(saved.nonce).success || !Array.isArray(saved.entries) || !saved.entries.length ||
      saved.entries.length > (keys.calendar ? 50 : 20) || saved.entries.some((e, i) => e?.effect_key !== child(i) || !hex.safeParse(e.intent_sha256).success) ||
      (preview && !rows.some(r => r.idempotencyKey === 'ogw:' + preview))) return fail(409, 'UNCONFIRMED');
    const plan = hash('plan', saved);
    if (rows.some(r => hash('plan', r.responseJson) !== plan)) return fail(409, 'UNCONFIRMED');
    if (own) {
      if (hash('plan', own) !== plan || names.some(name => !rows.some(r => r.idempotencyKey === name))) return fail(409, 'UNCONFIRMED');
      return false;
    }
    let pendingCount = 0;
    const submissions = await Promise.all(saved.entries.map(async ({ effect_key }) => {
      try {
        const { action, notice: detail, pending } = await getAction(id, effect_key);
        if (pending) pendingCount++;
        return { ...action, detail };
      } catch {
        pendingCount++;
        return { effect_key, state: 'in_flight_unknown' };
      }
    }));
    const settled = !pendingCount && submissions.every(a => a.state === 'accepted');
    reply.code(settled ? 200 : 202).send({
      result: { effect_key: saved.root, submissions, first: false, notice, ...keys.calendar && { pendingCount } },
      actions: [], createdThreads: [], blocked: true, message: notice
    });
    return true;
  }
  if (await existing()) return;
  if (bot && !enforced(store) && await bindingPending(store, bot)) return fail(503, 'UNAVAILABLE');
  if (!enforced(store)) return keys.effect ? fail(503, 'UNAVAILABLE') : undefined;
  let remaining = -1, invalid = false;
  return {
    finish() {
      const complete = remaining === 0 && !invalid;
      remaining = -1;
      return complete;
    },
    async calendar(uid: string, sequence: number, method: string, digest: string) {
      freeze({ uid, sequence, method, digest });
      return existing();
    },
    // Reserve all aliases before the root. A partial reservation is never taken over.
    async prepare(messages: Mail[]) {
      if (!root || !messages.length || !await live(c, id, actor, epoch)) return fail(403, 'REVOKED');
      const first = messages[0]!;
      const files = 'attachments' in first ? parts(first) : undefined;
      const packets = messages.map((m, i) => {
        if (('attachments' in m) !== ('attachments' in first)) return fail(409, 'INTENT_MISMATCH');
        if ('attachments' in first && 'attachments' in m && (first.attachments.length || m.attachments.length) &&
          (m.attachments !== first.attachments || m.attachmentBlobs !== first.attachmentBlobs)) return fail(409, 'INTENT_MISMATCH');
        return payload(m, child(i), files);
      });
      if (packets.some(q => q.intent.sender !== id.sender_address)) return fail(403, 'FORBIDDEN');
      const entries = packets.map(({ effect_key, intent_sha256 }) => ({ effect_key, intent_sha256 }));
      if (new Set(entries.map(e => e.effect_key)).size !== messages.length) return fail(409, 'INTENT_MISMATCH');
      const responseJson = { source: 'ogw', owner: id, actor, action, root, entries, nonce: nonce() };
      const won = await pg.reserveOutbound(scope, slots(), requestHash, responseJson);
      if (await existing(won ? responseJson : undefined)) return false;
      if (!won) return fail(409, 'UNCONFIRMED');
      remaining = entries.length;
      let next = 0;
      messages.forEach((m, i) => {
        const entry = entries[i], key = entry.effect_key;
        const bare = createHash('sha256').update('TL-RFC/v2\0').update(Buffer.from(key, 'hex')).digest('hex') + '@' + process.env.OGW_MESSAGE_ID_DOMAIN;
        m.gateway = async (): Promise<KernelSubmitEmailResult> => {
          const result = { rfc822MessageId: '<' + bare + '>', effect_key: key, detail: key + ' ' + notice };
          if (next !== i) invalid = true;
          if (invalid) return { ...result, outcome: 'in_flight_unknown', detail: result.detail + ' NOT_ATTEMPTED' };
          next = -1;
          try {
            if (!await live(c, id, actor, epoch)) return { ...result, outcome: 'rejected', detail: key + ' REVOKED' };
            const { status, data } = await api('/v2/outbound/send', 'send', id, packets[i], { ...entry, view: 'r2' });
            if (status !== 200 && status !== 202) {
              const { code, message } = z.object({ code: z.string(), message: z.string(), retryable: z.literal(false) }).strict().parse(data);
              const expected: Record<string, number> = {
                INVALID_REQUEST: 400, UNAUTHENTICATED: 401, FORBIDDEN: 403, REVOKED: 403,
                NOT_FOUND: 404, INTENT_MISMATCH: 409, UNSUPPORTED_MEDIA_TYPE: 415, PREP_FAILED: 502, GUARD_FAILED: 503
              };
              if (code !== message || expected[code] !== status) throw Error();
              if (status === 409) return { ...result, outcome: 'in_flight_unknown', rejectReason: code, detail: result.detail + ' ' + code };
              return { ...result, outcome: 'rejected', detail: result.detail + ' ' + code };
            }
            const r = receipt.parse(data);
            if (r.action.effect_key !== key || r.rfc_message_id !== bare) throw Error();
            result.detail += ' ' + r.action.action_id;
            if (status === 200 && r.first && r.action.state === 'accepted' && r.jmap_submission_id) {
              if (Object.keys(r.uploaded_blob_ids).length !== packets[i].intent.attachments.length ||
                packets[i].intent.attachments.some(f => !Object.hasOwn(r.uploaded_blob_ids, f.id))) throw Error();
              const submitted = { ...result, stalwartSubmissionId: r.jmap_submission_id, uploadedAttachmentBlobIds: r.uploaded_blob_ids };
              const v = r.recipient_summary, intent = packets[i].intent;
              if (!v || v.n !== intent.to.length + intent.cc.length + intent.bcc.length || r.action.error_code) throw Error();
              if (!v.unknown) next = i + 1;
              if (v.result !== 'all_accepted') return {
                ...submitted, outcome: 'in_flight_unknown',
                rejectReason: v.unknown ? undefined : 'delivery_failed', detail: result.detail + ' ' + v.message
              };
              remaining--;
              return { ...submitted, outcome: 'accepted', detail: key + ' ' + r.action.action_id + ' ' + v.message };
            }
          } catch { /* no automatic retry */ }
          return { ...result, outcome: 'in_flight_unknown' };
        };
      });
      return true;
    }
  };
}

export function bindingGuard(bot: BotEntity) {
  const id = owner(bot, 'bot:' + bot.record.id, bot.record.mailbox);
  const idempotencyKey = 'ogw:binding:' + hash('TL-CALLER/v2', id.caller_subject);
  const requestHash = hash('TL-APPROVAL/v2', [id, bot.stalwartAccountId, bot.fencingEpoch]);
  return { idempotencyKey, requestHash };
}
async function bindingPending(store: BffStore, bot: BotEntity) {
  const guard = bindingGuard(bot);
  const row = await store.getInternalIdempotencyKey(bot, guard.idempotencyKey);
  if (!row) return false;
  if (row.routeKey !== 'ogw/bind' || row.requestHash !== guard.requestHash || row.statusCode !== 200) return true;
  const fixed = await store.getInternalIdempotencyKey(bot, guard.idempotencyKey + ':config');
  return fixed?.routeKey !== 'ogw/bind' || fixed.statusCode !== 202 || !hex.safeParse(fixed.requestHash).success ||
    (row.responseJson as { bind_sha256?: string })?.bind_sha256 !== fixed.requestHash;
}
export async function registerBox(store: BffStore, bot: BotEntity, publish?: Publisher, secret?: string) {
  if (!publish) return fail(503, 'UNAVAILABLE');
  const guard = bindingGuard(bot);
  const prior = await store.getInternalIdempotencyKey(bot, guard.idempotencyKey);
  if (prior?.routeKey !== 'ogw/bind' || prior.statusCode !== 0 || prior.requestHash !== guard.requestHash) return fail(409, 'BINDING_CONFLICT');
  const id = owner(bot, 'bot:' + bot.record.id, bot.record.mailbox);
  const credential_ref = hash('TL-BOX/v2', [id.space_key, id.caller_subject, id.sender_address]);
  const { account_id, identity_id, policy_id } = await publish(id, secret).catch(() => fail(503, 'UNAVAILABLE'));
  const body = { ...id, credential_ref, account_id, identity_id, policy_id };
  const bind_sha256 = hash('TL-BIND/v2', body);
  const pin = guard.idempotencyKey + ':config';
  await store.saveInternalIdempotencyKey({ ...bot, idempotencyKey: pin, requestHash: bind_sha256, routeKey: 'ogw/bind', statusCode: 202, responseJson: {} });
  const fixed = await store.getInternalIdempotencyKey(bot, pin);
  if (fixed?.routeKey !== 'ogw/bind' || fixed.statusCode !== 202 || fixed.requestHash !== bind_sha256) return fail(409, 'BINDING_CONFLICT');
  const result = await api('/v2/outbound/bindings', 'bind', id, body, { bind_sha256 }).catch(() => fail(503, 'UNAVAILABLE'));
  if (![201, 200].includes(result.status) || !z.object({ bound: z.literal(true) }).strict().safeParse(result.data).success) return fail(503, 'UNAVAILABLE');
  const current = await store.getBot(bot, bot.record.id);
  if (current?.record.status !== 'active' || bindingGuard(current).requestHash !== guard.requestHash) return fail(403, 'REVOKED');
  await store.completeInternalIdempotencyKey({ scope: bot, ...guard, routeKey: 'ogw/bind', statusCode: 200, responseJson: { bind_sha256 } });
  const verified = await store.getInternalIdempotencyKey(bot, guard.idempotencyKey);
  if (!verified || await bindingPending(store, bot)) return fail(503, 'UNAVAILABLE');
}
export async function revokeSubject(scope: IsolationScope, caller_subject: string, mailbox: string) {
  try {
    const result = await api('/v1/outbound/revocations', 'revoke:caller', owner(scope, caller_subject, mailbox), { caller_subject });
    if ([201, 200].includes(result.status) && z.object({
      caller_subject: z.literal(caller_subject), revocation_epoch: z.string().regex(/^[1-9]\d*$/),
      revoked_at: z.string().datetime()
    }).strict().safeParse(result.data).success) return true;
  } catch { }
  console.error('REVOCATION_UNRESOLVED');
  return false;
}
export async function webState(store: BffStore, scope: IsolationScope, actionId: string, actor: string) {
  const a = await store.getFrozenApprovalByActionId(scope, actionId);
  if (!a) return fail(409, 'UNCONFIRMED');
  const id = owner(scope, a.botId ? 'bot:' + a.botId : 'principal:' + a.principalId, a.freeze.bindingSnapshot.mailboxAddress);
  const k = hash('TL-BATCH/v2', [id.space_key, id.caller_subject, id.sender_address, 'web', actionId]);
  const row = await store.getInternalIdempotencyKey(scope, 'ogw:' + k);
  if ((row?.responseJson as RecordData)?.root !== k) return fail(409, 'UNCONFIRMED');
  const { action, notice } = await getAction(id, k, actor === a.principalId);
  return { state: action.state, notice };
}
export async function offboard(store: BffStore, scope: IsolationScope, admin: string, target: string) {
  const [a, p] = await Promise.all([admin, target].map(k => store.findPrincipalById(k)));
  if (!p || !a || a.status !== 'active' || a.primaryRole !== 'manager' || [a, p].some(u => u.tenant_id !== scope.tenantId ||
    u.legal_entity_id !== scope.legalEntityId || u.project_id !== scope.projectId)) return fail(403, 'FORBIDDEN');
  const subject = 'principal:' + target;
  const idempotencyKey = denial(subject);
  await store.saveInternalIdempotencyKey({ ...scope, idempotencyKey, requestHash: nonce(), statusCode: 202, routeKey: 'ogw/v2', responseJson: { source: 'ogw', subject } });
  if (!await store.getInternalIdempotencyKey(scope, idempotencyKey)) return fail(503, 'UNAVAILABLE');
  return revokeSubject(scope, subject, p.mailboxAddress);
}
