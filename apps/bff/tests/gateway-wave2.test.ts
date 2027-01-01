// @vitest-environment node
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import cookie from '@fastify/cookie';
import Fastify from 'fastify';
import { registerMailRoutes } from '../src/routes/mail';
import { registerBotGatewayRoutes } from '../src/routes/bot-gateway';
import { deliverCalendarInvitationBatch } from '../src/calendar/invitation-service';
import { bindingGuard, GatewayBackedKernelAdapter, openBatch, registerBox } from '../src/kernel/gateway';
import { StalwartKernelAdapter } from '../src/kernel/stalwart-kernel-adapter';
import { PgBffStore } from '../src/store/pg-store';

const request = vi.hoisted(() => vi.fn());
vi.mock('node:https', async importOriginal => ({ ...await importOriginal<typeof import('node:https')>(), request }));
const sender = 'sender@example.test';
const scope = { tenantId: 'one', legalEntityId: 'two', projectId: 'three' };
const effect = '6'.repeat(64);
const a = { accepted: 1, failed: 0, unknown: 0, result: 'all_accepted' };
const domain = 'example.test';
const action = (effect_key: string) => ({
  effect_key, action_id: randomUUID(), state: 'accepted', state_version: '3', error_code: null,
});
type Result = { failure?: string; uploaded_blob_ids?: Record<string, string>; recipient_summary?: unknown; first?: boolean; extra?: string; timeout?: boolean };
let replies: Result[], posts: number, gets: number;
let packets: { intent: { cc: string[]; to: string[] }; blobs: string[]; intent_sha256: string }[];
let bindMode: 'bound' | 'lost' | 'malformed';
const signatureChecks: boolean[] = [];
beforeEach(() => {
  posts = gets = signatureChecks.length = 0;
  replies = [];
  packets = [];
  bindMode = 'bound';
  for (const [k, v] of Object.entries({
    TORCHLINK_OGW_MODE: 'enforce', OGW_CONTROL: 'test', OGW_BASE_URL: 'https://gateway.test',
    OGW_CA_PEM: 'test', OGW_ISSUER: 'issuer', OGW_MESSAGE_ID_DOMAIN: domain,
  })) vi.stubEnv(k, v);
  for (const s of ['SEND', 'LOOKUP', 'BIND', 'RECONCILE', 'REVOKE_CALLER']) {
    const key = generateKeyPairSync('ed25519').privateKey.export({ format: 'pem', type: 'pkcs8' });
    vi.stubEnv('OGW_SIGN_' + s, String(key));
  }
  request.mockImplementation((url: URL, options: { rejectUnauthorized: boolean; headers: Record<string, string> }) => {
    const req = new EventEmitter();
    return Object.assign(req, { end(body?: string) {
      let data: object = { ready: true, domain };
      let statusCode = 200;
      if (url.pathname === '/v2/outbound/bindings') {
        if (bindMode === 'lost') {
          queueMicrotask(() => req.emit('error', Error('response lost')));
          return;
        }
        data = bindMode === 'malformed' ? { bound: 1 } : { bound: true };
      } else if (url.pathname !== '/health/ready') {
        const claims = JSON.parse(Buffer.from(options.headers.authorization.split('.')[1], 'base64url').toString());
        signatureChecks.push(options.rejectUnauthorized && claims.view === 'r2' && claims.sender_address === sender);
        if (body) {
          posts++;
          const packet = JSON.parse(body);
          packets.push(packet);
          const { effect_key } = packet;
          signatureChecks.push(claims.effect_key === effect_key && claims.intent_sha256 === packet.intent_sha256);
          const next = replies.shift() ?? {};
          if (next.timeout) {
            queueMicrotask(() => req.emit('error', new Error('timeout')));
            return;
          }
          const id = createHash('sha256').update('TL-RFC/v2\0').update(Buffer.from(effect_key, 'hex')).digest('hex');
          data = { action: action(effect_key), first: true, jmap_submission_id: 's', uploaded_blob_ids: {},
            rfc_message_id: id + '@' + domain, recipient_summary: a, ...next };
          if (next.failure) {
            statusCode = next.failure === 'INTENT_MISMATCH' ? 409 : 502;
            data = { code: next.failure, message: next.failure, retryable: false };
          }
        } else {
          gets++;
          data = { action: action(url.pathname.split('/').pop()!), recipient_summary: a };
        }
      }
      const res = Object.assign(Readable.from([Buffer.from(JSON.stringify(data))]), {
        complete: true, statusCode, headers: { 'cache-control': 'no-store' },
      });
      queueMicrotask(() => req.emit('response', res));
    } });
  });
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  expect(signatureChecks.every(Boolean)).toBe(true);
});
async function fixture() {
  const rows = new Map<string, unknown>();
  const bot = { ...scope, stalwartAccountId: 'origin', record: { id: 'b', name: 'Bot', status: 'active', mailbox: sender }, fencingEpoch: 1 };
  const store = Object.assign(Object.create(PgBffStore.prototype), {
    backend: 'postgres',
    getBot: async () => bot,
    getBotByIdGlobal: async () => bot,
    findBotGatewayCredentialBySha256: async () => ({ ...scope, botId: 'b', fencingEpoch: 1 }),
    touchBotGatewayCredentialLastUsed: async () => {},
    appendAuditEvent: vi.fn(async () => {}),
    saveMailThread: vi.fn(async () => {}),
    outboundSlots: async (_: unknown, names: string[]) => {
      const direct = names.map(k => rows.get(k)).filter(Boolean);
      const roots = direct.map(r => (r as { responseJson: { root: string } }).responseJson.root);
      return Array.from(rows.values()).filter(r => direct.includes(r) ||
        roots.includes((r as { responseJson?: { root?: string } }).responseJson?.root ?? ''));
    },
    reserveOutbound: async (_: unknown, names: string[], requestHash: string, responseJson: object) => {
      if (names.some(k => rows.has(k))) return false;
      for (const idempotencyKey of names) rows.set(idempotencyKey, {
        idempotencyKey, routeKey: 'ogw/v2', requestHash, responseJson: structuredClone(responseJson), statusCode: 202,
      });
      return true;
    },
    completeInternalIdempotencyKey: async (input: { idempotencyKey: string }) => rows.set(input.idempotencyKey, input),
    getInternalIdempotencyKey: async (_: unknown, k: string) => rows.get(k),
    saveInternalIdempotencyKey: async (row: { idempotencyKey: string }) => {
      const inserted = !rows.has(row.idempotencyKey);
      if (inserted) rows.set(row.idempotencyKey, row);
      return { inserted };
    },
  });
  const direct = vi.fn(() => { throw Error('unreachable'); });
  const kernel = Object.assign(Object.create(StalwartKernelAdapter.prototype), {
    submitEmail: direct, submitCalendarInvitationEmail: direct,
  });
  const proxy = await GatewayBackedKernelAdapter(store, kernel);
  const reply = { code: vi.fn().mockReturnThis(), send: vi.fn() };
  const open = () => openBatch({ store, scope, bot } as Parameters<typeof openBatch>[0],
    sender, 'send_email', { subject: 'test' }, { effect, draft: 'original' }, reply as unknown as Parameters<typeof openBatch>[5]);
  const message = (copy = false) => ({ to: 'to@example.test', mailboxAddress: sender, fromDisplay: '',
    cc: copy ? ['copy@example.test'] : [], subject: 'test', attachments: [], bodyText: 'plain', actionId: 'demo',
    rfc822MessageId: '<demo@example.test>' });
  const batch = (await open())!;
  return { batch, message, open, proxy, direct, reply, store, rows, bot };
}
test('first fully accepted batch finishes exactly once, restart/replay only GETs the original slots', async () => {
  const { batch, message, open, proxy, direct, reply } = await fixture();
  const plan = [message(), message()];
  expect(await batch.prepare(plan)).toBe(true);
  for (const item of plan) expect((await proxy.submitEmail(item)).outcome).toBe('accepted');
  expect(batch.finish()).toBe(true);
  expect(batch.finish()).toBe(false);
  expect(await open()).toBeUndefined();
  expect(reply.send).toHaveBeenCalledWith(expect.objectContaining({ blocked: true, createdThreads: [], actions: [] }));
  expect([posts, gets, direct.mock.calls.length]).toEqual([2, 2, 0]);
});
test.each([
  ['refused', { recipient_summary: { accepted: 0, failed: 1, unknown: 0, result: 'all_failed' } }, false, 2],
  ['mixed', { recipient_summary: { accepted: 1, failed: 1, unknown: 0, result: 'mixed' } }, true, 2],
  ['some unknown', { recipient_summary: { accepted: 1, failed: 0, unknown: 1, result: 'some_unknown' } }, true, 1],
  ['failed unknown', { recipient_summary: { accepted: 0, failed: 1, unknown: 1, result: 'failed_unknown' } }, true, 1],
  ['unknown', { recipient_summary: { accepted: 0, failed: 0, unknown: 1, result: 'all_unknown' } }, false, 1],
  ['omitted', { recipient_summary: undefined }, false, 1],
  ['missing', { recipient_summary: null }, false, 1],
  ['mismatch', { recipient_summary: { ...a, result: 'mixed' } }, false, 1],
  ['wrong count', { recipient_summary: a }, true, 1],
  ['extra field', { extra: 'hidden' }, false, 1],
  ['reconciliation/replay', { first: false }, false, 1],
  ['timeout', { timeout: true }, false, 1],
] as const)('%s never consumes a draft or permits a success notification', async (_, packet, copy, expected) => {
  const { batch, message, open, proxy, direct } = await fixture();
  const plan = [message(copy), message()];
  replies.push(packet);
  expect(await batch.prepare(plan)).toBe(true);
  const result = await proxy.submitEmail(plan[0]);
  expect(result.outcome).toBe('in_flight_unknown');
  expect(result.detail).toContain('保留草稿');
  expect(result.detail).not.toContain('hidden');
  const second = await proxy.submitEmail(plan[1]);
  if (expected === 1) expect(second.detail).toContain('NOT_ATTEMPTED');
  expect(batch.finish()).toBe(false);
  expect(await open()).toBeUndefined();
  expect([posts, gets, direct.mock.calls.length]).toEqual([expected, 2, 0]);
});
test.each(['empty', 'omitted', 'duplicate', 'wrong order'])('invalid plan execution: %s', async mode => {
  const { batch, message, proxy } = await fixture();
  const plan = [message(), message()];
  if (mode === 'empty') await expect(batch.prepare([])).rejects.toThrow();
  else {
    await batch.prepare(plan);
    if (mode === 'wrong order') await proxy.submitEmail(plan[1]);
    await proxy.submitEmail(plan[0]);
    if (mode === 'duplicate') {
      await proxy.submitEmail(plan[1]);
      await proxy.submitEmail(plan[1]);
    }
  }
  expect(batch.finish()).toBe(false);
  expect(posts).toBe(mode === 'duplicate' ? 2 : mode === 'omitted' ? 1 : 0);
});
test.each(['missing', 'multi', 'commit lost', 'wrong owner', 'changed', 'normal'])('frozen CAS: %s', async mode => {
  let deletes = 0, commits = 0, rollbacks = 0;
  const row = { tenant_id:'one', legal_entity_id:'two', project_id:'three', draft_id:'draft', principal_id:'human',
    sender_mode:'human',bot_id: mode === 'wrong owner' ? 'b' : null, draft_version: mode === 'missing' ? null : 'frozen' };
  const pool = { query: async () => ({ rows: [row] }), connect: async () => ({
    release() {}, async query(sql: string, args: unknown[]) {
      if (sql.startsWith('DELETE')) {
        deletes++;
        expect(sql).toContain('bot_id IS NULL');
        expect(sql).toContain('xmin::text');
        expect(sql).toContain('extract(epoch from updated_at)');
        expect(args).toEqual(['draft', 'frozen', true]);
        return { rowCount: mode === 'multi' ? 2 : mode === 'changed' ? 0 : 1 };
      }
      if (sql === 'ROLLBACK') rollbacks++;
      if (sql === 'COMMIT') {
        commits++;
        if (mode === 'commit lost') throw Error();
      }
      return {command: sql};
    },
  }) };
  const log = vi.spyOn(console, 'error').mockImplementation(() => {});
  const store = new PgBffStore(pool as unknown as ConstructorParameters<typeof PgBffStore>[0]);
  const record = await store.getDraftRecord(scope, 'draft');
  expect(await record!.consumeFrozen!()).toBe(mode === 'normal');
  expect(await record!.consumeFrozen!()).toBe(false);
  const skip = ['missing', 'wrong owner'].includes(mode);
  expect(deletes).toBe(skip ? 0 : 1);
  expect(commits).toBe(skip || mode === 'multi' ? 0 : 1);
  const uncertain = ['multi', 'commit lost'].includes(mode);
  expect(rollbacks).toBe(uncertain ? 1 : 0);
  expect(log.mock.calls.length).toBe(uncertain ? 1 : 0);
});

test.each([
  ['saved cc', undefined, {}, 1, 1],
  ['explicit clear', '', {}, 0, 0],
  ['empty list', [], {}, 0, 0],
  ['explicit replacement', ['copy@example.test'], {}, 1, 0],
  ['unchanged plain', undefined, { cc: undefined }, 0, 1],
  ['unused quote', undefined, { quotedText: 'prior' }, 1, 0],
  ['unused vendor', undefined, { perVendorOverrides: { a: 'x' } }, 1, 0],
  ['body normalization', undefined, { body: ' plain ' }, 1, 0],
  ['unused attachment', undefined, { attachments: [{ id: 'a' }] }, 1, 0],
  ['unused blind list', undefined, { bcc: ['other@example.test'] }, 1, 0],
] as const)('draft %s compares original to actual groups and reports consumption', async (_, cc, extra, copies, consumed) => {
  const { store, proxy, direct } = await fixture();
  const app = Fastify();
  const consume = vi.fn(async () => true);
  const draft = { mode: 'new', botId: 'b', senderMode: 'bot', attachments: [], cc: 'copy@example.test',
    to: 'to@example.test,other@example.test', subject: 'test', body: 'plain', ...extra };
  store.getDraftRecord = async () => ({ draft, consumeFrozen: consume });
  const notify = vi.fn();
  registerBotGatewayRoutes(app, { store, kernel: proxy, security: {} as never,
    inboundMailNotifier: { hasMailbox: () => true, notifyMailReceived: notify } as never });
  try {
    replies.push({ recipient_summary: { ...a, accepted: copies + 1 } });
    const response = await app.inject({ method: 'POST', url: '/api/v1/internal/bot-gateway/execute',
      headers: { 'x-bot-credential': randomUUID() },
      payload: { action: 'send_email', params: { draftId: 'draft', cc } } });
    expect(response.statusCode).toBe(200);
    const { result } = response.json();
    expect(result.deliveryStatus).toBe('accepted');
    expect(result.draftIdConsumed).toBe(consumed ? 'draft' : null);
    expect(result.cc).toEqual(copies ? ['copy@example.test'] : []);
    expect(packets.map(p => p.intent.to)).toEqual([['to@example.test'], ['other@example.test']]);
    expect(packets.map(p => p.intent.cc)).toEqual([result.cc, []]);
    expect(consume).toHaveBeenCalledTimes(consumed);
    expect(store.saveMailThread).toHaveBeenCalledTimes(1);
    expect(notify).toHaveBeenCalledTimes(2 + copies);
    expect(direct).not.toHaveBeenCalled();
  } finally { await app.close(); }
});

test('a racing alias cannot replace or bless another intent, missing root and inconsistent nonce freeze', async () => {
  const { batch, message, store, bot, reply, open, rows } = await fixture();
  const context = { store, scope, bot } as Parameters<typeof openBatch>[0];
  const other = (await openBatch(context, sender, 'send_email', { subject: 'different' },
    { effect, legacy: 'loser' }, reply as never))!;
  expect(await batch.prepare([message()])).toBe(true);
  const size = rows.size;
  await expect(other.prepare([message()])).rejects.toMatchObject({ statusCode: 409 });
  expect(rows.size).toBe(size);
  const root = rows.get('ogw:' + effect) as { responseJson: { nonce: string; actor: string } };
  root.responseJson.nonce = 'a'.repeat(64);
  await expect(open()).rejects.toThrow('UNCONFIRMED');
  root.responseJson.actor = 'other';
  await expect(open()).rejects.toMatchObject({ statusCode: 404 });
  rows.delete('ogw:' + effect);
  await expect(open()).rejects.toThrow('UNCONFIRMED');
  expect([posts, gets]).toEqual([0, 0]);
});

test.each(['loser', 'nonce', 'commit lost', 'winner'])('005 one transaction root last and nonce check: %s', async mode => {
  const calls: string[] = [];
  const names = ['alias1', 'alias2', 'root'];
  const store = new PgBffStore({ connect: async () => ({
    release() { calls.push('release'); },
    async query(sql: string, args: unknown[]) {
      calls.push(sql.split(' ')[0]);
      if (sql.startsWith('INSERT')) {
        expect(sql).toMatch(/WITH ORDINALITY.*ORDER BY pos/);
        expect(sql).toMatch(/ON CONFLICT DO NOTHING RETURNING/);
        expect(args[3]).toEqual(names);
        const n = mode === 'loser' ? 2 : 3;
        return { rowCount: n, rows: names.slice(0, n).map(() => ({ nonce: mode === 'nonce' ? 'other' : 'first' })) };
      }
      return { command: mode === 'commit lost' ? undefined : sql };
    }
  }) } as never);
  const result = store.reserveOutbound(scope, names, 'digest', { nonce: 'first' });
  if (mode === 'commit lost') await expect(result).rejects.toThrow('UNCONFIRMED');
  else expect(await result).toBe(mode === 'winner');
  expect(calls.slice(0, 3)).toEqual(['BEGIN', 'INSERT', ['winner', 'commit lost'].includes(mode) ? 'COMMIT' : 'ROLLBACK']);
  expect(calls.at(-1)).toBe('release');
});

test.each(['lost','malformed'] as const)('binding %s remains blocked across restart until same-generation confirmation', async mode => {
  const { store, rows, bot, open, direct } = await fixture();
  const subject = bot as Parameters<typeof bindingGuard>[0];
  const guard = bindingGuard(subject);
  rows.set(guard.idempotencyKey, { ...guard, statusCode: 0, routeKey: 'ogw/bind' });
  const publish = async () => ({ account_id: 'a', identity_id: 'i', policy_id: 'p' });
  await expect(registerBox(store, subject, async () => { throw Error(); })).rejects.toThrow('UNAVAILABLE');
  bindMode = mode;
  await expect(registerBox(store, subject, publish)).rejects.toThrow('UNAVAILABLE');
  await GatewayBackedKernelAdapter(store, Object.create(StalwartKernelAdapter.prototype));
  await expect(open()).rejects.toThrow('REVOKED');
  bindMode = 'bound';
  await expect(registerBox(store, subject, async () => ({ ...await publish(), identity_id: 'wrong' }))).rejects.toThrow('BINDING_CONFLICT');
  await expect(registerBox(store, { ...subject, fencingEpoch: 2 }, publish)).rejects.toThrow('BINDING_CONFLICT');
  await expect(open()).rejects.toThrow('REVOKED');
  await registerBox(store, subject, publish);
  expect(await open()).toBeDefined();
  await expect(registerBox(store, subject, publish)).rejects.toThrow('BINDING_CONFLICT');
  expect([posts, gets, direct.mock.calls.length]).toEqual([0, 0, 0]);
});

test.each(['won','lost','rollback','no commit'])('approval and durable pending guard use one connection: %s', async mode => {
  const stages: string[] = [];
  const store = new PgBffStore({ connect: async () => ({
    release() { stages.push('release'); },
    async query(sql: string, values: unknown[]) {
      if (sql.startsWith('UPDATE')) {
        stages.push('approval');
        return { rowCount: mode === 'lost' ? 0 : 1 };
      }
      if (sql.includes('internal_idempotency_keys')) {
        stages.push('guard');
        expect(values).toEqual([...Object.values(scope), 'ogw:binding:test', 'digest']);
        expect(sql).toContain("'ogw/bind',$5,0");
        return { rowCount: 1 };
      }
      if (sql.includes('bot_binding_tokens')) {
        stages.push('token');
        if (mode === 'rollback') throw Error('token failure');
        return { rowCount: 1 };
      }
      stages.push(sql);
      return { command: mode === 'no commit' ? undefined : sql };
    }
  }) } as never);
  const result = store.commitBotApprovalAtomic({ scope, bot: { record: { id: 'test' } }, bindingToken: {},
    outbound: { idempotencyKey: 'ogw:binding:test', requestHash: 'digest' } } as never);
  if (mode === 'rollback' || mode === 'no commit') await expect(result).rejects.toThrow();
  else expect((await result).ok).toBe(mode === 'won');
  const changes = mode === 'lost' ? [] : ['guard', 'token'];
  if (mode === 'no commit' || mode === 'won') changes.push('COMMIT');
  if (mode !== 'won') changes.push('ROLLBACK');
  expect(stages).toEqual(['BEGIN', 'approval', ...changes, 'release']);
});

test.each(['INTENT_MISMATCH','PREP_FAILED'])('conflict is distinct from a confirmed refusal: %s', async failure => {
  const { batch, message, proxy } = await fixture();
  const plan = [message(),message()];
  await batch.prepare(plan);
  replies.push({ failure });
  const first = await proxy.submitEmail(plan[0]);
  expect(first.outcome).toBe(failure === 'INTENT_MISMATCH' ? 'in_flight_unknown' : 'rejected');
  expect(first.detail).toContain(failure);
  expect((await proxy.submitEmail(plan[1])).detail).toContain('NOT_ATTEMPTED');
  expect(batch.finish()).toBe(false);
  expect(posts).toBe(1);
});

test('a shared immutable file snapshot, per-envelope digest and verified non-all-A submission', async () => {
  const { batch, message, proxy } = await fixture();
  const bytes = Uint8Array.of(1, 2, 3, 255);
  const attachments = [{ id: 'file', name: 'sample.bin', sizeLabel: '4 B', sizeBytes: bytes.length, contentType: 'application/octet-stream',
    sha256: createHash('sha256').update(bytes).digest('hex') }];
  const attachmentBlobs = { file: bytes };
  const plan = ['one@example.test','two@example.test'].map(to => ({ ...message(), to, attachments, attachmentBlobs }));
  const encoded = Buffer.from(bytes).toString('base64');
  const reads = vi.spyOn(Buffer, 'from');
  expect(await batch.prepare(plan)).toBe(true);
  const copies = reads.mock.calls.filter(args => args[0] === bytes).length;
  reads.mockRestore();
  expect(copies).toBe(1);
  bytes.fill(0);
  replies.push({ uploaded_blob_ids: { file: 'mapped' },
    recipient_summary: { result: 'all_failed', accepted: 0, failed: 1, unknown: 0 } },
    { uploaded_blob_ids: { file: 'next' } });
  const first = await proxy.submitEmail(plan[0]);
  expect(first).toMatchObject({ stalwartSubmissionId: 's', uploadedAttachmentBlobIds: { file: 'mapped' },
    rejectReason: 'delivery_failed', outcome: 'in_flight_unknown' });
  expect(first.detail).toContain('全部投递失败');
  expect((await proxy.submitEmail(plan[1])).outcome).toBe('accepted');
  expect(new Set(packets.map(p => p.intent_sha256)).size).toBe(2);
  expect(packets.map(p => p.blobs)).toEqual([[encoded], [encoded]]);
  expect(batch.finish()).toBe(false);
});

test.each([
  ['REQUEST','ok','sent',0,3],['CANCEL','ok','cancelled',0,3],
  ['REQUEST','timeout','preview',3,1],['REQUEST','partial','preview',2,2],
  ['CANCEL','conflict','preview',3,1],
] as const)('calendar %s %s retains every key and pending count', async (method, mode, status, pending, total) => {
  const { store, bot, reply, proxy } = await fixture();
  const calendar = { uid: 'calendar', sequence: 2, method, digest: '9'.repeat(64) };
  const open = (legacy: string) => openBatch({ store, scope, bot } as Parameters<typeof openBatch>[0],
    sender, 'calendar', { title: 'test', idempotencyKey: legacy }, { legacy, calendar }, reply as never);
  const batch = (await open('first'))!;
  if (mode === 'timeout') replies.push({ timeout: true });
  if (mode === 'partial') replies.push({}, { timeout: true });
  if (mode === 'conflict') replies.push({ failure: 'INTENT_MISMATCH' });
  const result = await deliverCalendarInvitationBatch({
    batch, kernel: proxy, method, title: 'test', organizerEmail: sender, organizerName: 'demo',
    startIso: '2027-06-01T12:00:00Z', endIso: '2027-06-01T13:00:00Z', tzid: 'UTC',
    attendeeVisibility: 'shared', sharedIcsContent: 'UID:calendar\r\nSEQUENCE:2\r\n',
    classifiedAttendees: [1,2,3].map(i => ({ email: 'att' + i + '@example.test', role: 'REQ-PARTICIPANT' })),
  } as never);
  expect(result.finalStatus).toBe(status);
  expect(result.counts.pendingCount).toBe(pending);
  expect(result.conflict).toBe(mode === 'conflict');
  for (const [i, item] of result.deliveryUpdates.entries()) {
    expect(item.deliveryError).toMatch(/^[0-9a-f]{64} /);
    if (item.deliveryStatus === 'sent') expect(item.deliveryError).toMatch(/\b[a-f0-9-]{36}\b/);
    if (i >= total) expect(item.deliveryError).toContain('NOT_ATTEMPTED');
  }
  expect(await open('second')).toBeUndefined();
  expect([posts, gets]).toEqual([total, 3]);
  expect(reply.send).toHaveBeenCalledWith(expect.objectContaining({ result: expect.objectContaining({ first: false, pendingCount: 0 }) }));
});

test.each(['INTENT_MISMATCH', 'PREP_FAILED', 'partial'])('Web keys and approval/outbox side effects: %s', async mode => {
  const { store, proxy } = await fixture();
  const app = Fastify();
  await app.register(cookie);
  const principal = { principal_id: 'human', tenant_id: scope.tenantId, legal_entity_id: scope.legalEntityId,
    project_id: scope.projectId, authorized_project_ids: [scope.projectId], name: 'Manager', userId: 'test',
    roles: ['manager'], primaryRole: 'manager', status: 'active', mailboxAddress: sender };
  const approval = { principalId: 'human', senderMode: 'human', attachments: [], recipientEmail: 'to@example.test',
    subject: 'test', body: 'test', freeze: { actionId: 'test', approvalId: 'approved', fencingEpoch: 1,
      bindingSnapshot: { mailboxAddress: sender, cc: [] } } };
  Object.assign(store, {
    getSession: async () => ({ principalId: 'human' }),
    findPrincipalById: async () => principal,
    getHumanFencingEpoch: async () => 1,
    getFrozenApprovalByActionId: vi.fn(async () => approval),
    findOutboxByIdempotencyKey: async () => null,
    consumeApprovalCas: vi.fn(async () => ({ ok: true, approval })),
    voidFrozenApproval: vi.fn(async () => {}),
    saveOutboxAction: vi.fn(async () => {}),
  });
  registerMailRoutes(app, { store, kernel: proxy, security: {} as never });
  const post = (body: string, header?: string) => app.inject({
    method: 'POST', url: '/api/v1/mail/actions/test/send',
    headers: { 'x-torchlink-client': 'test', cookie: 'tl_session=' + randomUUID(),
      ...(header ? { 'idempotency-key': header } : {}) },
    payload: { approval_id: 'approved', expected_binding_digest: 'digest', idempotency_key: body },
  });
  try {
    expect((await post('ogw:reserved')).statusCode).toBe(400);
    expect((await post('valid','ogw:reserved')).statusCode).toBe(400);
    expect((await post('different','valid')).statusCode).toBe(409);
    expect(store.getFrozenApprovalByActionId).not.toHaveBeenCalled();
    replies.push(mode === 'partial' ? { recipient_summary: { ...a, accepted: 0, failed: 1, result: 'all_failed' } } : { failure: mode });
    const response = await post('valid');
    expect(response.statusCode).toBe(mode === 'partial' ? 202 : mode === 'INTENT_MISMATCH' ? 409 : 200);
    expect(response.json().blocked).toBe(true);
    expect(store.consumeApprovalCas).toHaveBeenCalledTimes(1);
    expect(store.voidFrozenApproval).toHaveBeenCalledTimes(mode === 'PREP_FAILED' ? 1 : 0);
    expect(store.saveOutboxAction).toHaveBeenCalledTimes(mode === 'partial' ? 1 : 0);
    if (mode === 'INTENT_MISMATCH') {
      expect(response.json().code).toBe(mode);
      expect(response.json().message).not.toContain('未发出');
    }
    if (mode === 'partial') {
      expect(store.saveOutboxAction.mock.calls[0][0].stalwartSubmissionId).toBe('s');
      expect(response.json().actions[0].statusDetail).toContain('全部投递失败');
    }
    expect(store.saveMailThread).not.toHaveBeenCalled();
  } finally { await app.close(); }
});
