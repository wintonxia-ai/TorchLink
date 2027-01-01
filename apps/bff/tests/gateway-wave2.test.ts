// @vitest-environment node
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import cookie from '@fastify/cookie';
import Fastify from 'fastify';
import { TorchLinkGatewayClient } from '../../../packages/mcp-server/src/gateway-client';
import { dispatchToolCall } from '../../../packages/mcp-server/src/tools';

import { registerBotRoutes } from '../src/routes/bots';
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

const executePath = '/api/v1/internal/bot-gateway/execute';
async function loopback(app: ReturnType<typeof Fastify>) {
  const bffUrl = await app.listen({ host: '127.0.0.1', port: 0 });
  const client = new TorchLinkGatewayClient({ bffUrl, botCredential: randomUUID(), timeoutMs: 5000 });
  return (action: string, input: object) => dispatchToolCall(client, 'torchlink_' + action, input);
}

test.each([
  ['original HTML', {}, {}, 1, true],
  ['empty HTML', {}, { bodyHtml: '' }, 0, false],
  ['empty attachments', {}, { attachments: [] }, 0, true],
  ['duplicate To', { to: 'TO@example.test ; to@example.test,other@example.test' }, {}, 0, true],
  ['duplicate Cc', { cc: 'copy@example.test， COPY@example.test ; cc@example.test' }, {}, 0, true],
  ['unprovable Bcc', { bcc: ['blind@example.test'] }, {}, 0, true],
  ['reordered To', {}, { to: ['other@example.test', 'to@example.test'] }, 0, true],
  ['reordered Cc', {}, { cc: ['cc@example.test', 'copy@example.test'] }, 0, true],
  ['missing group', {}, { cc: [] }, 0, true],
  ['regrouped', {}, { to: ['to@example.test', 'copy@example.test'], cc: ['other@example.test'] }, 0, true],
] as const)('MCP draft %s preserves overrides, cardinality and order through BFF', async (_, saved, input, consumed, html) => {
  const { store, proxy, direct } = await fixture();
  const app = Fastify();
  const consume = vi.fn(async () => true);
  const notify = vi.fn();
  const calls: unknown[] = [];
  const to = ['to@example.test', 'other@example.test'];
  const cc = ['copy@example.test', 'cc@example.test'];
  const draft = { mode: 'new', botId: 'b', senderMode: 'bot', attachments: [], cc: cc.join(','),
    to: to.join(','), subject: 'test', body: 'plain', bodyHtml: '<p>html</p>', ...saved };
  store.getDraftRecord = async () => ({ draft, consumeFrozen: consume });
  app.addHook('preHandler', async req => { calls.push((req.body as { params: unknown }).params); });
  registerBotGatewayRoutes(app, { store, kernel: proxy, security: {} as never,
    inboundMailNotifier: { hasMailbox: () => true, notifyMailReceived: notify } as never });
  try {
    const tool = await loopback(app);
    const args = { draftId: 'draft', ...input };
    const recipients = 'to' in input ? input.to : to;
    const copies = 'cc' in input ? input.cc : cc;
    replies.push({ recipient_summary: { ...a, accepted: copies.length + 1 } });
    const answer = await tool('send_email', args);
    expect(calls).toEqual([args]);
    expect(answer.isError).not.toBe(true);
    expect(JSON.parse(answer.content[0].text)).toMatchObject({
      draftIdConsumed: consumed ? 'draft' : null, deliveryStatus: 'accepted',
    });
    expect(packets.map(p => p.intent.to)).toEqual(recipients.map(address => [address]));
    expect(packets.map(p => p.intent.cc)).toEqual([copies, []]);
    for (const packet of packets) expect(packet.intent).toMatchObject({
      bcc: [], attachments: [], body_text: 'plain', body_html: html ? draft.bodyHtml : null,
    });
    const replay = await tool('send_email', args);
    expect(JSON.parse(replay.content[0].text).first).toBe(false);
    expect(calls).toEqual([args, args]);
    expect([posts, gets]).toEqual([2, 2]);
    expect(consume).toHaveBeenCalledTimes(consumed);
    expect(notify).toHaveBeenCalledTimes(recipients.length + copies.length);
    expect(store.saveMailThread).toHaveBeenCalledTimes(1);
    expect(direct).not.toHaveBeenCalled();
  } finally { await app.close(); }
});

test('MCP rejects blank IDs before HTTP and overlapping groups before submission', async () => {
  const { store, proxy } = await fixture();
  const app = Fastify();
  const calls = vi.fn();
  app.addHook('preHandler', async () => { calls(); });
  registerBotGatewayRoutes(app, { store, kernel: proxy, security: {} as never });
  try {
    const tool = await loopback(app);
    const args = { to: ['to@example.test'], subject: 'test', bodyText: 'plain' };
    for (const field of ['draftId', 'templateId', 'replyToThreadId']) {
      for (const value of ['', '  ', null]) {
        await expect(tool('send_email', { ...args, [field]: value })).rejects.toMatchObject({ name: 'InvalidToolParamsError' });
      }
    }
    expect(calls).not.toHaveBeenCalled();
    expect((await tool('send_email', { ...args, cc: ['TO@example.test'] })).isError).toBe(true);
    expect(calls).toHaveBeenCalledTimes(1);
    expect([posts, gets]).toEqual([0, 0]);
  } finally { await app.close(); }
});

test.each(['create', 'update', 'cancel'])('008 restores omitted sequence before any reservation for %s', async mode => {
  const { store, bot, reply, message, rows } = await fixture();
  const method = mode === 'cancel' ? 'CANCEL' : 'REQUEST';
  const digest = 'd'.repeat(64);
  const calendar = { uid: 'uid', sequence: undefined, method, digest };
  const restore = vi.fn(async (): Promise<number[]> => []);
  store.previewVersions = restore;
  const reserve = vi.spyOn(store, 'reserveOutbound');
  const open = (legacy: string) => openBatch({ store, scope, bot } as Parameters<typeof openBatch>[0],
    sender, 'confirm_calendar_invitation', { mode, idempotencyKey: legacy }, { legacy, calendar }, reply as never);
  const first = (await open('original'))!;
  expect(restore).toHaveBeenCalledWith(scope, sender, 'uid', method, digest);
  expect(await first.calendar('uid', 3, method, digest)).toBe(false);
  expect(await first.prepare([message(), message()])).toBe(true);
  const [, names] = reserve.mock.calls[0] as [unknown, string[]];
  expect(names).toHaveLength(3);
  const root = names[2].slice(4);
  restore.mockResolvedValue([3]);
  const replay = await Promise.all(['left', 'right'].map(open));
  expect(replay).toEqual([undefined, undefined]);
  expect(reply.send).toHaveBeenCalledTimes(2);
  for (const [body] of reply.send.mock.calls) {
    expect(body.result).toMatchObject({ first: false, effect_key: root, pendingCount: 0 });
    expect(body.result.submissions.map((s: { effect_key: string }) => s.effect_key))
      .toEqual((rows.get(names[2]) as { responseJson: { entries: { effect_key: string }[] } })
        .responseJson.entries.map(e => e.effect_key));
  }
  restore.mockResolvedValueOnce([3, 7]);
  await expect(open('ambiguous')).rejects.toThrow('UNCONFIRMED');
  for (const k of names) {
    const row = rows.get(k) as { responseJson: { nonce: string } };
    const nonce = row.responseJson.nonce;
    row.responseJson.nonce = 'b'.repeat(64);
    await expect(open('inconsistent')).rejects.toThrow('UNCONFIRMED');
    row.responseJson.nonce = nonce;
  }
  rows.delete(names[2]);
  await expect(open('partial')).rejects.toThrow('UNCONFIRMED');
  rows.clear();
  await expect(open('missing')).rejects.toThrow('UNCONFIRMED');
  expect(reserve).toHaveBeenCalledTimes(1);
  expect([posts, gets]).toEqual([0, 4]);
});

test('008 preview lookup limits by all dimensions and never chooses the newest match', async () => {
  const query = vi.fn(async (_sql: string, _params: unknown[]) => ({ rows: [{ sequence: 0 }, { sequence: 6 }] }));
  const store = new PgBffStore({ query } as never);
  expect(await store.previewVersions(scope, sender, 'uid', 'CANCEL', 'AB')).toEqual([0, 6]);
  const [sql, values] = query.mock.calls[0];
  expect(sql.replace(/\s+/g, ' ')).toBe('SELECT sequence FROM calendar_invitations WHERE tenant_id=$1 AND legal_entity_id=$2 AND project_id=$3 AND organizer_email=$4 AND ical_uid=$5 AND method=$6 AND preview_digest=$7 LIMIT 2');
  expect(values).toEqual([...Object.values(scope), sender, 'uid', 'CANCEL', 'ab']);
});

test.each(['rollback error', 'release error', 'both', 'no command'])('approval loses COMMIT and %s', async mode => {
  const stages: string[] = [];
  const release = vi.fn((_destroy?: boolean) => {
    stages.push('release');
    if (['both', 'release error'].includes(mode)) throw Error('release failed');
  });
  const store = new PgBffStore({ connect: async () => ({
    release,
    async query(sql: string) {
      stages.push(sql.split(/\s/)[0]);
      if (sql === 'COMMIT' && mode !== 'no command') throw Error('disconnected');
      if (sql === 'ROLLBACK' && ['both', 'rollback error'].includes(mode)) throw Error('rollback failed');
      return { rowCount: 1, command: sql === 'COMMIT' ? undefined : sql };
    },
  }) } as never);
  const result = store.commitBotApprovalAtomic({ scope, bot: { record: { id: 'test' } }, bindingToken: {},
    outbound: { idempotencyKey: 'ogw:binding:test', requestHash: 'digest' } } as never);
  await expect(result).rejects.toThrow('APPROVAL_UNCONFIRMED');
  expect(stages).toEqual(['BEGIN', 'UPDATE', 'INSERT', 'INSERT', 'COMMIT', 'ROLLBACK', 'release']);
  expect(release).toHaveBeenCalledExactlyOnceWith(true);
});

test('revocation while binding is unconfirmed preserves the pending guard', async () => {
  const { bot, store, rows, open } = await fixture();
  const subject = bot as Parameters<typeof bindingGuard>[0];
  const guard = bindingGuard(subject);
  rows.set(guard.idempotencyKey, { ...guard, statusCode: 0, routeKey: 'ogw/bind' });
  await expect(registerBox(store, subject, async () => {
    store.getBot = async () => ({ ...bot, fencingEpoch: 2, record: { ...bot.record, status: 'disabled' } });
    return { account_id: 'a', identity_id: 'i', policy_id: 'p' };
  })).rejects.toThrow('REVOKED');
  expect(rows.get(guard.idempotencyKey)).toMatchObject({ statusCode: 0 });
  await expect(open()).rejects.toThrow('REVOKED');
  expect([posts, gets]).toEqual([0, 0]);
});

test.each(['first', 'after accepted', 'random refusal'])('real MCP client exposes only usable evidence: %s', async mode => {
  const { store, proxy, direct } = await fixture();
  const app = Fastify();
  const count = vi.fn();
  app.addHook('preHandler', async () => { count(); });
  registerBotGatewayRoutes(app, { store, kernel: proxy, security: {} as never });
  try {
    const tool = await loopback(app);
    const rejected = mode === 'random refusal';
    const success = mode === 'after accepted';
    if (success) replies.push({});
    replies.push({ failure: rejected ? 'PREP_FAILED' : 'INTENT_MISMATCH' });
    const to = rejected ? ['first@example.test'] : ['first@example.test', 'next@example.test', 'last@example.test'];
    const args = { to, subject: 'not-for-display', bodyText: 'private-body' };
    const answer = await tool('send_email', args);
    expect(answer.isError).toBe(true);
    expect(count).toHaveBeenCalledTimes(1);
    const text = answer.content[0].text;
    expect(text).not.toMatch(/not-for-display|private-body|@|uploadedAttachment|rfc822MessageId/);
    const result = JSON.parse(text);
    expect(result.statusCode).toBe(rejected ? 502 : 409);
    expect(result.notice).toContain('勿重发');
    expect(result.submissions).toHaveLength(to.length);
    const keys = result.submissions.map((e: { effect_key: string }) => e.effect_key);
    expect(keys.every((k: string) => /^[0-9a-f]{64}$/.test(k))).toBe(true);
    expect(new Set(keys).size).toBe(to.length);
    expect(result.submissions.map((s: { outcome: string }) => s.outcome)).toEqual(
      rejected ? ['rejected'] : success ? ['accepted', 'in_flight_unknown', 'NOT_ATTEMPTED']
        : ['in_flight_unknown', 'NOT_ATTEMPTED', 'NOT_ATTEMPTED']);
    if (success) expect(result.submissions[0]).toMatchObject({
      action_id: expect.stringMatching(/^[\da-f-]{36}$/), stalwartSubmissionId: 's',
    });
    expect([posts, gets]).toEqual([success ? 2 : 1, 0]);
    expect(store.saveMailThread).not.toHaveBeenCalled();
    expect(direct).not.toHaveBeenCalled();
  } finally { await app.close(); }
});

test.each([409, 502])('real HTTP %s projects only validated receipt fields, keeps lookup isolated', async status => {
  const app = Fastify();
  const id = randomUUID();
  const hidden = 'private-payload';
  const first = { deliveryError: effect + ' ' + id + ' ' + hidden, deliveryStatus: 'sent',
    stalwartSubmissionId: 'sid_02', uploadedAttachmentBlobIds: { file: hidden }, body: hidden, bcc: [hidden] };
  const conflict = { deliveryStatus: 'pending', deliveryError: '2'.repeat(64) + ' 请按原键人工核查，勿重发 INTENT_MISMATCH' };
  const last = { detail: '3'.repeat(64) + ' 请按原键人工核查，勿重发 NOT_ATTEMPTED', body: hidden };
  let payload: unknown;
  const calls: string[] = [];
  app.post(executePath, async (req, reply) => {
    const { action, params } = req.body as { action: string; params: { effect_key?: string } };
    calls.push(action);
    if (action === 'lookup_action' && params.effect_key === effect) {
      return { result: { ...actionResult, action_id: id } };
    }
    return reply.code(status).send(payload);
  });
  const actionResult = action(effect);
  try {
    const tool = await loopback(app);
    const confirm = { mode: 'cancel', invitationId: 'i', previewDigest: effect, idempotencyKey: randomUUID() };
    for (const nested of [true, false]) {
      const rows = { submissions: [first, conflict, last], pendingCount: 2, bcc: [hidden] };
      payload = { message: hidden, reason: hidden, ...nested ? { result: rows } : rows };
      const answer = await tool('confirm_calendar_invitation', confirm);
      expect(answer.isError).toBe(true);
      expect(answer.content[0].text).not.toContain(hidden);
      const result = JSON.parse(answer.content[0].text);
      expect(result).toEqual({ error: 'HTTP ' + status, statusCode: status, pendingCount: 2,
        notice: '请按原键人工核查，勿重发', submissions: [
          { effect_key: effect, action_id: id, outcome: 'sent', stalwartSubmissionId: 'sid_02' },
          { effect_key: '2'.repeat(64), outcome: 'pending' },
          { effect_key: '3'.repeat(64), outcome: 'NOT_ATTEMPTED' },
        ] });
      const checked = await tool('lookup_action', { effect_key: result.submissions[0].effect_key });
      expect(checked.isError).toBe(false);
      expect(JSON.parse(checked.content[0].text).action_id).toBe(id);
    }
    payload = { submissions: [null, { effect_key: hidden }, { effect_key: effect, action_id: hidden,
      jmap_submission_id: 'invalid@' + hidden, outcome: hidden, mapping: hidden }], pendingCount: 51, message: hidden };
    const bad = await tool('confirm_calendar_invitation', confirm);
    expect(bad.isError).toBe(true);
    expect(bad.content[0].text).not.toMatch(/private-payload|pendingCount/);
    expect(JSON.parse(bad.content[0].text).submissions).toEqual([
      { outcome: 'in_flight_unknown' }, { outcome: 'in_flight_unknown' },
      { effect_key: effect, outcome: 'in_flight_unknown' },
    ]);
    payload = { reason: 'preview_digest_mismatch', message: hidden };
    const plain = await tool('confirm_calendar_invitation', confirm);
    expect(plain.isError).toBe(true);
    expect(JSON.parse(plain.content[0].text)).toEqual({ error: 'HTTP ' + status, statusCode: status,
      notice: '请按原键人工核查，勿重发', blockedBy: 'preview_digest_mismatch' });
    const missed = await tool('lookup_action', { effect_key: '0'.repeat(64) });
    expect(missed.isError).toBe(true);
    expect(Object.keys(JSON.parse(missed.content[0].text)).sort()).toEqual(['code', 'message', 'retryable']);
    expect(calls).toEqual(['confirm_calendar_invitation', 'lookup_action', 'confirm_calendar_invitation',
      'lookup_action', 'confirm_calendar_invitation', 'confirm_calendar_invitation', 'lookup_action']);
  } finally { await app.close(); }
});

test.each(['pending', 'winner', 'revoked'] as const)('approval readback %s never compensates an existing account or signs again', async phase => {
  const { store, proxy, rows, bot } = await fixture();
  const app = Fastify();
  await app.register(cookie);
  const provision = vi.fn(async () => ({ stalwartAccountId: 'origin', provisionedMailbox: sender, fresh: false }));
  const revoke = vi.fn(async () => []);
  const publish = vi.fn(async () => ({ account_id: 'a', identity_id: 'i', policy_id: 'p' }));
  Object.assign(proxy, { provisionBotAccount: provision, revokeBotCredentialsParallel: revoke });
  const pending = { ...bot, record: { ...bot.record, status: 'pending_approval', e2PublicCard: {}, forbidden: [],
    changes: [], businessCard: {} } };
  let current = pending;
  const principal = { principal_id: 'human', tenant_id: scope.tenantId, legal_entity_id: scope.legalEntityId,
    project_id: scope.projectId, authorized_project_ids: [scope.projectId], name: 'Manager', userId: 'test',
    roles: ['manager'], primaryRole: 'manager', status: 'active', mailboxAddress: sender };
  const read = vi.fn(async () => current);
  const save = vi.fn(async () => {
    if (phase !== 'pending') {
      const marker = bindingGuard(bot as Parameters<typeof bindingGuard>[0]);
      rows.set(marker.idempotencyKey, { ...marker, routeKey: 'ogw/bind', statusCode: 0 });
      current = { ...pending, fencingEpoch: phase === 'revoked' ? 2 : 1,
        record: { ...pending.record, status: phase === 'revoked' ? 'revoked' : 'active' } };
    }
    throw Error('APPROVAL_UNCONFIRMED');
  });
  Object.assign(store, { getSession: async () => ({ principalId: 'human' }), findPrincipalById: async () => principal,
    getBot: read, getBotByIdOrExternalId: async () => current, getEnterpriseProfile: async () => ({}),
    commitBotApprovalAtomic: save });
  registerBotRoutes(app, { store, kernel: proxy, security: {} as never, publishMailbox: publish });
  const approve = () => app.inject({ method: 'POST', url: '/api/v1/bots/b/approve', payload: {},
    headers: { 'x-torchlink-client': 'test', cookie: 'tl_session=' + randomUUID() } });
  try {
    const r = await approve();
    expect(r.statusCode).toBe(503);
    expect(r.json()).toEqual({ code: 'APPROVAL_UNCONFIRMED',
      review: phase === 'winner' ? 'BINDING_PENDING' : 'UNKNOWN', message: '请管理员核对审批与绑定，勿重复审批' });
    expect(read).toHaveBeenCalledExactlyOnceWith(scope, 'b');
    if (phase !== 'pending') expect((await approve()).statusCode).toBe(409);
    expect(save).toHaveBeenCalledTimes(1);
    expect(provision).toHaveBeenCalledTimes(1);
    expect(revoke).not.toHaveBeenCalled();
    expect(publish).not.toHaveBeenCalled();
  } finally { await app.close(); }
});

test.each(['delivered', 'conflict'])('MCP/BFF sequence-free confirmation %s, rekey and stale-slot checks', async phase => {
  const { store, proxy, rows, direct } = await fixture();
  const app = Fastify();
  const legacy = vi.fn(async () => ({ claimed: true }));
  const latest = vi.fn(async () => null);
  const provider = vi.fn(async () => ({ ok: true }));
  const versions = vi.fn(async (): Promise<number[]> => []);
  let saved: Record<string, unknown> = {};
  const create = vi.fn(async (record: Record<string, unknown>) => {
    saved = record;
    return { ok: true, invitation: saved };
  });
  Object.assign(store, {
    getLatestCalendarInvitationByUidInScope: latest,
    previewVersions: versions,
    findActiveInternalSenderByEmailInLegalEntity: async () => null,
    listWorkCalendarEvents: async () => [],
    listCalendarInvitationsByOrganizer: async () => ({ items: [], total: 0 }),
    claimInternalIdempotencyKey: legacy,
    releaseInternalIdempotencyKey: async () => {},
    findActiveDraftOwnerPrincipalId: async () => 'human',
    createCalendarInvitationTransactional: create,
    updateCalendarInvitationDeliveryResult: async (_scope: unknown, _id: string, changes: object) => ({ ...saved, ...changes }),
  });
  Object.assign(proxy, { providerRecheck: provider, queryPrivateFreeBusy: async () => [] });
  registerBotGatewayRoutes(app, { store, kernel: proxy, security: {} as never });
  try {
    const tool = await loopback(app);
    const args = { title: 'example', startIso: '2027-08-04T10:00:00Z', endIso: '2027-08-04T10:30:00Z',
      timeZone: 'UTC', attendees: ['one', 'two', 'three'].map(name => ({ email: name + '@example.test' })) };
    const preview = await tool('preview_calendar_invitation', args);
    const { icalUid, previewDigest, sequence } = JSON.parse(preview.content[0].text);
    expect(sequence).toBe(0);
    latest.mockClear();
    const submit = () => tool('confirm_calendar_invitation', { ...args, icalUid, previewDigest, idempotencyKey: randomUUID() });
    if (phase === 'conflict') replies.push({}, { failure: 'INTENT_MISMATCH' });
    const first = await submit();
    const dto = JSON.parse(first.content[0].text);
    if (phase === 'conflict') {
      expect(first.isError).toBe(true);
      expect(dto).toMatchObject({ statusCode: 409, pendingCount: 2 });
      expect(dto.submissions.map((s: { outcome: string }) => s.outcome)).toEqual(['sent', 'pending', 'NOT_ATTEMPTED']);
      expect(dto.submissions[0]).toMatchObject({ action_id: expect.stringMatching(/^[0-9a-f-]{36}$/), stalwartSubmissionId: 's' });
      expect(first.content[0].text).not.toMatch(/@|title|deliveryError|example|rfcMessageId/);
    } else {
      expect(first.isError).not.toBe(true);
      expect(dto).toMatchObject({ status: 'sent', pendingCount: 0, sequence: 0 });
    }
    const firstKeys = packets.map(p => (p as unknown as { effect_key: string }).effect_key);
    versions.mockResolvedValue([0]);
    const lookups = await Promise.all([submit(), submit()]);
    for (const answer of lookups) {
      const replay = JSON.parse(answer.content[0].text);
      expect(replay).toMatchObject({ first: false, effect_key: firstKeys[0] });
      expect(replay.submissions).toHaveLength(3);
    }
    versions.mockResolvedValueOnce([0, 2]);
    expect((await submit()).isError).toBe(true);
    rows.delete('ogw:' + firstKeys[0]);
    expect((await submit()).isError).toBe(true);
    for (const call of [provider, legacy, latest, create]) expect(call).toHaveBeenCalledTimes(1);
    expect(versions).toHaveBeenCalledTimes(5);
    expect([posts, gets]).toEqual([phase === 'conflict' ? 2 : 3, 6]);
    expect(direct).not.toHaveBeenCalled();
  } finally { await app.close(); }
});
