// @vitest-environment node
import { createHash, generateKeyPairSync, randomUUID } from 'node:crypto';
import { EventEmitter } from 'node:events';
import { Readable } from 'node:stream';
import { afterEach, beforeEach, expect, test, vi } from 'vitest';
import { GatewayBackedKernelAdapter, openBatch } from '../src/kernel/gateway';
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
type Result = { recipient_summary?: unknown; first?: boolean; extra?: string; timeout?: boolean };
let replies: Result[], posts: number, gets: number;
const signatureChecks: boolean[] = [];
beforeEach(() => {
  posts = gets = signatureChecks.length = 0;
  replies = [];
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
      if (url.pathname !== '/health/ready') {
        const claims = JSON.parse(Buffer.from(options.headers.authorization.split('.')[1], 'base64url').toString());
        signatureChecks.push(options.rejectUnauthorized && claims.view === 'r2' && claims.sender_address === sender);
        if (body) {
          posts++;
          const packet = JSON.parse(body);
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
        } else {
          gets++;
          data = { action: action(url.pathname.split('/').pop()!), recipient_summary: a };
        }
      }
      const res = Object.assign(Readable.from([Buffer.from(JSON.stringify(data))]), {
        complete: true, statusCode: 200, headers: { 'cache-control': 'no-store' },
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
  const bot = { record: { id: 'b', status: 'active', mailbox: sender }, fencingEpoch: 1 };
  const store = Object.assign(Object.create(PgBffStore.prototype), {
    backend: 'postgres',
    getBot: async () => bot,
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
  return { batch, message, open, proxy, direct, reply };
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
