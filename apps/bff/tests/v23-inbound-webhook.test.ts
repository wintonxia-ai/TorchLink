// @vitest-environment node
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { HttpDataAdapter } from '@torchlink/http-adapter';
import {
  createBffServer,
  InMemoryStalwartAdapter,
  InMemoryTransactionalStore,
  resolveResendApiKey,
  signSvixPayload,
  stripHtmlToSafeText,
  type BffServerContext,
} from '../src/index';

class HttpCookieJarClient {
  private cookies = new Map<string, string>();

  fetchImpl: typeof fetch = async (input, init) => {
    const headers = new Headers(init?.headers);
    const cookieHeader = [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
    if (cookieHeader && !headers.has('cookie')) {
      headers.set('cookie', cookieHeader);
    }
    const res = await fetch(input, { ...init, headers });
    const getSetCookie = (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
    const setCookies = getSetCookie ? getSetCookie.call(res.headers) : [];
    for (const raw of setCookies) {
      const firstPair = raw.split(';')[0] ?? '';
      const eqIdx = firstPair.indexOf('=');
      if (eqIdx > 0) {
        const name = firstPair.slice(0, eqIdx).trim();
        const val = firstPair.slice(eqIdx + 1).trim();
        if (val === '') this.cookies.delete(name);
        else this.cookies.set(name, val);
      }
    }
    return res;
  };
}

const TEST_WEBHOOK_SECRET = `whsec_${Buffer.from('torchlink-v23-svix-signing-secret-32b').toString('base64')}`;
const TEST_RESEND_API_KEY = 're_test_v23_super_secret_token_do_not_log';

function buildSignedWebhookHeaders(
  rawBody: string,
  options: {
    secret?: string;
    svixId?: string;
    timestampSec?: number;
    overrideSignature?: string;
  } = {},
): Record<string, string> {
  const secret = options.secret ?? TEST_WEBHOOK_SECRET;
  const svixId = options.svixId ?? `msg_${crypto.randomBytes(6).toString('hex')}`;
  const ts = options.timestampSec ?? Math.floor(Date.now() / 1000);
  const sig = options.overrideSignature ?? signSvixPayload(secret, svixId, ts, rawBody);
  return {
    'content-type': 'application/json',
    'svix-id': svixId,
    'svix-timestamp': String(ts),
    'svix-signature': sig,
  };
}

describe('TorchLink V2.3 External Inbound Mail Webhook (Svix HMAC-SHA256 + Resend Receiving + Thread Merging)', () => {
  const activeServers: BffServerContext[] = [];
  const tempFiles: string[] = [];

  async function startBff(options?: {
    webhookSecret?: string;
    resendApiKey?: string;
    resendApiKeyFile?: string;
    resendFetchImpl?: typeof fetch;
    nowSecProvider?: () => number;
  }) {
    const store = new InMemoryTransactionalStore();
    const kernel = new InMemoryStalwartAdapter();
    const ctx = await createBffServer({
      store,
      kernel,
      security: {
        botGatewaySharedSecret: 'v23-test-gateway-secret-32-chars-min',
      },
      inboundWebhook: {
        webhookSecret: options?.webhookSecret,
        resendApiKey: options?.resendApiKey,
        resendApiKeyFile: options?.resendApiKeyFile,
        resendApiBaseUrl: 'https://mock-resend.internal',
        fetchImpl: options?.resendFetchImpl,
        nowSecProvider: options?.nowSecProvider,
      },
    });
    activeServers.push(ctx);
    const baseUrl = await ctx.app.listen({ port: 0, host: '127.0.0.1' });
    return { ctx, baseUrl, store, kernel };
  }

  async function loginAs(baseUrl: string, username: string, password: string) {
    const jar = new HttpCookieJarClient();
    const adapter = new HttpDataAdapter({
      baseUrl: `${baseUrl}/api/v1`,
      fetchImpl: jar.fetchImpl,
    });
    await adapter.login({ username, password });
    return { adapter, jar };
  }

  afterEach(async () => {
    while (activeServers.length > 0) {
      const srv = activeServers.pop();
      if (srv) await srv.app.close();
    }
    while (tempFiles.length > 0) {
      const p = tempFiles.pop();
      if (p && fs.existsSync(p)) fs.unlinkSync(p);
    }
  });

  it('fails closed with HTTP 503 when RESEND_WEBHOOK_SECRET is missing or malformed', async () => {
    const { baseUrl } = await startBff({ webhookSecret: undefined });
    const rawBody = JSON.stringify({
      type: 'email.received',
      data: { email_id: 'em_missing_secret' },
    });

    const res = await fetch(`${baseUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: buildSignedWebhookHeaders(rawBody),
      body: rawBody,
    });
    expect(res.status).toBe(503);
    const json = (await res.json()) as { ok: boolean; code: string };
    expect(json.ok).toBe(false);
    expect(json.code).toBe('CONFIG_NOT_READY');

    // Also malformed secret without whsec_ prefix fails closed with 503
    const { baseUrl: badSecretUrl } = await startBff({ webhookSecret: 'plain_invalid_secret' });
    const res2 = await fetch(`${badSecretUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'svix-id': 'msg_bad',
        'svix-timestamp': String(Math.floor(Date.now() / 1000)),
        'svix-signature': 'v1,invalid',
      },
      body: rawBody,
    });
    expect(res2.status).toBe(503);
  });

  it('rejects missing headers, wrong signature, tampered raw body, and expired timestamp (>300s) with HTTP 401', async () => {
    const fixedNow = 1_760_000_000;
    const { baseUrl } = await startBff({
      webhookSecret: TEST_WEBHOOK_SECRET,
      resendApiKey: TEST_RESEND_API_KEY,
      nowSecProvider: () => fixedNow,
    });

    const rawBody = JSON.stringify({
      type: 'email.received',
      data: { email_id: 'em_auth_check' },
    });

    // 1. Missing headers -> 401
    const missingRes = await fetch(`${baseUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: rawBody,
    });
    expect(missingRes.status).toBe(401);

    // 2. Wrong signature -> 401
    const wrongSigRes = await fetch(`${baseUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: buildSignedWebhookHeaders(rawBody, {
        timestampSec: fixedNow,
        overrideSignature: `v1,${Buffer.alloc(32, 7).toString('base64')}`,
      }),
      body: rawBody,
    });
    expect(wrongSigRes.status).toBe(401);

    // 3. Tampered raw body (even single whitespace difference breaks HMAC) -> 401
    const validHeaders = buildSignedWebhookHeaders(rawBody, { timestampSec: fixedNow });
    const tamperedBody = `${rawBody} `;
    const tamperedRes = await fetch(`${baseUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: validHeaders,
      body: tamperedBody,
    });
    expect(tamperedRes.status).toBe(401);

    // 4. Replay timestamp outside +/- 300s window -> 401
    const staleRes = await fetch(`${baseUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: buildSignedWebhookHeaders(rawBody, { timestampSec: fixedNow - 301 }),
      body: rawBody,
    });
    expect(staleRes.status).toBe(401);

    const futureRes = await fetch(`${baseUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: buildSignedWebhookHeaders(rawBody, { timestampSec: fixedNow + 305 }),
      body: rawBody,
    });
    expect(futureRes.status).toBe(401);
  });

  it('ingests valid email.received for both human mailbox and Bot mailbox, preserves Bot attribution, and handles disabled Bot safely', async () => {
    // Also verify RESEND_API_KEY_FILE trim loading
    const keyFile = path.join(os.tmpdir(), `torchlink-resend-key-${Date.now()}.txt`);
    fs.writeFileSync(keyFile, `  ${TEST_RESEND_API_KEY}\n`, 'utf8');
    tempFiles.push(keyFile);
    expect(resolveResendApiKey({ apiKeyFile: keyFile })).toBe(TEST_RESEND_API_KEY);

    const mockReceivedEmails: Record<string, Record<string, unknown>> = {
      em_human_01: {
        id: 'em_human_01',
        from: '"恒星销售总监" <director@starlight.example>',
        to: ['procurement@bot.acme.example'],
        cc: ['finance-ext@starlight.example'],
        received_for: ['procurement@bot.acme.example'],
        subject: '关于 500kW PCS 商务条款补充说明',
        text: '张工您好，附上最新商务条款说明，请查收。',
        message_id: '<ext-human-01@starlight.example>',
        created_at: '2026-12-18T11:20:00.000Z',
        headers: {
          'Message-ID': '<ext-human-01@starlight.example>',
          'Authentication-Results': 'mx.example; spf=pass; dkim=pass; dmarc=pass',
        },
        attachments: [
          {
            id: 'att_pdf_1',
            filename: '商务条款补充.pdf',
            content_type: 'application/pdf',
            size: 24576,
          },
        ],
      },
      em_bot_01: {
        id: 'em_bot_01',
        from: '王工 <wang@beichen.example>',
        to: ['rfq-01@bot.acme.example'],
        received_for: ['rfq-01@bot.acme.example'],
        subject: '北辰能源 500kW 技术澄清答复',
        text: '您好，针对贵司询价助手提出的三项参数问题回复如下。',
        message_id: '<ext-bot-01@beichen.example>',
        created_at: '2026-12-18T11:25:00.000Z',
        headers: [{ name: 'Message-ID', value: '<ext-bot-01@beichen.example>' }],
      },
      em_disabled_bot_01: {
        id: 'em_disabled_bot_01',
        from: '赵经理 <zhao@vendor-x.example>',
        to: ['cal-02@bot.acme.example'],
        received_for: ['cal-02@bot.acme.example'],
        subject: '日程协调跟进确认',
        text: '您好，请问下周二的评审会议时间是否确定？',
        message_id: '<ext-disabled-bot-01@vendor-x.example>',
        created_at: '2026-12-18T11:30:00.000Z',
      },
    };

    const seenAuthHeaders: string[] = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const auth = new Headers(init?.headers).get('authorization') ?? '';
      seenAuthHeaders.push(auth);
      const emailId = decodeURIComponent(url.split('/emails/receiving/')[1] ?? '');
      const payload = mockReceivedEmails[emailId];
      if (!payload) {
        return new Response(JSON.stringify({ message: 'not found' }), { status: 404 });
      }
      return new Response(JSON.stringify(payload), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };

    const { baseUrl, store } = await startBff({
      webhookSecret: TEST_WEBHOOK_SECRET,
      resendApiKeyFile: keyFile,
      resendFetchImpl: mockFetch,
    });

    // 1. Human mailbox inbound email
    const humanBody = JSON.stringify({
      type: 'email.received',
      data: { email_id: 'em_human_01' },
    });
    const humanRes = await fetch(`${baseUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: buildSignedWebhookHeaders(humanBody, { svixId: 'svix_human_01' }),
      body: humanBody,
    });
    expect(humanRes.status).toBe(200);
    const humanJson = (await humanRes.json()) as {
      ok: boolean;
      ingested: boolean;
      threadId: string;
      recipientMailbox: string;
    };
    expect(humanJson.ok).toBe(true);
    expect(humanJson.ingested).toBe(true);
    expect(humanJson.recipientMailbox).toBe('procurement@bot.acme.example');

    // 2. Active Bot mailbox inbound email (rfq-01@bot.acme.example -> b1)
    const botBody = JSON.stringify({
      type: 'email.received',
      data: { email_id: 'em_bot_01' },
    });
    const botRes = await fetch(`${baseUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: buildSignedWebhookHeaders(botBody, { svixId: 'svix_bot_01' }),
      body: botBody,
    });
    expect(botRes.status).toBe(200);
    const botJson = (await botRes.json()) as {
      ok: boolean;
      ingested: boolean;
      threadId: string;
      recipientMailbox: string;
    };
    expect(botJson.ok).toBe(true);
    expect(botJson.recipientMailbox).toBe('rfq-01@bot.acme.example');

    // 3. Pending/disabled Bot mailbox (cal-02@bot.acme.example -> b2): safely delivered to inbox for human, botHandling=false
    const disabledBody = JSON.stringify({
      type: 'email.received',
      data: { email_id: 'em_disabled_bot_01' },
    });
    const disabledRes = await fetch(`${baseUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: buildSignedWebhookHeaders(disabledBody, { svixId: 'svix_disabled_bot_01' }),
      body: disabledBody,
    });
    expect(disabledRes.status).toBe(200);
    const disabledJson = (await disabledRes.json()) as { threadId: string };

    // Verify Bearer token came from RESEND_API_KEY_FILE (trimmed)
    expect(seenAuthHeaders.every((h) => h === `Bearer ${TEST_RESEND_API_KEY}`)).toBe(true);

    // Login via standard JSON routes (also proves encapsulated raw parser did NOT break normal JSON routes!)
    const { adapter } = await loginAs(baseUrl, 'zhangwei', 'TorchLink#2026');
    const inboxThreads = await adapter.listMailThreads({ folder: 'inbox' });

    const humanThread = inboxThreads.find((t) => t.id === humanJson.threadId);
    expect(humanThread).toBeDefined();
    expect(humanThread?.unread).toBe(true);
    expect(humanThread?.fromName).toBe('恒星销售总监');
    expect(humanThread?.fromEmail).toBe('director@starlight.example');
    expect(humanThread?.botId).toBeUndefined();
    expect(humanThread?.messages[0]?.attachments).toHaveLength(1);
    expect(humanThread?.messages[0]?.attachments[0]?.name).toBe('商务条款补充.pdf');
    expect(humanThread?.messages[0]?.attachments[0]?.sizeLabel).toBe('24 KB');

    const botThread = inboxThreads.find((t) => t.id === botJson.threadId);
    expect(botThread).toBeDefined();
    expect(botThread?.unread).toBe(true);
    expect(botThread?.botId).toBe('b1');
    expect(botThread?.participants).toContain('rfq-01@bot.acme.example');

    const disabledBotThread = inboxThreads.find((t) => t.id === disabledJson.threadId);
    expect(disabledBotThread).toBeDefined();
    expect(disabledBotThread?.botId).toBe('b2');
    expect(disabledBotThread?.botHandling).toBe(false);
    expect(disabledBotThread?.humanTakenOver).toBe(true);
    expect(disabledBotThread?.noticeType).toBe('blue');

    // Audit log recorded cleanly with ZERO secret leakage
    const auditEvents = await store.listAuditEvents({
      tenantId: 'tnt_demo_acme',
      legalEntityId: 'le_demo_hq',
      projectId: 'RFQ-2026-041',
    });
    const serializedAudit = JSON.stringify(auditEvents);
    expect(serializedAudit).toContain('mail.inbound.webhook_ingested');
    expect(serializedAudit).not.toContain(TEST_RESEND_API_KEY);
    expect(serializedAudit).not.toContain(TEST_WEBHOOK_SECRET);
  });

  it('merges external reply with <...> In-Reply-To into the original sent thread and promotes it to the top of inbox (unread: true)', async () => {
    let outboundRfcMessageId = '';

    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      const emailId = decodeURIComponent(url.split('/emails/receiving/')[1] ?? '');
      if (emailId === 'em_reply_by_msgid') {
        return new Response(
          JSON.stringify({
            id: 'em_reply_by_msgid',
            from: '恒星报价专员 <sales@starlight.example>',
            to: ['procurement@bot.acme.example'],
            received_for: ['procurement@bot.acme.example'],
            subject: 'Re: 500kW 储能变流器正式询价',
            text: '您好，已收到贵司询价函，这是我司最新含税报价回复。',
            message_id: '<reply-001@starlight.example>',
            headers: {
              'In-Reply-To': `  <${outboundRfcMessageId.replace(/^<|>$/g, '').toUpperCase()}> `,
              References: `<root-0@acme.example> ${outboundRfcMessageId}`,
            },
            created_at: '2026-12-18T12:10:00.000Z',
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      }
      return new Response(JSON.stringify({ message: 'not found' }), { status: 404 });
    };

    const { baseUrl, store } = await startBff({
      webhookSecret: TEST_WEBHOOK_SECRET,
      resendApiKey: TEST_RESEND_API_KEY,
      resendFetchImpl: mockFetch,
    });

    // Step 1: Send an outbound email via standard pre-send-check + frozen send flow -> creates a `sent` thread
    const { adapter } = await loginAs(baseUrl, 'zhangwei', 'TorchLink#2026');
    const pre = await adapter.preSendCheck({
      senderMode: 'human',
      recipients: ['sales@starlight.example'],
      subject: '500kW 储能变流器正式询价',
      body: '请提供 500kW 储能变流器最新含税报价单与交期说明。',
      attachments: [],
    });
    expect(pre.canSendImmediately).toBe(true);
    const freeze = pre.primaryFreeze!;
    const sendRes = await adapter.sendMailAction(freeze.actionId, {
      approval_id: freeze.approvalId,
      expected_binding_digest: freeze.bindingDigest,
      idempotency_key: `idem_v23_${Date.now()}`,
      fencing_epoch: freeze.fencingEpoch,
    });
    expect(sendRes.blocked).toBe(false);
    const sentThreadId = sendRes.createdThreads[0]!.id;
    expect(sendRes.createdThreads[0]!.folder).toBe('sent');

    const outbox = await store.findOutboxByActionId(
      {
        tenantId: 'tnt_demo_acme',
        legalEntityId: 'le_demo_hq',
        projectId: 'RFQ-2026-041',
      },
      freeze.actionId,
    );
    outboundRfcMessageId = outbox!.rfc822MessageId;
    expect(outboundRfcMessageId).toMatch(/^<tl-act-.*>$/);

    // Step 2: Receive external reply referencing outboundRfcMessageId in `In-Reply-To`
    const webhookBody = JSON.stringify({
      type: 'email.received',
      data: { email_id: 'em_reply_by_msgid' },
    });
    const webhookRes = await fetch(`${baseUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: buildSignedWebhookHeaders(webhookBody, { svixId: 'svix_reply_merge_1' }),
      body: webhookBody,
    });
    expect(webhookRes.status).toBe(200);
    const webhookJson = (await webhookRes.json()) as {
      ok: boolean;
      ingested: boolean;
      merged: boolean;
      matchStrategy: string;
      threadId: string;
    };
    expect(webhookJson.ok).toBe(true);
    expect(webhookJson.ingested).toBe(true);
    expect(webhookJson.merged).toBe(true);
    expect(webhookJson.matchStrategy).toBe('rfc_message_id');
    expect(webhookJson.threadId).toBe(sentThreadId);

    // Step 3: Verify the original sent thread is now promoted to the TOP of `inbox` with unread=true and 2 messages
    const inboxThreads = await adapter.listMailThreads({ folder: 'inbox' });
    expect(inboxThreads[0]?.id).toBe(sentThreadId);
    expect(inboxThreads[0]?.folder).toBe('inbox');
    expect(inboxThreads[0]?.unread).toBe(true);
    expect(inboxThreads[0]?.messages).toHaveLength(2);
    expect(inboxThreads[0]?.messages[0]?.outgoing).toBe(true);
    expect(inboxThreads[0]?.messages[1]?.outgoing).toBe(false);
    expect(inboxThreads[0]?.messages[1]?.bodyText).toContain('最新含税报价回复');
  });

  it('deduplicates repeated svix-id and repeated email_id with HTTP 200 { duplicate: true } and zero duplicate ingestion', async () => {
    let fetchCalls = 0;
    const mockFetch: typeof fetch = async () => {
      fetchCalls += 1;
      return new Response(
        JSON.stringify({
          id: 'em_dedupe_01',
          from: '外部客户 <client@external.example>',
          to: ['procurement@bot.acme.example'],
          subject: '幂等防重测试来信',
          text: '只应该入箱一次。',
          message_id: '<dedupe-01@external.example>',
          created_at: '2026-12-18T12:20:00.000Z',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    };

    const { baseUrl } = await startBff({
      webhookSecret: TEST_WEBHOOK_SECRET,
      resendApiKey: TEST_RESEND_API_KEY,
      resendFetchImpl: mockFetch,
    });

    const rawBody = JSON.stringify({
      type: 'email.received',
      data: { email_id: 'em_dedupe_01' },
    });

    // 1st delivery -> ingested
    const res1 = await fetch(`${baseUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: buildSignedWebhookHeaders(rawBody, { svixId: 'svix_dup_same' }),
      body: rawBody,
    });
    expect(res1.status).toBe(200);
    const j1 = (await res1.json()) as { ingested: boolean; threadId: string };
    expect(j1.ingested).toBe(true);
    expect(fetchCalls).toBe(1);

    // 2nd delivery with SAME svix-id -> 200 { duplicate: true } without calling Receiving API again
    const res2 = await fetch(`${baseUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: buildSignedWebhookHeaders(rawBody, { svixId: 'svix_dup_same' }),
      body: rawBody,
    });
    expect(res2.status).toBe(200);
    const j2 = (await res2.json()) as { ok: boolean; duplicate: boolean };
    expect(j2.ok).toBe(true);
    expect(j2.duplicate).toBe(true);
    expect(fetchCalls).toBe(1);

    // 3rd delivery with DIFFERENT svix-id but SAME email_id -> 200 { duplicate: true }
    const res3 = await fetch(`${baseUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: buildSignedWebhookHeaders(rawBody, { svixId: 'svix_dup_different' }),
      body: rawBody,
    });
    expect(res3.status).toBe(200);
    const j3 = (await res3.json()) as { ok: boolean; duplicate: boolean };
    expect(j3.ok).toBe(true);
    expect(j3.duplicate).toBe(true);
    expect(fetchCalls).toBe(1);

    const { adapter } = await loginAs(baseUrl, 'zhangwei', 'TorchLink#2026');
    const matches = (await adapter.listMailThreads({ folder: 'inbox' })).filter(
      (t) => t.subject === '幂等防重测试来信',
    );
    expect(matches).toHaveLength(1);
    expect(matches[0]?.messages).toHaveLength(1);
  });

  it('returns HTTP 502 on transient upstream 500 without poisoning idempotency so retry succeeds cleanly', async () => {
    let attempt = 0;
    const mockFetch: typeof fetch = async () => {
      attempt += 1;
      if (attempt === 1) {
        return new Response(JSON.stringify({ message: 'temporary upstream 500' }), { status: 500 });
      }
      return new Response(
        JSON.stringify({
          id: 'em_retry_01',
          from: '重试测试发件人 <retry@partner.example>',
          to: ['procurement@bot.acme.example'],
          subject: '上游 500 重试恢复测试',
          text: '第二次重试成功拉取并入箱。',
          message_id: '<retry-01@partner.example>',
          created_at: '2026-12-18T12:30:00.000Z',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    };

    const { baseUrl } = await startBff({
      webhookSecret: TEST_WEBHOOK_SECRET,
      resendApiKey: TEST_RESEND_API_KEY,
      resendFetchImpl: mockFetch,
    });

    const rawBody = JSON.stringify({
      type: 'email.received',
      data: { email_id: 'em_retry_01' },
    });

    // Attempt 1: Upstream 500 -> BFF returns 502 and marks event failed (NOT ingested)
    const res1 = await fetch(`${baseUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: buildSignedWebhookHeaders(rawBody, { svixId: 'svix_retry_same_id' }),
      body: rawBody,
    });
    expect(res1.status).toBe(502);

    // Attempt 2: Resend retries with the EXACT SAME svix-id -> succeeds with 200 ingested!
    const res2 = await fetch(`${baseUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: buildSignedWebhookHeaders(rawBody, { svixId: 'svix_retry_same_id' }),
      body: rawBody,
    });
    expect(res2.status).toBe(200);
    const j2 = (await res2.json()) as { ok: boolean; ingested: boolean; threadId: string };
    expect(j2.ok).toBe(true);
    expect(j2.ingested).toBe(true);

    const { adapter } = await loginAs(baseUrl, 'zhangwei', 'TorchLink#2026');
    const thread = await adapter.getMailThread(j2.threadId);
    expect(thread?.subject).toBe('上游 500 重试恢复测试');
  });

  it('ignores non-email.received events and unregistered recipients with HTTP 200 { ignored: true } without polluting inbox', async () => {
    const mockFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          id: 'em_unmatched_01',
          from: '陌生发件人 <stranger@unknown.example>',
          to: ['nobody-here@unrelated-domain.example'],
          received_for: ['nobody-here@unrelated-domain.example'],
          subject: '不应进入任何租户收件箱的垃圾邮件',
          text: '未注册收件地址测试',
          created_at: '2026-12-18T12:40:00.000Z',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );

    const { baseUrl } = await startBff({
      webhookSecret: TEST_WEBHOOK_SECRET,
      resendApiKey: TEST_RESEND_API_KEY,
      resendFetchImpl: mockFetch,
    });

    const { adapter } = await loginAs(baseUrl, 'zhangwei', 'TorchLink#2026');
    const beforeCount = (await adapter.listMailThreads({ folder: 'inbox' })).length;

    // 1. Non email.received event -> 200 { ok: true, ignored: true, eventType }
    const deliveredBody = JSON.stringify({
      type: 'email.delivered',
      data: { email_id: 'em_delivered_01' },
    });
    const deliveredRes = await fetch(`${baseUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: buildSignedWebhookHeaders(deliveredBody, { svixId: 'svix_evt_delivered' }),
      body: deliveredBody,
    });
    expect(deliveredRes.status).toBe(200);
    expect(await deliveredRes.json()).toEqual({
      ok: true,
      ignored: true,
      eventType: 'email.delivered',
    });

    // 2. Unregistered recipient -> 200 { ok: true, ignored: true, reason: 'unmatched_recipient' }
    const unmatchedBody = JSON.stringify({
      type: 'email.received',
      data: { email_id: 'em_unmatched_01' },
    });
    const unmatchedRes = await fetch(`${baseUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: buildSignedWebhookHeaders(unmatchedBody, { svixId: 'svix_evt_unmatched' }),
      body: unmatchedBody,
    });
    expect(unmatchedRes.status).toBe(200);
    expect(await unmatchedRes.json()).toEqual({
      ok: true,
      ignored: true,
      reason: 'unmatched_recipient',
    });

    const afterCount = (await adapter.listMailThreads({ folder: 'inbox' })).length;
    expect(afterCount).toBe(beforeCount);
  });

  it('safely strips <script> and <style> from HTML-only inbound emails into clean plain text with zero executable script residue', async () => {
    const maliciousHtml = `
      <html>
        <head>
          <style>body { color: red; } .hidden { display: none; }</style>
          <script>window.alert('XSS_PAYLOAD'); document.cookie='stolen';</script>
        </head>
        <body>
          <div>您好&nbsp;张工，</div>
          <p>报价总计：&yen;128,000 &amp; 含税交付。</p>
          <script type="text/javascript">fetch('https://evil.example/steal')</script>
          <p>请查阅附件报价单。</p>
        </body>
      </html>
    `;

    expect(stripHtmlToSafeText(maliciousHtml)).not.toMatch(/<script|alert\(|document\.cookie|evil\.example|color:\s*red/i);

    const mockFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          id: 'em_html_xss_01',
          from: 'HTML 发件方 <html-sender@vendor.example>',
          to: ['procurement@bot.acme.example'],
          subject: '纯 HTML 安全清洗测试',
          text: null,
          html: maliciousHtml,
          message_id: '<html-xss-01@vendor.example>',
          created_at: '2026-12-18T12:50:00.000Z',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );

    const { baseUrl } = await startBff({
      webhookSecret: TEST_WEBHOOK_SECRET,
      resendApiKey: TEST_RESEND_API_KEY,
      resendFetchImpl: mockFetch,
    });

    const rawBody = JSON.stringify({
      type: 'email.received',
      data: { email_id: 'em_html_xss_01' },
    });
    const res = await fetch(`${baseUrl}/api/v1/webhooks/resend/inbound`, {
      method: 'POST',
      headers: buildSignedWebhookHeaders(rawBody, { svixId: 'svix_html_xss_01' }),
      body: rawBody,
    });
    expect(res.status).toBe(200);
    const json = (await res.json()) as { threadId: string };

    const { adapter } = await loginAs(baseUrl, 'zhangwei', 'TorchLink#2026');
    const thread = await adapter.getMailThread(json.threadId);
    expect(thread).not.toBeNull();
    const msg = thread!.messages[0]!;
    expect(msg.bodyHtml).toBeUndefined();
    expect(msg.bodyText).toContain('您好 张工');
    expect(msg.bodyText).toContain('含税交付');
    expect(msg.bodyText).toContain('请查阅附件报价单');
    expect(msg.bodyText).not.toContain('<script');
    expect(msg.bodyText).not.toContain('XSS_PAYLOAD');
    expect(msg.bodyText).not.toContain('evil.example');
    expect(msg.bodyText).not.toContain('color: red');
    expect(thread!.snippet).not.toContain('<script');
  });
});
