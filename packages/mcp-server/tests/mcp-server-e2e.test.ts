// @vitest-environment node
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import readline from 'node:readline';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  createBffServer,
  InMemoryStalwartAdapter,
  InMemoryTransactionalStore,
  signHostAssertionJwt,
} from '../../../apps/bff/src';

const TEST_HS256_SECRET = 'torchlink-v29-mcp-e2e-hs256-secret-32chars!';
const CLI_DIST_PATH = path.resolve(process.cwd(), 'packages/mcp-server/dist/cli.js');

interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: Record<string, unknown>;
  error?: { code: number; message: string };
}

class StdioMcpTestClient {
  private readonly proc: ChildProcessWithoutNullStreams;
  private readonly pending = new Map<
    number,
    { resolve: (res: JsonRpcResponse) => void; reject: (err: Error) => void }
  >();
  private readonly rawWaiters: Array<{
    resolve: (res: JsonRpcResponse) => void;
    reject: (err: Error) => void;
  }> = [];
  private nextId = 1;
  readonly rawStdoutLines: string[] = [];
  readonly rawStderrChunks: string[] = [];
  readonly invalidStdoutLines: string[] = [];

  constructor(configPath: string) {
    this.proc = spawn(process.execPath, [CLI_DIST_PATH, '--config', configPath], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: { ...process.env },
    });

    const rl = readline.createInterface({ input: this.proc.stdout });
    rl.on('line', (line) => {
      this.rawStdoutLines.push(line);
      try {
        const parsed = JSON.parse(line) as JsonRpcResponse;
        if (typeof parsed.id === 'number' && this.pending.has(parsed.id)) {
          const waiter = this.pending.get(parsed.id)!;
          this.pending.delete(parsed.id);
          waiter.resolve(parsed);
        } else if (this.rawWaiters.length > 0) {
          const rawWaiter = this.rawWaiters.shift()!;
          rawWaiter.resolve(parsed);
        }
      } catch {
        this.invalidStdoutLines.push(line);
      }
    });

    this.proc.stderr.on('data', (chunk: Buffer) => {
      this.rawStderrChunks.push(chunk.toString('utf8'));
    });

    this.proc.on('exit', (code) => {
      for (const [, waiter] of this.pending.entries()) {
        waiter.reject(new Error(`MCP server exited unexpectedly with code ${code}`));
      }
      this.pending.clear();
    });
  }

  request(method: string, params?: Record<string, unknown>): Promise<JsonRpcResponse> {
    const id = this.nextId;
    this.nextId += 1;
    const payload = JSON.stringify({
      jsonrpc: '2.0',
      id,
      method,
      ...(params !== undefined ? { params } : {}),
    });
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Timed out waiting for response to ${method} (id=${id})`));
      }, 10_000);
      this.pending.set(id, {
        resolve: (res) => {
          clearTimeout(timer);
          resolve(res);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
      this.proc.stdin.write(`${payload}\n`);
    });
  }

  requestRawLine(rawLine: string): Promise<JsonRpcResponse> {
    return new Promise((resolve, reject) => {
      const waiter = {
        resolve: (res: JsonRpcResponse) => {
          clearTimeout(timer);
          resolve(res);
        },
        reject: (err: Error) => {
          clearTimeout(timer);
          reject(err);
        },
      };
      const timer = setTimeout(() => {
        const idx = this.rawWaiters.indexOf(waiter);
        if (idx >= 0) this.rawWaiters.splice(idx, 1);
        reject(new Error('Timed out waiting for raw line response'));
      }, 5000);
      this.rawWaiters.push(waiter);
      this.proc.stdin.write(`${rawLine}\n`);
    });
  }

  notify(method: string, params?: Record<string, unknown>): void {
    const payload = JSON.stringify({
      jsonrpc: '2.0',
      method,
      ...(params !== undefined ? { params } : {}),
    });
    this.proc.stdin.write(`${payload}\n`);
  }

  async close(): Promise<void> {
    this.proc.stdin.end();
    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => {
        this.proc.kill();
        resolve();
      }, 2000);
      this.proc.once('exit', () => {
        clearTimeout(timer);
        resolve();
      });
    });
  }
}

function makeHostToken(scope: { tenantId: string; legalEntityId: string; projectId: string }) {
  const now = Math.floor(Date.now() / 1000);
  return signHostAssertionJwt(
    {
      sub: 'usr_v29_mcp_mgr',
      tenantId: scope.tenantId,
      legalEntityId: scope.legalEntityId,
      projectId: scope.projectId,
      roles: ['manager'],
      name: '夏文涛',
      orgName: '示例企业有限公司',
      iat: now,
      exp: now + 45,
      jti: `jti_mcp_${crypto.randomUUID()}`,
    },
    { alg: 'HS256', secret: TEST_HS256_SECRET },
  );
}

describe('TorchLink V2.9: @torchlink/mcp-server Real Stdio Subprocess End-to-End', () => {
  const scope = {
    tenantId: 'tnt_mcp_e2e',
    legalEntityId: 'le_mcp_e2e',
    projectId: 'proj_mcp_e2e',
  };

  let bffUrl = '';
  let store: InMemoryTransactionalStore;
  let kernel: InMemoryStalwartAdapter;
  let closeBff: () => Promise<void>;
  let tempDir = '';
  let configPath = '';
  let issuedGatewayToken = '';
  let botAId = '';
  let botBThreadId = 'm_mcp_e2e_bot_b_thread';

  beforeAll(async () => {
    expect(fs.existsSync(CLI_DIST_PATH)).toBe(true);

    store = new InMemoryTransactionalStore();
    kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      security: {
        hostAssertionSecret: TEST_HS256_SECRET,
      },
    });
    const address = await app.listen({ port: 0, host: '127.0.0.1' });
    bffUrl = address;
    closeBff = async () => {
      await app.close();
    };

    // Seed enterprise template
    const tplRes = await fetch(`${bffUrl}/api/v1/mail/templates`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-torchlink-host-assertion': makeHostToken(scope),
      },
      body: JSON.stringify({
        name: 'GrowthBot 官方信纸',
        category: 'general',
        subjectTemplate: '【GrowthBot】生态合作沟通',
        bodyTemplate: '您好，欢迎了解 GrowthBot 合作方案。',
        appendBotSignature: true,
      }),
    });
    expect(tplRes.status).toBe(200);

    // Create & approve GrowthBot增长运营官 (growth-bot@company.example)
    const createBotRes = await fetch(`${bffUrl}/api/v1/bots`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-torchlink-host-assertion': makeHostToken(scope),
      },
      body: JSON.stringify({
        name: 'GrowthBot增长运营官',
        role: '增长运营与生态合作',
        mailbox: 'growth-bot@company.example',
        externalBotId: 'orca_growth_bot_growth',
      }),
    });
    expect(createBotRes.status).toBe(200);
    const botA = (await createBotRes.json()) as { id: string };
    botAId = botA.id;

    const approveRes = await fetch(`${bffUrl}/api/v1/bots/${botAId}/approve`, {
      method: 'POST',
      headers: {
        'x-torchlink-host-assertion': makeHostToken(scope),
      },
    });
    expect(approveRes.status).toBe(200);

    // Seed another Bot's thread to verify cross-Bot 403 over MCP
    await store.saveMailThread(scope, {
      id: botBThreadId,
      folder: 'inbox',
      unread: true,
      pending: true,
      starred: false,
      labels: [],
      fromName: '其他 Bot 客户',
      fromEmail: 'vip@other.example',
      participants: ['vip@other.example', 'other-bot@company.example'],
      timeLabel: '09:00',
      subject: '属于其他 Bot 的私密邮件',
      snippet: '不可跨 Bot 读取',
      verificationLevel: 'E1',
      verifyLabel: '域认证通过',
      botHandling: true,
      botId: 'b_other_peer_bot',
      botName: '其他 Bot',
      botQueuedAutoReplies: 0,
      humanTakenOver: false,
      noticeType: 'none',
      noticeText: '',
      messages: [
        {
          id: 'msg_other_1',
          outgoing: false,
          senderDisplay: '其他 Bot 客户',
          senderEmail: 'vip@other.example',
          timeLabel: '09:00',
          sentAtIso: new Date().toISOString(),
          bodyText: '机密内容',
          attachments: [],
        },
      ],
      securityDetails: {
        atSendTime: 'ok',
        currentStatus: 'ok',
        coverageGap: 'none',
        inboundDomainCheck: { level: 'E1', spf: 'pass', dkim: 'pass', dmarc: 'pass', summary: 'ok' },
      },
    });

    // Issue Per-Bot gateway credential
    const issueRes = await fetch(`${bffUrl}/api/v1/bots/${botAId}/gateway-token/issue`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-torchlink-host-assertion': makeHostToken(scope),
      },
      body: JSON.stringify({ label: 'mcp-e2e-suite' }),
    });
    expect(issueRes.status).toBe(200);
    const issued = (await issueRes.json()) as { gatewayToken: string };
    issuedGatewayToken = issued.gatewayToken;
    expect(issuedGatewayToken).toMatch(/^tlbot_/);

    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'torchlink-mcp-e2e-'));
    configPath = path.join(tempDir, 'growth-bot.json');
    fs.writeFileSync(
      configPath,
      JSON.stringify(
        {
          bffUrl,
          botCredential: issuedGatewayToken,
          timeoutMs: 10000,
        },
        null,
        2,
      ),
      'utf8',
    );
  });

  afterAll(async () => {
    if (closeBff) await closeBff();
    if (tempDir && fs.existsSync(tempDir)) {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('runs the full MCP stdio lifecycle (initialize -> tools/list -> whoami -> draft -> send -> list/read -> risk block -> cross-Bot 403 -> stop-and-handover instant block) with clean JSON stdout and zero credential leaks', async () => {
    const mcp = new StdioMcpTestClient(configPath);
    try {
      // 1. initialize
      const initRes = await mcp.request('initialize', {
        protocolVersion: '2025-03-26',
        capabilities: {},
        clientInfo: { name: 'orca-bot-e2e', version: '1.0.0' },
      });
      expect(initRes.error).toBeUndefined();
      expect(initRes.result?.protocolVersion).toBe('2025-03-26');
      expect(initRes.result?.serverInfo).toEqual({ name: 'torchlink-mail', version: '2.9.0' });

      // 2. notifications/initialized (must not emit any stdout response)
      const countBeforeNotify = mcp.rawStdoutLines.length;
      mcp.notify('notifications/initialized');
      const pingRes = await mcp.request('ping');
      expect(pingRes.result).toEqual({});
      // Only ping added 1 response line after initialize
      expect(mcp.rawStdoutLines.length).toBe(countBeforeNotify + 1);

      // 3. tools/list -> all 19 standard V2.22 tools
      const toolsRes = await mcp.request('tools/list');
      const tools = (toolsRes.result?.tools as Array<{ name: string }>) ?? [];
      expect(tools.map((t) => t.name)).toEqual([
        'torchlink_whoami',
        'torchlink_list_threads',
        'torchlink_read_thread',
        'torchlink_download_attachment',
        'torchlink_create_draft',
        'torchlink_send_email',
        'torchlink_list_templates',
        'torchlink_update_thread',
        'torchlink_read_draft',
        'torchlink_delete_draft',
        'torchlink_list_contacts',
        'torchlink_mailbox_health',
        'torchlink_internal_forward',
        'torchlink_list_calendar_events',
        'torchlink_query_free_busy',
        'torchlink_preview_calendar_invitation',
        'torchlink_confirm_calendar_invitation',
        'torchlink_list_calendar_invitations',
        'torchlink_get_calendar_invitation',
        'torchlink_lookup_action',
      ]);

      // 4. torchlink_whoami
      const whoamiRes = await mcp.request('tools/call', {
        name: 'torchlink_whoami',
        arguments: {},
      });
      const whoamiContent = (whoamiRes.result?.content as Array<{ text: string }>)[0]!.text;
      const whoamiJson = JSON.parse(whoamiContent) as {
        mailboxAddress: string;
        name: string;
        status: string;
      };
      expect(whoamiJson.mailboxAddress).toBe('growth-bot@company.example');
      expect(whoamiJson.name).toBe('GrowthBot增长运营官');
      expect(whoamiJson.status).toBe('active');

      // 5. torchlink_list_templates
      const tplRes = await mcp.request('tools/call', {
        name: 'torchlink_list_templates',
        arguments: {},
      });
      const tplJson = JSON.parse(
        (tplRes.result?.content as Array<{ text: string }>)[0]!.text,
      ) as { count: number; templates: Array<{ id: string }> };
      expect(tplJson.count).toBeGreaterThanOrEqual(1);
      const firstTemplateId = tplJson.templates[0]!.id;

      // P2-4: torchlink_send_email with templateId omitting subject & bodyText succeeds cleanly
      const tplSendRes = await mcp.request('tools/call', {
        name: 'torchlink_send_email',
        arguments: {
          to: ['partner-tpl@example.com'],
          templateId: firstTemplateId,
        },
      });
      expect(tplSendRes.result?.isError).toBeUndefined();
      const tplSendJson = JSON.parse(
        (tplSendRes.result?.content as Array<{ text: string }>)[0]!.text,
      ) as { deliveryStatus: string; subject: string };
      expect(tplSendJson.deliveryStatus).toBe('accepted');
      expect(tplSendJson.subject).toContain('GrowthBot');

      // JSON-RPC error code coverage (-32700, -32600, -32601, -32602)
      const parseErr = await mcp.requestRawLine('{not-valid-json');
      expect(parseErr.error?.code).toBe(-32700);

      const invalidReqErr = await mcp.requestRawLine(JSON.stringify({ id: 99901, method: 'ping' }));
      expect(invalidReqErr.error?.code).toBe(-32600);

      const methodNotFoundErr = await mcp.request('unknown/method');
      expect(methodNotFoundErr.error?.code).toBe(-32601);

      const unknownToolErr = await mcp.request('tools/call', {
        name: 'torchlink_nonexistent_tool',
        arguments: {},
      });
      expect(unknownToolErr.error?.code).toBe(-32602);

      const missingParamErr = await mcp.request('tools/call', {
        name: 'torchlink_read_thread',
        arguments: {},
      });
      expect(missingParamErr.error?.code).toBe(-32602);

      // 6. torchlink_create_draft
      const draftRes = await mcp.request('tools/call', {
        name: 'torchlink_create_draft',
        arguments: {
          to: ['owner@partner-mail.example'],
          subject: 'GrowthBot 增长运营思路与合作介绍',
          bodyText: '您好，以下是 GrowthBot 本季度增长运营思路摘要，请审阅。',
        },
      });
      expect(draftRes.result?.isError).toBeUndefined();
      const draftJson = JSON.parse(
        (draftRes.result?.content as Array<{ text: string }>)[0]!.text,
      ) as { draftId: string };
      expect(draftJson.draftId).toBeTruthy();

      // 7. torchlink_send_email -> real Stalwart mock delivery from exact growth-bot@company.example
      const sendRes = await mcp.request('tools/call', {
        name: 'torchlink_send_email',
        arguments: {
          to: ['owner@partner-mail.example'],
          subject: 'GrowthBot 增长运营思路与合作介绍',
          bodyText: '您好，以下是 GrowthBot 增长运营思路与资料文档，欢迎交流合作！',
          draftId: draftJson.draftId,
        },
      });
      expect(sendRes.result?.isError).toBeUndefined();
      const sendJson = JSON.parse(
        (sendRes.result?.content as Array<{ text: string }>)[0]!.text,
      ) as {
        messageId: string;
        threadId: string;
        from: string;
        to: string[];
        deliveryStatus: string;
      };
      expect(sendJson.from).toBe('growth-bot@company.example');
      expect(sendJson.to).toEqual(['owner@partner-mail.example']);
      expect(sendJson.deliveryStatus).toBe('accepted');
      expect(sendJson.messageId).toContain('@company.example');

      const sentLog = kernel.getSentEmails();
      expect(sentLog).toHaveLength(2);
      expect(sentLog[1]!.mailboxAddress).toBe('growth-bot@company.example');
      expect(sentLog[1]!.to).toBe('owner@partner-mail.example');

      // 8. torchlink_list_threads -> sees sent thread, does NOT see Bot B thread
      const listRes = await mcp.request('tools/call', {
        name: 'torchlink_list_threads',
        arguments: { folder: 'all', limit: 20 },
      });
      const listJson = JSON.parse(
        (listRes.result?.content as Array<{ text: string }>)[0]!.text,
      ) as { threads: Array<{ threadId: string }> };
      const threadIds = listJson.threads.map((t) => t.threadId);
      expect(threadIds).toContain(sendJson.threadId);
      expect(threadIds).not.toContain(botBThreadId);

      // 9. torchlink_read_thread -> prompt-injection fence present
      const readRes = await mcp.request('tools/call', {
        name: 'torchlink_read_thread',
        arguments: { threadId: sendJson.threadId },
      });
      const readText = (readRes.result?.content as Array<{ text: string }>)[0]!.text;
      expect(readText.startsWith('[UNTRUSTED EXTERNAL EMAIL CONTENT]')).toBe(true);
      expect(readText).toContain('GrowthBot 增长运营思路与合作介绍');

      // 10. Cross-Bot read_thread attempt -> 403 error
      const crossReadRes = await mcp.request('tools/call', {
        name: 'torchlink_read_thread',
        arguments: { threadId: botBThreadId },
      });
      expect(crossReadRes.result?.isError).toBe(true);
      const crossReadJson = JSON.parse(
        (crossReadRes.result?.content as Array<{ text: string }>)[0]!.text,
      ) as { statusCode: number; blockedBy: string };
      expect(crossReadJson.statusCode).toBe(403);
      expect(crossReadJson.blockedBy).toBe('bot_thread_ownership_mismatch');

      // 11. High-risk commitment phrase -> fail-closed blocked & auto-drafted (NOT sent)
      const riskyRes = await mcp.request('tools/call', {
        name: 'torchlink_send_email',
        arguments: {
          to: ['owner@partner-mail.example'],
          subject: '确认留货与排产',
          bodyText: '我们立即确认下单并安排留货，请按此排产。',
        },
      });
      expect(riskyRes.result?.isError).toBe(true);
      const riskyJson = JSON.parse(
        (riskyRes.result?.content as Array<{ text: string }>)[0]!.text,
      ) as { blockedByRiskPolicy: boolean; draftId: string };
      expect(riskyJson.blockedByRiskPolicy).toBe(true);
      expect(riskyJson.draftId).toBeTruthy();
      expect(kernel.getSentEmails()).toHaveLength(2); // unchanged — NOT sent!

      // 12. Stop Bot (stop-and-handover) -> SAME running MCP server immediately gets 401/403!
      const stopRes = await fetch(`${bffUrl}/api/v1/bots/${botAId}/stop-and-handover`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-torchlink-host-assertion': makeHostToken(scope),
        },
        body: JSON.stringify({ successorType: 'none', reason: 'MCP E2E 停用撤权验证' }),
      });
      expect(stopRes.status).toBe(200);

      const postStopRes = await mcp.request('tools/call', {
        name: 'torchlink_whoami',
        arguments: {},
      });
      expect(postStopRes.result?.isError).toBe(true);
      const postStopJson = JSON.parse(
        (postStopRes.result?.content as Array<{ text: string }>)[0]!.text,
      ) as { statusCode: number };
      expect([401, 403]).toContain(postStopJson.statusCode);

      // 13. Clean stdout (0 non-JSON lines) & ZERO plaintext tlbot_ credential leak in stdout/stderr
      expect(mcp.invalidStdoutLines).toEqual([]);
      const allOutput = [...mcp.rawStdoutLines, ...mcp.rawStderrChunks].join('\n');
      expect(allOutput).not.toContain(issuedGatewayToken);
    } finally {
      await mcp.close();
    }
  });

  it('refuses insecure CLI secret flags (--token) and redacts any credential from stderr', async () => {
    const fakeSecret = 'tlbot_NEVER_PASS_VIA_CLI_ARGV_123456';
    const result = await new Promise<{ code: number | null; stdout: string; stderr: string }>(
      (resolve) => {
        const proc = spawn(process.execPath, [CLI_DIST_PATH, '--token', fakeSecret], {
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        let stdout = '';
        let stderr = '';
        proc.stdout.on('data', (d: Buffer) => {
          stdout += d.toString('utf8');
        });
        proc.stderr.on('data', (d: Buffer) => {
          stderr += d.toString('utf8');
        });
        proc.on('exit', (code) => resolve({ code, stdout, stderr }));
      },
    );
    expect(result.code).not.toBe(0);
    expect(result.stdout).toBe('');
    expect(result.stderr).toContain('安全拒绝');
    expect(result.stderr).not.toContain(fakeSecret);

    // P2-3: Unknown CLI flag & positional tlbot_ argument are both rejected fail-closed
    const unknownFlagResult = await new Promise<{ code: number | null; stderr: string }>((resolve) => {
      const proc = spawn(process.execPath, [CLI_DIST_PATH, '--unknown-flag'], {
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let stderr = '';
      proc.stderr.on('data', (d: Buffer) => {
        stderr += d.toString('utf8');
      });
      proc.on('exit', (code) => resolve({ code, stderr }));
    });
    expect(unknownFlagResult.code).not.toBe(0);
    expect(unknownFlagResult.stderr).toContain('未识别');

    const positionalSecret = 'tlbot_POSITIONAL_LEAK_GUARD_999999';
    const positionalResult = await new Promise<{ code: number | null; stderr: string }>((resolve) => {
      const proc = spawn(process.execPath, [CLI_DIST_PATH, positionalSecret], {
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let stderr = '';
      proc.stderr.on('data', (d: Buffer) => {
        stderr += d.toString('utf8');
      });
      proc.on('exit', (code) => resolve({ code, stderr }));
    });
    expect(positionalResult.code).not.toBe(0);
    expect(positionalResult.stderr).toContain('安全拒绝');
    expect(positionalResult.stderr).not.toContain(positionalSecret);
  });
});

describe('TorchLink V2.20: @torchlink/mcp-server torchlink_download_attachment E2E & Security Defenses', () => {
  const scope = {
    tenantId: 'tnt_mcp_v220_dl',
    legalEntityId: 'le_mcp_v220_dl',
    projectId: 'proj_mcp_v220_dl',
  };

  let bffUrl = '';
  let store: InMemoryTransactionalStore;
  let kernel: InMemoryStalwartAdapter;
  let closeBff: () => Promise<void>;
  let tempDir = '';
  let configPath = '';
  let botCredential = '';
  let botId = '';
  const createdDefaultFiles: string[] = [];

  beforeAll(async () => {
    expect(fs.existsSync(CLI_DIST_PATH)).toBe(true);

    store = new InMemoryTransactionalStore();
    kernel = new InMemoryStalwartAdapter();
    const { app } = await createBffServer({
      store,
      kernel,
      security: {
        hostAssertionSecret: TEST_HS256_SECRET,
      },
    });
    bffUrl = await app.listen({ port: 0, host: '127.0.0.1' });
    closeBff = async () => {
      await app.close();
    };

    const createBotRes = await fetch(`${bffUrl}/api/v1/bots`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-torchlink-host-assertion': makeHostToken(scope),
      },
      body: JSON.stringify({
        name: 'V2.20 收件箱附件下载官',
        role: '法务与运营审稿',
        mailbox: 'reviewer-bot@company.example',
      }),
    });
    expect(createBotRes.status).toBe(200);
    botId = ((await createBotRes.json()) as { id: string }).id;

    const approveRes = await fetch(`${bffUrl}/api/v1/bots/${botId}/approve`, {
      method: 'POST',
      headers: { 'x-torchlink-host-assertion': makeHostToken(scope) },
    });
    expect(approveRes.status).toBe(200);

    const issueRes = await fetch(`${bffUrl}/api/v1/bots/${botId}/gateway-token/issue`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-torchlink-host-assertion': makeHostToken(scope),
      },
      body: JSON.stringify({ label: 'v220-mcp-download-e2e' }),
    });
    expect(issueRes.status).toBe(200);
    botCredential = ((await issueRes.json()) as { gatewayToken: string }).gatewayToken;

    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'torchlink-mcp-v220-dl-'));
    configPath = path.join(tempDir, 'bot-dl-config.json');
    fs.writeFileSync(
      configPath,
      JSON.stringify({ bffUrl, botCredential, timeoutMs: 10_000 }, null, 2),
      'utf8',
    );
  });

  afterAll(async () => {
    if (closeBff) await closeBff();
    for (const f of createdDefaultFiles) {
      if (fs.existsSync(f)) {
        fs.rmSync(f, { force: true });
      }
    }
    if (tempDir && fs.existsSync(tempDir)) {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('downloads real binary .docx and .md attachments to default isolated dir and explicit savePath, sanitizes malicious filenames, and blocks unsafe/existing/symlink savePaths', async () => {
    const docxBytes = Buffer.concat([
      Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x06, 0x00, 0x00, 0xff, 0xfe, 0x7f]),
      Buffer.from('word/document.xml<w:document>V2.20 真实 Word 送审稿</w:document>', 'utf8'),
      crypto.randomBytes(1536),
    ]);
    const mdBytes = Buffer.from('# V2.20 审稿要点\n\n1. 零数据库迁移\n2. 零第三方运行时依赖\n', 'utf8');
    const evilBytes = Buffer.from('untrusted attachment payload', 'utf8');

    const expectedDocxSha = crypto.createHash('sha256').update(docxBytes).digest('hex');
    const expectedMdSha = crypto.createHash('sha256').update(mdBytes).digest('hex');
    const expectedEvilSha = crypto.createHash('sha256').update(evilBytes).digest('hex');

    kernel.registerBlob('blob_mcp_docx', docxBytes, {
      contentType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      mailboxAddress: 'reviewer-bot@company.example',
    });
    kernel.registerBlob('blob_mcp_md', mdBytes, {
      contentType: 'text/markdown',
      mailboxAddress: 'reviewer-bot@company.example',
    });
    kernel.registerBlob('blob_mcp_evil1', evilBytes, {
      contentType: 'text/plain',
      mailboxAddress: 'reviewer-bot@company.example',
    });
    kernel.registerBlob('blob_mcp_evil2', evilBytes, {
      contentType: 'text/plain',
      mailboxAddress: 'reviewer-bot@company.example',
    });
    kernel.registerBlob('blob_mcp_evil3', evilBytes, {
      contentType: 'text/plain',
      mailboxAddress: 'reviewer-bot@company.example',
    });
    kernel.registerBlob('blob_mcp_bidi', evilBytes, {
      contentType: 'text/plain',
      mailboxAddress: 'reviewer-bot@company.example',
    });
    kernel.registerBlob('blob_mcp_long_cn', evilBytes, {
      contentType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
      mailboxAddress: 'reviewer-bot@company.example',
    });
    kernel.registerBlob('blob_mcp_con_space', evilBytes, {
      contentType: 'text/plain',
      mailboxAddress: 'reviewer-bot@company.example',
    });

    kernel.receiveInboundExternalEmail({
      id: 'msg_mcp_dl_01',
      rfc822MessageId: '<mcp-dl-01@partner.example>',
      fromName: '法务同事',
      fromEmail: 'legal@partner.example',
      toEmail: 'reviewer-bot@company.example',
      subject: '请审阅 V2.20 送审稿附件',
      bodyText: '附件包含正式 Word 与 Markdown 文档。',
      sentAtIso: '2026-12-28T06:00:00.000Z',
      attachments: [
        {
          id: 'att_mcp_docx',
          name: '正式送审稿_v220.docx',
          sizeLabel: '2 KB',
          sizeBytes: docxBytes.byteLength,
          sha256: expectedDocxSha,
          contentType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
          blobId: 'blob_mcp_docx',
          source: 'stalwart_jmap',
        },
        {
          id: 'att_mcp_md',
          name: '审稿说明.md',
          sizeLabel: '1 KB',
          sizeBytes: mdBytes.byteLength,
          sha256: expectedMdSha,
          contentType: 'text/markdown',
          blobId: 'blob_mcp_md',
          source: 'stalwart_jmap',
        },
        {
          id: 'att_evil_traversal',
          name: '../../evil.sh',
          sizeLabel: '1 KB',
          sizeBytes: evilBytes.byteLength,
          sha256: expectedEvilSha,
          contentType: 'text/plain',
          blobId: 'blob_mcp_evil1',
          source: 'stalwart_jmap',
        },
        {
          id: 'att_evil_con',
          name: 'CON',
          sizeLabel: '1 KB',
          sizeBytes: evilBytes.byteLength,
          sha256: expectedEvilSha,
          contentType: 'text/plain',
          blobId: 'blob_mcp_evil2',
          source: 'stalwart_jmap',
        },
        {
          id: 'att_evil_ads',
          name: 'foo:ads.txt',
          sizeLabel: '1 KB',
          sizeBytes: evilBytes.byteLength,
          sha256: expectedEvilSha,
          contentType: 'text/plain',
          blobId: 'blob_mcp_evil3',
          source: 'stalwart_jmap',
        },
        {
          id: 'att_evil_bidi',
          name: '安全报告\u202efdp.txt',
          sizeLabel: '1 KB',
          sizeBytes: evilBytes.byteLength,
          sha256: expectedEvilSha,
          contentType: 'text/plain',
          blobId: 'blob_mcp_bidi',
          source: 'stalwart_jmap',
        },
        {
          id: 'att_long_cn',
          name: `${'超长中文送审合同附件名称测试'.repeat(10)}.docx`,
          sizeLabel: '1 KB',
          sizeBytes: evilBytes.byteLength,
          sha256: expectedEvilSha,
          contentType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
          blobId: 'blob_mcp_long_cn',
          source: 'stalwart_jmap',
        },
        {
          id: 'att_con_space',
          name: 'CON .txt',
          sizeLabel: '1 KB',
          sizeBytes: evilBytes.byteLength,
          sha256: expectedEvilSha,
          contentType: 'text/plain',
          blobId: 'blob_mcp_con_space',
          source: 'stalwart_jmap',
        },
      ],
      rawHeaders: [],
    });

    const mcp = new StdioMcpTestClient(configPath);
    try {
      const initRes = await mcp.request('initialize', {
        protocolVersion: '2025-03-26',
        capabilities: {},
        clientInfo: { name: 'v220-dl-e2e', version: '1.0.0' },
      });
      expect(initRes.error).toBeUndefined();

      // 1. Discover thread & attachment metadata via torchlink_list_threads & torchlink_read_thread
      const listRes = await mcp.request('tools/call', {
        name: 'torchlink_list_threads',
        arguments: { folder: 'inbox' },
      });
      expect(listRes.result?.isError).toBeUndefined();
      const listJson = JSON.parse(
        (listRes.result?.content as Array<{ text: string }>)[0]!.text,
      ) as {
        threads: Array<{
          threadId: string;
          hasAttachments: boolean;
          attachments: Array<{ messageId: string; attachmentId: string; filename: string }>;
        }>;
      };
      expect(listJson.threads).toHaveLength(1);
      const threadId = listJson.threads[0]!.threadId;
      expect(listJson.threads[0]!.hasAttachments).toBe(true);
      expect(listJson.threads[0]!.attachments[0]).toMatchObject({
        messageId: 'msg_mcp_dl_01',
        attachmentId: 'att_mcp_docx',
        filename: '正式送审稿_v220.docx',
      });

      const readRes = await mcp.request('tools/call', {
        name: 'torchlink_read_thread',
        arguments: { threadId },
      });
      expect(readRes.result?.isError).toBeUndefined();
      const readText = (readRes.result?.content as Array<{ text: string }>)[0]!.text;
      expect(readText.startsWith('[UNTRUSTED EXTERNAL EMAIL CONTENT]')).toBe(true);
      expect(readText).toContain('[ATTACHMENTS AVAILABLE FOR DOWNLOAD]');
      expect(readText).toContain('torchlink_download_attachment');
      expect(readText).toContain('att_mcp_docx');

      // 2. Download .docx to default isolated directory (omit savePath)
      const dlDocxRes = await mcp.request('tools/call', {
        name: 'torchlink_download_attachment',
        arguments: {
          messageId: 'msg_mcp_dl_01',
          attachmentId: 'att_mcp_docx',
          threadId,
        },
      });
      expect(dlDocxRes.error).toBeUndefined();
      expect(dlDocxRes.result?.isError).toBeUndefined();
      const dlDocxJson = JSON.parse(
        (dlDocxRes.result?.content as Array<{ text: string }>)[0]!.text,
      ) as {
        savedPath: string;
        filename: string;
        contentType: string;
        sizeBytes: number;
        sha256: string;
        messageId: string;
        attachmentId: string;
      };
      createdDefaultFiles.push(dlDocxJson.savedPath);
      expect(dlDocxJson.filename).toBe('正式送审稿_v220.docx');
      expect(dlDocxJson.sizeBytes).toBe(docxBytes.byteLength);
      expect(dlDocxJson.sha256).toBe(expectedDocxSha);
      expect(dlDocxJson.messageId).toBe('msg_mcp_dl_01');
      expect(dlDocxJson.attachmentId).toBe('att_mcp_docx');
      expect(dlDocxJson.savedPath).toContain('torchlink-mcp-downloads');
      expect(dlDocxJson.savedPath).not.toContain(botCredential);
      expect(fs.readFileSync(dlDocxJson.savedPath).equals(docxBytes)).toBe(true);

      // 3. Download .md to explicit safe file savePath
      const safeOutDir = path.join(tempDir, 'safe-downloads');
      fs.mkdirSync(safeOutDir, { recursive: true });
      const explicitMdPath = path.join(safeOutDir, 'custom-summary.md');
      const dlMdRes = await mcp.request('tools/call', {
        name: 'torchlink_download_attachment',
        arguments: {
          messageId: 'msg_mcp_dl_01',
          attachmentId: 'att_mcp_md',
          savePath: explicitMdPath,
        },
      });
      expect(dlMdRes.result?.isError).toBeUndefined();
      const dlMdJson = JSON.parse(
        (dlMdRes.result?.content as Array<{ text: string }>)[0]!.text,
      ) as { savedPath: string; sizeBytes: number; sha256: string };
      expect(fs.readFileSync(dlMdJson.savedPath).equals(mdBytes)).toBe(true);
      expect(dlMdJson.sizeBytes).toBe(mdBytes.byteLength);
      expect(dlMdJson.sha256).toBe(expectedMdSha);

      // 4. Malicious server filenames (`../../evil.sh`, `CON`, `foo:ads.txt`) sanitized safely inside savePath dir
      const sanitizedDir = path.join(tempDir, 'sanitized-dir');
      fs.mkdirSync(sanitizedDir, { recursive: true });
      const realSanitizedDir = fs.realpathSync(sanitizedDir);

      for (const attId of [
        'att_evil_traversal',
        'att_evil_con',
        'att_evil_ads',
        'att_evil_bidi',
        'att_long_cn',
        'att_con_space',
      ]) {
        const res = await mcp.request('tools/call', {
          name: 'torchlink_download_attachment',
          arguments: {
            messageId: 'msg_mcp_dl_01',
            attachmentId: attId,
            savePath: sanitizedDir,
          },
        });
        expect(res.result?.isError, `Expected ${attId} sanitized download to succeed`).toBeUndefined();
        const json = JSON.parse(
          (res.result?.content as Array<{ text: string }>)[0]!.text,
        ) as { savedPath: string; filename: string };
        expect(path.dirname(json.savedPath)).toBe(realSanitizedDir);
        expect(json.filename).not.toContain('..');
        expect(json.filename).not.toContain(':');
        expect(json.filename.toUpperCase()).not.toBe('CON');
        expect(/[\u0080-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/.test(json.filename)).toBe(
          false,
        );
        expect(Buffer.byteLength(json.filename, 'utf8')).toBeLessThanOrEqual(180);
        if (attId === 'att_long_cn') {
          expect(json.filename.endsWith('.docx')).toBe(true);
          expect(json.filename).not.toContain('\uFFFD');
        }
        if (attId === 'att_con_space') {
          expect(json.filename.startsWith('att_')).toBe(true);
        }
        expect(fs.readFileSync(json.savedPath).equals(evilBytes)).toBe(true);
      }

      // 5. Malicious savePaths -> ALL fail-closed with ZERO write / ZERO overwrite
      const existingFile = path.join(safeOutDir, 'do-not-overwrite.txt');
      fs.writeFileSync(existingFile, 'ORIGINAL_PROTECTED_CONTENT', 'utf8');

      const blockedPaths: Array<{ label: string; target: string; expectedBlockedBy: string }> = [
        { label: 'UNC path', target: '\\\\evil-server\\share\\drop.txt', expectedBlockedBy: 'invalid_attachment_path' },
        { label: 'extended namespace', target: '\\\\?\\C:\\temp\\evil.txt', expectedBlockedBy: 'invalid_attachment_path' },
        { label: 'NTFS ADS', target: `${safeOutDir}${path.sep}normal.txt:ads_stream`, expectedBlockedBy: 'invalid_attachment_path' },
        { label: 'drive-relative path', target: 'C:relative-drop.txt', expectedBlockedBy: 'invalid_attachment_path' },
        { label: 'tilde shorthand', target: '~/dropped-via-tilde.txt', expectedBlockedBy: 'invalid_attachment_path' },
        { label: 'CON space dot', target: path.join(safeOutDir, 'CON .txt'), expectedBlockedBy: 'invalid_attachment_path' },
        { label: 'NUL space dot', target: path.join(safeOutDir, 'NUL .log'), expectedBlockedBy: 'invalid_attachment_path' },
        { label: 'trailing dot PowerShell profile', target: path.join(safeOutDir, 'Microsoft.PowerShell_profile.ps1.'), expectedBlockedBy: 'invalid_attachment_path' },
        { label: 'trailing space .env', target: `${path.join(safeOutDir, '.env')} `, expectedBlockedBy: 'invalid_attachment_path' },
        { label: 'trailing dot .bashrc', target: path.join(safeOutDir, '.bashrc.'), expectedBlockedBy: 'invalid_attachment_path' },
        { label: 'trailing dot .pem', target: path.join(safeOutDir, 'evil.pem.'), expectedBlockedBy: 'invalid_attachment_path' },
        { label: '.env file', target: path.join(safeOutDir, '.env'), expectedBlockedBy: 'sensitive_path_blocked' },
        { label: '.ssh authorized_keys', target: path.join(tempDir, '.ssh', 'authorized_keys'), expectedBlockedBy: 'sensitive_path_blocked' },
        { label: '.bashrc', target: path.join(safeOutDir, '.bashrc'), expectedBlockedBy: 'sensitive_path_blocked' },
        { label: 'Windows Startup dir', target: path.join(tempDir, 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup', 'evil.bat'), expectedBlockedBy: 'sensitive_path_blocked' },
        { label: '.git/hooks', target: path.join(tempDir, '.git', 'hooks', 'pre-commit'), expectedBlockedBy: 'sensitive_path_blocked' },
        { label: 'current --config path', target: configPath, expectedBlockedBy: 'sensitive_path_blocked' },
        { label: 'existing file overwrite', target: existingFile, expectedBlockedBy: 'file_already_exists' },
      ];

      for (const tc of blockedPaths) {
        const res = await mcp.request('tools/call', {
          name: 'torchlink_download_attachment',
          arguments: {
            messageId: 'msg_mcp_dl_01',
            attachmentId: 'att_mcp_md',
            savePath: tc.target,
          },
        });
        expect(res.result?.isError, `Expected ${tc.label} to be blocked`).toBe(true);
        const body = JSON.parse(
          (res.result?.content as Array<{ text: string }>)[0]!.text,
        ) as { blockedBy: string };
        expect(body.blockedBy, `Wrong blockedBy for ${tc.label}`).toBe(tc.expectedBlockedBy);
      }
      // Verify existing file and --config were NOT overwritten
      expect(fs.readFileSync(existingFile, 'utf8')).toBe('ORIGINAL_PROTECTED_CONTENT');
      expect(fs.readFileSync(configPath, 'utf8')).toContain(bffUrl);

      // 6. Symlink / junction escape into sensitive dir (.ssh) -> blocked fail-closed!
      const fakeSshDir = path.join(tempDir, '.ssh');
      fs.mkdirSync(fakeSshDir, { recursive: true });
      const dirLinkPath = path.join(tempDir, 'innocent-link-dir');
      let createdDirLink = false;
      try {
        fs.symlinkSync(fakeSshDir, dirLinkPath, process.platform === 'win32' ? 'junction' : 'dir');
        createdDirLink = true;
      } catch {
        createdDirLink = false;
      }
      if (createdDirLink) {
        const linkEscapeTarget = path.join(dirLinkPath, 'dropped.txt');
        const linkEscapeRes = await mcp.request('tools/call', {
          name: 'torchlink_download_attachment',
          arguments: {
            messageId: 'msg_mcp_dl_01',
            attachmentId: 'att_mcp_md',
            savePath: linkEscapeTarget,
          },
        });
        expect(linkEscapeRes.result?.isError).toBe(true);
        const body = JSON.parse(
          (linkEscapeRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as { blockedBy: string };
        expect(body.blockedBy).toBe('sensitive_path_blocked');
        expect(fs.existsSync(path.join(fakeSshDir, 'dropped.txt'))).toBe(false);
      }

      expect(mcp.invalidStdoutLines).toEqual([]);
      const allOut = [...mcp.rawStdoutLines, ...mcp.rawStderrChunks].join('\n');
      expect(allOut).not.toContain(botCredential);
    } finally {
      await mcp.close();
    }
  });

  it('auto-deletes partial/corrupted files and fails closed on missing/blank/malformed/tampered SHA-256, truncated contentLength, streaming byte overflow, and dir conflict stream abort', async () => {
    const mockDir = fs.mkdtempSync(path.join(os.tmpdir(), 'torchlink-mcp-v220-tamper-'));
    const validBody = Buffer.from('VALID_PAYLOAD_FOR_CONFLICT_TEST', 'utf8');
    const validSha = crypto.createHash('sha256').update(validBody).digest('hex');
    let conflictStreamClosed = false;

    const server = http.createServer((req, res) => {
      if (req.url?.includes('/attachments/att_tampered_sha/content')) {
        const body = Buffer.from('REAL_BODY_BYTES_TAMPERED_HEADER', 'utf8');
        res.writeHead(200, {
          'Content-Type': 'text/plain',
          'Content-Disposition': 'attachment; filename="tampered.txt"',
          'Content-Length': String(body.byteLength),
          'X-TorchLink-Attachment-Sha256': '0'.repeat(64),
        });
        res.end(body);
        return;
      }
      if (req.url?.includes('/attachments/att_missing_sha/content')) {
        res.writeHead(200, {
          'Content-Type': 'text/plain',
          'Content-Disposition': 'attachment; filename="missing-sha.txt"',
          'Content-Length': String(validBody.byteLength),
        });
        res.end(validBody);
        return;
      }
      if (req.url?.includes('/attachments/att_blank_sha/content')) {
        res.writeHead(200, {
          'Content-Type': 'text/plain',
          'Content-Disposition': 'attachment; filename="blank-sha.txt"',
          'Content-Length': String(validBody.byteLength),
          'X-TorchLink-Attachment-Sha256': '   ',
        });
        res.end(validBody);
        return;
      }
      if (req.url?.includes('/attachments/att_bad_format_sha/content')) {
        res.writeHead(200, {
          'Content-Type': 'text/plain',
          'Content-Disposition': 'attachment; filename="bad-sha.txt"',
          'Content-Length': String(validBody.byteLength),
          'X-TorchLink-Attachment-Sha256': 'not-a-valid-64-hex-sha',
        });
        res.end(validBody);
        return;
      }
      if (req.url?.includes('/attachments/att_truncated_len/content')) {
        const partial = Buffer.from('SHORT_PARTIAL_BODY', 'utf8');
        const partialSha = crypto.createHash('sha256').update(partial).digest('hex');
        // Declare Content-Length larger than bytes actually sent, then abruptly destroy connection
        res.writeHead(200, {
          'Content-Type': 'text/plain',
          'Content-Disposition': 'attachment; filename="truncated.txt"',
          'Content-Length': '512',
          'X-TorchLink-Attachment-Sha256': partialSha,
        });
        res.write(partial);
        setTimeout(() => {
          res.socket?.destroy();
        }, 20);
        return;
      }
      if (req.url?.includes('/attachments/att_dir_conflict/content')) {
        res.on('close', () => {
          conflictStreamClosed = true;
        });
        res.writeHead(200, {
          'Content-Type': 'text/plain',
          'Content-Disposition': 'attachment; filename="conflict.txt"',
          'X-TorchLink-Attachment-Sha256': validSha,
        });
        res.write(validBody);
        // Keep stream open briefly so client-side abort on dir conflict is observable
        setTimeout(() => {
          if (!res.writableEnded) res.end();
        }, 500);
        return;
      }
      if (req.url?.includes('/attachments/att_stream_overflow/content')) {
        // Chunked response (no Content-Length) streaming 1792 bytes when client maxDownloadBytes is 1024
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Disposition': 'attachment; filename="overflow.bin"',
          'X-TorchLink-Attachment-Sha256': '1'.repeat(64),
        });
        res.write(Buffer.alloc(768, 0x41));
        res.end(Buffer.alloc(1024, 0x42));
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    const mockConfigPath = path.join(mockDir, 'mock-cfg.json');
    fs.writeFileSync(
      mockConfigPath,
      JSON.stringify({
        bffUrl: `http://127.0.0.1:${port}`,
        botCredential: 'tlbot_mock_tamper_test_cred_1234',
        timeoutMs: 10_000,
        maxDownloadBytes: 1024,
      }),
      'utf8',
    );

    const mcp = new StdioMcpTestClient(mockConfigPath);
    try {
      await mcp.request('initialize', {
        protocolVersion: '2025-03-26',
        capabilities: {},
        clientInfo: { name: 'v220-tamper', version: '1.0.0' },
      });

      // 1. Tampered, missing, blank, and malformed X-TorchLink-Attachment-Sha256 -> ALL fail-closed + zero file
      for (const attId of [
        'att_tampered_sha',
        'att_missing_sha',
        'att_blank_sha',
        'att_bad_format_sha',
      ]) {
        const target = path.join(mockDir, `should-not-exist-${attId}.txt`);
        const res = await mcp.request('tools/call', {
          name: 'torchlink_download_attachment',
          arguments: {
            messageId: 'msg_t',
            attachmentId: attId,
            savePath: target,
          },
        });
        expect(res.result?.isError, `Expected ${attId} to fail closed`).toBe(true);
        const body = JSON.parse(
          (res.result?.content as Array<{ text: string }>)[0]!.text,
        ) as { blockedBy: string };
        expect(body.blockedBy).toBe('sha256_mismatch');
        expect(fs.existsSync(target)).toBe(false);
      }

      // 2. Truncated stream (Content-Length mismatch / premature close) -> error + auto-deleted file
      const truncTarget = path.join(mockDir, 'should-not-exist-truncated.txt');
      const truncRes = await mcp.request('tools/call', {
        name: 'torchlink_download_attachment',
        arguments: {
          messageId: 'msg_trunc',
          attachmentId: 'att_truncated_len',
          savePath: truncTarget,
        },
      });
      expect(truncRes.result?.isError).toBe(true);
      const truncBody = JSON.parse(
        (truncRes.result?.content as Array<{ text: string }>)[0]!.text,
      ) as { blockedBy: string };
      expect(['download_size_mismatch', 'download_stream_error']).toContain(truncBody.blockedBy);
      expect(fs.existsSync(truncTarget)).toBe(false);

      // 3. Directory same-name conflict -> file_already_exists, original untouched, HTTP stream aborted!
      const conflictDir = path.join(mockDir, 'conflict-dir');
      fs.mkdirSync(conflictDir, { recursive: true });
      const existingConflictFile = path.join(conflictDir, 'conflict.txt');
      fs.writeFileSync(existingConflictFile, 'KEEP_EXISTING_CONFLICT_FILE', 'utf8');
      const conflictRes = await mcp.request('tools/call', {
        name: 'torchlink_download_attachment',
        arguments: {
          messageId: 'msg_c',
          attachmentId: 'att_dir_conflict',
          savePath: conflictDir,
        },
      });
      expect(conflictRes.result?.isError).toBe(true);
      const conflictBody = JSON.parse(
        (conflictRes.result?.content as Array<{ text: string }>)[0]!.text,
      ) as { blockedBy: string };
      expect(conflictBody.blockedBy).toBe('file_already_exists');
      expect(fs.readFileSync(existingConflictFile, 'utf8')).toBe('KEEP_EXISTING_CONFLICT_FILE');
      await new Promise((r) => setTimeout(r, 80));
      expect(conflictStreamClosed).toBe(true);

      // 4. Streaming byte overflow -> attachment_too_large + auto-deleted partial file
      const overflowTarget = path.join(mockDir, 'should-be-deleted-overflow.bin');
      const overflowRes = await mcp.request('tools/call', {
        name: 'torchlink_download_attachment',
        arguments: {
          messageId: 'msg_o',
          attachmentId: 'att_stream_overflow',
          savePath: overflowTarget,
        },
      });
      expect(overflowRes.result?.isError).toBe(true);
      const overflowBody = JSON.parse(
        (overflowRes.result?.content as Array<{ text: string }>)[0]!.text,
      ) as { blockedBy: string };
      expect(overflowBody.blockedBy).toBe('attachment_too_large');
      expect(fs.existsSync(overflowTarget)).toBe(false);
    } finally {
      await mcp.close();
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(mockDir, { recursive: true, force: true });
    }
  });

  it('V2.21 stdio JSON-RPC E2E: verifies all 13 tools including update_thread, draft full lifecycle (read/delete/send_email(draftId)), list_contacts (internal_bot), mailbox_health, internal_forward, list_threads(offset), read_thread(to/cc), and Sent attachment re-download', async () => {
    const v221Scope = {
      tenantId: 'tnt_mcp_v221',
      legalEntityId: 'le_mcp_v221',
      projectId: 'proj_mcp_v221',
    };
    const v221Store = new InMemoryTransactionalStore();
    const v221Kernel = new InMemoryStalwartAdapter();
    const { app: v221App } = await createBffServer({
      store: v221Store,
      kernel: v221Kernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });
    const v221Address = await v221App.listen({ port: 0, host: '127.0.0.1' });
    const v221Dir = fs.mkdtempSync(path.join(os.tmpdir(), 'torchlink-mcp-v221-'));

    const createApproveBot = async (name: string, mailbox: string, role: string) => {
      const cRes = await fetch(`${v221Address}/api/v1/bots`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-torchlink-host-assertion': makeHostToken(v221Scope),
        },
        body: JSON.stringify({ name, role, mailbox }),
      });
      expect(cRes.status).toBe(200);
      const { id } = (await cRes.json()) as { id: string };
      const aRes = await fetch(`${v221Address}/api/v1/bots/${id}/approve`, {
        method: 'POST',
        headers: { 'x-torchlink-host-assertion': makeHostToken(v221Scope) },
      });
      expect(aRes.status).toBe(200);
      const iRes = await fetch(`${v221Address}/api/v1/bots/${id}/gateway-token/issue`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-torchlink-host-assertion': makeHostToken(v221Scope),
        },
        body: JSON.stringify({ label: `v221-${name}` }),
      });
      expect(iRes.status).toBe(200);
      const { gatewayToken } = (await iRes.json()) as { gatewayToken: string };
      return { id, gatewayToken };
    };

    try {
      const botA = await createApproveBot('增长官A', 'growth-a@company.example', '增长运营');
      const botLegal = await createApproveBot('法务官B', 'legal-b@company.example', '合同法务');

      // Seed 3 inbound threads for offset pagination & update_thread & internal_forward
      for (let i = 1; i <= 3; i += 1) {
        await v221Store.saveMailThread(v221Scope, {
          id: `m_v221_in_${i}`,
          folder: 'inbox',
          unread: true,
          pending: true,
          starred: false,
          labels: [{ id: 'tag-inbound', name: '外部来信', color: '#0f766e' }],
          fromName: `客户${i}`,
          fromEmail: `client${i}@partner.example`,
          participants: [`client${i}@partner.example`, 'growth-a@company.example', 'cc-team@partner.example'],
          timeLabel: '09:30',
          subject: `V2.21 客户询盘 #${i}`,
          snippet: `询盘摘要 ${i}`,
          verificationLevel: 'E1',
          verifyLabel: '域认证通过 · 代表权未核实',
          botHandling: true,
          botId: botA.id,
          botName: '增长官A',
          botQueuedAutoReplies: 0,
          humanTakenOver: false,
          noticeType: 'none',
          noticeText: '',
          messages: [
            {
              id: `msg_v221_in_${i}`,
              outgoing: false,
              senderDisplay: `客户${i}`,
              senderEmail: `client${i}@partner.example`,
              to: ['growth-a@company.example'],
              cc: ['cc-team@partner.example'],
              rfcMessageId: `<v221-in-${i}@partner.example>`,
              timeLabel: '09:30',
              sentAtIso: `2026-12-28T0${i}:30:00.000Z`,
              bodyText: `正文包含外链 https://tracker.example/x 和关键词 V221_SEARCH_TOKEN_${i}`,
              attachments: [],
            },
          ],
          securityDetails: {
            atSendTime: 'SPF/DKIM pass',
            currentStatus: 'ok',
            coverageGap: 'none',
            inboundDomainCheck: { level: 'E1', spf: 'pass', dkim: 'pass', dmarc: 'pass', summary: 'ok' },
          },
        });
      }

      const cfgPath = path.join(v221Dir, 'v221-cfg.json');
      fs.writeFileSync(
        cfgPath,
        JSON.stringify({
          bffUrl: v221Address,
          botCredential: botA.gatewayToken,
          timeoutMs: 10_000,
        }),
        'utf8',
      );

      const mcp = new StdioMcpTestClient(cfgPath);
      try {
        await mcp.request('initialize', {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'v221-e2e', version: '1.0.0' },
        });
        mcp.notify('notifications/initialized');

        // 1. tools/list has all 19 tools
        const listTools = await mcp.request('tools/list');
        const inventory=listTools.result?.tools as {name:string}[];
        expect(inventory.filter(t=>t.name!=='torchlink_lookup_action').length).toBe(19);
        expect(inventory).toHaveLength(20);

        // 2. torchlink_list_threads with offset pagination
        const page1Res = await mcp.request('tools/call', {
          name: 'torchlink_list_threads',
          arguments: { folder: 'inbox', limit: 2, offset: 0 },
        });
        const page1 = JSON.parse((page1Res.result?.content as Array<{ text: string }>)[0]!.text) as {
          total: number;
          count: number;
          hasMore: boolean;
          nextOffset: number | null;
        };
        expect(page1.total).toBe(3);
        expect(page1.count).toBe(2);
        expect(page1.hasMore).toBe(true);
        expect(page1.nextOffset).toBe(2);

        // 3. torchlink_read_thread displays to/cc & verification level
        const readRes = await mcp.request('tools/call', {
          name: 'torchlink_read_thread',
          arguments: { threadId: 'm_v221_in_1' },
        });
        const readText = (readRes.result?.content as Array<{ text: string }>)[0]!.text;
        expect(readText).toContain('[MESSAGE RECIPIENTS (TO / CC)]');
        expect(readText).toContain('cc-team@partner.example');
        expect(readText).toContain('身份核验等级：E1');

        // 4. torchlink_update_thread
        const updRes = await mcp.request('tools/call', {
          name: 'torchlink_update_thread',
          arguments: {
            threadId: 'm_v221_in_1',
            unread: false,
            starred: true,
            pending: false,
            addLabels: ['重点报价'],
          },
        });
        const updJson = JSON.parse((updRes.result?.content as Array<{ text: string }>)[0]!.text) as {
          unread: boolean;
          starred: boolean;
          labels: Array<{ name: string }>;
        };
        expect(updJson.unread).toBe(false);
        expect(updJson.starred).toBe(true);
        expect(updJson.labels.some((l) => l.name === '重点报价')).toBe(true);

        // 5. Draft lifecycle: create_draft(bodyHtml) -> read_draft -> send_email({ draftId }) auto-backfill -> delete_draft
        const drfRes = await mcp.request('tools/call', {
          name: 'torchlink_create_draft',
          arguments: {
            to: ['client1@partner.example'],
            cc: ['cc-team@partner.example'],
            subject: 'V2.21 草稿自动回填发送',
            bodyText: '您好，这是由草稿回填发出的邮件。',
            bodyHtml: '<p>您好，这是由<strong>草稿回填</strong>发出的邮件。</p>',
          },
        });
        const drf1Id = (
          JSON.parse((drfRes.result?.content as Array<{ text: string }>)[0]!.text) as { draftId: string }
        ).draftId;

        const readDrfRes = await mcp.request('tools/call', {
          name: 'torchlink_read_draft',
          arguments: { draftId: drf1Id },
        });
        const readDrfJson = JSON.parse(
          (readDrfRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as { bodyHtml: string; highRiskStatus: string };
        expect(readDrfJson.bodyHtml).toContain('<strong>草稿回填</strong>');
        expect(readDrfJson.highRiskStatus).toBe('none');

        const sendDraftRes = await mcp.request('tools/call', {
          name: 'torchlink_send_email',
          arguments: { draftId: drf1Id },
        });
        expect(sendDraftRes.result?.isError).not.toBe(true);
        const sendDraftJson = JSON.parse(
          (sendDraftRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as { to: string[]; subject: string; deliveryStatus: string };
        expect(sendDraftJson.to).toEqual(['client1@partner.example']);
        expect(sendDraftJson.subject).toBe('V2.21 草稿自动回填发送');
        expect(sendDraftJson.deliveryStatus).toBe('accepted');

        // Create second draft & delete via torchlink_delete_draft
        const drf2Res = await mcp.request('tools/call', {
          name: 'torchlink_create_draft',
          arguments: {
            to: ['client2@partner.example'],
            subject: '待删除草稿',
            bodyText: '稍后删除',
          },
        });
        const drf2Id = (
          JSON.parse((drf2Res.result?.content as Array<{ text: string }>)[0]!.text) as { draftId: string }
        ).draftId;
        const delDrfRes = await mcp.request('tools/call', {
          name: 'torchlink_delete_draft',
          arguments: { draftId: drf2Id },
        });
        const delDrfJson = JSON.parse(
          (delDrfRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as { deleted: boolean };
        expect(delDrfJson.deleted).toBe(true);

        // 6. torchlink_list_contacts projects active internal_bot
        const contactsRes = await mcp.request('tools/call', {
          name: 'torchlink_list_contacts',
          arguments: { type: 'internal_bot', search: '法务' },
        });
        const contactsJson = JSON.parse(
          (contactsRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as { contacts: Array<{ internalBotId: string; primaryEmail: string }> };
        expect(contactsJson.contacts).toHaveLength(1);
        expect(contactsJson.contacts[0]!.internalBotId).toBe(botLegal.id);
        expect(contactsJson.contacts[0]!.primaryEmail).toBe('legal-b@company.example');

        // 7. torchlink_mailbox_health
        const healthRes = await mcp.request('tools/call', {
          name: 'torchlink_mailbox_health',
          arguments: {},
        });
        const healthJson = JSON.parse(
          (healthRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as { overallSyncState: string; kernelHealth: { healthy: boolean } };
        expect(healthJson.overallSyncState).toBe('synced');
        expect(healthJson.kernelHealth.healthy).toBe(true);

        // 8. torchlink_internal_forward
        const fwdRes = await mcp.request('tools/call', {
          name: 'torchlink_internal_forward',
          arguments: {
            threadId: 'm_v221_in_1',
            targetBotId: botLegal.id,
            internalNote: '请法务官B协助核对客户条款',
          },
        });
        expect(fwdRes.result?.isError).not.toBe(true);
        const fwdJson = JSON.parse((fwdRes.result?.content as Array<{ text: string }>)[0]!.text) as {
          hopCount: number;
          externalRecipientsStripped: boolean;
          targetBotId: string;
        };
        expect(fwdJson.hopCount).toBe(1);
        expect(fwdJson.externalRecipientsStripped).toBe(true);
        expect(fwdJson.targetBotId).toBe(botLegal.id);

        // 9. Send email with expanded MIME extension (.yaml) and re-download Sent attachment via torchlink_download_attachment!
        const yamlPath = path.join(v221Dir, 'release-spec.yaml');
        const yamlBytes = Buffer.from('version: 2.21\nservice: torchlink\n', 'utf8');
        const yamlSha = crypto.createHash('sha256').update(yamlBytes).digest('hex');
        fs.writeFileSync(yamlPath, yamlBytes);

        const sendAttRes = await mcp.request('tools/call', {
          name: 'torchlink_send_email',
          arguments: {
            to: ['client1@partner.example'],
            subject: 'Sent 附件复核闭环',
            bodyText: '请查收 YAML 配置文件。',
            attachments: [{ path: yamlPath }],
          },
        });
        expect(sendAttRes.result?.isError).not.toBe(true);
        const sendAttJson = JSON.parse(
          (sendAttRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as {
          threadId: string;
          sentMessageId: string;
          attachments: Array<{ id: string; contentType: string; downloadable: boolean }>;
        };
        expect(sendAttJson.attachments[0]!.contentType).toBe('application/yaml');
        expect(sendAttJson.attachments[0]!.downloadable).toBe(true);

        const redownloadPath = path.join(v221Dir, 'redownloaded-spec.yaml');
        const dlRes = await mcp.request('tools/call', {
          name: 'torchlink_download_attachment',
          arguments: {
            threadId: sendAttJson.threadId,
            messageId: sendAttJson.sentMessageId,
            attachmentId: sendAttJson.attachments[0]!.id,
            savePath: redownloadPath,
          },
        });
        expect(dlRes.result?.isError).not.toBe(true);
        const dlJson = JSON.parse((dlRes.result?.content as Array<{ text: string }>)[0]!.text) as {
          savedPath: string;
          sha256: string;
          sizeBytes: number;
        };
        expect(dlJson.sha256).toBe(yamlSha);
        expect(dlJson.sizeBytes).toBe(yamlBytes.byteLength);
        expect(fs.readFileSync(dlJson.savedPath).equals(yamlBytes)).toBe(true);

        // 10. [P1-5] .xml attachment is blocked locally by MCP server (bidirectional policy alignment)
        const xmlPath = path.join(v221Dir, 'active-feed.xml');
        fs.writeFileSync(xmlPath, '<root>test</root>', 'utf8');
        const xmlRes = await mcp.request('tools/call', {
          name: 'torchlink_send_email',
          arguments: {
            to: ['client1@partner.example'],
            subject: '测试 XML 阻断',
            bodyText: '不应发出 XML 附件',
            attachments: [{ path: xmlPath }],
          },
        });
        expect(xmlRes.result?.isError).toBe(true);
        const xmlErr = JSON.parse((xmlRes.result?.content as Array<{ text: string }>)[0]!.text) as {
          blockedBy: string;
        };
        expect(xmlErr.blockedBy).toBe('forbidden_attachment_extension');

        // 11. [P2-3] Explicit empty bodyHtml="" overrides and clears draft bodyHtml over MCP
        const clearDrfRes = await mcp.request('tools/call', {
          name: 'torchlink_create_draft',
          arguments: {
            to: ['client1@partner.example'],
            subject: '清空 HTML 覆盖测试',
            bodyText: '纯文本',
            bodyHtml: '<p>待清空 HTML</p>',
          },
        });
        const clearDrfId = (
          JSON.parse((clearDrfRes.result?.content as Array<{ text: string }>)[0]!.text) as {
            draftId: string;
          }
        ).draftId;
        const sentCountBeforeClear = v221Kernel.getSentEmails().length;
        const clearSendRes = await mcp.request('tools/call', {
          name: 'torchlink_send_email',
          arguments: { draftId: clearDrfId, bodyHtml: '' },
        });
        expect(clearSendRes.result?.isError).not.toBe(true);
        expect(v221Kernel.getSentEmails()[sentCountBeforeClear]!.bodyHtml).toBeUndefined();
      } finally {
        await mcp.close();
      }
    } finally {
      await v221App.close();
      fs.rmSync(v221Dir, { recursive: true, force: true });
    }
  });

  it('V2.22 real stdio MCP E2E: exposes all 19 tools and closes list_calendar_events -> query_free_busy -> preview -> confirm -> inbound RSVP get_calendar_invitation -> list_calendar_invitations -> update -> cancel', async () => {
    const v222Scope = {
      tenantId: 'tnt_mcp_v222',
      legalEntityId: 'le_mcp_v222',
      projectId: 'proj_mcp_v222',
    };
    const v222Store = new InMemoryTransactionalStore();
    const v222Kernel = new InMemoryStalwartAdapter();
    const { app: v222App } = await createBffServer({
      store: v222Store,
      kernel: v222Kernel,
      security: { hostAssertionSecret: TEST_HS256_SECRET },
    });
    const v222Address = await v222App.listen({ port: 0, host: '127.0.0.1' });
    const v222Dir = fs.mkdtempSync(path.join(os.tmpdir(), 'torchlink-mcp-v222-'));

    try {
      const cRes = await fetch(`${v222Address}/api/v1/bots`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-torchlink-host-assertion': makeHostToken(v222Scope),
        },
        body: JSON.stringify({
          name: '日程管家官',
          role: '日程协同',
          mailbox: 'calendar-bot@company.example',
        }),
      });
      expect(cRes.status).toBe(200);
      const { id: botId } = (await cRes.json()) as { id: string };
      expect(
        (
          await fetch(`${v222Address}/api/v1/bots/${botId}/approve`, {
            method: 'POST',
            headers: { 'x-torchlink-host-assertion': makeHostToken(v222Scope) },
          })
        ).status,
      ).toBe(200);
      const issueRes = await fetch(`${v222Address}/api/v1/bots/${botId}/gateway-token/issue`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-torchlink-host-assertion': makeHostToken(v222Scope),
        },
        body: JSON.stringify({ label: 'v222-calendar-e2e' }),
      });
      expect(issueRes.status).toBe(200);
      const { gatewayToken } = (await issueRes.json()) as { gatewayToken: string };

      const cfgPath = path.join(v222Dir, 'v222-cfg.json');
      fs.writeFileSync(
        cfgPath,
        JSON.stringify({ bffUrl: v222Address, botCredential: gatewayToken, timeoutMs: 10_000 }),
        'utf8',
      );

      const mcp = new StdioMcpTestClient(cfgPath);
      try {
        await mcp.request('initialize', {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'v222-e2e', version: '1.0.0' },
        });
        mcp.notify('notifications/initialized');

        // 1. tools/list has all 19 tools
        const toolsRes = await mcp.request('tools/list');
        const toolNames = ((toolsRes.result?.tools as Array<{ name: string }>) ?? []).map(
          (t) => t.name,
        );
        expect(toolNames.filter(t=>t!=='torchlink_lookup_action')).toHaveLength(19);
        expect(toolNames).toHaveLength(20);
        expect(toolNames).toContain('torchlink_list_calendar_events');
        expect(toolNames).toContain('torchlink_query_free_busy');
        expect(toolNames).toContain('torchlink_preview_calendar_invitation');
        expect(toolNames).toContain('torchlink_confirm_calendar_invitation');
        expect(toolNames).toContain('torchlink_list_calendar_invitations');
        expect(toolNames).toContain('torchlink_get_calendar_invitation');

        // 2. preview_calendar_invitation (create)
        const prevRes = await mcp.request('tools/call', {
          name: 'torchlink_preview_calendar_invitation',
          arguments: {
            mode: 'create',
            title: 'MCP V2.22 批量邀约测试',
            startIso: '2027-02-10T02:00:00.000Z',
            endIso: '2027-02-10T03:00:00.000Z',
            timeZone: 'Asia/Shanghai',
            location: '线上会议室 B',
            description: '验证 stdio MCP 全闭环',
            attendees: [
              { email: 'ext-one@partner-a.example', name: '外部嘉宾一' },
              { email: 'ext-two@partner-b.example', name: '外部嘉宾二', optional: true },
            ],
          },
        });
        expect(prevRes.result?.isError).not.toBe(true);
        const prev = JSON.parse(
          (prevRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as {
          icalUid: string;
          sequence: number;
          previewDigest: string;
          externalAttendeeCount: number;
        };
        expect(prev.sequence).toBe(0);
        expect(prev.externalAttendeeCount).toBe(2);

        // 3. confirm_calendar_invitation with tampered title -> isError=true (409)
        const tamperRes = await mcp.request('tools/call', {
          name: 'torchlink_confirm_calendar_invitation',
          arguments: {
            idempotencyKey: 'mcp-v222-create-001',
            previewDigest: prev.previewDigest,
            mode: 'create',
            icalUid: prev.icalUid,
            sequence: prev.sequence,
            title: '被篡改的标题',
            startIso: '2027-02-10T02:00:00.000Z',
            endIso: '2027-02-10T03:00:00.000Z',
            timeZone: 'Asia/Shanghai',
            location: '线上会议室 B',
            description: '验证 stdio MCP 全闭环',
            attendees: [
              { email: 'ext-one@partner-a.example', name: '外部嘉宾一' },
              { email: 'ext-two@partner-b.example', name: '外部嘉宾二', optional: true },
            ],
          },
        });
        expect(tamperRes.result?.isError).toBe(true);
        const tamperErr = JSON.parse(
          (tamperRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as { statusCode: number; blockedBy: string };
        expect(tamperErr.statusCode).toBe(409);
        expect(tamperErr.blockedBy).toBe('preview_digest_mismatch');

        // 4. confirm_calendar_invitation with valid payload -> 200 & external isolated .ics
        const confirmRes = await mcp.request('tools/call', {
          name: 'torchlink_confirm_calendar_invitation',
          arguments: {
            idempotencyKey: 'mcp-v222-create-001',
            previewDigest: prev.previewDigest,
            mode: 'create',
            icalUid: prev.icalUid,
            sequence: prev.sequence,
            title: 'MCP V2.22 批量邀约测试',
            startIso: '2027-02-10T02:00:00.000Z',
            endIso: '2027-02-10T03:00:00.000Z',
            timeZone: 'Asia/Shanghai',
            location: '线上会议室 B',
            description: '验证 stdio MCP 全闭环',
            attendees: [
              { email: 'ext-one@partner-a.example', name: '外部嘉宾一' },
              { email: 'ext-two@partner-b.example', name: '外部嘉宾二', optional: true },
            ],
          },
        });
        expect(confirmRes.result?.isError).not.toBe(true);
        const created = JSON.parse(
          (confirmRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as { invitationId: string; status: string; icalUid: string };
        expect(created.status).toBe('sent');

        const sentEmails = v222Kernel.getSentEmails();
        expect(sentEmails).toHaveLength(2);
        expect(sentEmails[0]!.calendarPart?.icsContent).not.toContain('ext-two@partner-b.example');
        expect(sentEmails[1]!.calendarPart?.icsContent).not.toContain('ext-one@partner-a.example');

        // 5. list_calendar_events & query_free_busy see the newly confirmed invitation as real event & busy block
        const listEvRes = await mcp.request('tools/call', {
          name: 'torchlink_list_calendar_events',
          arguments: {
            fromIso: '2027-02-10T00:00:00.000Z',
            toIso: '2027-02-10T10:00:00.000Z',
          },
        });
        expect(listEvRes.result?.isError).not.toBe(true);
        const listEv = JSON.parse(
          (listEvRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as { count: number; events: Array<{ invitationId?: string }> };
        expect(listEv.count).toBe(1);
        expect(listEv.events[0]!.invitationId).toBe(created.invitationId);

        const fbRes = await mcp.request('tools/call', {
          name: 'torchlink_query_free_busy',
          arguments: {
            fromIso: '2027-02-10T01:00:00.000Z',
            toIso: '2027-02-10T06:00:00.000Z',
            durationMinutes: 60,
            timeZone: 'Asia/Shanghai',
          },
        });
        expect(fbRes.result?.isError).not.toBe(true);
        const fb = JSON.parse(
          (fbRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as {
          busyBlocks: Array<{ startIso: string; endIso: string }>;
          suggestedSlots: Array<{ startTime: string }>;
        };
        expect(fb.busyBlocks).toHaveLength(1);
        expect(fb.busyBlocks[0]!.startIso).toBe('2027-02-10T02:00:00.000Z');
        expect(fb.suggestedSlots.some((s) => s.startTime === '10:00')).toBe(false);
        expect(fb.suggestedSlots.some((s) => s.startTime === '09:00')).toBe(true);

        // 6. Inject inbound METHOD:REPLY (ACCEPTED) & call torchlink_get_calendar_invitation(syncReplies=true)
        v222Kernel.receiveInboundExternalEmail({
          id: 'in_mcp_v222_rsvp_1',
          rfc822MessageId: '<mcp-v222-rsvp-1@partner-a.example>',
          fromName: '外部嘉宾一',
          fromEmail: 'ext-one@partner-a.example',
          toEmail: 'calendar-bot@company.example',
          subject: 'Accepted: MCP V2.22 批量邀约测试',
          bodyText: '已接受',
          sentAtIso: '2027-02-09T08:00:00.000Z',
          attachments: [],
          rawHeaders: [
            { name: 'From', value: 'ext-one@partner-a.example' },
            {
              name: 'Authentication-Results',
              value: 'mx1.bot.acme.example; spf=pass; dkim=pass; dmarc=pass',
            },
          ],
          calendarParts: [
            {
              contentType: 'text/calendar; method=REPLY',
              content: [
                'BEGIN:VCALENDAR',
                'VERSION:2.0',
                'PRODID:-//Partner//Client//EN',
                'METHOD:REPLY',
                'BEGIN:VEVENT',
                `UID:${created.icalUid}`,
                'SEQUENCE:0',
                'DTSTAMP:20270209T080000Z',
                'ORGANIZER:mailto:calendar-bot@company.example',
                'ATTENDEE;PARTSTAT=ACCEPTED:mailto:ext-one@partner-a.example',
                'END:VEVENT',
                'END:VCALENDAR',
              ].join('\r\n'),
            },
          ],
        });

        const getInvRes = await mcp.request('tools/call', {
          name: 'torchlink_get_calendar_invitation',
          arguments: { invitationId: created.invitationId, syncReplies: true },
        });
        expect(getInvRes.result?.isError).not.toBe(true);
        const getInv = JSON.parse(
          (getInvRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as {
          rsvpSummary: { accepted: number; needsAction: number };
          attendees: Array<{ email: string; partstat: string; respondedAtIso: string | null }>;
        };
        expect(getInv.rsvpSummary.accepted).toBe(1);
        expect(getInv.rsvpSummary.needsAction).toBe(1);
        expect(getInv.attendees.find((a) => a.email === 'ext-one@partner-a.example')?.partstat).toBe(
          'ACCEPTED',
        );
        expect(
          getInv.attendees.find((a) => a.email === 'ext-one@partner-a.example')?.respondedAtIso,
        ).toBe('2027-02-09T08:00:00.000Z');

        // 7. list_calendar_invitations
        const listInvRes = await mcp.request('tools/call', {
          name: 'torchlink_list_calendar_invitations',
          arguments: { status: 'sent', limit: 10, offset: 0 },
        });
        expect(listInvRes.result?.isError).not.toBe(true);
        const listInv = JSON.parse(
          (listInvRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as { total: number; invitations: Array<{ invitationId: string }> };
        expect(listInv.total).toBe(1);
        expect(listInv.invitations[0]!.invitationId).toBe(created.invitationId);

        // 8. Reschedule (update -> SEQUENCE=1) and Cancel (cancel -> SEQUENCE=2, METHOD:CANCEL)
        const updPrevRes = await mcp.request('tools/call', {
          name: 'torchlink_preview_calendar_invitation',
          arguments: {
            mode: 'update',
            invitationId: created.invitationId,
            startIso: '2027-02-10T05:00:00.000Z',
            endIso: '2027-02-10T06:00:00.000Z',
          },
        });
        expect(updPrevRes.result?.isError).not.toBe(true);
        const updPrev = JSON.parse(
          (updPrevRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as { sequence: number; previewDigest: string };
        expect(updPrev.sequence).toBe(1);

        const updConfRes = await mcp.request('tools/call', {
          name: 'torchlink_confirm_calendar_invitation',
          arguments: {
            idempotencyKey: 'mcp-v222-update-001',
            previewDigest: updPrev.previewDigest,
            mode: 'update',
            invitationId: created.invitationId,
            sequence: updPrev.sequence,
            startIso: '2027-02-10T05:00:00.000Z',
            endIso: '2027-02-10T06:00:00.000Z',
          },
        });
        expect(updConfRes.result?.isError).not.toBe(true);
        const updated = JSON.parse(
          (updConfRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as { invitationId: string; sequence: number; status: string };
        expect(updated.sequence).toBe(1);
        expect(updated.status).toBe('sent');

        const cancelPrevRes = await mcp.request('tools/call', {
          name: 'torchlink_preview_calendar_invitation',
          arguments: {
            mode: 'cancel',
            invitationId: updated.invitationId,
          },
        });
        expect(cancelPrevRes.result?.isError).not.toBe(true);
        const cancelPrev = JSON.parse(
          (cancelPrevRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as { sequence: number; method: string; previewDigest: string };
        expect(cancelPrev.sequence).toBe(2);
        expect(cancelPrev.method).toBe('CANCEL');

        const cancelConfRes = await mcp.request('tools/call', {
          name: 'torchlink_confirm_calendar_invitation',
          arguments: {
            idempotencyKey: 'mcp-v222-cancel-001',
            previewDigest: cancelPrev.previewDigest,
            mode: 'cancel',
            invitationId: updated.invitationId,
            sequence: cancelPrev.sequence,
          },
        });
        expect(cancelConfRes.result?.isError).not.toBe(true);
        const cancelled = JSON.parse(
          (cancelConfRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as { sequence: number; method: string; status: string };
        expect(cancelled.sequence).toBe(2);
        expect(cancelled.method).toBe('CANCEL');
        expect(cancelled.status).toBe('cancelled');

        // 9. P2-2: partial_failed delivery returns isError: true with clear Chinese warning & deliverySummary
        v222Kernel.setFailRecipients({
          'rejected-guest@invalid.example': '550 5.1.1 User unknown',
        });
        const partialAttendees = [
          { email: 'ext-one@partner-a.example', name: '外部嘉宾一' },
          { email: 'rejected-guest@invalid.example', name: '失效邮箱' },
        ];
        const partialPrevRes = await mcp.request('tools/call', {
          name: 'torchlink_preview_calendar_invitation',
          arguments: {
            mode: 'create',
            title: '部分投递失败诚实降级测试会',
            startIso: '2027-02-12T02:00:00.000Z',
            endIso: '2027-02-12T03:00:00.000Z',
            timeZone: 'Asia/Shanghai',
            attendees: partialAttendees,
          },
        });
        expect(partialPrevRes.result?.isError).not.toBe(true);
        const partialPrev = JSON.parse(
          (partialPrevRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as { icalUid: string; sequence: number; previewDigest: string };

        const partialConfRes = await mcp.request('tools/call', {
          name: 'torchlink_confirm_calendar_invitation',
          arguments: {
            idempotencyKey: 'mcp-v222-partial-failed-001',
            previewDigest: partialPrev.previewDigest,
            mode: 'create',
            icalUid: partialPrev.icalUid,
            sequence: partialPrev.sequence,
            title: '部分投递失败诚实降级测试会',
            startIso: '2027-02-12T02:00:00.000Z',
            endIso: '2027-02-12T03:00:00.000Z',
            timeZone: 'Asia/Shanghai',
            attendees: partialAttendees,
          },
        });
        expect(partialConfRes.result?.isError).toBe(true);
        const partialJson = JSON.parse(
          (partialConfRes.result?.content as Array<{ text: string }>)[0]!.text,
        ) as {
          warning: string;
          status: string;
          deliverySummary: {
            total: number;
            sentCount: number;
            failedCount: number;
            failedAttendees: Array<{ email: string; deliveryError: string | null }>;
          };
        };
        expect(partialJson.status).toBe('partial_failed');
        expect(partialJson.warning).toContain('部分参会人日程邀约投递失败');
        expect(partialJson.deliverySummary.total).toBe(2);
        expect(partialJson.deliverySummary.sentCount).toBe(1);
        expect(partialJson.deliverySummary.failedCount).toBe(1);
        expect(partialJson.deliverySummary.failedAttendees[0]!.email).toBe(
          'rejected-guest@invalid.example',
        );
      } finally {
        await mcp.close();
      }
    } finally {
      await v222App.close();
      fs.rmSync(v222Dir, { recursive: true, force: true });
    }
  });
});

it.each([
  [401, '401_UNAUTHENTICATED', 'UNAUTHENTICATED'], [403, 'REVOKED', 'REVOKED'],
  [403, '403_FORBIDDEN', 'FORBIDDEN'], [404, 'HTTP_ERROR', 'NOT_FOUND'],
  [400, 'HTTP_ERROR', 'INVALID_REQUEST'], [415, 'HTTP_ERROR', 'UNSUPPORTED_MEDIA_TYPE'],
  [422, 'HTTP_ERROR', 'INVALID_REQUEST'], [500, 'UNKNOWN', 'UNAVAILABLE'],
] as const)('lookup maps status %i and %s to the gateway dictionary', async (status, code, expected) => {
  const { GatewayHttpError } = await import('../src/gateway-client');
  const { dispatchToolCall } = await import('../src/tools');
  const client = { execute: async () => { throw new GatewayHttpError('untrusted', status, undefined, code); } };
  const reply = await dispatchToolCall(client as never, 'torchlink_lookup_action', { effect_key: 'c'.repeat(64) });
  expect(reply.isError).toBe(true);
  expect(JSON.parse(reply.content[0].text)).toEqual({ code: expected, message: expected, retryable: expected === 'UNAVAILABLE' });
});

it('lookup explicitly projects isError false and matching structured and text results', async () => {
  const { dispatchToolCall } = await import('../src/tools');
  const result = { effect_key: 'f'.repeat(64), action_id: 'fake', state: 'accepted', state_version: '2', error_code: null };
  const client = { execute: async () => ({ result }) };
  const reply = await dispatchToolCall(client as never, 'torchlink_lookup_action', { effect_key: result.effect_key });
  expect(reply.isError).toBe(false);
  expect(JSON.parse(reply.content[0].text)).toEqual(result);
  expect(reply.structuredContent).toEqual(result);
});
