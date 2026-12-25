// @vitest-environment node
import crypto from 'node:crypto';
import fs from 'node:fs';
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

      // 3. tools/list -> 6 standard tools
      const toolsRes = await mcp.request('tools/list');
      const tools = (toolsRes.result?.tools as Array<{ name: string }>) ?? [];
      expect(tools.map((t) => t.name)).toEqual([
        'torchlink_whoami',
        'torchlink_list_threads',
        'torchlink_read_thread',
        'torchlink_create_draft',
        'torchlink_send_email',
        'torchlink_list_templates',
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
