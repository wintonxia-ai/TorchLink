import { describe, expect, it, vi } from 'vitest';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {
  shouldTriggerWorkspaceForbiddenLockout,
  TorchLinkHttpError,
  type MailThread,
} from '@torchlink/core-sdk';
import { HttpDataAdapter } from '@torchlink/http-adapter';
import { MockDataAdapter } from '@torchlink/mock-adapter';
import { TorchlingMount } from '@torchlink/torchling-mount';
import {
  formatHumanDisplayName,
  MAX_HUMAN_DISPLAY_NAME_LENGTH,
  sanitizeSenderDisplayName,
} from '../src/utils/display-name';

async function buildBaseSeed() {
  const mock = new MockDataAdapter('normal_daily');
  const session = await mock.getSessionMe();
  const health = await mock.getControlPlaneHealth();
  const syncHealth = await mock.getMailboxSyncHealth(session.mailboxId);
  const drafts = await mock.listDrafts();
  const bots = await mock.listBots();
  const templates = await mock.listMailTemplates();
  return { session, health, syncHealth, drafts, bots, templates };
}

function makeThread(overrides: Partial<MailThread>): MailThread {
  return {
    id: 'm_test_1',
    folder: 'inbox',
    unread: true,
    pending: true,
    starred: false,
    labels: [{ id: 'tag-inbound', name: '外部来信', color: '#0f766e' }],
    fromName: '发件人',
    fromEmail: 'sender@example.com',
    participants: ['sender@example.com', 'qa-member1@company.example'],
    timeLabel: '10:00',
    subject: '默认测试主题',
    snippet: '默认摘要',
    verificationLevel: 'E0',
    verifyLabel: '普通邮箱（未核验）',
    botHandling: false,
    botQueuedAutoReplies: 0,
    humanTakenOver: false,
    noticeType: 'none',
    noticeText: '',
    messages: [
      {
        id: 'msg_1',
        outgoing: false,
        senderDisplay: '发件人',
        senderEmail: 'sender@example.com',
        timeLabel: '10:00',
        sentAtIso: '2026-12-23T02:00:00.000Z',
        bodyText: '正文内容',
        attachments: [],
      },
    ],
    securityDetails: {
      atSendTime: '收信时记录',
      currentStatus: '当前状态',
      coverageGap: '覆盖缺口',
      inboundDomainCheck: {
        level: 'E0',
        spf: 'none',
        dkim: 'none',
        dmarc: 'none',
        summary: '域检摘要',
      },
    },
    ...overrides,
  };
}

describe('V2.13 发件人脱敏防裸 UUID、同企业内部来信展示与发信后切「已发送」零无权限闪现', () => {
  it('历史裸 UUID 发件名在渲染层友好脱敏，真实中文姓名「甲」正常展示，同企业内部来信展示「本企业成员」与「内部往来」而非「普通邮箱（未核验）」', async () => {
    const user = userEvent.setup();
    const seed = await buildBaseSeed();
    const rawUuid = 'd06b0001-45d2-4734-bfc1-b01a1423193d';
    const hex32Uuid = 'd06b000145d24734bfc1b01a1423193d';

    // Direct unit checks on sanitizeSenderDisplayName (36-char UUID, 32-hex UUID, embedded UUID, line separators)
    expect(sanitizeSenderDisplayName(`${rawUuid} (qa-lead@company.example)`, 'qa-lead@company.example')).toBe(
      'qa-lead@company.example',
    );
    expect(sanitizeSenderDisplayName(`${rawUuid}（qa-lead@company.example）`, 'qa-lead@company.example')).toBe(
      'qa-lead@company.example',
    );
    expect(sanitizeSenderDisplayName(`${hex32Uuid}（qa-lead@company.example）`, 'qa-lead@company.example')).toBe(
      'qa-lead@company.example',
    );
    expect(sanitizeSenderDisplayName(`user ${rawUuid}`, 'qa-lead@company.example')).toBe(
      'qa-lead@company.example',
    );
    expect(sanitizeSenderDisplayName(hex32Uuid, 'qa-lead@company.example')).toBe(
      'qa-lead@company.example',
    );
    expect(sanitizeSenderDisplayName('甲\u2028注入', 'qa-lead@company.example')).toBe(
      'qa-lead@company.example',
    );
    expect(sanitizeSenderDisplayName(rawUuid, 'qa-lead@company.example')).toBe('qa-lead@company.example');
    expect(sanitizeSenderDisplayName('甲', 'qa-lead@company.example')).toBe('甲');
    // 120-char long human/sender names truncated to 80 Unicode code points + post-truncation technical-ID re-check
    const long120Name = '张'.repeat(120);
    expect(Array.from(formatHumanDisplayName(long120Name))).toHaveLength(
      MAX_HUMAN_DISPLAY_NAME_LENGTH,
    );
    expect(Array.from(sanitizeSenderDisplayName(long120Name, 'qa-lead@company.example'))).toHaveLength(
      MAX_HUMAN_DISPLAY_NAME_LENGTH,
    );
    const craftedId = 'acct_80_trunc_id';
    expect(formatHumanDisplayName(`${craftedId}${' '.repeat(70)}姓名`, craftedId)).toBe('本人');
    expect(sanitizeSenderDisplayName(`${craftedId}${' '.repeat(70)}姓名`, 'qa-lead@company.example')).toBe(
      'qa-lead@company.example',
    );

    const historicalUuidThread = makeThread({
      id: 'm_hist_uuid',
      fromName: `${rawUuid} (qa-lead@company.example)`,
      fromEmail: 'qa-lead@company.example',
      subject: '历史裸 UUID 发件人脱敏测试',
      snippet: '验证历史落库裸 UUID 不再暴露在界面中',
      labels: [{ id: 'tag-inbound', name: '外部来信', color: '#0f766e' }],
      messages: [
        {
          id: 'msg_hist_uuid_1',
          outgoing: false,
          senderDisplay: `${rawUuid} (qa-lead@company.example)`,
          senderEmail: 'qa-lead@company.example',
          timeLabel: '09:30',
          sentAtIso: '2026-12-23T01:30:00.000Z',
          bodyText: '历史测试邮件正文。',
          attachments: [],
        },
      ],
    });

    const internalMemberThread = makeThread({
      id: 'm_internal_lead',
      fromName: '甲',
      fromEmail: 'qa-lead@company.example',
      subject: '同企业内部直投：甲发给乙的周报',
      snippet: '请查收本周企业内部测试汇总',
      labels: [{ id: 'tag-internal', name: '内部往来', color: '#0284c7' }],
      verificationLevel: 'E2',
      verifyLabel: '本企业成员',
      messages: [
        {
          id: 'msg_int_1',
          outgoing: false,
          senderDisplay: '甲',
          senderEmail: 'qa-lead@company.example',
          timeLabel: '10:05',
          sentAtIso: '2026-12-23T02:05:00.000Z',
          bodyText: '本企业内部同步内容。',
          attachments: [],
        },
      ],
    });

    const allThreads = [internalMemberThread, historicalUuidThread];

    const mockFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith('/session/me')) {
        return new Response(
          JSON.stringify({
            ...seed.session,
            name: '乙',
            mailboxAddress: 'qa-member1@company.example',
            csrfToken: 'csrf_v213_render',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/health/control-plane')) {
        return new Response(JSON.stringify(seed.health), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/sync-health')) {
        return new Response(JSON.stringify(seed.syncHealth), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/mail/threads')) {
        const parsedUrl = new URL(url, 'http://localhost');
        const folder = parsedUrl.searchParams.get('folder');
        const filtered =
          folder === 'tag-internal'
            ? allThreads.filter((t) => t.labels.some((l) => l.id === 'tag-internal'))
            : folder === 'inbox' || !folder
              ? allThreads
              : [];
        return new Response(JSON.stringify(filtered), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/mail/drafts')) {
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/bots')) {
        return new Response(JSON.stringify(seed.bots), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify([]), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const adapter = new HttpDataAdapter({ baseUrl: '/api/v1/torchlink', fetchImpl: mockFetch });
    render(<TorchlingMount adapter={adapter} hostMode="torchling-embedded" activeApp="mail" />);

    // First thread (internal mail from 甲) is selected automatically
    await screen.findByRole('heading', { name: '同企业内部直投：甲发给乙的周报' });
    const verifyBadge = screen.getByTestId('mail-verify-badge');
    expect(verifyBadge).toHaveTextContent('本企业成员');
    expect(verifyBadge).not.toHaveTextContent('普通邮箱（未核验）');
    expect(screen.getAllByText('内部往来').length).toBeGreaterThanOrEqual(1);
    expect(screen.getAllByText('甲').length).toBeGreaterThanOrEqual(1);

    // Entire DOM MUST NOT leak the 36-char raw UUID from the historical thread!
    expect(document.body.textContent).not.toContain(rawUuid);
    expect(screen.getByText('qa-lead@company.example')).toBeInTheDocument();

    // Click historical thread -> reading pane message header also sanitizes UUID
    await user.click(screen.getByText('历史裸 UUID 发件人脱敏测试'));
    await screen.findByRole('heading', { name: '历史裸 UUID 发件人脱敏测试' });
    expect(document.body.textContent).not.toContain(rawUuid);
    expect(screen.getAllByText('qa-lead@company.example').length).toBeGreaterThanOrEqual(2);

    // Click sidebar business tag "内部往来" -> filters cleanly without duplicate highlight
    const nav = screen.getByRole('navigation', { name: '邮件目录' });
    await user.click(within(nav).getByRole('button', { name: '内部往来' }));
    await waitFor(() => {
      expect(screen.getByRole('heading', { name: '同企业内部直投：甲发给乙的周报' })).toBeInTheDocument();
      expect(screen.queryByText('历史裸 UUID 发件人脱敏测试')).not.toBeInTheDocument();
    });
    const activeButtons = within(nav).getAllByRole('button').filter(
      (b) => b.getAttribute('aria-current') === 'page',
    );
    expect(activeButtons).toHaveLength(1);
    expect(activeButtons[0]).toHaveTextContent('内部往来');
  });

  it('发信成功后立刻点击「已发送」叠加并发子请求瞬态/非撤权 403 与乱序响应时，全程零闪现无权限页且立即可见刚发出邮件；真撤权 403 依然清屏', async () => {
    const user = userEvent.setup();
    const seed = await buildBaseSeed();

    const inboxThread = makeThread({
      id: 'm_inbox_01',
      folder: 'inbox',
      fromName: '恒星电气',
      fromEmail: 'sales@starlight.example',
      subject: '收件箱初始邮件',
      snippet: '收件箱内容',
    });
    let sentThreads: MailThread[] = [];
    let postSendTriggered = false;
    let triggerRealRevocation = false;
    let resolveDelayedInbox: ((res: Response) => void) | null = null;

    const mockFetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input);
      const method = (init?.method ?? 'GET').toUpperCase();

      if (url.endsWith('/session/me') && method === 'GET') {
        return new Response(
          JSON.stringify({
            ...seed.session,
            name: '甲',
            mailboxAddress: 'qa-lead@company.example',
            csrfToken: 'csrf_v213_sent_race',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/health/control-plane') && method === 'GET') {
        return new Response(JSON.stringify(seed.health), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/sync-health') && method === 'GET') {
        return new Response(JSON.stringify(seed.syncHealth), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/mail/templates') && method === 'GET') {
        return new Response(JSON.stringify(seed.templates), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/mail/actions/pre-send-check') && method === 'POST') {
        const freeze = {
          actionId: 'act_v213_sent_01',
          approvalId: 'apr_v213_sent_01',
          bindingDigest: 'digest_v213_01',
          fencingEpoch: 1,
          expiresAt: new Date(Date.now() + 600_000).toISOString(),
          recipientEmail: 'qa-member1@company.example',
          bindingSnapshot: {
            mailboxAddress: 'qa-lead@company.example',
            senderMode: 'human',
            botId: null,
            fencingEpoch: 1,
            recipientEmail: 'qa-member1@company.example',
            cc: [],
            subject: 'V2.13 刚发出的已发送测试邮件',
            bodyDigest: 'b1',
            attachmentsDigest: 'a1',
            quotedDigest: 'q1',
            isolatedThreadScope: 'new:qa-member1@company.example',
          },
        };
        return new Response(
          JSON.stringify({
            canSendImmediately: true,
            isCrossVendorRfq: false,
            isolatedPreviews: [
              {
                recipientEmail: 'qa-member1@company.example',
                vendorName: '乙',
                subject: 'V2.13 刚发出的已发送测试邮件',
                body: '发信后立即切已发送零闪现测试',
                attachments: [],
                isolatedThreadTitle: '乙 · 独立会话',
                systemChecked: true,
                approvalFreeze: freeze,
              },
            ],
            primaryFreeze: freeze,
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.includes('/mail/actions/act_v213_sent_01/send') && method === 'POST') {
        const created = makeThread({
          id: 'm_sent_v213_01',
          folder: 'sent',
          unread: false,
          pending: false,
          fromName: '发往 乙',
          fromEmail: 'qa-member1@company.example',
          subject: 'V2.13 刚发出的已发送测试邮件',
          snippet: '发信后立即切已发送零闪现测试',
          verificationLevel: 'E2',
          verifyLabel: '已发送 · 自建内核已受理',
        });
        sentThreads = [created];
        postSendTriggered = true;
        return new Response(
          JSON.stringify({
            actions: [
              {
                actionId: 'act_v213_sent_01',
                approvalId: 'apr_v213_sent_01',
                threadId: created.id,
                recipient: 'qa-member1@company.example',
                subject: created.subject,
                senderDisplay: '甲（qa-lead@company.example）',
                senderMode: 'human',
                state: 'accepted_by_provider',
                idempotencyKey: 'idem_1',
                createdAt: new Date().toISOString(),
                statusDetail: '已受理',
              },
            ],
            createdThreads: [created],
            blocked: false,
            message: '邮件已提交，自建邮局内核已受理',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }
      if (url.endsWith('/mail/drafts') && method === 'GET') {
        // Simulate transient non-revocation 403 right after send when switching folders!
        if (postSendTriggered && !triggerRealRevocation) {
          return new Response(
            JSON.stringify({ code: '403_FORBIDDEN', message: '草稿子接口瞬态 403' }),
            { status: 403, headers: { 'Content-Type': 'application/json' } },
          );
        }
        return new Response(JSON.stringify([]), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.endsWith('/bots') && method === 'GET') {
        // Simulate WAF HTML 403 on concurrent bots fetch right after send
        if (postSendTriggered && !triggerRealRevocation) {
          return new Response('<html><body>403 Transient WAF</body></html>', {
            status: 403,
            headers: { 'Content-Type': 'text/html' },
          });
        }
        return new Response(JSON.stringify(seed.bots), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('/mail/threads') && method === 'GET') {
        if (triggerRealRevocation) {
          return new Response(
            JSON.stringify({
              code: '403_FORBIDDEN',
              reason: 'session_revoked',
              message: '您的企业邮箱会话已被管理员撤权，请重新授权',
            }),
            { status: 403, headers: { 'Content-Type': 'application/json' } },
          );
        }
        const parsedUrl = new URL(url, 'http://localhost');
        const folder = parsedUrl.searchParams.get('folder');
        if (folder === 'inbox' && postSendTriggered) {
          // Hold the superseded post-send inbox response so it resolves AFTER user clicks "已发送"
          return await new Promise<Response>((resolve) => {
            resolveDelayedInbox = resolve;
          });
        }
        if (!folder && postSendTriggered) {
          // P2-1: Hold background unfiltered count refresh to prove `sent` paints immediately without blocking!
          return await new Promise<Response>(() => {});
        }
        if (folder === 'sent') {
          return new Response(JSON.stringify(sentThreads), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        if (folder === 'inbox') {
          return new Response(JSON.stringify([inboxThread]), {
            status: 200,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        return new Response(JSON.stringify([inboxThread, ...sentThreads]), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      return new Response(JSON.stringify({}), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    });

    const adapter = new HttpDataAdapter({ baseUrl: '/api/v1/torchlink', fetchImpl: mockFetch });
    render(<TorchlingMount adapter={adapter} hostMode="torchling-embedded" activeApp="mail" />);

    await screen.findByRole('heading', { name: '收件箱初始邮件' });

    // Open compose, fill, and send
    await user.click(screen.getByRole('button', { name: '写邮件' }));
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByLabelText(/收件人/), 'qa-member1@company.example');
    await user.type(within(dialog).getByLabelText('主题'), 'V2.13 刚发出的已发送测试邮件');
    await user.type(within(dialog).getByLabelText('正文'), '发信后立即切已发送零闪现测试');
    await user.click(within(dialog).getByRole('button', { name: '发送邮件' }));

    await waitFor(() => {
      expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    });

    // Immediately click "已发送" while post-send inbox refresh is still in-flight & sub-APIs return transient 403!
    const nav = screen.getByRole('navigation', { name: '邮件目录' });
    await user.click(within(nav).getByRole('button', { name: /已发送/ }));

    // Sent folder immediately displays the freshly sent mail with ZERO forbidden flash!
    await screen.findByRole('heading', { name: 'V2.13 刚发出的已发送测试邮件' });
    expect(screen.queryByText(/暂无访问权限/)).not.toBeInTheDocument();
    expect(screen.getByTestId('torchling-embedded-workspace-bar')).toBeInTheDocument();

    // Even if the older superseded inbox request now resolves late out-of-order, Sent list is NOT overwritten!
    if (resolveDelayedInbox) {
      resolveDelayedInbox(
        new Response(JSON.stringify([inboxThread]), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        }),
      );
    }
    await new Promise((r) => setTimeout(r, 30));
    expect(screen.getByRole('heading', { name: 'V2.13 刚发出的已发送测试邮件' })).toBeInTheDocument();
    expect(screen.queryByText(/暂无访问权限/)).not.toBeInTheDocument();

    // Verify predicate strictly distinguishes transient post-session 403 vs genuine structured revocation 403
    const transientSession403 = new TorchLinkHttpError('403_FORBIDDEN', '瞬态网关 403', 403, {
      path: '/session/me',
      method: 'GET',
      isStructuredJson: true,
      serverCode: '403_FORBIDDEN',
    });
    expect(
      shouldTriggerWorkspaceForbiddenLockout(transientSession403, {
        source: 'session',
        sessionLoaded: true,
      }),
    ).toBe(false);

    // Genuine structured revocation 403 (reason: session_revoked) MUST still clear the workspace & lock out!
    triggerRealRevocation = true;
    await user.click(screen.getByTestId('mail-refresh-btn'));

    expect(await screen.findByText('暂无访问权限（403）')).toBeInTheDocument();
    expect(
      screen.getByText('您的企业邮箱会话已被管理员撤权，请重新授权'),
    ).toBeInTheDocument();
    expect(screen.queryByTestId('torchling-embedded-workspace-bar')).not.toBeInTheDocument();
  });
});
